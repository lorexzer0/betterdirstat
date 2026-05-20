//! Recycle-Bin delete via Win32 `IFileOperation`.
//!
//! This module is where the project's `unsafe` budget is spent on
//! deletes. The COM dance is fairly mechanical:
//!
//! ```text
//!  CoInitializeEx(APARTMENTTHREADED)
//!  op = CoCreateInstance(FileOperation)
//!  op.SetOperationFlags(FOFX_RECYCLEONDELETE | FOF_NOCONFIRMATION
//!                       | FOF_NOERRORUI    | FOFX_EARLYFAILURE)
//!  for each path:
//!      item = SHCreateItemFromParsingName(path)
//!      op.DeleteItem(item, NULL)
//!  op.PerformOperations()
//!  op.GetAnyOperationsAborted()
//!  (drop op, drop items)
//!  CoUninitialize()
//! ```
//!
//! Apartment-threaded COM means **everything must happen on one
//! thread**. Callers from Tauri's async runtime should hop onto a
//! `spawn_blocking` worker before calling [`execute`].

use crate::audit::{AuditEntry, append, now_iso8601};
use crate::{DeleteDestination, DeleteError, DeleteOutcome, DeletePlan};
use std::os::windows::ffi::OsStrExt;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoUninitialize,
};
use windows::Win32::UI::Shell::{
    FOF_NOCONFIRMATION, FOF_NOERRORUI, FOFX_EARLYFAILURE, FOFX_RECYCLEONDELETE, FileOperation,
    IFileOperation, IShellItem, SHCreateItemFromParsingName,
};
use windows::core::PCWSTR;

/// Execute a validated [`DeletePlan`]. Writes one audit-log line per
/// item regardless of whether the operation succeeded.
pub fn execute(plan: &DeletePlan) -> Result<DeleteOutcome, DeleteError> {
    // SAFETY: per-thread COM init. Pair with CoUninitialize before
    // returning. We're on a worker thread (Tauri's spawn_blocking
    // wraps us), so this thread does no other COM work.
    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    // S_OK (0), S_FALSE (1) and RPC_E_CHANGED_MODE are all "we're
    // already initialized in a compatible mode" — fine to proceed.
    // Other failures need to bail before any other COM call.
    if hr.is_err() && hr.0 as u32 != 0x8001_0106 {
        return Err(DeleteError::Windows {
            context: "CoInitializeEx",
            source: std::io::Error::from_raw_os_error(hr.0),
        });
    }

    let result = execute_inner(plan);

    // SAFETY: matches the CoInitializeEx call above. Skip if init
    // failed (we never got far enough to need it).
    unsafe { CoUninitialize() };

    result
}

#[allow(clippy::too_many_lines)]
fn execute_inner(plan: &DeletePlan) -> Result<DeleteOutcome, DeleteError> {
    let destination = plan.destination;

    // SAFETY: CoInitializeEx succeeded above; CoCreateInstance can
    // produce an IFileOperation on this thread.
    let op: IFileOperation = unsafe {
        CoCreateInstance(&FileOperation, None, CLSCTX_INPROC_SERVER).map_err(|e| {
            DeleteError::Windows {
                context: "CoCreateInstance(FileOperation)",
                source: std::io::Error::from_raw_os_error(e.code().0),
            }
        })?
    };

    // Operation flags:
    //   FOFX_RECYCLEONDELETE  - the whole point: deletes go to Recycle Bin
    //   FOF_NOCONFIRMATION    - we already showed our own confirm UI
    //   FOF_NOERRORUI         - and our own error reporting too
    //   FOFX_EARLYFAILURE     - stop the batch on the first failure
    let flags = match destination {
        DeleteDestination::RecycleBin => {
            FOFX_RECYCLEONDELETE
                | windows::Win32::UI::Shell::FILEOPERATION_FLAGS(FOF_NOCONFIRMATION.0)
                | windows::Win32::UI::Shell::FILEOPERATION_FLAGS(FOF_NOERRORUI.0)
                | FOFX_EARLYFAILURE
        }
    };
    // SAFETY: `op` is a valid IFileOperation from CoCreateInstance.
    unsafe {
        op.SetOperationFlags(flags)
            .map_err(|e| DeleteError::Windows {
                context: "SetOperationFlags",
                source: std::io::Error::from_raw_os_error(e.code().0),
            })?;
    }

    // Queue up every item. We hold each IShellItem in `items` so they
    // stay alive until PerformOperations runs.
    let mut items: Vec<IShellItem> = Vec::with_capacity(plan.items.len());
    let mut total: u64 = 0;
    let mut processed: u32 = 0;
    for it in &plan.items {
        let path_w: Vec<u16> = it
            .canonical_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: path_w is a valid null-terminated UTF-16 string.
        let item: IShellItem =
            match unsafe { SHCreateItemFromParsingName(PCWSTR(path_w.as_ptr()), None) } {
                Ok(i) => i,
                Err(e) => {
                    // One bad item: log it, skip — the rest still go.
                    let _ = append(&AuditEntry {
                        timestamp: now_iso8601(),
                        canonical_path: &it.canonical_path,
                        size_bytes: it.size_bytes,
                        destination,
                        result: format!("error: shell-item: {e}"),
                    });
                    continue;
                }
            };
        // SAFETY: `op` and `item` are valid COM pointers.
        match unsafe { op.DeleteItem(&item, None) } {
            Ok(()) => {
                items.push(item);
                total += it.size_bytes;
                processed += 1;
            }
            Err(e) => {
                let _ = append(&AuditEntry {
                    timestamp: now_iso8601(),
                    canonical_path: &it.canonical_path,
                    size_bytes: it.size_bytes,
                    destination,
                    result: format!("error: queue: {e}"),
                });
            }
        }
    }

    if processed == 0 {
        return Ok(DeleteOutcome {
            succeeded: false,
            bytes_reclaimed: 0,
            items_processed: 0,
        });
    }

    // SAFETY: `op` is valid; PerformOperations dispatches everything
    // queued via DeleteItem.
    let perform_result = unsafe { op.PerformOperations() };
    // SAFETY: same handle.
    let aborted_raw = unsafe { op.GetAnyOperationsAborted() };
    let aborted = aborted_raw.map_or(true, windows::Win32::Foundation::BOOL::as_bool);

    let succeeded = perform_result.is_ok() && !aborted;

    // Audit each queued item. We don't have per-item granularity
    // without a progress sink — record the aggregate outcome under
    // each path.
    let result_str = if succeeded {
        "ok".to_string()
    } else if aborted {
        "aborted".to_string()
    } else {
        format!(
            "error: PerformOperations: hresult {:#010x}",
            perform_result.as_ref().err().map_or(0, |e| e.code().0)
        )
    };
    for it in &plan.items {
        let _ = append(&AuditEntry {
            timestamp: now_iso8601(),
            canonical_path: &it.canonical_path,
            size_bytes: it.size_bytes,
            destination,
            result: result_str.clone(),
        });
    }

    if succeeded {
        Ok(DeleteOutcome {
            succeeded: true,
            bytes_reclaimed: total,
            items_processed: processed,
        })
    } else if aborted {
        Err(DeleteError::OperationAborted)
    } else {
        Err(DeleteError::Windows {
            context: "PerformOperations",
            source: std::io::Error::other(result_str),
        })
    }
}
