//! Win32 FFI sliver. The only file in the workspace with `unsafe`.
//!
//! Three operations, three RAII wrappers:
//!   - `VolumeHandle::open` — `CreateFileW` with `GENERIC_READ` only.
//!   - `VolumeHandle::read_at` — `SetFilePointerEx` + `ReadFile`.
//!   - `VolumeHandle::is_elevated` — `GetTokenInformation` + checks.
//!
//! `Drop` calls `CloseHandle`. The handle field is never exposed.
//!
//! Access flags are pinned in code (read-only). Anything that would
//! grant write capability — `GENERIC_WRITE`, `DELETE`, any `FSCTL_*`
//! other than read fctls — is simply not present in this file.

use crate::error::NtfsError;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_SEQUENTIAL_SCAN, FILE_GENERIC_READ,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeInformationW, OPEN_EXISTING,
    ReadFile, SetFilePointerEx,
};
use windows::Win32::System::Ioctl::{FSCTL_QUERY_USN_JOURNAL, USN_JOURNAL_DATA_V0};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

/// RAII Windows volume handle. Opens `\\.\X:` with `GENERIC_READ` only.
///
/// The handle is the *only* place in the whole codebase that can issue
/// raw reads against a disk. Everything outside this module sees a
/// `read_at(&self, offset, &mut buf) -> Result<usize>` interface.
pub struct VolumeHandle {
    pub(crate) handle: HANDLE,
    volume_path: PathBuf,
}

impl VolumeHandle {
    /// Open `\\.\X:` read-only. Returns `AccessDenied` if not elevated.
    pub fn open(drive_letter: char) -> Result<Self, NtfsError> {
        let upper = drive_letter.to_ascii_uppercase();
        if !upper.is_ascii_alphabetic() {
            return Err(NtfsError::NotVolumeRoot);
        }
        let path = format!(r"\\.\{upper}:");
        let path_w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: path_w is a valid null-terminated UTF-16 string. All
        // numeric args are valid flag values. dwShareMode chosen to
        // never lock the volume against concurrent access.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(path_w.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                None,
            )
        };

        let handle = match handle {
            Ok(h) if h != INVALID_HANDLE_VALUE => h,
            Ok(_) => {
                return Err(NtfsError::OpenVolume {
                    volume: PathBuf::from(&path),
                    source: std::io::Error::other("invalid handle"),
                });
            }
            Err(e) => {
                let win = std::io::Error::from_raw_os_error(e.code().0);
                // SAFETY: GetLastError takes no args, returns a code.
                let last = unsafe { GetLastError() };
                if last == ERROR_ACCESS_DENIED || e.code().0 == ERROR_ACCESS_DENIED.0 as i32 {
                    return Err(NtfsError::AccessDenied(PathBuf::from(&path)));
                }
                return Err(NtfsError::OpenVolume {
                    volume: PathBuf::from(&path),
                    source: win,
                });
            }
        };

        Ok(Self {
            handle,
            volume_path: PathBuf::from(path),
        })
    }

    pub fn path(&self) -> &Path {
        &self.volume_path
    }

    /// Read `buf.len()` bytes starting at byte offset `offset`. Returns
    /// the number of bytes actually read; may be less than requested
    /// near EOF.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, NtfsError> {
        // Seek.
        let mut new_pos: i64 = 0;
        // SAFETY: handle is valid (we own it). offset is i64 by API
        // contract; we cast a u64 — overflow only on volumes >8 EiB
        // which don't exist. new_pos is a valid out-pointer.
        let seek_ok = unsafe {
            SetFilePointerEx(
                self.handle,
                offset as i64,
                Some(&mut new_pos),
                windows::Win32::Storage::FileSystem::FILE_BEGIN,
            )
        };
        if seek_ok.is_err() {
            return Err(NtfsError::Io {
                volume: self.volume_path.clone(),
                offset,
                source: std::io::Error::last_os_error(),
            });
        }

        // Read.
        let mut bytes_read: u32 = 0;
        // SAFETY: handle is valid. buf has a known length matching the
        // size we pass. bytes_read is a valid out-pointer.
        let ok = unsafe {
            ReadFile(
                self.handle,
                Some(buf),
                Some(&mut bytes_read),
                None,
            )
        };
        if ok.is_err() {
            return Err(NtfsError::Io {
                volume: self.volume_path.clone(),
                offset,
                source: std::io::Error::last_os_error(),
            });
        }
        Ok(bytes_read as usize)
    }
}

impl Drop for VolumeHandle {
    fn drop(&mut self) {
        if self.handle != INVALID_HANDLE_VALUE {
            // SAFETY: handle was obtained from CreateFileW and not
            // closed elsewhere (we own it and ban Copy/Clone).
            let _ = unsafe { CloseHandle(self.handle) };
        }
    }
}

/// True if the current process has an elevated token (admin rights).
///
/// Required to open `\\.\X:` for raw read.
pub fn is_elevated() -> bool {
    // SAFETY: GetCurrentProcess returns a pseudo-handle that's always
    // valid and doesn't need closing.
    let process = unsafe { GetCurrentProcess() };
    let mut token = HANDLE::default();
    // SAFETY: process is valid; token is a valid out-pointer.
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if ok.is_err() {
        return false;
    }

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned: u32 = 0;
    let size = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(0);
    // SAFETY: token is valid (we just opened it). elevation is a valid
    // sized out-pointer matching TokenElevation's expected type.
    let info_ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(std::ptr::from_mut::<TOKEN_ELEVATION>(&mut elevation).cast::<c_void>()),
            size,
            &mut returned,
        )
    };
    // SAFETY: token was opened above; closing it once is correct.
    let _ = unsafe { CloseHandle(token) };

    info_ok.is_ok() && elevation.TokenIsElevated != 0
}

/// USN-journal state for an open volume handle.
#[derive(Debug, Clone, Copy)]
pub struct UsnJournalState {
    /// Stable across the journal's lifetime; changes if the journal is
    /// deleted and recreated.
    pub journal_id: u64,
    /// The next USN that *will be* assigned. A scanner records this at
    /// scan time; on a later run, USN records between this value and
    /// the new "next USN" describe everything that changed.
    pub next_usn: u64,
}

/// Query the USN journal on a volume handle. Returns `None` if the
/// volume doesn't have an active journal (rare for NTFS in 2025 but
/// theoretically possible) or the call fails.
pub fn query_usn_journal(vol: &VolumeHandle) -> Option<UsnJournalState> {
    let mut data = USN_JOURNAL_DATA_V0::default();
    let mut returned: u32 = 0;
    // SAFETY: handle is valid (RAII). data is a sized out-pointer of
    // the expected struct type. We don't pass an OVERLAPPED.
    let ok = unsafe {
        DeviceIoControl(
            vol.handle,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some(std::ptr::from_mut::<USN_JOURNAL_DATA_V0>(&mut data).cast::<c_void>()),
            u32::try_from(std::mem::size_of::<USN_JOURNAL_DATA_V0>()).unwrap_or(0),
            Some(&mut returned),
            None,
        )
    };
    if ok.is_err() {
        return None;
    }
    Some(UsnJournalState {
        journal_id: data.UsnJournalID,
        next_usn: data.NextUsn as u64,
    })
}

/// Volume serial number for a drive letter via `GetVolumeInformationW`.
/// Used as the stable cache-key component — it changes on a reformat.
pub fn volume_serial(drive_letter: char) -> Option<u64> {
    let upper = drive_letter.to_ascii_uppercase();
    if !upper.is_ascii_alphabetic() {
        return None;
    }
    let path = format!(r"{upper}:\");
    let path_w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut serial: u32 = 0;
    // SAFETY: path_w is a valid null-terminated UTF-16 string. serial
    // is a valid out-pointer. Other out args we don't need are None.
    let ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(path_w.as_ptr()),
            None,
            None,
            Some(&mut serial),
            None,
            None,
        )
    };
    if ok.is_err() {
        return None;
    }
    // 32-bit volume serial; widen to u64 for forward-compatibility
    // with the 64-bit serial APIs (Windows has both forms).
    Some(u64::from(serial))
}

/// True if the given drive letter's filesystem is NTFS.
///
/// `drive_letter` is the bare letter, e.g. `'C'`.
pub fn is_ntfs(drive_letter: char) -> bool {
    let upper = drive_letter.to_ascii_uppercase();
    if !upper.is_ascii_alphabetic() {
        return false;
    }
    let path = format!(r"{upper}:\");
    let path_w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();

    let mut fs_name = [0u16; 32];
    // SAFETY: path_w is a valid null-terminated UTF-16 string. fs_name
    // is a valid out-buffer with matching length. Other out args are
    // None (we don't need them).
    let ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(path_w.as_ptr()),
            None,
            None,
            None,
            None,
            Some(&mut fs_name),
        )
    };
    if ok.is_err() {
        return false;
    }
    let len = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
    let fs = String::from_utf16_lossy(&fs_name[..len]);
    fs.eq_ignore_ascii_case("NTFS")
}
