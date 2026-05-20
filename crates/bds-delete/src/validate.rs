//! Five-check validation pipeline.
//!
//! Run before *any* delete operation. Re-runs at execute time too —
//! the UI saying "this is safe" doesn't count.
//!
//! 1. **Canonicalize** with `GetFinalPathNameByHandleW`. Resolves
//!    junctions, symlinks, `..`, 8.3 short names. Cuts the attack
//!    surface where a UI sent us a relative path or a name pointing
//!    via a reparse point into a protected zone.
//! 2. **Protected-prefix** check on the canonical path via the
//!    caller-supplied predicate (typically wired to
//!    `bds_scan::ProtectedPolicy::is_protected`).
//! 3. **Drive-root / length sanity** — refuse paths that look like
//!    a whole volume (`X:\`) or that are absurdly short.
//! 4. **Reparse traversal** — walk every parent component of the
//!    canonical path; if any is a reparse point that *we already
//!    resolved past*, the canonical path is in a different location
//!    than the UI thinks. Refuse.
//! 5. **Existence + size** — `metadata()` the canonical path so we
//!    have an authoritative size for the audit log and so we error
//!    out early on missing files.

use crate::{DeleteCandidate, DeleteDestination, DeleteError, DeleteItem, DeletePlan};
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GETFINALPATHNAMEBYHANDLE_FLAGS, GetFileAttributesW, GetFinalPathNameByHandleW, OPEN_EXISTING,
    VOLUME_NAME_DOS,
};
use windows::core::PCWSTR;

pub fn validate(
    candidates: &[DeleteCandidate],
    destination: DeleteDestination,
    is_protected: impl Fn(&Path) -> bool,
) -> Result<DeletePlan, DeleteError> {
    let mut items = Vec::with_capacity(candidates.len());
    for c in candidates {
        items.push(validate_one(&c.path, &is_protected)?);
    }
    Ok(DeletePlan { items, destination })
}

fn validate_one(
    original: &Path,
    is_protected: &impl Fn(&Path) -> bool,
) -> Result<DeleteItem, DeleteError> {
    // Step 1 — canonicalize.
    let canonical = canonicalize(original)?;

    // Step 2 — protected-prefix.
    if is_protected(&canonical) {
        return Err(DeleteError::Protected(canonical));
    }

    // Step 3 — drive-root / length sanity. `canonicalize` always
    // produces an absolute path; `X:\` after `\\?\` stripping is 3
    // chars. Anything that short is either the volume root itself or
    // garbage.
    let canon_str = canonical.to_string_lossy();
    if canon_str.len() <= 3 || canon_str.chars().nth(1).is_none_or(|c| c != ':') {
        return Err(DeleteError::DriveRootOrTooShort(canonical));
    }

    // Step 4 — reparse-point traversal. We walk from the canonical's
    // parent up to the drive root, checking each component for the
    // REPARSE_POINT attribute. A canonical path shouldn't normally
    // include any reparse points (canonicalize resolves them), so
    // finding one is a strong "something is off" signal.
    if any_ancestor_is_reparse_point(&canonical) {
        return Err(DeleteError::ReparseInPath(canonical));
    }

    // Step 5 — metadata. Authoritative size + existence + dir flag.
    let meta = std::fs::metadata(&canonical).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DeleteError::NotFound(canonical.clone())
        } else {
            DeleteError::Canonicalize {
                path: canonical.clone(),
                source: e,
            }
        }
    })?;
    let is_dir = meta.is_dir();
    let size_bytes = if is_dir {
        // For directories we'll let the OS sum during execute; the
        // audit-log size is what the planner saw on disk (its own
        // entry, not aggregated). M5.x can plumb the aggregated
        // size in from the scan tree if needed.
        0
    } else {
        meta.file_size()
    };

    Ok(DeleteItem {
        original_path: original.to_path_buf(),
        canonical_path: canonical,
        size_bytes,
        is_dir,
    })
}

/// Canonicalize a path via `GetFinalPathNameByHandleW`. Returns a
/// `PathBuf` with the `\\?\` long-path prefix stripped.
pub(crate) fn canonicalize(path: &Path) -> Result<PathBuf, DeleteError> {
    let path_w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: path_w is a valid null-terminated UTF-16 string. We
    // request read-only access with backup-semantics (lets us open
    // directories too) and share everything so we never block another
    // process from accessing the file.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path_w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    };
    let handle = handle.map_err(|e| {
        let code = e.code().0;
        // ERROR_FILE_NOT_FOUND (0x80070002) or PATH_NOT_FOUND (0x80070003)
        // — HRESULTs are i32 so these constants don't fit a plain i32
        // literal, which is why we compare as u32 here.
        if (code as u32) == 0x8007_0002 || (code as u32) == 0x8007_0003 {
            DeleteError::NotFound(path.to_path_buf())
        } else {
            DeleteError::Canonicalize {
                path: path.to_path_buf(),
                source: std::io::Error::from_raw_os_error(code),
            }
        }
    })?;
    if handle == INVALID_HANDLE_VALUE {
        return Err(DeleteError::Canonicalize {
            path: path.to_path_buf(),
            source: std::io::Error::other("invalid handle"),
        });
    }

    // Query length, allocate, query again.
    // SAFETY: handle is valid (we just created it). Passing a 0-len
    // buffer asks the API how many code units we need (including
    // the null terminator).
    let needed = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            &mut [],
            GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
        )
    };
    if needed == 0 {
        // SAFETY: handle was just obtained from CreateFileW.
        let _ = unsafe { CloseHandle(handle) };
        return Err(DeleteError::Canonicalize {
            path: path.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: handle is still open; buf is correctly sized.
    let written = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            &mut buf,
            GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
        )
    };
    // SAFETY: same handle we created above; CloseHandle is the
    // matching destructor.
    let _ = unsafe { CloseHandle(handle) };
    if written == 0 || (written as usize) > buf.len() {
        return Err(DeleteError::Canonicalize {
            path: path.to_path_buf(),
            source: std::io::Error::last_os_error(),
        });
    }

    let mut s = OsString::from_wide(&buf[..written as usize])
        .to_string_lossy()
        .into_owned();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    Ok(PathBuf::from(s))
}

/// True if any directory on the path from `path`'s parent up to (but
/// not including) the volume root has the `REPARSE_POINT` attribute.
fn any_ancestor_is_reparse_point(path: &Path) -> bool {
    // Iterate ancestors, skipping the path itself (we care about
    // *containing* directories, not the target).
    let mut iter = path.ancestors();
    iter.next(); // skip self
    for ancestor in iter {
        // Stop once we reach drive root level (e.g. `C:\` or `\\?\C:\`).
        let parts = ancestor.components().count();
        if parts <= 1 {
            break;
        }
        if has_reparse_attr(ancestor) {
            return true;
        }
    }
    false
}

fn has_reparse_attr(p: &Path) -> bool {
    let path_w: Vec<u16> = p
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: path_w is a valid null-terminated UTF-16 string.
    let attrs = unsafe { GetFileAttributesW(PCWSTR(path_w.as_ptr())) };
    if attrs == u32::MAX {
        return false;
    }
    attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_drive_root() {
        let res = validate_one(Path::new(r"C:\"), &|_| false);
        match res {
            Err(DeleteError::DriveRootOrTooShort(_) | DeleteError::Canonicalize { .. }) => {}
            other => panic!("expected drive-root or canonicalize error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_protected_paths() {
        // Use a temp file + a closure that says "everything is
        // protected" — the canonicalize step needs a real existing
        // path or it'll fail before the protected check.
        let mut tmp = std::env::temp_dir();
        tmp.push(format!("bds_del_test_{}.tmp", std::process::id()));
        std::fs::write(&tmp, b"x").unwrap();
        let res = validate_one(&tmp, &|_p| true);
        let _ = std::fs::remove_file(&tmp);
        match res {
            Err(DeleteError::Protected(_)) => {}
            other => panic!("expected Protected, got {other:?}"),
        }
    }

    #[test]
    fn accepts_normal_file() {
        let mut tmp = std::env::temp_dir();
        tmp.push(format!("bds_del_test_ok_{}.tmp", std::process::id()));
        std::fs::write(&tmp, b"hello").unwrap();
        let item = validate_one(&tmp, &|_| false).expect("ok");
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(item.size_bytes, 5);
        assert!(!item.is_dir);
    }

    #[test]
    fn rejects_nonexistent() {
        let res = validate_one(
            Path::new(r"C:\definitely_does_not_exist_xyz_42.tmp"),
            &|_| false,
        );
        match res {
            Err(DeleteError::NotFound(_)) => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[test]
    fn ancestor_check_works_on_normal_path() {
        // Plain temp file — no junctions in the way.
        let mut tmp = std::env::temp_dir();
        tmp.push(format!("bds_del_anc_{}.tmp", std::process::id()));
        std::fs::write(&tmp, b"x").unwrap();
        let canon = canonicalize(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert!(!any_ancestor_is_reparse_point(&canon));
    }
}
