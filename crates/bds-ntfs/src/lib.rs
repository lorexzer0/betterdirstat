//! Direct NTFS MFT scanner.
//!
//! Reads a volume's Master File Table by:
//! 1. Opening `\\.\X:` read-only (no write capability is even linked).
//! 2. Parsing the boot sector to find MFT location & cluster size.
//! 3. Reading MFT record 0 to discover the MFT's own `$DATA` runs.
//! 4. Iterating every MFT record by following those runs.
//! 5. Parsing each record's `$FILE_NAME` and `$DATA` attributes.
//!
//! This is the *only* crate in the workspace where `unsafe` is allowed.
//! The unsafe footprint is concentrated in `ffi.rs` (Win32 FFI wrappers
//! with RAII handle types). Everything else — parsing, iteration —
//! is plain safe Rust over `&[u8]` slices, so a corrupt or malicious
//! volume can at worst produce garbage entries; it can't crash.
//!
//! ## Safety model recap
//!
//! - Volume handle opened with `GENERIC_READ` only.
//! - Share flags: `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`
//!   so we never lock a volume.
//! - No `FSCTL_*` is called except the read-only ones we need.
//! - Process never writes to the scanned volume.

mod attr;
mod boot;
mod error;
mod ffi;
mod mft;
mod scanner;
mod usn;

pub use error::NtfsError;
pub use ffi::{
    UsnJournalState, is_elevated as is_elevated_process, is_ntfs as is_ntfs_volume,
    query_usn_journal, volume_serial,
};
pub use scanner::{MftReader, MftRecordSummary, ScanOptions, ScanVolumeOutcome, scan_volume_root};
pub use usn::{
    REASON_DATA, REASON_STRUCTURE, USN_REASON_BASIC_INFO_CHANGE, USN_REASON_CLOSE,
    USN_REASON_DATA_EXTEND, USN_REASON_DATA_OVERWRITE, USN_REASON_DATA_TRUNCATION,
    USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE, USN_REASON_RENAME_NEW_NAME,
    USN_REASON_RENAME_OLD_NAME, UsnRecord, read_journal_range,
};

/// True if a path identifies an NTFS volume root (e.g. `C:\`).
///
/// Convenience for the orchestrator. The MFT scanner only ever operates
/// on a whole volume; scanning a subdirectory falls back to the walker.
pub fn looks_like_volume_root(path: &std::path::Path) -> bool {
    let s = path.to_string_lossy();
    // "X:\" or "X:" forms only.
    matches!(s.chars().collect::<Vec<_>>().as_slice(),
        [drive, ':', '\\'] | [drive, ':'] if drive.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn volume_root_detection() {
        assert!(looks_like_volume_root(&PathBuf::from(r"C:\")));
        assert!(looks_like_volume_root(&PathBuf::from(r"D:\")));
        assert!(looks_like_volume_root(&PathBuf::from(r"c:")));
        assert!(!looks_like_volume_root(&PathBuf::from(r"C:\Users")));
        assert!(!looks_like_volume_root(&PathBuf::from(r"\\server\share")));
        assert!(!looks_like_volume_root(&PathBuf::from(r"C:\foo\bar")));
    }
}
