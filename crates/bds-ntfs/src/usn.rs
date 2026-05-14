//! USN journal reader + record parser.
//!
//! The NTFS Change Journal records every change to every file on a
//! volume. We use it for **incremental rescan**: between two scans we
//! ask "what's happened since the last `next_usn` we recorded?" and
//! apply just those deltas to the cached tree.
//!
//! Records flow through `FSCTL_READ_USN_JOURNAL`. We request only
//! "closed" records (`ReturnOnlyOnClose=1`) so we see one coalesced
//! record per file per change session — much smaller than the
//! per-write stream, and stable sizes (the file's handle is closed
//! so the size won't change underneath us).

use crate::boot::{le_u16, le_u32, le_u64};
use crate::error::NtfsError;
use crate::ffi::VolumeHandle;
use std::ffi::c_void;
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0};

// Reason flags. The full set is large; we group the ones that matter
// for "what changed in the tree" and lump the others under "metadata
// only — don't disturb the cached size".
//
// Source: <ntifs.h> USN_REASON_* constants.
pub const USN_REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
pub const USN_REASON_DATA_EXTEND: u32 = 0x0000_0002;
pub const USN_REASON_DATA_TRUNCATION: u32 = 0x0000_0004;
pub const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
pub const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
pub const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
pub const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
pub const USN_REASON_BASIC_INFO_CHANGE: u32 = 0x0000_8000;
pub const USN_REASON_CLOSE: u32 = 0x8000_0000;

/// Reasons that change tree structure (add / remove / re-parent).
pub const REASON_STRUCTURE: u32 = USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME;

/// Reasons that change file size — we re-read the MFT entry to refresh.
pub const REASON_DATA: u32 =
    USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION;

/// One parsed USN journal record (V2 layout; V3 has 128-bit FRNs and
/// is skipped on NTFS volumes — V2 is the only form NTFS emits).
#[derive(Debug, Clone)]
pub struct UsnRecord {
    pub frn: u64,
    pub parent_frn: u64,
    pub usn: u64,
    pub reason: u32,
    pub attributes: u32,
    pub name: String,
}

/// Parse a single V2 record from the front of `bytes`. Returns
/// `(record, advance)` where `advance` is the offset to the next
/// record, or `None` if the record header is malformed.
pub fn parse_usn_record_v2(bytes: &[u8]) -> Option<(UsnRecord, usize)> {
    if bytes.len() < 60 {
        return None;
    }
    let record_length = le_u32(&bytes[0..4]) as usize;
    let major = le_u16(&bytes[4..6]);
    if major != 2 {
        // V3+ uses 128-bit references and would need a different parser.
        // Returning Some with empty record but valid advance lets the
        // outer loop skip the record cleanly.
        return Some((
            UsnRecord {
                frn: 0,
                parent_frn: 0,
                usn: 0,
                reason: 0,
                attributes: 0,
                name: String::new(),
            },
            record_length,
        ));
    }
    if record_length < 60 || record_length > bytes.len() {
        return None;
    }
    let frn = le_u64(&bytes[8..16]) & 0x0000_FFFF_FFFF_FFFF;
    let parent_frn = le_u64(&bytes[16..24]) & 0x0000_FFFF_FFFF_FFFF;
    let usn = le_u64(&bytes[24..32]);
    let reason = le_u32(&bytes[40..44]);
    let attributes = le_u32(&bytes[52..56]);
    let file_name_length = le_u16(&bytes[56..58]) as usize;
    let file_name_offset = le_u16(&bytes[58..60]) as usize;
    if file_name_offset
        .checked_add(file_name_length)
        .is_none_or(|end| end > record_length)
    {
        return None;
    }
    let name_bytes = &bytes[file_name_offset..file_name_offset + file_name_length];
    let utf16: Vec<u16> = name_bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let name = String::from_utf16_lossy(&utf16);
    Some((
        UsnRecord {
            frn,
            parent_frn,
            usn,
            reason,
            attributes,
            name,
        },
        record_length,
    ))
}

/// Read the entire USN journal range `[start_usn .. current_next_usn]`
/// for the given journal id. Returns the records (closed-record form,
/// coalesced per file) and the new `next_usn` to record into the cache.
///
/// If the journal id has been reset, this returns
/// `NtfsError::Malformed("USN journal id mismatch")` — callers
/// fall back to a full rescan in that case.
pub fn read_journal_range(
    vol: &VolumeHandle,
    journal_id: u64,
    start_usn: u64,
) -> Result<(Vec<UsnRecord>, u64), NtfsError> {
    // Buffer size trades syscall count against peak RAM. 1 MiB feeds
    // ~10k records per call — comfortable for typical workloads.
    let mut buf = vec![0u8; 1 << 20];
    let mut out: Vec<UsnRecord> = Vec::new();
    let mut cur_start = start_usn;
    // Cap iterations as a belt-and-suspenders against an infinite
    // loop if the kernel keeps returning the same next_usn.
    let mut iter_left = 4096;
    let mut last_next_usn = cur_start;

    while iter_left > 0 {
        iter_left -= 1;
        let input = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: cur_start as i64,
            ReasonMask: u32::MAX,
            ReturnOnlyOnClose: 1,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_id,
        };
        let mut returned: u32 = 0;
        // SAFETY: vol.handle is valid. `input` is a sized struct of
        // the expected type. `buf` is a sized writable buffer.
        let ok = unsafe {
            DeviceIoControl(
                vol.handle,
                FSCTL_READ_USN_JOURNAL,
                Some(std::ptr::from_ref::<READ_USN_JOURNAL_DATA_V0>(&input).cast::<c_void>()),
                u32::try_from(std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>())
                    .unwrap_or(0),
                Some(buf.as_mut_ptr().cast::<c_void>()),
                u32::try_from(buf.len()).unwrap_or(u32::MAX),
                Some(&mut returned),
                None,
            )
        };
        if ok.is_err() {
            // ERROR_JOURNAL_NOT_ACTIVE / ERROR_INVALID_PARAMETER
            // happen when the journal id is wrong. Treat as malformed
            // so the caller falls back to full rescan.
            return Err(NtfsError::Malformed("FSCTL_READ_USN_JOURNAL failed"));
        }
        if returned < 8 {
            break;
        }
        let next_usn = le_u64(&buf[..8]);
        let records_buf = &buf[8..returned as usize];

        let mut offset = 0;
        while offset < records_buf.len() {
            let Some((rec, advance)) = parse_usn_record_v2(&records_buf[offset..]) else {
                break;
            };
            if advance == 0 {
                break;
            }
            if rec.frn != 0 {
                out.push(rec);
            }
            offset += advance;
        }

        if next_usn == last_next_usn {
            // The kernel returned no progress — exhausted.
            break;
        }
        last_next_usn = next_usn;
        cur_start = next_usn;
    }

    Ok((out, last_next_usn))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_v2_record(
        frn: u64,
        parent: u64,
        reason: u32,
        name: &str,
    ) -> Vec<u8> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = utf16.len() * 2;
        let file_name_offset: usize = 60;
        let record_length = (file_name_offset + name_bytes).next_multiple_of(8);

        let mut rec = vec![0u8; record_length];
        rec[0..4].copy_from_slice(&u32::try_from(record_length).unwrap().to_le_bytes());
        rec[4..6].copy_from_slice(&2u16.to_le_bytes()); // major version
        rec[8..16].copy_from_slice(&frn.to_le_bytes());
        rec[16..24].copy_from_slice(&parent.to_le_bytes());
        rec[24..32].copy_from_slice(&0u64.to_le_bytes()); // usn
        rec[40..44].copy_from_slice(&reason.to_le_bytes());
        rec[56..58]
            .copy_from_slice(&u16::try_from(name_bytes).unwrap().to_le_bytes());
        rec[58..60]
            .copy_from_slice(&u16::try_from(file_name_offset).unwrap().to_le_bytes());
        for (i, ch) in utf16.iter().enumerate() {
            let pos = file_name_offset + i * 2;
            rec[pos..pos + 2].copy_from_slice(&ch.to_le_bytes());
        }
        rec
    }

    #[test]
    fn parses_simple_v2_record() {
        let bytes = make_v2_record(
            42,
            5,
            USN_REASON_FILE_CREATE | USN_REASON_CLOSE,
            "hello.txt",
        );
        let (rec, adv) = parse_usn_record_v2(&bytes).unwrap();
        assert_eq!(rec.frn, 42);
        assert_eq!(rec.parent_frn, 5);
        assert_eq!(rec.name, "hello.txt");
        assert!(rec.reason & USN_REASON_FILE_CREATE != 0);
        assert_eq!(adv, bytes.len());
    }

    #[test]
    fn rejects_truncated_record() {
        let bytes = vec![0u8; 30];
        assert!(parse_usn_record_v2(&bytes).is_none());
    }

    #[test]
    fn handles_record_length_past_buffer() {
        let mut bytes = make_v2_record(1, 5, USN_REASON_FILE_CREATE, "a");
        // Inflate the recorded length so it overflows the buffer.
        bytes[0..4].copy_from_slice(&9999u32.to_le_bytes());
        assert!(parse_usn_record_v2(&bytes).is_none());
    }

    // Compile-time-checked reason groupings — these are `const`
    // assertions so they'd fail to *build* if a regression dropped a
    // flag, not just fail a runtime test (clippy flags runtime asserts
    // on const values as redundant, which they are).
    const _: () = assert!(REASON_STRUCTURE & USN_REASON_FILE_CREATE != 0);
    const _: () = assert!(REASON_STRUCTURE & USN_REASON_FILE_DELETE != 0);
    const _: () = assert!(REASON_STRUCTURE & USN_REASON_RENAME_NEW_NAME != 0);
    const _: () = assert!(REASON_DATA & USN_REASON_DATA_EXTEND != 0);
    const _: () = assert!(REASON_DATA & USN_REASON_DATA_TRUNCATION != 0);
}
