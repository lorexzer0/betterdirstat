//! MFT record header, fixup, and data-run parsing.

use crate::boot::{le_u16, le_u32, le_u64};
use crate::error::NtfsError;

/// MFT record header flags.
pub const RECORD_IN_USE: u16 = 0x0001;
pub const RECORD_IS_DIRECTORY: u16 = 0x0002;

/// Parsed MFT record header.
#[derive(Debug, Clone, Copy)]
pub struct RecordHeader {
    pub signature_ok: bool,
    pub usa_offset: u16,
    pub usa_count: u16,
    pub sequence_number: u16,
    pub hard_link_count: u16,
    pub first_attribute_offset: u16,
    pub flags: u16,
    pub used_size: u32,
    pub allocated_size: u32,
    /// Low 48 bits of the base record's FRN. Zero if this record is
    /// the base. Records with a non-zero base are continuation records
    /// referenced by an `$ATTRIBUTE_LIST` — we skip them in v1.
    pub base_record_frn: u64,
    /// This record's own number (low 32 bits of its FRN).
    pub record_number: u32,
}

impl RecordHeader {
    pub fn in_use(&self) -> bool {
        self.flags & RECORD_IN_USE != 0
    }
    pub fn is_directory(&self) -> bool {
        self.flags & RECORD_IS_DIRECTORY != 0
    }
    pub fn is_extension(&self) -> bool {
        self.base_record_frn != 0
    }
}

pub fn parse_header(buf: &[u8]) -> Result<RecordHeader, NtfsError> {
    if buf.len() < 48 {
        return Err(NtfsError::Malformed("MFT record too short for header"));
    }
    let sig = &buf[0..4];
    Ok(RecordHeader {
        signature_ok: sig == b"FILE",
        usa_offset: le_u16(&buf[4..6]),
        usa_count: le_u16(&buf[6..8]),
        sequence_number: le_u16(&buf[16..18]),
        hard_link_count: le_u16(&buf[18..20]),
        first_attribute_offset: le_u16(&buf[20..22]),
        flags: le_u16(&buf[22..24]),
        used_size: le_u32(&buf[24..28]),
        allocated_size: le_u32(&buf[28..32]),
        base_record_frn: le_u64(&buf[32..40]) & 0x0000_FFFF_FFFF_FFFF,
        record_number: le_u32(&buf[44..48]),
    })
}

/// Apply the Update Sequence Array fixup to a record.
///
/// NTFS scatters a "magic" 2-byte value at the end of each sector
/// inside a multi-sector structure (MFT records, index allocations).
/// The originals live in an array referenced by `usa_offset`. After
/// reading from disk, we must put the originals back and confirm the
/// magic was present (or the read straddled a torn write).
pub fn apply_fixup(
    buf: &mut [u8],
    usa_offset: u16,
    usa_count: u16,
    bytes_per_sector: u32,
) -> Result<(), NtfsError> {
    let usa_off = usa_offset as usize;
    let usa_cnt = usa_count as usize;
    if usa_cnt == 0 {
        return Ok(());
    }
    if usa_off
        .checked_add(usa_cnt * 2)
        .is_none_or(|end| end > buf.len())
    {
        return Err(NtfsError::Malformed("USA extends past record"));
    }
    let bps = bytes_per_sector as usize;
    if bps < 2 {
        return Err(NtfsError::Malformed("bytes_per_sector < 2"));
    }
    let magic = [buf[usa_off], buf[usa_off + 1]];
    for i in 1..usa_cnt {
        let sector_end = i * bps;
        if sector_end < 2 || sector_end > buf.len() {
            return Err(NtfsError::Malformed("USA fixup past record end"));
        }
        let tail = sector_end - 2;
        if buf[tail] != magic[0] || buf[tail + 1] != magic[1] {
            // Torn write or wrong record — corrupt; let caller decide.
            return Err(NtfsError::Malformed("USA magic mismatch (torn record)"));
        }
        let orig_off = usa_off + i * 2;
        buf[tail] = buf[orig_off];
        buf[tail + 1] = buf[orig_off + 1];
    }
    Ok(())
}

/// One extent of a non-resident attribute's `$DATA`. `start_lcn = None`
/// is a sparse hole; we don't see those on the MFT itself, but the
/// parser handles them generically.
#[derive(Debug, Clone, Copy)]
pub struct DataRun {
    pub start_lcn: Option<u64>,
    pub cluster_count: u64,
}

/// Parse the data-runs blob of a non-resident attribute into a list of
/// extents. NTFS encodes each run as a header byte (high nibble =
/// offset-bytes width, low nibble = length-bytes width), then the
/// length bytes (unsigned LE), then the offset bytes (signed LE,
/// relative to the previous LCN). A header byte of 0 terminates.
pub fn parse_data_runs(buf: &[u8]) -> Result<Vec<DataRun>, NtfsError> {
    let mut out = Vec::with_capacity(8);
    let mut i = 0;
    let mut prev_lcn: i64 = 0;
    while i < buf.len() {
        let hdr = buf[i];
        if hdr == 0 {
            break;
        }
        i += 1;
        let len_bytes = (hdr & 0x0F) as usize;
        let off_bytes = (hdr >> 4) as usize;
        if len_bytes == 0 || len_bytes > 8 {
            return Err(NtfsError::Malformed("data-run length width out of range"));
        }
        if off_bytes > 8 {
            return Err(NtfsError::Malformed("data-run offset width out of range"));
        }
        if i + len_bytes + off_bytes > buf.len() {
            return Err(NtfsError::Malformed("data-run truncated"));
        }

        // Length: unsigned LE, len_bytes wide.
        let mut cluster_count: u64 = 0;
        for k in 0..len_bytes {
            cluster_count |= u64::from(buf[i + k]) << (k * 8);
        }
        i += len_bytes;

        let start_lcn = if off_bytes == 0 {
            None // sparse hole
        } else {
            // Signed LE, off_bytes wide, sign-extended to i64.
            let mut v: i64 = 0;
            for k in 0..off_bytes {
                v |= i64::from(buf[i + k]) << (k * 8);
            }
            // Sign-extend from off_bytes*8 bits to 64.
            let sign_bit = 1i64 << (off_bytes * 8 - 1);
            if v & sign_bit != 0 {
                v |= !((1i64 << (off_bytes * 8)) - 1);
            }
            i += off_bytes;
            prev_lcn = prev_lcn.wrapping_add(v);
            if prev_lcn < 0 {
                return Err(NtfsError::Malformed("data-run resolves to negative LCN"));
            }
            Some(prev_lcn as u64)
        };

        out.push(DataRun {
            start_lcn,
            cluster_count,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixup_applies_and_validates() {
        // Simulate two 512-byte sectors. usa_offset=42, count=3 (magic + 2 originals).
        // After fixup, last 2 bytes of each sector should hold the originals.
        let mut buf = vec![0u8; 1024];
        // Pretend USA is at offset 42:
        buf[42] = 0xAA;
        buf[43] = 0xBB; // magic
        buf[44] = 0x11;
        buf[45] = 0x22; // sector 0 original
        buf[46] = 0x33;
        buf[47] = 0x44; // sector 1 original
        // Magic placed at sector boundaries:
        buf[510] = 0xAA;
        buf[511] = 0xBB; // end of sector 0
        buf[1022] = 0xAA;
        buf[1023] = 0xBB; // end of sector 1

        apply_fixup(&mut buf, 42, 3, 512).unwrap();

        assert_eq!(buf[510], 0x11);
        assert_eq!(buf[511], 0x22);
        assert_eq!(buf[1022], 0x33);
        assert_eq!(buf[1023], 0x44);
    }

    #[test]
    fn fixup_detects_torn_write() {
        let mut buf = vec![0u8; 1024];
        buf[42] = 0xAA;
        buf[43] = 0xBB;
        buf[510] = 0xAA;
        buf[511] = 0xBB;
        // Sector 1 magic missing — should fail.
        buf[1022] = 0x00;
        buf[1023] = 0x00;
        apply_fixup(&mut buf, 42, 3, 512).unwrap_err();
    }

    #[test]
    fn data_runs_single_extent() {
        // One run: length=10, offset=5, then 0 terminator.
        // hdr: low=1 (length 1 byte), high=1 (offset 1 byte) => 0x11
        let bytes = [0x11, 10, 5, 0];
        let runs = parse_data_runs(&bytes).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].cluster_count, 10);
        assert_eq!(runs[0].start_lcn, Some(5));
    }

    #[test]
    fn data_runs_signed_offset_back() {
        // Two runs: first at LCN 100 for 5 clusters, second at LCN 100-10=90 for 3.
        // Offsets are signed and *relative*. Use 2-byte signed: -10 = 0xFFF6 LE.
        // First hdr: 0x21 (off 2 bytes, len 1 byte). len=5. off bytes = 0x64,0x00 → 100.
        // Second hdr: 0x22 (off 2 bytes, len 2 bytes). len = 0x03,0x00 → 3. off = 0xF6,0xFF → -10.
        let bytes: [u8; 11] = [0x21, 5, 0x64, 0x00, 0x22, 0x03, 0x00, 0xF6, 0xFF, 0, 0];
        let runs = parse_data_runs(&bytes).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].cluster_count, 5);
        assert_eq!(runs[0].start_lcn, Some(100));
        assert_eq!(runs[1].cluster_count, 3);
        assert_eq!(runs[1].start_lcn, Some(90));
    }

    #[test]
    fn data_runs_sparse_hole() {
        // Sparse: header low=1 (length), high=0 (no offset bytes).
        let bytes = [0x01, 7, 0];
        let runs = parse_data_runs(&bytes).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].cluster_count, 7);
        assert_eq!(runs[0].start_lcn, None);
    }

    #[test]
    fn record_header_in_use_dir_flags() {
        let mut buf = vec![0u8; 1024];
        buf[0..4].copy_from_slice(b"FILE");
        buf[22..24].copy_from_slice(&(RECORD_IN_USE | RECORD_IS_DIRECTORY).to_le_bytes());
        let h = parse_header(&buf).unwrap();
        assert!(h.signature_ok);
        assert!(h.in_use());
        assert!(h.is_directory());
        assert!(!h.is_extension());
    }
}
