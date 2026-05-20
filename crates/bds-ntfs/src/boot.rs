//! NTFS boot sector parser.
//!
//! The boot sector (sector 0 of the volume) carries the BIOS Parameter
//! Block which tells us where the MFT lives and how to read it. We
//! only need a handful of fields.

use crate::error::NtfsError;

/// Parsed boot-sector fields we care about.
#[derive(Debug, Clone, Copy)]
pub struct BootSector {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub mft_start_lcn: u64,
    pub mft_mirror_start_lcn: u64,
    /// Size of one MFT record in bytes. NTFS encodes this oddly: a
    /// positive byte holds the count of clusters per record; a
    /// negative byte means 2^|byte| bytes directly. We do the math
    /// here so callers just see a byte count.
    pub bytes_per_mft_record: u32,
    pub total_sectors: u64,
}

impl BootSector {
    pub fn bytes_per_cluster(&self) -> u64 {
        u64::from(self.bytes_per_sector) * u64::from(self.sectors_per_cluster)
    }

    pub fn mft_byte_offset(&self) -> u64 {
        self.mft_start_lcn * self.bytes_per_cluster()
    }
}

/// Parse a boot sector buffer (≥512 bytes).
pub fn parse(buf: &[u8]) -> Result<BootSector, NtfsError> {
    if buf.len() < 512 {
        return Err(NtfsError::Malformed("boot sector buffer < 512 bytes"));
    }
    // OEM ID "NTFS    " at offset 3..11
    if &buf[3..11] != b"NTFS    " {
        return Err(NtfsError::Malformed("boot sector OEM != NTFS"));
    }

    let bytes_per_sector = u32::from(le_u16(&buf[11..13]));
    let sectors_per_cluster = u32::from(buf[13]);
    let total_sectors = le_u64(&buf[40..48]);
    let mft_start_lcn = le_u64(&buf[48..56]);
    let mft_mirror_start_lcn = le_u64(&buf[56..64]);

    // Clusters-per-MFT-record byte at offset 64. Signed.
    let cpmr = buf[64] as i8;
    let bytes_per_cluster = u64::from(bytes_per_sector) * u64::from(sectors_per_cluster);
    let bytes_per_mft_record: u32 = if cpmr > 0 {
        u32::try_from(u64::from(cpmr as u32) * bytes_per_cluster).unwrap_or(0)
    } else {
        let shift = (-cpmr) as u32;
        if shift >= 32 {
            return Err(NtfsError::Malformed(
                "bytes-per-mft-record shift out of range",
            ));
        }
        1u32 << shift
    };
    if bytes_per_mft_record == 0 {
        return Err(NtfsError::Malformed("bytes-per-mft-record == 0"));
    }

    if bytes_per_sector == 0 || sectors_per_cluster == 0 {
        return Err(NtfsError::Malformed("zero sector or cluster size"));
    }

    Ok(BootSector {
        bytes_per_sector,
        sectors_per_cluster,
        mft_start_lcn,
        mft_mirror_start_lcn,
        bytes_per_mft_record,
        total_sectors,
    })
}

#[inline]
pub(crate) fn le_u16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
#[inline]
pub(crate) fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
#[inline]
pub(crate) fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}
#[inline]
pub(crate) fn le_i64(b: &[u8]) -> i64 {
    i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_boot_sector() -> Vec<u8> {
        // Standard-looking NTFS boot sector for a 4096-byte cluster volume.
        let mut b = vec![0u8; 512];
        b[3..11].copy_from_slice(b"NTFS    ");
        b[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes per sector
        b[13] = 8; // sectors per cluster (4096-byte clusters)
        b[40..48].copy_from_slice(&1_000_000u64.to_le_bytes());
        b[48..56].copy_from_slice(&12345u64.to_le_bytes()); // MFT LCN
        b[56..64].copy_from_slice(&54321u64.to_le_bytes()); // MFT mirror LCN
        b[64] = (-10i8) as u8; // 2^10 = 1024 byte records
        b
    }

    #[test]
    fn parses_standard_boot_sector() {
        let b = synthetic_boot_sector();
        let bs = parse(&b).unwrap();
        assert_eq!(bs.bytes_per_sector, 512);
        assert_eq!(bs.sectors_per_cluster, 8);
        assert_eq!(bs.bytes_per_cluster(), 4096);
        assert_eq!(bs.mft_start_lcn, 12345);
        assert_eq!(bs.bytes_per_mft_record, 1024);
        assert_eq!(bs.mft_byte_offset(), 12345 * 4096);
    }

    #[test]
    fn parses_positive_cpmr() {
        let mut b = synthetic_boot_sector();
        b[64] = 1; // 1 cluster per record = 4096 bytes
        let bs = parse(&b).unwrap();
        assert_eq!(bs.bytes_per_mft_record, 4096);
    }

    #[test]
    fn rejects_non_ntfs() {
        let mut b = synthetic_boot_sector();
        b[3..11].copy_from_slice(b"FAT32   ");
        assert!(parse(&b).is_err());
    }

    #[test]
    fn rejects_too_short() {
        let b = vec![0u8; 100];
        assert!(parse(&b).is_err());
    }
}
