//! Binary snapshot cache for BetterDirStat scans.
//!
//! On-disk format:
//!
//! ```text
//!   bytes  field
//!   0..8   magic = b"BDSCACHE"
//!   8..12  format version (u32 little-endian)
//!  12..16  uncompressed metadata length (u32 LE)
//!  16..M   bincode-encoded `CacheMetadata`
//!   M..    zstd frame containing bincode-encoded `RawScan`
//! ```
//!
//! Atomic writes use a temp-then-rename pattern so a partially-written
//! cache file can never be loaded — readers see either the previous
//! version or the new one, never garbage.

use bds_types::{RawScan, ScannerBackend};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"BDSCACHE";
// Version 2: RawEntry gained a `frn` field for USN-journal delta apply.
// Older v1 caches don't have it; readers return BadVersion and the
// orchestrator falls through to a fresh scan.
const VERSION: u32 = 2;
const ZSTD_LEVEL: i32 = 3;

#[derive(Debug, thiserror::Error)]
pub enum CacheError {
    #[error("cache directory unavailable (no %LOCALAPPDATA%)")]
    NoCacheDir,

    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),

    #[error("cache magic mismatch (file isn't a BetterDirStat cache)")]
    BadMagic,

    #[error("unsupported cache version {found} (expected {VERSION})")]
    BadVersion { found: u32 },

    #[error("malformed cache metadata: {0}")]
    MetadataDecode(#[source] bincode::error::DecodeError),

    #[error("malformed cache body: {0}")]
    BodyDecode(#[source] bincode::error::DecodeError),

    #[error("metadata encode failure: {0}")]
    MetadataEncode(#[source] bincode::error::EncodeError),

    #[error("body encode failure: {0}")]
    BodyEncode(#[source] bincode::error::EncodeError),
}

/// Header written before the compressed body. Identifies the volume
/// and (for MFT scans) the USN-journal position at the time the cache
/// was written — together they let an incremental rescanner detect
/// whether the cache is still applicable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheMetadata {
    /// NTFS volume serial number (from `GetVolumeInformationW`).
    /// Lets us detect a reformat / new volume sharing the drive letter.
    pub volume_serial: u64,
    /// The canonical scan root the cache covers.
    pub root_path: PathBuf,
    /// Windows FILETIME of when the cache was written.
    pub written_at_filetime: u64,
    /// USN-journal identifier at scan time (0 if not applicable, e.g.
    /// walker scans).
    pub usn_journal_id: u64,
    /// Next USN to read for incremental rescans (0 if not applicable).
    pub next_usn: u64,
    /// Which scanner produced the cached `RawScan`.
    pub backend: ScannerBackend,
}

/// Resolve the per-user cache directory (`%LOCALAPPDATA%\BetterDirStat\cache`)
/// and ensure it exists.
pub fn cache_dir() -> Result<PathBuf, CacheError> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or(CacheError::NoCacheDir)?;
    let mut dir = PathBuf::from(base);
    dir.push("BetterDirStat");
    dir.push("cache");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Build the per-(volume, root) cache filename.
///
/// Filename = `<serial:016x>-<root-hash:016x>.bds`. The hash is a
/// stable FNV-1a of the lowercased root-path bytes — collisions are
/// astronomically unlikely and a collision just means a stale cache
/// fails the `volume_serial` check on load and gets rewritten.
pub fn cache_path_for(volume_serial: u64, root_path: &Path) -> Result<PathBuf, CacheError> {
    let mut dir = cache_dir()?;
    let key = fnv1a_64(root_path.to_string_lossy().to_lowercase().as_bytes());
    dir.push(format!("{volume_serial:016x}-{key:016x}.bds"));
    Ok(dir)
}

/// Write a scan snapshot atomically. Returns the final path on success.
pub fn write_cache(
    path: &Path,
    scan: &RawScan,
    metadata: &CacheMetadata,
) -> Result<(), CacheError> {
    let tmp = path.with_extension("bds.tmp");
    {
        let file = File::create(&tmp)?;
        let mut w = BufWriter::with_capacity(64 * 1024, file);
        w.write_all(MAGIC)?;
        w.write_all(&VERSION.to_le_bytes())?;

        // Encode metadata into a length-prefixed bincode blob so a
        // future format can extend the metadata without breaking
        // forward seek-past behavior in readers.
        let meta_bytes = bincode::serde::encode_to_vec(metadata, bincode::config::standard())
            .map_err(CacheError::MetadataEncode)?;
        let meta_len = u32::try_from(meta_bytes.len()).map_err(|_| {
            CacheError::Io(std::io::Error::other("cache metadata too large"))
        })?;
        w.write_all(&meta_len.to_le_bytes())?;
        w.write_all(&meta_bytes)?;

        // zstd frame containing bincode-encoded RawScan.
        let body =
            bincode::serde::encode_to_vec(scan, bincode::config::standard())
                .map_err(CacheError::BodyEncode)?;
        let mut enc = zstd::stream::Encoder::new(&mut w, ZSTD_LEVEL)?;
        enc.write_all(&body)?;
        enc.finish()?;
        w.flush()?;
    }
    // Atomically swap into place. On Windows, fs::rename replaces
    // an existing destination if both are on the same volume.
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Read a previously-written cache. Returns `None` if the file
/// doesn't exist; an error if it exists but can't be parsed.
pub fn read_cache(path: &Path) -> Result<Option<(RawScan, CacheMetadata)>, CacheError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut r = BufReader::with_capacity(64 * 1024, file);

    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(CacheError::BadMagic);
    }

    let mut ver_buf = [0u8; 4];
    r.read_exact(&mut ver_buf)?;
    let ver = u32::from_le_bytes(ver_buf);
    if ver != VERSION {
        return Err(CacheError::BadVersion { found: ver });
    }

    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let meta_len = u32::from_le_bytes(len_buf) as usize;
    let mut meta_bytes = vec![0u8; meta_len];
    r.read_exact(&mut meta_bytes)?;
    let (metadata, _) = bincode::serde::decode_from_slice::<CacheMetadata, _>(
        &meta_bytes,
        bincode::config::standard(),
    )
    .map_err(CacheError::MetadataDecode)?;

    let mut dec = zstd::stream::Decoder::new(r)?;
    let mut body = Vec::new();
    dec.read_to_end(&mut body)?;
    let (scan, _) = bincode::serde::decode_from_slice::<RawScan, _>(
        &body,
        bincode::config::standard(),
    )
    .map_err(CacheError::BodyDecode)?;

    Ok(Some((scan, metadata)))
}

/// Current time as a Windows FILETIME (100ns intervals since 1601-01-01 UTC).
pub fn now_filetime() -> u64 {
    // UNIX epoch (1970-01-01) → Windows epoch (1601-01-01) offset, in 100ns.
    const UNIX_TO_FILETIME: u64 = 116_444_736_000_000_000;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs_100ns = now.as_secs().saturating_mul(10_000_000);
    let extra_100ns = u64::from(now.subsec_nanos() / 100);
    UNIX_TO_FILETIME
        .saturating_add(secs_100ns)
        .saturating_add(extra_100ns)
}

/// FNV-1a 64-bit. Stable, fast, no dependencies.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use bds_types::{NO_PARENT, RawEntry};

    fn synthetic_scan() -> RawScan {
        RawScan {
            entries: vec![
                RawEntry {
                    parent: NO_PARENT,
                    name: r"C:\test".into(),
                    size: 0,
                    allocated: 0,
                    attrs: 0x10,
                    mtime_filetime: 0,
                    frn: 0,
                },
                RawEntry {
                    parent: 0,
                    name: "hello.txt".into(),
                    size: 100,
                    allocated: 4096,
                    attrs: 0,
                    mtime_filetime: 0,
                    frn: 0,
                },
            ],
            root_path: PathBuf::from(r"C:\test"),
            errors: 0,
            backend: ScannerBackend::Walker,
        }
    }

    #[test]
    fn round_trip() {
        let tmp_dir = std::env::temp_dir();
        let path = tmp_dir.join(format!(
            "bdscache_test_{}_{}.bds",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        let scan = synthetic_scan();
        let metadata = CacheMetadata {
            volume_serial: 0xDEAD_BEEF_CAFE_F00D,
            root_path: PathBuf::from(r"C:\test"),
            written_at_filetime: 1234,
            usn_journal_id: 42,
            next_usn: 1000,
            backend: ScannerBackend::Walker,
        };

        write_cache(&path, &scan, &metadata).unwrap();
        let Some((loaded_scan, loaded_meta)) = read_cache(&path).unwrap() else {
            panic!("cache returned None");
        };

        assert_eq!(loaded_scan.entries.len(), 2);
        assert_eq!(loaded_scan.entries[1].name, "hello.txt");
        assert_eq!(loaded_meta.volume_serial, 0xDEAD_BEEF_CAFE_F00D);
        assert_eq!(loaded_meta.usn_journal_id, 42);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn read_missing_file_returns_none() {
        let path = std::env::temp_dir().join("definitely_does_not_exist_xyz.bds");
        let _ = fs::remove_file(&path);
        assert!(read_cache(&path).unwrap().is_none());
    }

    #[test]
    fn bad_magic_rejected() {
        let path = std::env::temp_dir().join(format!(
            "bdscache_bad_{}.bds",
            std::process::id()
        ));
        fs::write(&path, b"NOTACACHE........").unwrap();
        match read_cache(&path) {
            Err(CacheError::BadMagic) => {}
            other => panic!("expected BadMagic, got {other:?}"),
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn cache_path_is_stable() {
        // Just verifies the path computation is deterministic and
        // doesn't blow up — we don't run cache_dir() because it
        // depends on LOCALAPPDATA being set in the test env, which
        // it always is on Windows but the test still shouldn't rely
        // on touching the filesystem.
        let serial = 0x1234_5678_9ABC_DEF0;
        let path = Path::new(r"D:\");
        // Calling cache_path_for would create dirs; just check the
        // hash helper is stable.
        let h1 = fnv1a_64(b"d:\\");
        let h2 = fnv1a_64(b"d:\\");
        assert_eq!(h1, h2);
        // Smoke-call cache_path_for; we may or may not have LOCALAPPDATA.
        if std::env::var_os("LOCALAPPDATA").is_some() {
            let p = cache_path_for(serial, path).unwrap();
            assert!(p.to_string_lossy().contains("BetterDirStat"));
            assert!(p.to_string_lossy().ends_with(".bds"));
        }
    }
}
