//! Scan orchestrator.
//!
//! Picks between the MFT fast path (NTFS + elevated, scanning a whole
//! volume root) and the walker fallback. The choice is logged on the
//! returned [`ScanResult`] via `ScannerBackend` so the UI can show a
//! badge. Optionally reads/writes a binary cache so reopens are
//! near-instant when nothing has changed.

mod delta;
pub mod protected;

use bds_cache::{CacheMetadata, cache_path_for, now_filetime, read_cache, write_cache};
use bds_ntfs::{MftReader, UsnJournalState, query_usn_journal, read_journal_range, volume_serial};
use bds_types::{RawScan, ScanError, ScanProgress, ScanResult};
use crossbeam_channel::Sender;
use std::path::{Path, PathBuf};

pub use protected::ProtectedPolicy;

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Override automatic backend selection.
    pub backend: BackendChoice,
    /// Optional sink for live progress snapshots (one every ~150 ms
    /// during the scan, plus one final snapshot before the backend
    /// returns).
    pub progress: Option<Sender<ScanProgress>>,
    /// How the on-disk cache should participate in this scan.
    pub cache: CacheMode,
    /// Whether to apply USN-journal deltas on a cache hit.
    pub delta: DeltaMode,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BackendChoice {
    /// Use MFT scanner when eligible, else walker. The default.
    #[default]
    Auto,
    /// Always use the walker, even on a volume root with elevation.
    /// Useful for comparing the two backends.
    ForceWalker,
    /// Require the MFT scanner. Errors if not eligible (not NTFS, not
    /// elevated, not a volume root).
    ForceMft,
}

/// Cache participation policy for a single scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CacheMode {
    /// Read an existing cache when valid; write a fresh one after a
    /// successful scan. Default.
    #[default]
    ReadWrite,
    /// Read an existing cache when valid; don't overwrite it after
    /// a fresh scan.
    ReadOnly,
    /// Always rescan, but write the result to the cache.
    WriteOnly,
    /// Don't touch the cache at all.
    Off,
}

impl CacheMode {
    fn reads(self) -> bool {
        matches!(self, Self::ReadWrite | Self::ReadOnly)
    }
    fn writes(self) -> bool {
        matches!(self, Self::ReadWrite | Self::WriteOnly)
    }
}

/// How (or whether) to apply USN journal deltas on a cache hit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DeltaMode {
    /// On cache hit, read the USN journal since `cached.next_usn`
    /// and apply changes (create / delete / size update). Default.
    #[default]
    Apply,
    /// Skip delta apply — return the cached scan as-is. Useful when
    /// the user knows they want the *old* snapshot.
    Skip,
}

/// Status reported back so the UI can show whether the cache hit and
/// how long things took. Cheap to construct so it's always returned.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScanTiming {
    /// `true` when the result came from the on-disk cache rather than
    /// a fresh scan.
    pub from_cache: bool,
    /// `true` when we wrote a new cache file at the end of the scan.
    pub wrote_cache: bool,
    /// Number of USN-journal records applied to the cached scan.
    /// Zero on a fresh scan or a cache hit with no changes.
    pub delta_records: u64,
}

/// Scan `root` and return an aggregated, protected-prefix-tagged tree.
///
/// Auto-picks the fastest eligible backend. See [`scan_with`] for full
/// control.
pub fn scan(root: &Path) -> Result<ScanResult, ScanError> {
    scan_with(root, &ProtectedPolicy::detect(), &ScanOptions::default()).map(|(r, _)| r)
}

/// Scan with a caller-supplied protected-prefix policy (test-friendly).
pub fn scan_with_policy(
    root: &Path,
    policy: &ProtectedPolicy,
) -> Result<ScanResult, ScanError> {
    scan_with(root, policy, &ScanOptions::default()).map(|(r, _)| r)
}

/// Scan with full control over backend selection and policy.
///
/// Returns the built [`ScanResult`] alongside [`ScanTiming`] info so
/// callers can render "loaded from cache" / "wrote cache" status.
pub fn scan_with(
    root: &Path,
    policy: &ProtectedPolicy,
    opts: &ScanOptions,
) -> Result<(ScanResult, ScanTiming), ScanError> {
    let mut timing = ScanTiming::default();

    // Cache key requires a valid drive letter + volume serial.
    let cache_handles = cache_keys(root);

    // 1. Try the cache. On a hit, optionally apply USN delta so the
    //    result reflects changes that happened since the cache was
    //    written.
    if opts.cache.reads()
        && let Some((cp, serial)) = cache_handles.as_ref()
        && let Ok(Some((raw, meta))) = read_cache(cp)
        && meta.volume_serial == *serial
    {
        timing.from_cache = true;

        // Delta apply path. Any failure during USN reading or MFT
        // re-reads silently falls through to "return cached as-is" —
        // it's the conservative choice (cached data is stale but
        // structurally correct) and beats failing a cache-hit path.
        let (updated_scan, applied) = if matches!(opts.delta, DeltaMode::Apply)
            && meta.usn_journal_id != 0
            && let Some(drive) = drive_letter_of(root)
        {
            try_delta_apply(raw, drive, meta.usn_journal_id, meta.next_usn)
        } else {
            (raw, DeltaApplyResult::default())
        };
        timing.delta_records = applied.records;

        // Rewrite the cache with the new next_usn so the next launch
        // picks up from here (only if anything actually changed and
        // we have a writable cache).
        if opts.cache.writes() && applied.records > 0 {
            let new_meta = CacheMetadata {
                volume_serial: meta.volume_serial,
                root_path: updated_scan.root_path.clone(),
                written_at_filetime: now_filetime(),
                usn_journal_id: meta.usn_journal_id,
                next_usn: applied.new_next_usn,
                backend: meta.backend,
            };
            if write_cache(cp, &updated_scan, &new_meta).is_ok() {
                timing.wrote_cache = true;
            }
        }

        let result = bds_tree::build(updated_scan, |p| policy.is_protected(p));
        return Ok((result, timing));
    }

    // 2. Run a fresh scan. The progress sender is cloned because the
    //    walker / MFT backends consume their copy; the original stays
    //    on `opts` so cache_writes() can still see the right mode.
    let (raw, usn) = run_scanner(root, opts.backend, opts.progress.clone())?;

    // 3. Write the cache (best-effort).
    if opts.cache.writes()
        && let Some((cp, serial)) = cache_handles.as_ref()
    {
        let meta = CacheMetadata {
            volume_serial: *serial,
            root_path: raw.root_path.clone(),
            written_at_filetime: now_filetime(),
            usn_journal_id: usn.map_or(0, |u| u.journal_id),
            next_usn: usn.map_or(0, |u| u.next_usn),
            backend: raw.backend,
        };
        if write_cache(cp, &raw, &meta).is_ok() {
            timing.wrote_cache = true;
        }
    }

    let result = bds_tree::build(raw, |p| policy.is_protected(p));
    Ok((result, timing))
}

/// Cache key derivation. Returns `(cache_file_path, volume_serial)`
/// when we can confidently build one, else `None` (e.g. UNC paths,
/// missing `LOCALAPPDATA`, drives we can't query).
fn cache_keys(root: &Path) -> Option<(PathBuf, u64)> {
    let drive = drive_letter_of(root)?;
    let serial = volume_serial(drive)?;
    let cp = cache_path_for(serial, root).ok()?;
    Some((cp, serial))
}

fn drive_letter_of(root: &Path) -> Option<char> {
    let s = root.to_string_lossy();
    let mut chars = s.chars();
    let first = chars.next()?;
    let second = chars.next()?;
    if first.is_ascii_alphabetic() && second == ':' {
        Some(first.to_ascii_uppercase())
    } else {
        None
    }
}

fn run_scanner(
    root: &Path,
    backend: BackendChoice,
    progress: Option<Sender<ScanProgress>>,
) -> Result<(RawScan, Option<UsnJournalState>), ScanError> {
    match backend {
        BackendChoice::ForceWalker => Ok((bds_walk::walk_with_progress(root, progress)?, None)),
        BackendChoice::ForceMft => match mft_scan(root, progress) {
            Ok(outcome) => Ok((outcome.scan, outcome.usn)),
            Err(e) => Err(map_ntfs_error(&e)),
        },
        BackendChoice::Auto => {
            // Try MFT if eligible; on any failure, fall back to walker.
            if bds_ntfs::looks_like_volume_root(root)
                && let Ok(outcome) = mft_scan(root, progress.clone())
            {
                return Ok((outcome.scan, outcome.usn));
            }
            Ok((bds_walk::walk_with_progress(root, progress)?, None))
        }
    }
}

#[derive(Default)]
struct DeltaApplyResult {
    records: u64,
    new_next_usn: u64,
}

fn try_delta_apply(
    cached: RawScan,
    drive: char,
    cached_journal_id: u64,
    cached_next_usn: u64,
) -> (RawScan, DeltaApplyResult) {
    let Ok(reader) = MftReader::open(drive) else {
        return (cached, DeltaApplyResult::default());
    };
    let Some(usn_state) = query_usn_journal(reader.volume()) else {
        return (cached, DeltaApplyResult::default());
    };
    if usn_state.journal_id != cached_journal_id {
        // Journal was reset (boot from another OS, /usn:deletejournal,
        // etc.). Cached next_usn is meaningless — caller's "cached
        // as-is" fallback will still beat showing nothing.
        return (cached, DeltaApplyResult::default());
    }
    if usn_state.next_usn <= cached_next_usn {
        // Nothing changed since the cache was written.
        return (cached, DeltaApplyResult::default());
    }
    let Ok((records, new_next_usn)) =
        read_journal_range(reader.volume(), cached_journal_id, cached_next_usn)
    else {
        return (cached, DeltaApplyResult::default());
    };
    if records.is_empty() {
        return (cached, DeltaApplyResult::default());
    }

    let outcome = delta::apply(cached, &records, &reader);
    (
        outcome.scan,
        DeltaApplyResult {
            records: outcome.records_seen,
            new_next_usn,
        },
    )
}

fn mft_scan(
    root: &Path,
    progress: Option<Sender<ScanProgress>>,
) -> Result<bds_ntfs::ScanVolumeOutcome, bds_ntfs::NtfsError> {
    bds_ntfs::scan_volume_root(
        root,
        bds_ntfs::ScanOptions {
            progress,
            ..bds_ntfs::ScanOptions::default()
        },
    )
}

fn map_ntfs_error(e: &bds_ntfs::NtfsError) -> ScanError {
    // For now collapse all NTFS-scan errors into ScanError::Io with a
    // synthetic message. A dedicated variant could be added later if
    // the orchestrator wants to render them differently.
    ScanError::Io(std::io::Error::other(e.to_string()))
}

/// Re-export `ScannerBackend` so consumers don't need to pull
/// `bds-types` for it.
pub use bds_types::ScannerBackend as Backend;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn make_tree() -> PathBuf {
        let mut root = std::env::temp_dir();
        root.push(format!(
            "bdsscan_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("hello.txt"), b"hello").unwrap();
        fs::create_dir(root.join("d")).unwrap();
        fs::write(root.join("d").join("world.txt"), b"world!").unwrap();
        root
    }

    #[test]
    fn auto_falls_back_to_walker_for_subdir() {
        let root = make_tree();
        // A subdir is never MFT-eligible — must use walker.
        let r = scan(&root).expect("scan ok");
        assert_eq!(r.nodes.len(), 4);
        assert_eq!(r.root().size_bytes, 11);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn force_walker_works_on_subdir() {
        let root = make_tree();
        let (r, _) = scan_with(
            &root,
            &ProtectedPolicy::detect(),
            &ScanOptions {
                backend: BackendChoice::ForceWalker,
                cache: CacheMode::Off,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(r.nodes.len(), 4);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn force_mft_errors_on_non_volume_root() {
        let root = make_tree();
        let r = scan_with(
            &root,
            &ProtectedPolicy::detect(),
            &ScanOptions {
                backend: BackendChoice::ForceMft,
                cache: CacheMode::Off,
                ..ScanOptions::default()
            },
        );
        assert!(r.is_err(), "force MFT on a subdir should error");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn backend_re_export() {
        // Just a sanity check that the re-export exists.
        let _ = Backend::Walker;
        let _ = Backend::Mft;
    }
}
