//! Scan orchestrator.
//!
//! Picks between the MFT fast path (NTFS + elevated, scanning a whole
//! volume root) and the walker fallback. The choice is logged on the
//! returned [`ScanResult`] via `ScannerBackend` so the UI can show a
//! badge.

pub mod protected;

use bds_types::{ScanError, ScanProgress, ScanResult};
use crossbeam_channel::Sender;
use std::path::Path;

pub use protected::ProtectedPolicy;

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Override automatic backend selection.
    pub backend: BackendChoice,
    /// Optional sink for live progress snapshots (one every ~150 ms
    /// during the scan, plus one final snapshot before the backend
    /// returns).
    pub progress: Option<Sender<ScanProgress>>,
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

/// Scan `root` and return an aggregated, protected-prefix-tagged tree.
///
/// Auto-picks the fastest eligible backend. See [`scan_with`] for full
/// control.
pub fn scan(root: &Path) -> Result<ScanResult, ScanError> {
    scan_with(root, &ProtectedPolicy::detect(), ScanOptions::default())
}

/// Scan with a caller-supplied protected-prefix policy (test-friendly).
pub fn scan_with_policy(
    root: &Path,
    policy: &ProtectedPolicy,
) -> Result<ScanResult, ScanError> {
    scan_with(root, policy, ScanOptions::default())
}

/// Scan with full control over backend selection and policy.
pub fn scan_with(
    root: &Path,
    policy: &ProtectedPolicy,
    opts: ScanOptions,
) -> Result<ScanResult, ScanError> {
    let raw = run_scanner(root, opts)?;
    Ok(bds_tree::build(raw, |p| policy.is_protected(p)))
}

fn run_scanner(root: &Path, opts: ScanOptions) -> Result<bds_types::RawScan, ScanError> {
    match opts.backend {
        BackendChoice::ForceWalker => bds_walk::walk_with_progress(root, opts.progress),
        BackendChoice::ForceMft => mft_scan(root, opts.progress).map_err(|e| map_ntfs_error(&e)),
        BackendChoice::Auto => {
            // Try MFT if eligible; on any failure, fall back to walker.
            // The walker re-uses the same progress sender, so the caller
            // sees a clean handoff with no need to recreate channels.
            if bds_ntfs::looks_like_volume_root(root)
                && let Ok(scan) = mft_scan(root, opts.progress.clone())
            {
                return Ok(scan);
            }
            bds_walk::walk_with_progress(root, opts.progress)
        }
    }
}

fn mft_scan(
    root: &Path,
    progress: Option<Sender<ScanProgress>>,
) -> Result<bds_types::RawScan, bds_ntfs::NtfsError> {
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

/// True if both eligibility checks pass: the path is a volume root,
/// the volume is NTFS, and the current process is elevated.
pub fn mft_eligible(root: &Path) -> bool {
    bds_ntfs::looks_like_volume_root(root) && {
        // Reuse the ntfs eligibility paths by attempting only the
        // cheap checks (no volume open).
        let s = root.to_string_lossy();
        let drive = s.chars().next().unwrap_or('?');
        bds_ntfs::is_ntfs_volume(drive) && bds_ntfs::is_elevated_process()
    }
}

/// Re-export `ScannerBackend` so consumers don't need to pull
/// `bds-types` for it.
pub use bds_types::ScannerBackend as Backend;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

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
        let r = scan_with(
            &root,
            &ProtectedPolicy::detect(),
            ScanOptions {
                backend: BackendChoice::ForceWalker,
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
            ScanOptions {
                backend: BackendChoice::ForceMft,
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
