//! Scan orchestrator.
//!
//! The single public entry point a frontend (CLI in M1, Tauri later)
//! should call. For M1 this just dispatches to the walker fallback. M3
//! will add the MFT fast path and pick between them based on
//! elevation, filesystem type, and user preference.

pub mod protected;

use bds_types::{ScanError, ScanResult};
use std::path::Path;

pub use protected::ProtectedPolicy;

/// Scan `root` and return an aggregated, protected-prefix-tagged tree.
///
/// The protected-prefix policy is detected from the current process
/// environment (see [`ProtectedPolicy::detect`]). For deterministic
/// scans (tests, snapshotting) build a [`ProtectedPolicy`] explicitly
/// and call [`scan_with_policy`].
pub fn scan(root: &Path) -> Result<ScanResult, ScanError> {
    scan_with_policy(root, &ProtectedPolicy::detect())
}

/// Like [`scan`] but with a caller-supplied policy.
pub fn scan_with_policy(
    root: &Path,
    policy: &ProtectedPolicy,
) -> Result<ScanResult, ScanError> {
    let walk = bds_walk::walk(root)?;
    Ok(bds_tree::build(walk, |p| policy.is_protected(p)))
}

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
    fn end_to_end_aggregates_correctly() {
        let root = make_tree();
        let r = scan(&root).expect("scan ok");

        // 1 root + 1 file + 1 dir + 1 file = 4 entries
        assert_eq!(r.nodes.len(), 4);
        // Total bytes = 5 ("hello") + 6 ("world!") = 11
        assert_eq!(r.root().size_bytes, 11);

        let _ = fs::remove_dir_all(&root);
    }
}
