//! Directory walker — fallback scanner.
//!
//! Used when the volume is not NTFS, or the process is not elevated and
//! the MFT scanner (M3) isn't an option. Implemented on top of
//! `std::fs::read_dir`, which on Windows is itself backed by
//! `FindFirstFileExW`. We pay one `metadata()` call per entry — on
//! Windows that's free because `DirEntry::metadata()` reuses the
//! cached `WIN32_FIND_DATAW` from the find handle; no extra syscall.
//!
//! Walking is parallel via `rayon::scope`. Each worker enumerates one
//! directory and appends a batch to the shared arena under a single
//! short-lived lock, then spawns a child task per subdirectory.
//!
//! Reparse points are *not* descended — junctions can form cycles and
//! symlinks can escape the scan root. The reparse entry itself is
//! still recorded (sized as 0) so the user can see it in the UI.

#![allow(clippy::cast_possible_truncation)] // u32 indices are intentional

use bds_types::{NO_PARENT, RawEntry, RawScan, ScanError, ScanProgress, ScannerBackend};
use crossbeam_channel::Sender;
use parking_lot::Mutex;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

// Win32 file-attribute constants we care about. Inlined to avoid
// pulling the `windows` crate into the build for these few values.
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

struct State {
    entries: Mutex<Vec<RawEntry>>,
    errors: AtomicU64,
    files_seen: AtomicU64,
    dirs_seen: AtomicU64,
    bytes_seen: AtomicU64,
}

/// Walk `root` recursively. Returns flat entries with parent indices.
pub fn walk(root: &Path) -> Result<RawScan, ScanError> {
    walk_with_progress(root, None)
}

/// Walk `root` with optional progress reporting.
///
/// When `progress` is `Some`, a background ticker thread emits a
/// [`ScanProgress`] snapshot roughly every 150 ms. The channel is the
/// sole means of progress reporting; the worker threads themselves
/// only bump atomic counters (zero contention beyond that). When the
/// scan finishes the ticker emits one final snapshot and exits, after
/// which all clones of `progress` held internally are dropped — the
/// caller's receiver then sees the channel close.
pub fn walk_with_progress(
    root: &Path,
    progress: Option<Sender<ScanProgress>>,
) -> Result<RawScan, ScanError> {
    let canonical = canonicalize(root)?;
    let meta = std::fs::metadata(&canonical).map_err(ScanError::Io)?;
    if !meta.is_dir() {
        return Err(ScanError::NotADirectory(canonical));
    }

    // `canonical` may carry the `\\?\` long-path prefix; keep that for
    // syscalls but strip it for the user-facing `root_path` and the
    // root entry's display name.
    let display_root = PathBuf::from(display_path(&canonical));

    let root_entry = RawEntry {
        parent: NO_PARENT,
        name: display_root.to_string_lossy().into_owned(),
        size: 0,
        allocated: 0,
        attrs: meta.file_attributes(),
        mtime_filetime: meta.last_write_time(),
        frn: 0,
    };

    let state = Arc::new(State {
        entries: Mutex::new(vec![root_entry]),
        errors: AtomicU64::new(0),
        files_seen: AtomicU64::new(0),
        dirs_seen: AtomicU64::new(0),
        bytes_seen: AtomicU64::new(0),
    });

    // Optional progress ticker. The thread keeps a clone of the
    // sender; it exits when stop is set OR the receiver disconnects.
    let stop = Arc::new(AtomicBool::new(false));
    let ticker = progress.map(|tx| spawn_ticker(Arc::clone(&state), Arc::clone(&stop), tx));

    {
        let st = Arc::clone(&state);
        let start = canonical.clone();
        rayon::scope(move |s| {
            s.spawn(move |sc| process_dir(sc, &st, 0, &start));
        });
    }

    // Stop the ticker after the scan completes and join it so the
    // final snapshot is observable before we return.
    stop.store(true, Ordering::Relaxed);
    if let Some(t) = ticker {
        let _ = t.join();
    }

    // All scope tasks have joined; nothing else holds Arc<State>.
    let state = Arc::try_unwrap(state)
        .unwrap_or_else(|_| unreachable!("rayon scope drops all worker references"));

    Ok(RawScan {
        entries: state.entries.into_inner(),
        root_path: display_root,
        errors: state.errors.into_inner(),
        backend: ScannerBackend::Walker,
    })
}

fn process_dir(scope: &rayon::Scope<'_>, state: &Arc<State>, parent_idx: u32, dir: &Path) {
    let Ok(read) = std::fs::read_dir(dir) else {
        state.errors.fetch_add(1, Ordering::Relaxed);
        return;
    };

    // Build the batch outside the arena lock so the lock window is
    // tiny — just the final extend.
    let mut batch: Vec<RawEntry> = Vec::new();
    let mut subdirs_local: Vec<(usize, String)> = Vec::new();

    for entry_result in read {
        let Ok(entry) = entry_result else {
            state.errors.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            state.errors.fetch_add(1, Ordering::Relaxed);
            continue;
        };

        let attrs = meta.file_attributes();
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = attrs & FILE_ATTRIBUTE_DIRECTORY != 0;
        let is_reparse = attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0;
        // For directories `file_size()` is meaningless on Windows.
        let size = if is_dir { 0 } else { meta.file_size() };

        if is_dir && !is_reparse {
            subdirs_local.push((batch.len(), name.clone()));
        }

        batch.push(RawEntry {
            parent: parent_idx,
            name,
            size,
            allocated: size, // refined by MFT scanner in M3
            attrs,
            mtime_filetime: meta.last_write_time(),
            frn: 0, // walker doesn't have FRNs; USN delta uses MFT scans only
        });

        // Progress counters. Relaxed is fine — the ticker reads
        // these eventually-consistently for human-facing UI.
        if is_dir {
            state.dirs_seen.fetch_add(1, Ordering::Relaxed);
        } else {
            state.files_seen.fetch_add(1, Ordering::Relaxed);
            state.bytes_seen.fetch_add(size, Ordering::Relaxed);
        }
    }

    // Append the whole batch under one lock acquisition. Indices are
    // assigned contiguously per directory; this matters because we
    // hand the child indices to spawned sub-walks below.
    let base_idx: u32 = {
        let mut entries = state.entries.lock();
        let base: u32 = entries.len().try_into().unwrap_or(u32::MAX);
        entries.extend(batch);
        base
    };

    for (offset, name) in subdirs_local {
        let child_idx = base_idx.saturating_add(offset as u32);
        let child_path = dir.join(&name);
        let st = Arc::clone(state);
        scope.spawn(move |sc| process_dir(sc, &st, child_idx, &child_path));
    }
}

/// Spawn the ticker thread that emits a [`ScanProgress`] snapshot every
/// ~150 ms. Exits when `stop` is set or the receiver drops.
fn spawn_ticker(
    state: Arc<State>,
    stop: Arc<AtomicBool>,
    tx: Sender<ScanProgress>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        loop {
            let snap = ScanProgress {
                files_seen: state.files_seen.load(Ordering::Relaxed),
                dirs_seen: state.dirs_seen.load(Ordering::Relaxed),
                bytes_seen: state.bytes_seen.load(Ordering::Relaxed),
                current_path: None,
            };
            if tx.send(snap).is_err() {
                // Receiver disconnected — caller doesn't care anymore.
                break;
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    })
}

fn canonicalize(p: &Path) -> Result<PathBuf, ScanError> {
    std::fs::canonicalize(p).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ScanError::PathNotFound(p.to_path_buf()),
        _ => ScanError::Io(e),
    })
}

/// Strip the `\\?\` long-path prefix from a canonicalized path for
/// display. Doesn't touch UNC paths (`\\?\UNC\server\share` →
/// `\\server\share`).
fn display_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    /// Create a tiny tree under a uniquely-named temp dir and walk it.
    /// Doesn't use `tempfile` to keep dependencies minimal — the temp
    /// dir is left behind on failure for inspection.
    fn make_tree(prefix: &str) -> PathBuf {
        let mut root = std::env::temp_dir();
        let unique = format!(
            "{}_{}_{}",
            prefix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        root.push(unique);
        fs::create_dir_all(&root).unwrap();

        // root/
        //   a.txt        (3 bytes)
        //   b.txt        (5 bytes)
        //   sub/
        //     c.txt      (7 bytes)
        //     deeper/
        //       d.txt    (11 bytes)
        fs::write(root.join("a.txt"), b"aaa").unwrap();
        fs::write(root.join("b.txt"), b"bbbbb").unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub").join("c.txt"), b"ccccccc").unwrap();
        fs::create_dir(root.join("sub").join("deeper")).unwrap();
        let mut deep = fs::File::create(root.join("sub").join("deeper").join("d.txt")).unwrap();
        deep.write_all(b"dddddddddd_").unwrap(); // 11 bytes

        root
    }

    #[test]
    fn walks_small_tree() {
        let root = make_tree("bdswalk_small");
        let out = walk(&root).expect("walk ok");

        // 1 root + 2 files + 1 dir + 1 file + 1 dir + 1 file = 7 entries
        assert_eq!(
            out.entries.len(),
            7,
            "expected 7 entries, got {}",
            out.entries.len()
        );
        assert_eq!(out.errors, 0);

        let total_file_bytes: u64 = out.entries.iter().map(|e| e.size).sum();
        assert_eq!(total_file_bytes, 3 + 5 + 7 + 11);

        // Cleanup; ignore errors (Windows file-locks can be flaky in CI).
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_nonexistent() {
        let nope = PathBuf::from(r"C:\definitely_does_not_exist_xyz_42");
        let err = walk(&nope).unwrap_err();
        match err {
            ScanError::PathNotFound(_) => {}
            other => panic!("expected PathNotFound, got {other:?}"),
        }
    }

    #[test]
    fn rejects_file() {
        let root = make_tree("bdswalk_filetest");
        let file = root.join("a.txt");
        let err = walk(&file).unwrap_err();
        match err {
            ScanError::NotADirectory(_) => {}
            other => panic!("expected NotADirectory, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parent_links_are_consistent() {
        let root = make_tree("bdswalk_parents");
        let out = walk(&root).unwrap();

        // Root has no parent.
        assert_eq!(out.entries[0].parent, NO_PARENT);

        // Every other entry's parent index must be a valid earlier
        // entry, and that parent must be a directory.
        for (i, e) in out.entries.iter().enumerate().skip(1) {
            assert!(
                (e.parent as usize) < i,
                "entry {i} has forward/self parent {}",
                e.parent
            );
            let parent = &out.entries[e.parent as usize];
            assert!(
                parent.attrs & FILE_ATTRIBUTE_DIRECTORY != 0,
                "entry {i} ({}) has non-dir parent {} ({})",
                e.name,
                e.parent,
                parent.name
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
