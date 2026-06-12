//! Shared types for BetterDirStat.
//!
//! Kept deliberately small. Everything else depends on this crate, so
//! changes here ripple everywhere — only the truly cross-cutting types
//! belong here.

use bitflags::bitflags;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Index into the flat node arena.
///
/// `u32` not `usize`: we want compact 4-byte indices so the per-node
/// struct stays small. A `u32` indexes ~4.3 billion files, which is
/// more than the NTFS-volume MFT-record limit (2^32 - 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
#[repr(transparent)]
pub struct NodeId(pub u32);

impl NodeId {
    /// Sentinel used for "no parent" / "no child" / "end of sibling list".
    pub const NONE: NodeId = NodeId(u32::MAX);

    #[inline]
    #[must_use]
    pub const fn is_none(self) -> bool {
        self.0 == u32::MAX
    }

    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

bitflags! {
    /// Per-node attributes. Packed into a single `u32`.
    ///
    /// `is_protected` is *our* tag (computed by the protected-prefix policy
    /// in `bds-scan`), not a Windows attribute. The rest are mirrors of
    /// Win32 file attributes that matter for visualization or safety
    /// decisions.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
    pub struct FileFlags: u32 {
        const IS_DIR        = 1 << 0;
        const IS_REPARSE    = 1 << 1;
        const IS_COMPRESSED = 1 << 2;
        const IS_SPARSE     = 1 << 3;
        const IS_SYSTEM     = 1 << 4;
        const IS_HIDDEN     = 1 << 5;
        const IS_READONLY   = 1 << 6;
        /// Set by the protected-prefix policy. UI MUST refuse to let the
        /// user select a node with this flag for deletion.
        const IS_PROTECTED  = 1 << 7;
    }
}

/// A single entry in the flat node arena.
///
/// Sibling-list layout (`first_child` + `next_sibling`) so the struct
/// stays a flat 48 bytes regardless of fan-out. A `Vec<NodeId>` per node
/// would balloon allocator overhead on disks with millions of files.
///
/// Logical vs allocated size: `size_bytes` is the file's logical size;
/// `allocated_bytes` is the on-disk size (cluster-rounded, accounts for
/// compression and sparseness). The treemap uses `allocated_bytes`
/// because that's what actually consumes disk space.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileNode {
    /// Filename only (not full path). Path is reconstructed by walking
    /// parents. Saves enormous memory on real disks.
    pub name: Box<str>,
    pub parent: NodeId,
    pub first_child: NodeId,
    pub next_sibling: NodeId,
    /// Logical size. For directories: aggregated sum of descendants
    /// (filled by `bds-tree`'s second pass).
    pub size_bytes: u64,
    /// On-disk size in cluster-rounded bytes. For directories:
    /// aggregated.
    pub allocated_bytes: u64,
    pub flags: FileFlags,
    /// Last-modified time as Windows FILETIME (100ns intervals since
    /// 1601-01-01 UTC). 0 = unknown.
    pub mtime_filetime: u64,
}

impl FileNode {
    #[inline]
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.flags.contains(FileFlags::IS_DIR)
    }

    #[inline]
    #[must_use]
    pub fn is_protected(&self) -> bool {
        self.flags.contains(FileFlags::IS_PROTECTED)
    }

    #[inline]
    #[must_use]
    pub fn is_reparse(&self) -> bool {
        self.flags.contains(FileFlags::IS_REPARSE)
    }
}

/// Sentinel for "no parent" in [`RawEntry::parent`].
pub const NO_PARENT: u32 = u32::MAX;

/// Raw, un-aggregated entry produced by a scanner. The walker and the
/// MFT scanner both emit these; `bds-tree::build` turns them into the
/// sibling-list `FileNode` arena.
///
/// All scanners must emit entries in **parent-before-child** order, so
/// that `entries[parent_idx]` is already in the arena by the time a
/// child is appended.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawEntry {
    /// Index into the same arena. `NO_PARENT` for the root.
    pub parent: u32,
    /// Filename only (the root entry stores its full canonical path here
    /// so consumers can recover it without separate plumbing).
    pub name: String,
    /// Logical size in bytes. 0 for directories — aggregation happens
    /// later in `bds-tree`.
    pub size: u64,
    /// On-disk allocated size. Walker fallback uses logical size here;
    /// the MFT scanner fills in cluster-rounded allocation.
    pub allocated: u64,
    /// Win32 file attributes (bitmask of `FILE_ATTRIBUTE_*`).
    pub attrs: u32,
    /// Last-write time as Windows FILETIME (100ns since 1601-01-01 UTC).
    pub mtime_filetime: u64,
    /// NTFS File Reference Number (low 48 bits of the MFT reference).
    /// Populated only by the MFT scanner; `0` from the walker. Needed
    /// by USN-journal delta apply to map records back into the tree.
    #[serde(default)]
    pub frn: u64,
}

/// Output of a scan before tree-building.
#[derive(Debug, Serialize, Deserialize)]
pub struct RawScan {
    /// Flat arena. `entries[0]` is always the root.
    pub entries: Vec<RawEntry>,
    /// Canonicalized scan root.
    pub root_path: PathBuf,
    /// Count of directories/files we couldn't enumerate.
    pub errors: u64,
    /// Which scanner backend produced this.
    pub backend: ScannerBackend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScannerBackend {
    /// `FindFirstFileExW`-based walker. Works on any volume / filesystem.
    Walker,
    /// Direct MFT parsing. NTFS only, requires admin.
    Mft,
}

/// Streamed during a scan. Consumers use this for progress UI.
///
/// Fields are eventually-consistent: a scanner may emit a snapshot
/// while another worker is still incrementing counters, so the values
/// across multiple fields aren't atomic with respect to each other.
/// That's fine for progress reporting.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanProgress {
    pub files_seen: u64,
    pub dirs_seen: u64,
    pub bytes_seen: u64,
    /// Optional human-readable hint of where the scanner is. `None`
    /// when the scanner doesn't cheaply know (e.g. the MFT scanner
    /// reads records linearly, not by path).
    pub current_path: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("path does not exist: {0}")]
    PathNotFound(PathBuf),

    #[error("path is not a directory: {0}")]
    NotADirectory(PathBuf),

    #[error("I/O error during scan: {0}")]
    Io(#[from] std::io::Error),

    #[error("Windows API failure ({context}): {source}")]
    Windows {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },
}

/// Outcome of a successful scan.
#[derive(Debug)]
pub struct ScanResult {
    /// Flat arena. `nodes[0]` is always the root.
    pub nodes: Vec<FileNode>,
    /// Absolute, canonicalized path of the scanned root.
    pub root_path: PathBuf,
    /// Volume-error count: directories/files we couldn't enumerate
    /// (permissions, transient I/O, etc.). Scan still succeeds.
    pub errors: u64,
    /// Which scanner backend produced this result. Lets the UI show
    /// users when they're on the slow walker path (and prompt for
    /// admin to switch to the fast MFT path).
    pub backend: ScannerBackend,
}

impl ScanResult {
    #[inline]
    #[must_use]
    pub fn root(&self) -> &FileNode {
        &self.nodes[0]
    }

    #[inline]
    #[must_use]
    pub fn root_id(&self) -> NodeId {
        NodeId(0)
    }

    #[inline]
    #[must_use]
    pub fn get(&self, id: NodeId) -> Option<&FileNode> {
        self.nodes.get(id.index())
    }

    /// Iterate the direct children of `parent`.
    pub fn children(&self, parent: NodeId) -> ChildIter<'_> {
        let first = self.get(parent).map_or(NodeId::NONE, |n| n.first_child);
        ChildIter {
            result: self,
            next: first,
        }
    }

    /// Reconstruct the absolute path of a node by walking parents.
    pub fn path_of(&self, id: NodeId) -> PathBuf {
        if id == self.root_id() {
            return self.root_path.clone();
        }
        let mut parts: Vec<&str> = Vec::new();
        let mut cur = id;
        while cur != self.root_id() && !cur.is_none() {
            let Some(node) = self.get(cur) else { break };
            parts.push(&node.name);
            cur = node.parent;
        }
        let mut out = self.root_path.clone();
        for part in parts.iter().rev() {
            out.push(*part);
        }
        out
    }
}

pub struct ChildIter<'a> {
    result: &'a ScanResult,
    next: NodeId,
}

impl<'a> Iterator for ChildIter<'a> {
    type Item = (NodeId, &'a FileNode);

    fn next(&mut self) -> Option<Self::Item> {
        if self.next.is_none() {
            return None;
        }
        let id = self.next;
        let node = self.result.get(id)?;
        self.next = node.next_sibling;
        Some((id, node))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a leaf node with the given name and flags; sibling/child links
    /// are wired up by the test that places it in an arena.
    fn node(name: &str, parent: NodeId, flags: FileFlags) -> FileNode {
        FileNode {
            name: name.into(),
            parent,
            first_child: NodeId::NONE,
            next_sibling: NodeId::NONE,
            size_bytes: 0,
            allocated_bytes: 0,
            flags,
            mtime_filetime: 0,
        }
    }

    // ---- NodeId ----------------------------------------------------------

    // `is_none` is true only for the NONE sentinel, false for real indices.
    #[test]
    fn node_id_sentinel() {
        assert!(NodeId::NONE.is_none());
        assert!(!NodeId(0).is_none());
        assert!(!NodeId(1).is_none());
    }

    // The NONE sentinel is exactly u32::MAX, and the value just below it isn't.
    #[test]
    fn node_id_none_is_u32_max() {
        assert_eq!(NodeId::NONE, NodeId(u32::MAX));
        // The largest non-sentinel index is still reported as "some".
        assert!(!NodeId(u32::MAX - 1).is_none());
    }

    // `index()` returns the inner u32 widened to usize, unchanged.
    #[test]
    fn node_id_index_matches_inner() {
        assert_eq!(NodeId(0).index(), 0);
        assert_eq!(NodeId(42).index(), 42);
        assert_eq!(NodeId::NONE.index(), u32::MAX as usize);
    }

    // NodeIds order by their inner integer, so they sort ascending.
    #[test]
    fn node_id_ordering() {
        assert!(NodeId(0) < NodeId(1));
        assert!(NodeId(1) < NodeId::NONE);
        let mut ids = [NodeId(3), NodeId(0), NodeId(2), NodeId(1)];
        ids.sort();
        assert_eq!(ids, [NodeId(0), NodeId(1), NodeId(2), NodeId(3)]);
    }

    // A NodeId serializes/deserializes as a bare integer, not a wrapper object.
    #[test]
    fn node_id_serde_is_transparent() {
        // `#[serde(transparent)]` means a NodeId serializes as a bare integer.
        assert_eq!(serde_json::to_string(&NodeId(7)).unwrap(), "7");
        let back: NodeId = serde_json::from_str("7").unwrap();
        assert_eq!(back, NodeId(7));
        let none: NodeId = serde_json::from_str(&u32::MAX.to_string()).unwrap();
        assert!(none.is_none());
    }

    // ---- FileFlags -------------------------------------------------------

    // The derived Default yields no flags set (an empty bitset).
    #[test]
    fn flags_default_empty() {
        let f = FileFlags::default();
        assert_eq!(f, FileFlags::empty());
        assert!(!f.contains(FileFlags::IS_DIR));
        assert!(!f.contains(FileFlags::IS_PROTECTED));
        assert_eq!(f.bits(), 0);
    }

    // Each flag occupies its own unique bit, so none can be confused for another.
    #[test]
    fn flags_distinct_bits() {
        let all = [
            FileFlags::IS_DIR,
            FileFlags::IS_REPARSE,
            FileFlags::IS_COMPRESSED,
            FileFlags::IS_SPARSE,
            FileFlags::IS_SYSTEM,
            FileFlags::IS_HIDDEN,
            FileFlags::IS_READONLY,
            FileFlags::IS_PROTECTED,
        ];
        // Every flag is a single, distinct, non-overlapping bit.
        let mut seen = 0u32;
        for f in all {
            assert_eq!(f.bits().count_ones(), 1);
            assert_eq!(seen & f.bits(), 0, "overlapping bit in {f:?}");
            seen |= f.bits();
        }
        assert_eq!(seen.count_ones() as usize, all.len());
    }

    // `contains` reports the set flags in a combination and rejects unset ones.
    #[test]
    fn flags_combination_contains() {
        let f = FileFlags::IS_DIR | FileFlags::IS_PROTECTED;
        assert!(f.contains(FileFlags::IS_DIR));
        assert!(f.contains(FileFlags::IS_PROTECTED));
        assert!(!f.contains(FileFlags::IS_HIDDEN));
        assert!(f.contains(FileFlags::IS_DIR | FileFlags::IS_PROTECTED));
    }

    // A flag set survives a serialize/deserialize round-trip unchanged.
    #[test]
    fn flags_serde_round_trip() {
        let f = FileFlags::IS_DIR | FileFlags::IS_SYSTEM;
        let json = serde_json::to_string(&f).unwrap();
        let back: FileFlags = serde_json::from_str(&json).unwrap();
        assert_eq!(f, back);
    }

    // ---- FileNode accessors ---------------------------------------------

    // The is_dir/is_protected/is_reparse helpers each read only their own flag.
    #[test]
    fn file_node_flag_accessors() {
        let dir = node("d", NodeId::NONE, FileFlags::IS_DIR);
        assert!(dir.is_dir());
        assert!(!dir.is_protected());
        assert!(!dir.is_reparse());

        let protected = node("p", NodeId::NONE, FileFlags::IS_PROTECTED);
        assert!(protected.is_protected());
        assert!(!protected.is_dir());

        let link = node("l", NodeId::NONE, FileFlags::IS_REPARSE);
        assert!(link.is_reparse());
        assert!(!link.is_dir());

        let plain = node("f", NodeId::NONE, FileFlags::empty());
        assert!(!plain.is_dir());
        assert!(!plain.is_protected());
        assert!(!plain.is_reparse());
    }

    // ---- constants -------------------------------------------------------

    // The RawEntry NO_PARENT sentinel is the same value as NodeId::NONE.
    #[test]
    fn no_parent_sentinel_matches_node_id_none() {
        assert_eq!(NO_PARENT, u32::MAX);
        assert_eq!(NodeId(NO_PARENT), NodeId::NONE);
    }

    // ---- ScanResult navigation ------------------------------------------

    /// Arena shaped like:
    /// ```text
    /// root(0)
    /// ├── a(1, dir)
    /// │   └── c(3, file)
    /// └── b(2, file)
    /// ```
    fn sample_result(root_path: PathBuf) -> ScanResult {
        let mut root = node("", NodeId::NONE, FileFlags::IS_DIR);
        root.first_child = NodeId(1);

        let mut a = node("a", NodeId(0), FileFlags::IS_DIR);
        a.first_child = NodeId(3);
        a.next_sibling = NodeId(2);

        let b = node("b", NodeId(0), FileFlags::empty());

        let c = node("c", NodeId(1), FileFlags::empty());

        ScanResult {
            nodes: vec![root, a, b, c],
            root_path,
            errors: 0,
            backend: ScannerBackend::Walker,
        }
    }

    // `root_id`/`root` point at node 0, the canonical arena root.
    #[test]
    fn scan_result_root_helpers() {
        let r = sample_result(PathBuf::from("root"));
        assert_eq!(r.root_id(), NodeId(0));
        assert!(r.root().is_dir());
        assert_eq!(&*r.root().name, "");
    }

    // `get` returns the node for a valid id and None for out-of-range/sentinel ids.
    #[test]
    fn scan_result_get_bounds() {
        let r = sample_result(PathBuf::from("root"));
        assert_eq!(&*r.get(NodeId(2)).unwrap().name, "b");
        assert!(r.get(NodeId(4)).is_none());
        assert!(r.get(NodeId::NONE).is_none());
    }

    // Iterating children of a leaf or a missing/sentinel parent yields nothing.
    #[test]
    fn child_iter_empty() {
        let r = sample_result(PathBuf::from("root"));
        // A leaf file has no children.
        assert!(r.children(NodeId(2)).next().is_none());
        // A nonexistent / sentinel parent yields nothing rather than panicking.
        assert!(r.children(NodeId::NONE).next().is_none());
        assert!(r.children(NodeId(99)).next().is_none());
    }

    // `children` follows the first_child → next_sibling chain in order.
    #[test]
    fn child_iter_walks_sibling_list() {
        let r = sample_result(PathBuf::from("root"));
        let kids: Vec<_> = r
            .children(r.root_id())
            .map(|(id, n)| (id, n.name.to_string()))
            .collect();
        assert_eq!(
            kids,
            vec![(NodeId(1), "a".to_string()), (NodeId(2), "b".to_string())]
        );

        let grandkids: Vec<_> = r.children(NodeId(1)).map(|(id, _)| id).collect();
        assert_eq!(grandkids, vec![NodeId(3)]);
    }

    // `path_of` on the root id returns the scan root path verbatim.
    #[test]
    fn path_of_root_returns_root_path() {
        let base = PathBuf::from("root");
        let r = sample_result(base.clone());
        assert_eq!(r.path_of(r.root_id()), base);
    }

    // `path_of` rebuilds a node's full path by walking parents to the root.
    #[test]
    fn path_of_nested_nodes() {
        let base = PathBuf::from("root");
        let r = sample_result(base.clone());

        let mut expected_b = base.clone();
        expected_b.push("b");
        assert_eq!(r.path_of(NodeId(2)), expected_b);

        let mut expected_c = base;
        expected_c.push("a");
        expected_c.push("c");
        assert_eq!(r.path_of(NodeId(3)), expected_c);
    }

    // ---- misc round-trips ------------------------------------------------

    // Each ScannerBackend variant survives a serialize/deserialize round-trip.
    #[test]
    fn scanner_backend_serde_round_trip() {
        for b in [ScannerBackend::Walker, ScannerBackend::Mft] {
            let json = serde_json::to_string(&b).unwrap();
            let back: ScannerBackend = serde_json::from_str(&json).unwrap();
            assert_eq!(b, back);
        }
    }

    // A default ScanProgress starts with zeroed counters and no current path.
    #[test]
    fn scan_progress_default_is_zeroed() {
        let p = ScanProgress::default();
        assert_eq!(p.files_seen, 0);
        assert_eq!(p.dirs_seen, 0);
        assert_eq!(p.bytes_seen, 0);
        assert!(p.current_path.is_none());
    }

    // A RawEntry with no `frn` field deserializes with frn defaulted to 0.
    #[test]
    fn raw_entry_frn_defaults_when_absent() {
        // `frn` is `#[serde(default)]` so caches written before the field
        // existed still deserialize.
        let json = r#"{
            "parent": 4294967295,
            "name": "root",
            "size": 0,
            "allocated": 0,
            "attrs": 16,
            "mtime_filetime": 0
        }"#;
        let e: RawEntry = serde_json::from_str(json).unwrap();
        assert_eq!(e.parent, NO_PARENT);
        assert_eq!(e.frn, 0);
        assert_eq!(e.name, "root");
    }

    // ScanError Display messages embed the offending path.
    #[test]
    fn scan_error_messages() {
        let nf = ScanError::PathNotFound(PathBuf::from("nope"));
        assert!(nf.to_string().contains("nope"));
        let nd = ScanError::NotADirectory(PathBuf::from("file.txt"));
        assert!(nd.to_string().contains("file.txt"));
    }
}
