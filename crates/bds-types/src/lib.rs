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

    #[test]
    fn node_id_sentinel() {
        assert!(NodeId::NONE.is_none());
        assert!(!NodeId(0).is_none());
    }

    #[test]
    fn flags_default_empty() {
        let f = FileFlags::default();
        assert!(!f.contains(FileFlags::IS_DIR));
        assert!(!f.contains(FileFlags::IS_PROTECTED));
    }

    #[test]
    fn child_iter_empty() {
        let root = FileNode {
            name: "".into(),
            parent: NodeId::NONE,
            first_child: NodeId::NONE,
            next_sibling: NodeId::NONE,
            size_bytes: 0,
            allocated_bytes: 0,
            flags: FileFlags::IS_DIR,
            mtime_filetime: 0,
        };
        let r = ScanResult {
            nodes: vec![root],
            root_path: PathBuf::from(r"C:\"),
            errors: 0,
            backend: ScannerBackend::Walker,
        };
        assert!(r.children(r.root_id()).next().is_none());
    }
}
