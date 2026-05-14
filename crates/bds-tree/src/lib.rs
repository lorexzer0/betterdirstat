//! Build the `FileNode` arena from walker output and aggregate sizes.
//!
//! Four passes, all linear in node count:
//!
//! 1. **Translate** — copy each `RawEntry` into a `FileNode`, mapping
//!    Win32 attribute bits to `FileFlags`.
//! 2. **Sibling-link** — walk forward; each child prepends itself to
//!    its parent's child list. O(1) per child.
//! 3. **Aggregate** — walk backward; add own `size_bytes` /
//!    `allocated_bytes` to parent. Indices are guaranteed
//!    parent-before-child (the walker builds them that way), so reverse
//!    iteration is a single-pass post-order traversal.
//! 4. **Protected tagging** — walk forward; inherit `IS_PROTECTED` from
//!    parent or query the supplied predicate. Short-circuits when the
//!    parent is already protected.

#![allow(clippy::cast_possible_truncation)] // u32 indices are intentional

pub mod layout;

use bds_types::{FileFlags, FileNode, NO_PARENT, NodeId, RawEntry, RawScan, ScanResult};
use std::path::{Path, PathBuf};

// Win32 attribute bits we map. Mirrored from `bds-walk` (deliberately
// not pulled from the `windows` crate to keep this crate's compile
// graph tiny).
const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0000_0200;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x0000_0800;

/// Build a [`ScanResult`] from a raw scan.
///
/// `is_protected` is invoked per-node only when its parent is not
/// already protected (inheritance does the rest). The closure receives
/// the full absolute path of the candidate node.
pub fn build(scan: RawScan, mut is_protected: impl FnMut(&Path) -> bool) -> ScanResult {
    let RawScan {
        entries,
        root_path,
        errors,
        backend,
    } = scan;

    let n = entries.len();
    let mut nodes: Vec<FileNode> = Vec::with_capacity(n);

    // Pass 1 — translate.
    for raw in &entries {
        nodes.push(FileNode {
            name: raw.name.clone().into_boxed_str(),
            parent: parent_of(raw),
            first_child: NodeId::NONE,
            next_sibling: NodeId::NONE,
            size_bytes: raw.size,
            allocated_bytes: raw.allocated,
            flags: flags_from_attrs(raw.attrs),
            mtime_filetime: raw.mtime_filetime,
        });
    }

    // Pass 2 — sibling-list links.
    //
    // Walking forward, each child prepends itself onto its parent's
    // child list. The list ends up reverse-of-insertion-order, but
    // consumers don't depend on order.
    for i in 1..n {
        let parent_idx = nodes[i].parent.index();
        let prev_head = nodes[parent_idx].first_child;
        nodes[i].next_sibling = prev_head;
        nodes[parent_idx].first_child = NodeId(i as u32);
    }

    // Pass 3 — aggregate sizes bottom-up.
    //
    // Parent indices are strictly less than child indices (invariant
    // upheld by the walker), so reverse iteration visits every node
    // *after* all its descendants. One add per node.
    for i in (1..n).rev() {
        let size = nodes[i].size_bytes;
        let alloc = nodes[i].allocated_bytes;
        let parent_idx = nodes[i].parent.index();
        nodes[parent_idx].size_bytes = nodes[parent_idx]
            .size_bytes
            .saturating_add(size);
        nodes[parent_idx].allocated_bytes = nodes[parent_idx]
            .allocated_bytes
            .saturating_add(alloc);
    }

    // Pass 4 — protected-prefix tagging with inheritance.
    //
    // Root is queried directly. Each subsequent node first checks if
    // its parent is already protected; if not, we reconstruct its
    // path and ask the predicate. This keeps path reconstruction off
    // the hot path for entire user-space subtrees.
    let mut path_buf = PathBuf::new();
    if is_protected(&root_path) {
        nodes[0].flags |= FileFlags::IS_PROTECTED;
    }
    for i in 1..n {
        let parent_idx = nodes[i].parent.index();
        if nodes[parent_idx].is_protected() {
            nodes[i].flags |= FileFlags::IS_PROTECTED;
            continue;
        }
        // Reconstruct absolute path of node i.
        reconstruct_path_into(&nodes, NodeId(i as u32), &root_path, &mut path_buf);
        if is_protected(&path_buf) {
            nodes[i].flags |= FileFlags::IS_PROTECTED;
        }
    }

    ScanResult {
        nodes,
        root_path,
        errors,
        backend,
    }
}

fn parent_of(raw: &RawEntry) -> NodeId {
    if raw.parent == NO_PARENT {
        NodeId::NONE
    } else {
        NodeId(raw.parent)
    }
}

fn flags_from_attrs(a: u32) -> FileFlags {
    let mut f = FileFlags::empty();
    if a & FILE_ATTRIBUTE_DIRECTORY != 0 {
        f |= FileFlags::IS_DIR;
    }
    if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        f |= FileFlags::IS_REPARSE;
    }
    if a & FILE_ATTRIBUTE_COMPRESSED != 0 {
        f |= FileFlags::IS_COMPRESSED;
    }
    if a & FILE_ATTRIBUTE_SPARSE_FILE != 0 {
        f |= FileFlags::IS_SPARSE;
    }
    if a & FILE_ATTRIBUTE_SYSTEM != 0 {
        f |= FileFlags::IS_SYSTEM;
    }
    if a & FILE_ATTRIBUTE_HIDDEN != 0 {
        f |= FileFlags::IS_HIDDEN;
    }
    if a & FILE_ATTRIBUTE_READONLY != 0 {
        f |= FileFlags::IS_READONLY;
    }
    f
}

/// Reconstruct the absolute path of `id` into `out` (cleared first).
fn reconstruct_path_into(nodes: &[FileNode], id: NodeId, root: &Path, out: &mut PathBuf) {
    out.clear();
    out.push(root);

    // Collect names from this node up to (but not including) the root.
    let mut parts: Vec<&str> = Vec::new();
    let mut cur = id;
    while !cur.is_none() && cur.0 != 0 {
        let node = &nodes[cur.index()];
        parts.push(&node.name);
        cur = node.parent;
    }
    for part in parts.iter().rev() {
        out.push(*part);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bds_types::ScannerBackend;

    fn no_protect(_: &Path) -> bool {
        false
    }

    fn make_walk_output() -> RawScan {
        // Layout:
        //   0 root  (C:\test)         dir, 0 bytes
        //   1   a.txt                 file, 10
        //   2   sub                   dir, 0
        //   3     b.txt               file, 30
        //   4     c.txt               file, 5
        RawScan {
            entries: vec![
                RawEntry {
                    parent: NO_PARENT,
                    name: r"C:\test".into(),
                    size: 0,
                    allocated: 0,
                    attrs: FILE_ATTRIBUTE_DIRECTORY,
                    mtime_filetime: 0,
                    frn: 0,
                },
                RawEntry {
                    parent: 0,
                    name: "a.txt".into(),
                    size: 10,
                    allocated: 10,
                    attrs: 0,
                    mtime_filetime: 0,
                    frn: 0,
                },
                RawEntry {
                    parent: 0,
                    name: "sub".into(),
                    size: 0,
                    allocated: 0,
                    attrs: FILE_ATTRIBUTE_DIRECTORY,
                    mtime_filetime: 0,
                    frn: 0,
                },
                RawEntry {
                    parent: 2,
                    name: "b.txt".into(),
                    size: 30,
                    allocated: 30,
                    attrs: 0,
                    mtime_filetime: 0,
                    frn: 0,
                },
                RawEntry {
                    parent: 2,
                    name: "c.txt".into(),
                    size: 5,
                    allocated: 5,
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
    fn root_size_aggregates_full_tree() {
        let r = build(make_walk_output(), no_protect);
        assert_eq!(r.root().size_bytes, 45);
        assert_eq!(r.root().allocated_bytes, 45);
    }

    #[test]
    fn sub_dir_aggregates_its_children() {
        let r = build(make_walk_output(), no_protect);
        let sub = &r.nodes[2];
        assert_eq!(sub.size_bytes, 35);
    }

    #[test]
    fn files_keep_their_own_size_after_aggregation() {
        let r = build(make_walk_output(), no_protect);
        assert_eq!(r.nodes[1].size_bytes, 10);
        assert_eq!(r.nodes[3].size_bytes, 30);
        assert_eq!(r.nodes[4].size_bytes, 5);
    }

    #[test]
    fn child_iter_yields_all_root_children() {
        let r = build(make_walk_output(), no_protect);
        let names: Vec<_> = r.children(r.root_id()).map(|(_, n)| n.name.as_ref()).collect();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&"a.txt"));
        assert!(names.contains(&"sub"));
    }

    #[test]
    fn dir_flag_propagates() {
        let r = build(make_walk_output(), no_protect);
        assert!(r.nodes[0].is_dir());
        assert!(r.nodes[2].is_dir());
        assert!(!r.nodes[1].is_dir());
        assert!(!r.nodes[3].is_dir());
    }

    #[test]
    fn path_reconstruction_is_correct() {
        let r = build(make_walk_output(), no_protect);
        assert_eq!(r.path_of(NodeId(3)), PathBuf::from(r"C:\test\sub\b.txt"));
        assert_eq!(r.path_of(NodeId(1)), PathBuf::from(r"C:\test\a.txt"));
        assert_eq!(r.path_of(r.root_id()), PathBuf::from(r"C:\test"));
    }

    #[test]
    fn protected_predicate_is_called_with_full_paths() {
        let mut seen: Vec<PathBuf> = Vec::new();
        let _ = build(make_walk_output(), |p| {
            seen.push(p.to_path_buf());
            false
        });
        // Root + the four non-root entries (none inherited because root
        // isn't protected).
        assert!(seen.contains(&PathBuf::from(r"C:\test")));
        assert!(seen.contains(&PathBuf::from(r"C:\test\a.txt")));
        assert!(seen.contains(&PathBuf::from(r"C:\test\sub")));
        assert!(seen.contains(&PathBuf::from(r"C:\test\sub\b.txt")));
        assert!(seen.contains(&PathBuf::from(r"C:\test\sub\c.txt")));
    }

    #[test]
    fn protected_inherits_to_descendants() {
        // Mark only the `sub` dir; its children must inherit.
        let r = build(make_walk_output(), |p| {
            p == Path::new(r"C:\test\sub")
        });
        assert!(!r.nodes[0].is_protected(), "root should not be protected");
        assert!(!r.nodes[1].is_protected(), "a.txt should not be protected");
        assert!(r.nodes[2].is_protected(), "sub should be protected");
        assert!(r.nodes[3].is_protected(), "b.txt inherits");
        assert!(r.nodes[4].is_protected(), "c.txt inherits");
    }

    #[test]
    fn protected_inheritance_short_circuits_predicate() {
        let mut call_count = 0_usize;
        let _ = build(make_walk_output(), |p| {
            call_count += 1;
            // Tag the root; descendants must NOT trigger more calls.
            p == Path::new(r"C:\test")
        });
        // Only the root should have been queried.
        assert_eq!(call_count, 1);
    }
}
