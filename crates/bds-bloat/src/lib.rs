//! Bloat Hunter — finds disk-hog patterns in a scan result.
#![allow(clippy::cast_possible_truncation)] // u32 indices are intentional
//!
//! Two flavors of category:
//!
//! - **Bulk-selectable**: regenerable artifact directories like
//!   `node_modules`, `target`, `.venv`, `__pycache__`. Default
//!   `bulk_select_ok = true`; the UI can offer "select all" for these.
//! - **Identify-only**: OS-owned bloat like the hibernation file, the
//!   Recycle Bin, `WinSxS`, and the Windows Update download cache. We
//!   surface size but the delete button is disabled — `alternative_hint`
//!   explains which OS tool to use.
//!
//! Nested matches are suppressed: a `node_modules` inside another
//! `node_modules` is not reported separately. This is done by walking
//! nodes in parent-before-child order and inheriting an `in_bloat` flag
//! down the tree.

use bds_types::{NodeId, ScanResult};
use serde::Serialize;
use std::path::PathBuf;

/// Discriminant for each category. Kept simple and stable so frontends
/// can switch on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum BloatKind {
    NodeModules,
    PythonVenv,
    PythonCache,
    RustTarget,
    NextBuild,
    NuxtBuild,
    SvelteKitBuild,
    HibernationFile,
    RecycleBin,
    WindowsUpdateCache,
    WinSxS,
}

#[derive(Debug, Clone, Serialize)]
pub struct BloatMatch {
    pub node: NodeId,
    pub path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BloatCategory {
    pub kind: BloatKind,
    pub display_name: &'static str,
    pub description: &'static str,
    /// `false` for OS-managed items the UI must not let the user
    /// delete from BetterDirStat (use the OS tool instead).
    pub bulk_select_ok: bool,
    /// When `bulk_select_ok` is false, the message to surface in the
    /// "what should I run instead?" tooltip.
    pub alternative_hint: Option<&'static str>,
    pub matches: Vec<BloatMatch>,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BloatReport {
    /// Sorted by `total_bytes` descending. Empty categories omitted.
    pub categories: Vec<BloatCategory>,
    pub total_bytes: u64,
}

/// Run all detectors against `result` and return a sorted report.
pub fn detect(result: &ScanResult) -> BloatReport {
    let n = result.nodes.len();
    let mut in_bloat = vec![false; n];
    let mut matches_by_kind: std::collections::HashMap<BloatKind, Vec<BloatMatch>> =
        std::collections::HashMap::new();

    for i in 0..n {
        let node = &result.nodes[i];

        // Inherit suppression: once we've identified a bloat dir, every
        // descendant is considered "already inside" and not separately
        // reported.
        if i > 0 && in_bloat[node.parent.index()] {
            in_bloat[i] = true;
            continue;
        }

        if let Some(kind) = classify(result, NodeId(i as u32), node) {
            in_bloat[i] = true;
            let m = BloatMatch {
                node: NodeId(i as u32),
                path: result.path_of(NodeId(i as u32)),
                size_bytes: node.size_bytes,
            };
            matches_by_kind.entry(kind).or_default().push(m);
        }
    }

    let mut categories: Vec<BloatCategory> = matches_by_kind
        .into_iter()
        .map(|(kind, mut matches)| {
            matches.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
            let total: u64 = matches.iter().map(|m| m.size_bytes).sum();
            let meta = describe(kind);
            BloatCategory {
                kind,
                display_name: meta.display_name,
                description: meta.description,
                bulk_select_ok: meta.bulk_select_ok,
                alternative_hint: meta.alternative_hint,
                matches,
                total_bytes: total,
            }
        })
        .collect();

    categories.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));

    let total_bytes: u64 = categories.iter().map(|c| c.total_bytes).sum();
    BloatReport {
        categories,
        total_bytes,
    }
}

/// Single-node classifier. Returns `None` if the node doesn't match
/// any rule.
fn classify(result: &ScanResult, id: NodeId, node: &bds_types::FileNode) -> Option<BloatKind> {
    let name = node.name.as_ref();

    // Directory rules.
    if node.is_dir() {
        // Most regenerable-artifact rules. Case-sensitive matches are
        // correct on Windows-NTFS for these well-known names.
        match name {
            "node_modules" => return Some(BloatKind::NodeModules),
            "venv" | ".venv" => return Some(BloatKind::PythonVenv),
            "__pycache__" => return Some(BloatKind::PythonCache),
            ".next" => return Some(BloatKind::NextBuild),
            ".nuxt" => return Some(BloatKind::NuxtBuild),
            ".svelte-kit" => return Some(BloatKind::SvelteKitBuild),
            _ => {}
        }

        // `target` is ambiguous on its own — many apps have `target`
        // directories. Require a sibling `Cargo.toml` to be confident
        // it's a Rust build artifact.
        if name == "target" && has_sibling_named(result, node.parent, "Cargo.toml") {
            return Some(BloatKind::RustTarget);
        }

        // OS-owned identify-only categories. These are also tagged as
        // protected so the user CAN'T delete them through BDS, but the
        // Bloat Hunter still surfaces their size.
        let name_lc = name.to_ascii_lowercase();
        if name_lc == "$recycle.bin" && is_direct_child_of_volume_root(result, id) {
            return Some(BloatKind::RecycleBin);
        }
        if path_equals_known_folder(&result.path_of(id), "WINDIR", "WinSxS") {
            return Some(BloatKind::WinSxS);
        }
        if path_equals_known_folder(
            &result.path_of(id),
            "WINDIR",
            &format!("SoftwareDistribution{MAIN_SEP}Download"),
        ) {
            return Some(BloatKind::WindowsUpdateCache);
        }
    } else {
        // File rules.
        if name.eq_ignore_ascii_case("hiberfil.sys")
            && is_direct_child_of_volume_root(result, id)
        {
            return Some(BloatKind::HibernationFile);
        }
    }

    None
}

const MAIN_SEP: char = std::path::MAIN_SEPARATOR;

fn has_sibling_named(result: &ScanResult, parent: NodeId, target_name: &str) -> bool {
    if parent.is_none() {
        return false;
    }
    result
        .children(parent)
        .any(|(_, n)| n.name.as_ref() == target_name)
}

/// True if `id`'s parent is the scan root AND the scan root looks like
/// the root of a volume (e.g., `C:\`). Used for `hiberfil.sys` and
/// `$Recycle.Bin`, which only matter at the volume root.
fn is_direct_child_of_volume_root(result: &ScanResult, id: NodeId) -> bool {
    let Some(node) = result.get(id) else {
        return false;
    };
    if node.parent != result.root_id() {
        return false;
    }
    // Heuristic: the canonical root path is a drive root if it's three
    // chars (`X:\`) or ends with `\` after the drive letter.
    let root_str = result.root_path.to_string_lossy();
    root_str.len() <= 3 || root_str.trim_end_matches('\\').len() == 2
}

/// True if `path` equals `<env_var_dir>\<suffix>` (case-insensitive).
fn path_equals_known_folder(path: &std::path::Path, env_var: &str, suffix: &str) -> bool {
    let Ok(base) = std::env::var(env_var) else {
        return false;
    };
    let mut expected = PathBuf::from(base);
    expected.push(suffix);
    path_eq_ci(path, &expected)
}

fn path_eq_ci(a: &std::path::Path, b: &std::path::Path) -> bool {
    a.to_string_lossy().to_ascii_lowercase() == b.to_string_lossy().to_ascii_lowercase()
}

struct CategoryMeta {
    display_name: &'static str,
    description: &'static str,
    bulk_select_ok: bool,
    alternative_hint: Option<&'static str>,
}

fn describe(kind: BloatKind) -> CategoryMeta {
    match kind {
        BloatKind::NodeModules => CategoryMeta {
            display_name: "node_modules",
            description: "JavaScript dependency caches. Regenerate any time with `npm install` / `pnpm install` / `yarn`.",
            bulk_select_ok: true,
            alternative_hint: None,
        },
        BloatKind::PythonVenv => CategoryMeta {
            display_name: "Python virtualenvs",
            description: "`venv` / `.venv` directories. Regenerate with `python -m venv .venv` + `pip install`.",
            bulk_select_ok: true,
            alternative_hint: None,
        },
        BloatKind::PythonCache => CategoryMeta {
            display_name: "Python bytecode caches",
            description: "`__pycache__` directories. Python regenerates these on next import.",
            bulk_select_ok: true,
            alternative_hint: None,
        },
        BloatKind::RustTarget => CategoryMeta {
            display_name: "Rust build artifacts",
            description: "`target/` directories with a sibling `Cargo.toml`. Regenerate with `cargo build`.",
            bulk_select_ok: true,
            alternative_hint: None,
        },
        BloatKind::NextBuild => CategoryMeta {
            display_name: "Next.js build output",
            description: "`.next` directories. Regenerate with `next build`.",
            bulk_select_ok: true,
            alternative_hint: None,
        },
        BloatKind::NuxtBuild => CategoryMeta {
            display_name: "Nuxt build output",
            description: "`.nuxt` directories. Regenerate with `nuxt build`.",
            bulk_select_ok: true,
            alternative_hint: None,
        },
        BloatKind::SvelteKitBuild => CategoryMeta {
            display_name: "SvelteKit build output",
            description: "`.svelte-kit` directories. Regenerate with `vite build`.",
            bulk_select_ok: true,
            alternative_hint: None,
        },
        BloatKind::HibernationFile => CategoryMeta {
            display_name: "Hibernation file",
            description: "`hiberfil.sys` — used by Windows hibernate / fast startup. Usually ~40% of RAM in size.",
            bulk_select_ok: false,
            alternative_hint: Some(
                "Run `powercfg /h off` in an elevated terminal to disable hibernation and remove this file.",
            ),
        },
        BloatKind::RecycleBin => CategoryMeta {
            display_name: "Recycle Bin",
            description: "Per-volume `$Recycle.Bin` directories. Contains files you've deleted but not purged.",
            bulk_select_ok: false,
            alternative_hint: Some(
                "Right-click the Recycle Bin on the desktop and choose \"Empty Recycle Bin\".",
            ),
        },
        BloatKind::WindowsUpdateCache => CategoryMeta {
            display_name: "Windows Update cache",
            description: "Downloaded update payloads in `Windows\\SoftwareDistribution\\Download`.",
            bulk_select_ok: false,
            alternative_hint: Some(
                "Run Disk Cleanup (`cleanmgr.exe`) → \"Clean up system files\" → tick \"Windows Update Cleanup\".",
            ),
        },
        BloatKind::WinSxS => CategoryMeta {
            display_name: "Component store (WinSxS)",
            description: "Windows component store. Heavy on hardlinks — actual unique bytes are smaller than shown.",
            bulk_select_ok: false,
            alternative_hint: Some(
                "Run `dism /Online /Cleanup-Image /StartComponentCleanup` in an elevated terminal.",
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bds_types::{FileFlags, FileNode, NodeId, ScanResult};

    fn dir(name: &str, parent: NodeId) -> FileNode {
        FileNode {
            name: name.into(),
            parent,
            first_child: NodeId::NONE,
            next_sibling: NodeId::NONE,
            size_bytes: 0,
            allocated_bytes: 0,
            flags: FileFlags::IS_DIR,
            mtime_filetime: 0,
        }
    }

    fn file(name: &str, parent: NodeId, size: u64) -> FileNode {
        FileNode {
            name: name.into(),
            parent,
            first_child: NodeId::NONE,
            next_sibling: NodeId::NONE,
            size_bytes: size,
            allocated_bytes: size,
            flags: FileFlags::empty(),
            mtime_filetime: 0,
        }
    }

    /// Link siblings and aggregate sizes the same way `bds-tree` would,
    /// so we can write tests with hand-built trees.
    fn finalize(mut nodes: Vec<FileNode>, root_path: PathBuf) -> ScanResult {
        let n = nodes.len();
        for i in 1..n {
            let parent_idx = nodes[i].parent.index();
            let prev = nodes[parent_idx].first_child;
            nodes[i].next_sibling = prev;
            nodes[parent_idx].first_child = NodeId(i as u32);
        }
        for i in (1..n).rev() {
            let size = nodes[i].size_bytes;
            let alloc = nodes[i].allocated_bytes;
            let parent_idx = nodes[i].parent.index();
            nodes[parent_idx].size_bytes += size;
            nodes[parent_idx].allocated_bytes += alloc;
        }
        ScanResult {
            nodes,
            root_path,
            errors: 0,
            backend: bds_types::ScannerBackend::Walker,
        }
    }

    #[test]
    fn detects_node_modules() {
        // root / project / node_modules / pkg / index.js
        let nodes = vec![
            dir("C:\\proj", NodeId::NONE),
            dir("node_modules", NodeId(0)),
            dir("pkg", NodeId(1)),
            file("index.js", NodeId(2), 1000),
        ];
        let r = finalize(nodes, PathBuf::from(r"C:\proj"));
        let report = detect(&r);
        assert_eq!(report.categories.len(), 1);
        let cat = &report.categories[0];
        assert_eq!(cat.kind, BloatKind::NodeModules);
        assert_eq!(cat.matches.len(), 1);
        assert_eq!(cat.total_bytes, 1000);
        assert!(cat.bulk_select_ok);
    }

    #[test]
    fn nested_node_modules_not_double_counted() {
        // root / nm / pkg-a / nm2 / inner
        let nodes = vec![
            dir("C:\\proj", NodeId::NONE),
            dir("node_modules", NodeId(0)),
            dir("pkg-a", NodeId(1)),
            dir("node_modules", NodeId(2)),
            file("inner.js", NodeId(3), 500),
        ];
        let r = finalize(nodes, PathBuf::from(r"C:\proj"));
        let report = detect(&r);
        assert_eq!(report.categories.len(), 1);
        assert_eq!(report.categories[0].matches.len(), 1);
    }

    #[test]
    fn target_requires_cargo_toml_sibling() {
        // First case: target with sibling Cargo.toml → match.
        let nodes = vec![
            dir("C:\\proj", NodeId::NONE),
            dir("target", NodeId(0)),
            file("Cargo.toml", NodeId(0), 100),
            file("artifact", NodeId(1), 5_000_000),
        ];
        let r = finalize(nodes, PathBuf::from(r"C:\proj"));
        let report = detect(&r);
        assert_eq!(report.categories.len(), 1);
        assert_eq!(report.categories[0].kind, BloatKind::RustTarget);

        // Second case: target WITHOUT Cargo.toml → no match.
        let nodes2 = vec![
            dir("C:\\app", NodeId::NONE),
            dir("target", NodeId(0)),
            file("artifact", NodeId(1), 5_000_000),
        ];
        let r2 = finalize(nodes2, PathBuf::from(r"C:\app"));
        let report2 = detect(&r2);
        assert!(report2.categories.is_empty());
    }

    #[test]
    fn detects_python_venv_and_pycache() {
        let nodes = vec![
            dir("C:\\proj", NodeId::NONE),
            dir(".venv", NodeId(0)),
            file("python.exe", NodeId(1), 100_000),
            dir("src", NodeId(0)),
            dir("__pycache__", NodeId(3)),
            file("mod.cpython-312.pyc", NodeId(4), 2000),
        ];
        let r = finalize(nodes, PathBuf::from(r"C:\proj"));
        let report = detect(&r);
        let kinds: Vec<_> = report.categories.iter().map(|c| c.kind).collect();
        assert!(kinds.contains(&BloatKind::PythonVenv));
        assert!(kinds.contains(&BloatKind::PythonCache));
    }

    #[test]
    fn detects_hibernation_file_at_drive_root() {
        let nodes = vec![
            dir("C:\\", NodeId::NONE),
            file("hiberfil.sys", NodeId(0), 13_000_000_000),
            dir("Users", NodeId(0)),
        ];
        let r = finalize(nodes, PathBuf::from(r"C:\"));
        let report = detect(&r);
        let cat = report
            .categories
            .iter()
            .find(|c| c.kind == BloatKind::HibernationFile)
            .expect("hibernation file detected");
        assert!(!cat.bulk_select_ok);
        assert!(cat.alternative_hint.is_some());
    }

    #[test]
    fn hibernation_only_at_volume_root() {
        // Some weirdo has a file called hiberfil.sys in their Documents.
        // We must NOT flag it.
        let nodes = vec![
            dir("C:\\Users\\me\\Docs", NodeId::NONE),
            file("hiberfil.sys", NodeId(0), 13_000_000_000),
        ];
        let r = finalize(nodes, PathBuf::from(r"C:\Users\me\Docs"));
        let report = detect(&r);
        assert!(
            report
                .categories
                .iter()
                .all(|c| c.kind != BloatKind::HibernationFile)
        );
    }

    #[test]
    fn empty_tree_empty_report() {
        let nodes = vec![dir("C:\\empty", NodeId::NONE)];
        let r = finalize(nodes, PathBuf::from(r"C:\empty"));
        let report = detect(&r);
        assert!(report.categories.is_empty());
        assert_eq!(report.total_bytes, 0);
    }
}
