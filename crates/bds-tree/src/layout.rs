//! Squarified treemap layout (Bruls, Huijsmans, van Wijk — 2000).
//!
//! Greedy row-packing: at each level we walk children in
//! descending-weight order, accumulating them into a row laid out along
//! the shorter side of the remaining rectangle. We extend the row as
//! long as it keeps the worst aspect ratio of any tile in the row from
//! getting worse; when it would, we flush the row and start a new one
//! on the leftover rectangle.
//!
//! Recursion handles drill-down: for each laid-out child rectangle, if
//! the child is a directory and its rectangle is bigger than
//! `min_pixels` in both dimensions and we're below `max_depth`, we
//! recurse and lay out *its* children inside.
//!
//! Output is a flat `Vec<Tile>`, one entry per visited node, in the
//! order produced (parents emitted before their children, so a
//! back-to-front canvas renderer just iterates the vec).

#![allow(clippy::cast_precision_loss)] // u64 size → f32 weight is fine for layout
#![allow(clippy::cast_possible_truncation)] // u32 indices, intentional float widths

use bds_types::{NodeId, ScanResult};
use serde::{Deserialize, Serialize};

/// Axis-aligned rectangle. All units are pixels (or any consistent
/// unit) — `bds-tree` doesn't care.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    #[must_use]
    pub fn area(self) -> f32 {
        self.w * self.h
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Tile {
    pub node: NodeId,
    pub rect: Rect,
    pub depth: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct LayoutOpts {
    /// Stop recursing past this depth (0 = root only).
    pub max_depth: u32,
    /// Tiles narrower or shorter than this aren't recursed into.
    /// Cuts the work for tiny corners. Set to 0 for full recursion.
    pub min_pixels: f32,
    /// Visual padding subtracted from each container before laying out
    /// its children. Lets the renderer see a hairline between parent
    /// and children. 0 = flush packing.
    pub padding: f32,
}

impl Default for LayoutOpts {
    fn default() -> Self {
        Self {
            max_depth: 8,
            min_pixels: 4.0,
            padding: 1.0,
        }
    }
}

/// Compute a squarified treemap for `root`'s subtree, laid out inside
/// `rect`.
pub fn squarify(
    result: &ScanResult,
    root: NodeId,
    rect: Rect,
    opts: &LayoutOpts,
) -> Vec<Tile> {
    let mut out = Vec::with_capacity(64);
    if rect.w <= 0.0 || rect.h <= 0.0 {
        return out;
    }
    // Emit the root tile itself so the renderer has a backdrop.
    out.push(Tile {
        node: root,
        rect,
        depth: 0,
    });
    recurse(result, root, rect, 0, opts, &mut out);
    out
}

fn recurse(
    result: &ScanResult,
    parent: NodeId,
    rect: Rect,
    depth: u32,
    opts: &LayoutOpts,
    out: &mut Vec<Tile>,
) {
    if depth >= opts.max_depth {
        return;
    }
    let inner = shrink(rect, opts.padding);
    if inner.w <= 0.0 || inner.h <= 0.0 {
        return;
    }

    // Pull non-empty children with their weights.
    let mut kids: Vec<(NodeId, f32)> = result
        .children(parent)
        .filter_map(|(id, node)| {
            let w = node.size_bytes as f32;
            if w > 0.0 { Some((id, w)) } else { None }
        })
        .collect();
    if kids.is_empty() {
        return;
    }
    // Largest first — required by the squarify invariant.
    kids.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

    // Scale weights so they sum exactly to the available area. After
    // this, each weight equals the rectangle area we want for that
    // child.
    let total_weight: f32 = kids.iter().map(|(_, w)| *w).sum();
    if total_weight <= 0.0 {
        return;
    }
    let scale = inner.area() / total_weight;
    let scaled: Vec<(NodeId, f32)> =
        kids.iter().map(|&(id, w)| (id, w * scale)).collect();

    let placements = layout_squarified(&scaled, inner);

    for (i, &(id, _)) in scaled.iter().enumerate() {
        let r = placements[i];
        if r.w <= 0.0 || r.h <= 0.0 {
            continue;
        }
        let child_depth = depth + 1;
        out.push(Tile {
            node: id,
            rect: r,
            depth: child_depth,
        });

        // Recurse only if the child is worth drilling into.
        let Some(node) = result.get(id) else { continue };
        if node.is_dir()
            && r.w >= opts.min_pixels
            && r.h >= opts.min_pixels
            && child_depth < opts.max_depth
        {
            recurse(result, id, r, child_depth, opts, out);
        }
    }
}

/// Bruls/Huijsmans/van Wijk squarified layout. Returns one rect per
/// input item in the same order. Input weights MUST already be scaled
/// so they sum to `rect.area()`.
fn layout_squarified(items: &[(NodeId, f32)], rect: Rect) -> Vec<Rect> {
    let mut out = vec![
        Rect {
            x: 0.0,
            y: 0.0,
            w: 0.0,
            h: 0.0
        };
        items.len()
    ];

    let mut remaining = rect;
    let mut i = 0;
    while i < items.len() {
        let short = remaining.w.min(remaining.h);
        let mut j = i + 1;
        let mut row_sum = items[i].1;
        let mut row_max = items[i].1;
        let mut row_min = items[i].1;
        let mut cur_worst = worst_ratio(short, row_sum, row_max, row_min);

        while j < items.len() {
            let w = items[j].1;
            let new_sum = row_sum + w;
            let new_max = row_max.max(w);
            let new_min = row_min.min(w);
            let new_worst = worst_ratio(short, new_sum, new_max, new_min);
            if new_worst <= cur_worst {
                row_sum = new_sum;
                row_max = new_max;
                row_min = new_min;
                cur_worst = new_worst;
                j += 1;
            } else {
                break;
            }
        }

        // Lay out items[i..j] in `remaining`.
        let strip_thickness = row_sum / short;
        if remaining.w >= remaining.h {
            // Strip on the left; items stack vertically.
            let mut y = remaining.y;
            for k in i..j {
                let h = items[k].1 / strip_thickness;
                out[k] = Rect {
                    x: remaining.x,
                    y,
                    w: strip_thickness,
                    h,
                };
                y += h;
            }
            remaining.x += strip_thickness;
            remaining.w -= strip_thickness;
        } else {
            // Strip on top; items stack horizontally.
            let mut x = remaining.x;
            for k in i..j {
                let w = items[k].1 / strip_thickness;
                out[k] = Rect {
                    x,
                    y: remaining.y,
                    w,
                    h: strip_thickness,
                };
                x += w;
            }
            remaining.y += strip_thickness;
            remaining.h -= strip_thickness;
        }

        i = j;
    }

    out
}

/// Worst aspect ratio in a row given short-side `w`, weight sum `s`,
/// max weight `r_plus`, min weight `r_minus`. Lower is better
/// (1.0 = perfectly square).
fn worst_ratio(w: f32, s: f32, r_plus: f32, r_minus: f32) -> f32 {
    let s2 = s * s;
    let w2 = w * w;
    let a = (w2 * r_plus) / s2;
    let b = s2 / (w2 * r_minus);
    a.max(b)
}

fn shrink(r: Rect, padding: f32) -> Rect {
    let pad = padding.min(r.w / 2.0).min(r.h / 2.0);
    Rect {
        x: r.x + pad,
        y: r.y + pad,
        w: (r.w - 2.0 * pad).max(0.0),
        h: (r.h - 2.0 * pad).max(0.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bds_types::{FileFlags, FileNode};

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

    fn finalize(mut nodes: Vec<FileNode>) -> ScanResult {
        let n = nodes.len();
        for i in 1..n {
            let p = nodes[i].parent.index();
            let prev = nodes[p].first_child;
            nodes[i].next_sibling = prev;
            nodes[p].first_child = NodeId(i as u32);
        }
        for i in (1..n).rev() {
            let size = nodes[i].size_bytes;
            let alloc = nodes[i].allocated_bytes;
            let p = nodes[i].parent.index();
            nodes[p].size_bytes += size;
            nodes[p].allocated_bytes += alloc;
        }
        ScanResult {
            nodes,
            root_path: std::path::PathBuf::from(r"C:\test"),
            errors: 0,
            backend: bds_types::ScannerBackend::Walker,
        }
    }

    #[test]
    fn empty_tree_just_emits_root_tile() {
        let r = finalize(vec![dir("root", NodeId::NONE)]);
        let tiles = squarify(
            &r,
            r.root_id(),
            Rect {
                x: 0.0,
                y: 0.0,
                w: 100.0,
                h: 100.0,
            },
            &LayoutOpts::default(),
        );
        assert_eq!(tiles.len(), 1);
        assert_eq!(tiles[0].node, r.root_id());
    }

    #[test]
    fn equal_children_split_area_evenly() {
        // 4 equal files, expect 4 equal tiles.
        let nodes = vec![
            dir("root", NodeId::NONE),
            file("a", NodeId(0), 25),
            file("b", NodeId(0), 25),
            file("c", NodeId(0), 25),
            file("d", NodeId(0), 25),
        ];
        let r = finalize(nodes);
        let rect = Rect {
            x: 0.0,
            y: 0.0,
            w: 200.0,
            h: 200.0,
        };
        let tiles = squarify(
            &r,
            r.root_id(),
            rect,
            &LayoutOpts {
                max_depth: 3,
                min_pixels: 0.0,
                padding: 0.0,
            },
        );
        // 1 root + 4 children
        assert_eq!(tiles.len(), 5);
        // Sum of child areas must equal root area (no padding).
        let child_area: f32 = tiles[1..].iter().map(|t| t.rect.area()).sum();
        assert!((child_area - rect.area()).abs() < 0.1);
        // Every child rect should be roughly square (aspect close to 1).
        for t in &tiles[1..] {
            let ratio = t.rect.w / t.rect.h;
            assert!(
                (0.5..=2.0).contains(&ratio),
                "child aspect ratio out of bounds: {ratio}"
            );
        }
    }

    #[test]
    fn total_child_area_conserves_under_no_padding() {
        // Skewed weights — algorithm should still cover the parent
        // rectangle exactly (modulo float error).
        let nodes = vec![
            dir("root", NodeId::NONE),
            file("big", NodeId(0), 600),
            file("med", NodeId(0), 300),
            file("small", NodeId(0), 100),
        ];
        let r = finalize(nodes);
        let rect = Rect {
            x: 10.0,
            y: 10.0,
            w: 500.0,
            h: 300.0,
        };
        let tiles = squarify(
            &r,
            r.root_id(),
            rect,
            &LayoutOpts {
                max_depth: 1,
                min_pixels: 0.0,
                padding: 0.0,
            },
        );
        let child_area: f32 = tiles[1..].iter().map(|t| t.rect.area()).sum();
        assert!(
            (child_area - rect.area()).abs() < 1.0,
            "expected {} got {child_area}",
            rect.area()
        );
    }

    #[test]
    fn skips_zero_byte_children() {
        let nodes = vec![
            dir("root", NodeId::NONE),
            file("real", NodeId(0), 1000),
            file("empty", NodeId(0), 0),
        ];
        let r = finalize(nodes);
        let tiles = squarify(
            &r,
            r.root_id(),
            Rect {
                x: 0.0,
                y: 0.0,
                w: 100.0,
                h: 100.0,
            },
            &LayoutOpts {
                max_depth: 2,
                min_pixels: 0.0,
                padding: 0.0,
            },
        );
        // Root + the non-empty child only — the zero-byte file is
        // dropped because it has no area to allocate.
        assert_eq!(tiles.len(), 2);
        assert!((tiles[1].rect.area() - 100.0 * 100.0).abs() < 0.1);
    }

    #[test]
    fn recurses_into_directories() {
        // root / sub / leaf
        let nodes = vec![
            dir("root", NodeId::NONE),
            dir("sub", NodeId(0)),
            file("leaf", NodeId(1), 500),
        ];
        let r = finalize(nodes);
        let tiles = squarify(
            &r,
            r.root_id(),
            Rect {
                x: 0.0,
                y: 0.0,
                w: 100.0,
                h: 100.0,
            },
            &LayoutOpts {
                max_depth: 5,
                min_pixels: 0.0,
                padding: 0.0,
            },
        );
        // Expect root, sub, leaf.
        assert_eq!(tiles.len(), 3);
        let depths: Vec<u32> = tiles.iter().map(|t| t.depth).collect();
        assert_eq!(depths, vec![0, 1, 2]);
    }

    #[test]
    fn respects_max_depth() {
        // Two levels deep but max_depth=1 → only first level.
        let nodes = vec![
            dir("root", NodeId::NONE),
            dir("sub", NodeId(0)),
            file("leaf", NodeId(1), 500),
        ];
        let r = finalize(nodes);
        let tiles = squarify(
            &r,
            r.root_id(),
            Rect {
                x: 0.0,
                y: 0.0,
                w: 100.0,
                h: 100.0,
            },
            &LayoutOpts {
                max_depth: 1,
                min_pixels: 0.0,
                padding: 0.0,
            },
        );
        // Root + sub only.
        assert_eq!(tiles.len(), 2);
    }

    #[test]
    fn min_pixels_skips_recursion() {
        // Two children, one tiny — recursion shouldn't happen inside the
        // tiny one even though it's a directory with content.
        let nodes = vec![
            dir("root", NodeId::NONE),
            dir("big", NodeId(0)),
            file("inside-big", NodeId(1), 9999),
            dir("tiny", NodeId(0)),
            file("inside-tiny", NodeId(3), 1),
        ];
        let r = finalize(nodes);
        let tiles = squarify(
            &r,
            r.root_id(),
            Rect {
                x: 0.0,
                y: 0.0,
                w: 100.0,
                h: 100.0,
            },
            &LayoutOpts {
                max_depth: 5,
                min_pixels: 10.0,
                padding: 0.0,
            },
        );
        // The tiny dir is included (depth 1) but its leaf is NOT
        // (skipped because tiny's rect is below min_pixels).
        let leaf_visible = tiles.iter().any(|t| {
            let node = &r.nodes[t.node.index()];
            node.name.as_ref() == "inside-tiny"
        });
        assert!(!leaf_visible);
    }

    #[test]
    fn aspect_ratio_is_better_with_squarify_than_naive_stripe() {
        // Sanity: average aspect ratio of children should be near 1.
        let nodes = vec![
            dir("root", NodeId::NONE),
            file("a", NodeId(0), 6),
            file("b", NodeId(0), 6),
            file("c", NodeId(0), 4),
            file("d", NodeId(0), 3),
            file("e", NodeId(0), 2),
            file("f", NodeId(0), 2),
            file("g", NodeId(0), 1),
        ];
        let r = finalize(nodes);
        let tiles = squarify(
            &r,
            r.root_id(),
            Rect {
                x: 0.0,
                y: 0.0,
                w: 600.0,
                h: 400.0,
            },
            &LayoutOpts {
                max_depth: 1,
                min_pixels: 0.0,
                padding: 0.0,
            },
        );
        let worst_aspect: f32 = tiles[1..]
            .iter()
            .map(|t| (t.rect.w / t.rect.h).max(t.rect.h / t.rect.w))
            .fold(0.0_f32, f32::max);
        // Classic squarify on this kind of input keeps the worst tile
        // well below ~4:1. The exact bound depends on weights but 4
        // is comfortably above what the algorithm achieves.
        assert!(worst_aspect < 4.0, "worst aspect {worst_aspect}");
    }
}
