//! BetterDirStat CLI driver.
//!
//! Three subcommands:
//!
//! - `bds scan <path>`     — top-N summary (M1 behavior).
//! - `bds bloat <path>`    — Bloat Hunter categorization.
//! - `bds treemap <path>`  — squarified treemap, plain or `--json`.
//!
//! Will likely stay around as a dev tool even after the GUI ships.

#![allow(clippy::cast_possible_truncation)] // u32 node indices are intentional
#![allow(clippy::cast_precision_loss)] // display formatting, not a precise value

use anyhow::Result;
use bds_bloat::{BloatReport, detect};
use bds_scan::{BackendChoice, CacheMode, DeltaMode, ProtectedPolicy, ScanOptions, scan_with};
use bds_tree::layout::{LayoutOpts, Rect, Tile, squarify};
use bds_types::{FileNode, NodeId, ScanProgress, ScanResult};
use clap::{Parser, Subcommand, ValueEnum};
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

/// Formats `bytes` as a binary-prefixed size (KiB, MiB, ...).
///
/// Hand-rolled instead of pulling in `humansize`: that crate picks the
/// unit before rounding, so a value like `2^20 - 1` bytes renders as
/// "1024.00 KiB" instead of bumping up to "1.00 MiB". We pick the unit,
/// then re-check after rounding and bump once more if needed.
fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    let digits = |v: f64| match v {
        v if v < 10.0 => 2,
        v if v < 100.0 => 1,
        _ => 0,
    };
    let round_to = |v: f64, d: usize| {
        let scale = match d {
            2 => 100.0,
            1 => 10.0,
            _ => 1.0,
        };
        (v * scale).round() / scale
    };
    let mut d = digits(value);
    if round_to(value, d) >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
        d = digits(value);
    }
    format!("{:.*} {}", d, value, UNITS[unit])
}

#[cfg(test)]
mod format_size_tests {
    use super::format_size;

    // Bytes-scale values print as a bare integer with a " B" suffix.
    #[test]
    fn sub_kib_is_bytes() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1023), "1023 B");
    }

    // A value one byte below a power-of-1024 boundary must round up into
    // the next unit, not display e.g. "1024.00 KiB".
    #[test]
    fn rounds_up_across_unit_boundary() {
        assert_eq!(format_size(1024 * 1024 - 1), "1.00 MiB");
        assert_eq!(format_size(1024 * 1024 * 1024 - 1), "1.00 GiB");
    }

    // Precision tapers as the value grows within a unit: 2 decimals under
    // 10, 1 under 100, none at or above 100.
    #[test]
    fn precision_tapers_with_magnitude() {
        assert_eq!(format_size(1536), "1.50 KiB");
        assert_eq!(format_size(10 * 1024), "10.0 KiB");
        assert_eq!(format_size(100 * 1024), "100 KiB");
    }

    // The largest unit (PiB) has nothing further to bump into.
    #[test]
    fn top_unit_does_not_overflow() {
        assert_eq!(format_size(1024u64.pow(5) - 1), "1.00 PiB");
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "bds",
    version,
    about = "BetterDirStat — fast, safe disk-usage scanner"
)]
struct Cli {
    /// Force a scanner backend. Default `auto` uses MFT on NTFS volume
    /// roots when elevated, else the walker.
    #[arg(long, value_enum, default_value_t = BackendArg::Auto, global = true)]
    backend: BackendArg,

    /// Disable the on-disk cache (no read, no write).
    #[arg(long, global = true)]
    no_cache: bool,

    /// Force a fresh scan but still update the cache afterwards.
    #[arg(long, global = true, conflicts_with = "no_cache")]
    refresh_cache: bool,

    /// Skip USN-journal delta apply on cache hit (return cached as-is).
    #[arg(long, global = true)]
    no_delta: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(ValueEnum, Debug, Clone, Copy, Default)]
enum BackendArg {
    #[default]
    Auto,
    Walker,
    Mft,
}

impl From<BackendArg> for BackendChoice {
    fn from(a: BackendArg) -> Self {
        match a {
            BackendArg::Auto => Self::Auto,
            BackendArg::Walker => Self::ForceWalker,
            BackendArg::Mft => Self::ForceMft,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Scan a directory and print the top-N entries plus a global summary.
    Scan {
        path: PathBuf,
        /// Show the top N entries at the scan root.
        #[arg(short, long, default_value_t = 20)]
        top: usize,
        /// Also show the top N largest files anywhere in the tree.
        #[arg(short = 'f', long, default_value_t = 10)]
        top_files: usize,
    },
    /// Scan and report Bloat Hunter findings (node_modules, target/, etc.).
    Bloat {
        path: PathBuf,
        /// Per category, show up to this many largest matches.
        #[arg(long, default_value_t = 5)]
        per_category: usize,
    },
    /// Scan and print the squarified-treemap layout.
    Treemap {
        path: PathBuf,
        #[arg(long, default_value_t = 1600.0)]
        width: f32,
        #[arg(long, default_value_t = 900.0)]
        height: f32,
        #[arg(long, default_value_t = 4)]
        max_depth: u32,
        /// Emit JSON instead of a text table. Schema matches what the
        /// Tauri frontend expects.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let backend = cli.backend.into();
    let cache = if cli.no_cache {
        CacheMode::Off
    } else if cli.refresh_cache {
        CacheMode::WriteOnly
    } else {
        CacheMode::ReadWrite
    };
    let delta = if cli.no_delta {
        DeltaMode::Skip
    } else {
        DeltaMode::Apply
    };
    match cli.cmd {
        Cmd::Scan {
            path,
            top,
            top_files,
        } => cmd_scan(&path, backend, cache, delta, top, top_files),
        Cmd::Bloat { path, per_category } => cmd_bloat(&path, backend, cache, delta, per_category),
        Cmd::Treemap {
            path,
            width,
            height,
            max_depth,
            json,
        } => cmd_treemap(&path, backend, cache, delta, width, height, max_depth, json),
    }
}

fn cmd_scan(
    path: &std::path::Path,
    backend: BackendChoice,
    cache: CacheMode,
    delta: DeltaMode,
    top: usize,
    top_files: usize,
) -> Result<()> {
    let result = run_scan(path, backend, cache, delta)?;

    let total_dirs = result.nodes.iter().filter(|n| n.is_dir()).count();
    let total_files = result.nodes.len() - total_dirs;
    let dirs_under_root = total_dirs.saturating_sub(1);

    print_summary(&result, total_files, dirs_under_root);
    print_top_at_root(&result, top);
    if top_files > 0 {
        print_top_files(&result, top_files);
    }
    Ok(())
}

fn cmd_bloat(
    path: &std::path::Path,
    backend: BackendChoice,
    cache: CacheMode,
    delta: DeltaMode,
    per_category: usize,
) -> Result<()> {
    let result = run_scan(path, backend, cache, delta)?;
    let report = detect(&result);
    print_bloat_report(&result, &report, per_category);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_treemap(
    path: &std::path::Path,
    backend: BackendChoice,
    cache: CacheMode,
    delta: DeltaMode,
    width: f32,
    height: f32,
    max_depth: u32,
    json: bool,
) -> Result<()> {
    let result = run_scan(path, backend, cache, delta)?;
    let rect = Rect {
        x: 0.0,
        y: 0.0,
        w: width,
        h: height,
    };
    let opts = LayoutOpts {
        max_depth,
        min_pixels: 4.0,
        padding: 1.0,
    };
    let tiles = squarify(&result, result.root_id(), rect, &opts);
    if json {
        print_treemap_json(&result, &tiles)?;
    } else {
        print_treemap_text(&result, &tiles);
    }
    Ok(())
}

fn run_scan(
    path: &std::path::Path,
    backend: BackendChoice,
    cache: CacheMode,
    delta: DeltaMode,
) -> Result<ScanResult> {
    eprintln!("scanning {} ...", path.display());

    // Live progress renderer: a background thread reads ScanProgress
    // snapshots off the channel and overwrites a single status line
    // on stderr. When `scan_with` returns, our copy of the sender
    // drops; the channel closes and the renderer exits.
    let (tx, rx) = crossbeam_channel::unbounded::<ScanProgress>();
    let renderer = std::thread::spawn(move || {
        let mut got_any = false;
        for p in rx {
            got_any = true;
            let _ = write!(
                std::io::stderr(),
                "\r  files={:>9}  dirs={:>7}  {:>12}  ",
                p.files_seen,
                p.dirs_seen,
                format_size(p.bytes_seen),
            );
            let _ = std::io::stderr().flush();
        }
        if got_any {
            eprintln!();
        }
    });

    let started = Instant::now();
    let (result, timing) = scan_with(
        path,
        &ProtectedPolicy::detect(),
        &ScanOptions {
            backend,
            progress: Some(tx),
            cache,
            delta,
        },
    )?;
    // scan_with consumed our sender; with no senders left the
    // channel closes and the renderer thread finishes.
    let _ = renderer.join();

    let elapsed = started.elapsed();
    let badge = match backend {
        BackendChoice::Auto => "auto",
        BackendChoice::ForceWalker => "walker (forced)",
        BackendChoice::ForceMft => "mft (forced)",
    };
    let cache_note = if timing.from_cache && timing.delta_records > 0 {
        format!(
            " [cache hit + {} USN records applied]",
            timing.delta_records
        )
    } else if timing.from_cache {
        " [cache hit]".to_string()
    } else if timing.wrote_cache {
        " [cache written]".to_string()
    } else {
        String::new()
    };
    eprintln!("scanned in {elapsed:.2?} [{badge}]{cache_note}");
    Ok(result)
}

fn print_summary(result: &ScanResult, total_files: usize, dirs_under_root: usize) {
    println!();
    println!("root:     {}", result.root_path.display());
    println!("size:     {}", format_size(result.root().size_bytes));
    println!("files:    {total_files}");
    println!("dirs:     {dirs_under_root}");
    println!(
        "errors:   {} (paths skipped — usually permission denied)",
        result.errors
    );
}

fn print_top_at_root(result: &ScanResult, limit: usize) {
    let mut kids: Vec<(NodeId, &FileNode)> = result.children(result.root_id()).collect();
    kids.sort_by(|a, b| b.1.size_bytes.cmp(&a.1.size_bytes));

    let shown = kids.len().min(limit);
    println!();
    println!("top {shown} entries at root (by total size):");
    for (i, (_, node)) in kids.iter().take(limit).enumerate() {
        println!(
            "  {:>3}. {} {} {:>12}  {}",
            i + 1,
            tag(node),
            kind(node),
            format_size(node.size_bytes),
            node.name,
        );
    }
}

fn print_top_files(result: &ScanResult, limit: usize) {
    let mut files: Vec<(NodeId, &FileNode)> = result
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| !n.is_dir())
        .map(|(i, n)| (NodeId(i as u32), n))
        .collect();
    files.sort_by(|a, b| b.1.size_bytes.cmp(&a.1.size_bytes));

    let shown = files.len().min(limit);
    println!();
    println!("top {shown} largest individual files:");
    for (i, (id, node)) in files.iter().take(limit).enumerate() {
        let path = result.path_of(*id);
        println!(
            "  {:>3}. {} {:>12}  {}",
            i + 1,
            tag(node),
            format_size(node.size_bytes),
            path.display(),
        );
    }
}

fn print_bloat_report(result: &ScanResult, report: &BloatReport, per_category: usize) {
    println!();
    println!("root:           {}", result.root_path.display());
    println!("total reclaim:  {}", format_size(report.total_bytes));
    if report.categories.is_empty() {
        println!();
        println!("no bloat categories matched.");
        return;
    }

    for cat in &report.categories {
        let lock = if cat.bulk_select_ok {
            "       "
        } else {
            "[OS]   "
        };
        println!();
        println!(
            "{} {} — {} ({} matches)",
            lock,
            cat.display_name,
            format_size(cat.total_bytes),
            cat.matches.len(),
        );
        println!("        {}", cat.description);
        if let Some(hint) = cat.alternative_hint {
            println!("        ↳ {hint}");
        }
        for (i, m) in cat.matches.iter().take(per_category).enumerate() {
            println!(
                "          {:>2}. {:>12}  {}",
                i + 1,
                format_size(m.size_bytes),
                m.path.display()
            );
        }
        if cat.matches.len() > per_category {
            println!(
                "          ... and {} more",
                cat.matches.len() - per_category
            );
        }
    }
}

fn print_treemap_text(result: &ScanResult, tiles: &[Tile]) {
    println!();
    println!("{} tiles laid out", tiles.len());
    println!("depth  node        x        y        w        h  path");
    for t in tiles.iter().take(40) {
        let path = result.path_of(t.node);
        println!(
            "{:>5} {:>5} {:>8.1} {:>8.1} {:>8.1} {:>8.1}  {}",
            t.depth,
            t.node.0,
            t.rect.x,
            t.rect.y,
            t.rect.w,
            t.rect.h,
            path.display()
        );
    }
    if tiles.len() > 40 {
        println!("... ({} more)", tiles.len() - 40);
    }
}

#[derive(serde::Serialize)]
struct TreemapJson<'a> {
    root_path: String,
    tiles: Vec<TileDto<'a>>,
}

#[derive(serde::Serialize)]
struct TileDto<'a> {
    node: u32,
    depth: u32,
    rect: Rect,
    name: &'a str,
    size_bytes: u64,
    is_dir: bool,
    is_protected: bool,
}

fn print_treemap_json(result: &ScanResult, tiles: &[Tile]) -> Result<()> {
    let dtos: Vec<TileDto<'_>> = tiles
        .iter()
        .map(|t| {
            let node = &result.nodes[t.node.index()];
            TileDto {
                node: t.node.0,
                depth: t.depth,
                rect: t.rect,
                name: node.name.as_ref(),
                size_bytes: node.size_bytes,
                is_dir: node.is_dir(),
                is_protected: node.is_protected(),
            }
        })
        .collect();
    let out = TreemapJson {
        root_path: result.root_path.to_string_lossy().into_owned(),
        tiles: dtos,
    };
    let json = serde_json::to_string_pretty(&out)?;
    println!("{json}");
    Ok(())
}

fn tag(n: &FileNode) -> &'static str {
    if n.is_protected() {
        "[PROTECTED]"
    } else if n.is_reparse() {
        "[REPARSE]  "
    } else {
        "           "
    }
}

fn kind(n: &FileNode) -> &'static str {
    if n.is_dir() { "<DIR>" } else { "     " }
}
