//! BetterDirStat CLI driver (M1).
//!
//! Validates the scanner pipeline end-to-end. Will likely stay around
//! as a dev tool even after the GUI ships.

#![allow(clippy::cast_possible_truncation)] // u32 node indices are intentional

use anyhow::Result;
use bds_scan::scan;
use bds_types::{FileNode, NodeId};
use clap::Parser;
use humansize::{BINARY, format_size};
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(name = "bds", version, about = "BetterDirStat — fast, safe disk-usage scanner")]
struct Args {
    /// Directory to scan.
    path: PathBuf,

    /// Show the top N entries at the scan root.
    #[arg(short, long, default_value_t = 20)]
    top: usize,

    /// Also show the top N largest files anywhere in the tree.
    /// Set to 0 to disable.
    #[arg(short = 'f', long, default_value_t = 10)]
    top_files: usize,
}

fn main() -> Result<()> {
    let args = Args::parse();

    eprintln!("scanning {} ...", args.path.display());
    let started = Instant::now();
    let result = scan(&args.path)?;
    let elapsed = started.elapsed();

    let total_dirs = result.nodes.iter().filter(|n| n.is_dir()).count();
    let total_files = result.nodes.len() - total_dirs;
    // The root itself counts as a dir, but isn't "inside" the scan.
    let dirs_under_root = total_dirs.saturating_sub(1);

    println!();
    println!("root:     {}", result.root_path.display());
    println!("size:     {}", format_size(result.root().size_bytes, BINARY));
    println!("files:    {total_files}");
    println!("dirs:     {dirs_under_root}");
    println!(
        "errors:   {} (paths skipped — usually permission denied)",
        result.errors
    );
    println!("elapsed:  {elapsed:.2?}");

    print_top_at_root(&result, args.top);

    if args.top_files > 0 {
        print_top_files(&result, args.top_files);
    }

    Ok(())
}

fn print_top_at_root(result: &bds_types::ScanResult, limit: usize) {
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
            format_size(node.size_bytes, BINARY),
            node.name,
        );
    }
}

fn print_top_files(result: &bds_types::ScanResult, limit: usize) {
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
            format_size(node.size_bytes, BINARY),
            path.display(),
        );
    }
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
    if n.is_dir() {
        "<DIR>"
    } else {
        "     "
    }
}
