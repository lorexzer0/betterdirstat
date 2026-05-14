// Prevent extra console window on Windows in release.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// Tauri commands receive `tauri::State` by value — that's how the
// framework binds state into handlers.
#![allow(clippy::needless_pass_by_value)]
#![allow(clippy::cast_possible_truncation)]

use bds_bloat::BloatReport;
use bds_scan::{BackendChoice, CacheMode, ProtectedPolicy, ScanOptions, scan_with};
use bds_tree::layout::{LayoutOpts, Rect, Tile, squarify};
use bds_types::{NodeId, ScanProgress, ScanResult};
use parking_lot::RwLock;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tauri::Emitter;

/// Shared scan state — the most recent scan result is cached so the
/// frontend can re-layout the treemap on resize without rescanning.
#[derive(Default)]
struct AppState {
    last: RwLock<Option<Arc<ScanResult>>>,
}

#[derive(Serialize)]
struct ScanSummary {
    root_path: String,
    total_size_bytes: u64,
    file_count: u64,
    dir_count: u64,
    errors: u64,
    elapsed_ms: u64,
}

#[derive(Serialize)]
struct TileDto {
    node: u32,
    depth: u32,
    rect: Rect,
    name: String,
    size_bytes: u64,
    is_dir: bool,
    is_protected: bool,
}

#[derive(Serialize)]
struct TreemapResponse {
    root_path: String,
    tiles: Vec<TileDto>,
}

#[tauri::command]
fn scan_path(
    app: tauri::AppHandle,
    path: String,
    state: tauri::State<'_, AppState>,
) -> Result<ScanSummary, String> {
    let path = PathBuf::from(path);
    let policy = ProtectedPolicy::detect();

    // Live progress: scanner threads send snapshots through this
    // channel; a relay thread re-emits them as `scan-progress` events
    // to the frontend. Channel closes when scan_with returns and the
    // sender drops, ending the relay.
    let (tx, rx) = crossbeam_channel::unbounded::<ScanProgress>();
    let app_for_relay = app.clone();
    let relay = std::thread::spawn(move || {
        for p in rx {
            let _ = app_for_relay.emit("scan-progress", &p);
        }
    });

    let started = Instant::now();
    let (result, _timing) = scan_with(
        &path,
        &policy,
        &ScanOptions {
            backend: BackendChoice::Auto,
            progress: Some(tx),
            cache: CacheMode::ReadWrite,
            delta: bds_scan::DeltaMode::Apply,
        },
    )
    .map_err(|e| e.to_string())?;
    let _ = relay.join();

    let dir_count = result.nodes.iter().filter(|n| n.is_dir()).count() as u64;
    let file_count = (result.nodes.len() as u64).saturating_sub(dir_count);

    let summary = ScanSummary {
        root_path: result.root_path.to_string_lossy().into_owned(),
        total_size_bytes: result.root().size_bytes,
        file_count,
        // Subtract 1 — the root counts as a dir but isn't "inside" the scan.
        dir_count: dir_count.saturating_sub(1),
        errors: result.errors,
        elapsed_ms: started.elapsed().as_millis() as u64,
    };

    *state.last.write() = Some(Arc::new(result));
    Ok(summary)
}

#[tauri::command]
fn get_treemap(
    width: f32,
    height: f32,
    max_depth: u32,
    state: tauri::State<'_, AppState>,
) -> Result<TreemapResponse, String> {
    let result = {
        let guard = state.last.read();
        guard.as_ref().cloned().ok_or_else(|| {
            "no scan result available; call scan_path first".to_string()
        })?
    };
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

    let dtos: Vec<TileDto> = tiles
        .into_iter()
        .map(|t: Tile| {
            let node = &result.nodes[t.node.index()];
            TileDto {
                node: t.node.0,
                depth: t.depth,
                rect: t.rect,
                name: node.name.to_string(),
                size_bytes: node.size_bytes,
                is_dir: node.is_dir(),
                is_protected: node.is_protected(),
            }
        })
        .collect();

    Ok(TreemapResponse {
        root_path: result.root_path.to_string_lossy().into_owned(),
        tiles: dtos,
    })
}

#[tauri::command]
fn get_treemap_for(
    node: u32,
    width: f32,
    height: f32,
    max_depth: u32,
    state: tauri::State<'_, AppState>,
) -> Result<TreemapResponse, String> {
    let result = {
        let guard = state.last.read();
        guard.as_ref().cloned().ok_or_else(|| {
            "no scan result available; call scan_path first".to_string()
        })?
    };
    let target = NodeId(node);
    if result.get(target).is_none() {
        return Err(format!("no node with id {node}"));
    }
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
    let tiles = squarify(&result, target, rect, &opts);

    let dtos: Vec<TileDto> = tiles
        .into_iter()
        .map(|t| {
            let node = &result.nodes[t.node.index()];
            TileDto {
                node: t.node.0,
                depth: t.depth,
                rect: t.rect,
                name: node.name.to_string(),
                size_bytes: node.size_bytes,
                is_dir: node.is_dir(),
                is_protected: node.is_protected(),
            }
        })
        .collect();

    Ok(TreemapResponse {
        root_path: result.path_of(target).to_string_lossy().into_owned(),
        tiles: dtos,
    })
}

#[tauri::command]
fn get_bloat(state: tauri::State<'_, AppState>) -> Result<BloatReport, String> {
    let result = {
        let guard = state.last.read();
        guard.as_ref().cloned().ok_or_else(|| {
            "no scan result available; call scan_path first".to_string()
        })?
    };
    Ok(bds_bloat::detect(&result))
}

fn main() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            scan_path,
            get_treemap,
            get_treemap_for,
            get_bloat,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
