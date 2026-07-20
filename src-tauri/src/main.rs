// Prevent extra console window on Windows in release.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// Tauri commands receive `tauri::State` by value — that's how the
// framework binds state into handlers.
#![allow(clippy::needless_pass_by_value)]
#![allow(clippy::cast_possible_truncation)]

use bds_bloat::BloatReport;
use bds_delete::{
    DeleteCandidate, DeleteDestination, DeleteOutcome, DeletePlan, exec as delete_exec,
    validate as delete_validate,
};
use bds_scan::{BackendChoice, CacheMode, ProtectedPolicy, ScanOptions, scan_with};
use bds_tree::layout::{LayoutOpts, Rect, Tile, squarify};
use bds_types::{NodeId, ScanProgress, ScanResult, ScannerBackend};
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
    /// "mft" or "walker" — which backend actually produced this result.
    backend: &'static str,
    /// True when scanning the path could *benefit* from elevation
    /// (i.e. it's an NTFS volume root) but we ended up on the walker.
    /// The UI uses this to surface a "Restart as admin" prompt.
    can_use_mft_with_admin: bool,
    /// True when the current process is already elevated.
    is_elevated: bool,
}

#[derive(Serialize)]
struct AppPrivileges {
    is_elevated: bool,
}

#[tauri::command]
fn get_privileges() -> AppPrivileges {
    AppPrivileges {
        is_elevated: bds_ntfs::is_elevated_process(),
    }
}

/// Relaunch the current executable with the UAC "runas" verb so the
/// new process is elevated, then exit the current (non-elevated) one.
/// The frontend calls this when the user clicks "Restart as admin"
/// to get the fast MFT scan path.
#[tauri::command]
fn restart_as_admin(app: tauri::AppHandle) -> Result<(), String> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::PCWSTR;

    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let exe_w: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let empty: Vec<u16> = std::iter::once(0).collect();

    // SAFETY: all four PCWSTR values point at null-terminated UTF-16
    // buffers we just allocated and keep alive through the call.
    // ShellExecuteW returns an HINSTANCE; values <= 32 indicate
    // failure (which includes UAC cancellation).
    let h = unsafe {
        ShellExecuteW(
            HWND::default(),
            PCWSTR(verb.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(empty.as_ptr()),
            PCWSTR(empty.as_ptr()),
            SW_SHOWNORMAL,
        )
    };
    if h.0 as usize <= 32 {
        return Err("UAC prompt cancelled or failed".to_string());
    }
    // Exit cleanly so the elevated process owns the window.
    app.exit(0);
    Ok(())
}

use std::os::windows::ffi::OsStrExt;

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
async fn scan_path(
    app: tauri::AppHandle,
    path: String,
    state: tauri::State<'_, AppState>,
) -> Result<ScanSummary, String> {
    let path = PathBuf::from(path);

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
    // The scan is a blocking, multi-second (sometimes multi-minute)
    // call. Tauri 2 runs synchronous commands on the main thread —
    // the same thread that drives the webview's message pump and
    // dispatches our `scan-progress` events. Blocking here would
    // freeze the window and starve the events of delivery.
    // Push the work onto a blocking-task thread so the main thread
    // stays free.
    let scan_path_owned = path.clone();
    let scan_outcome = tauri::async_runtime::spawn_blocking(move || {
        let policy = ProtectedPolicy::detect();
        scan_with(
            &scan_path_owned,
            &policy,
            &ScanOptions {
                backend: BackendChoice::Auto,
                progress: Some(tx),
                cache: CacheMode::ReadWrite,
                delta: bds_scan::DeltaMode::Apply,
            },
        )
    })
    .await
    .map_err(|e| format!("scan task panicked: {e}"))?;
    let (result, _timing) = scan_outcome.map_err(|e| e.to_string())?;
    let _ = relay.join();

    let dir_count = result.nodes.iter().filter(|n| n.is_dir()).count() as u64;
    let file_count = (result.nodes.len() as u64).saturating_sub(dir_count);

    let is_elevated = bds_ntfs::is_elevated_process();
    let backend_str = match result.backend {
        ScannerBackend::Mft => "mft",
        ScannerBackend::Walker => "walker",
    };
    // The walker fallback only matters (i.e. an admin restart would
    // actually help) when the user asked to scan an NTFS volume root.
    let can_use_mft_with_admin = result.backend == ScannerBackend::Walker
        && bds_ntfs::looks_like_volume_root(&path)
        && drive_letter_of(&path).is_some_and(bds_ntfs::is_ntfs_volume)
        && !is_elevated;

    let summary = ScanSummary {
        root_path: result.root_path.to_string_lossy().into_owned(),
        total_size_bytes: result.root().size_bytes,
        file_count,
        // Subtract 1 — the root counts as a dir but isn't "inside" the scan.
        dir_count: dir_count.saturating_sub(1),
        errors: result.errors,
        elapsed_ms: started.elapsed().as_millis() as u64,
        backend: backend_str,
        can_use_mft_with_admin,
        is_elevated,
    };

    *state.last.write() = Some(Arc::new(result));
    Ok(summary)
}

fn drive_letter_of(p: &std::path::Path) -> Option<char> {
    let s = p.to_string_lossy();
    let mut chars = s.chars();
    let first = chars.next()?;
    let second = chars.next()?;
    (first.is_ascii_alphabetic() && second == ':').then(|| first.to_ascii_uppercase())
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
        guard
            .as_ref()
            .cloned()
            .ok_or_else(|| "no scan result available; call scan_path first".to_string())?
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
        guard
            .as_ref()
            .cloned()
            .ok_or_else(|| "no scan result available; call scan_path first".to_string())?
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

/// Build a [`DeletePlan`] from the current scan + a list of node ids
/// the user has selected. Runs the full five-check validation; the
/// UI shows the result in a confirm dialog before calling `perform_delete`.
#[tauri::command]
fn preview_delete(
    nodes: Vec<u32>,
    state: tauri::State<'_, AppState>,
) -> Result<DeletePlan, String> {
    let scan = state
        .last
        .read()
        .as_ref()
        .cloned()
        .ok_or_else(|| "no scan result available; call scan_path first".to_string())?;

    let candidates = build_candidates(&scan, &nodes)?;
    let policy = ProtectedPolicy::detect();
    delete_validate::validate(&candidates, DeleteDestination::RecycleBin, |p| {
        policy.is_protected(p)
    })
    .map_err(|e| e.to_string())
}

/// Validate (again) and actually delete. Re-validates from scratch so
/// a stale or malicious preview can't bypass safety.
#[tauri::command]
async fn perform_delete(
    nodes: Vec<u32>,
    state: tauri::State<'_, AppState>,
) -> Result<DeleteOutcome, String> {
    let scan = state
        .last
        .read()
        .as_ref()
        .cloned()
        .ok_or_else(|| "no scan result available; call scan_path first".to_string())?;
    let candidates = build_candidates(&scan, &nodes)?;
    let policy = ProtectedPolicy::detect();

    // COM apartment + the actual IFileOperation::PerformOperations
    // call are blocking; run them on a worker thread to keep the
    // main thread free for the webview.
    let outcome = tauri::async_runtime::spawn_blocking(move || {
        let plan = delete_validate::validate(&candidates, DeleteDestination::RecycleBin, |p| {
            policy.is_protected(p)
        })
        .map_err(|e| e.to_string())?;
        delete_exec::execute(&plan).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("delete task panicked: {e}"))??;

    Ok(outcome)
}

fn build_candidates(scan: &ScanResult, nodes: &[u32]) -> Result<Vec<DeleteCandidate>, String> {
    if nodes.is_empty() {
        return Err("no nodes selected".to_string());
    }
    let mut out = Vec::with_capacity(nodes.len());
    for &raw in nodes {
        let id = NodeId(raw);
        let node = scan
            .get(id)
            .ok_or_else(|| format!("unknown node id {raw}"))?;
        if node.is_protected() {
            // Belt-and-suspenders — the UI must already be refusing to
            // select these, but the backend re-checks regardless.
            return Err(format!("refusing to delete protected node: {}", node.name));
        }
        if id == scan.root_id() {
            return Err("refusing to delete the scan root".to_string());
        }
        out.push(DeleteCandidate {
            path: scan.path_of(id),
            size_hint: node.size_bytes,
            is_dir_hint: node.is_dir(),
        });
    }
    Ok(out)
}

#[tauri::command]
fn get_bloat(state: tauri::State<'_, AppState>) -> Result<BloatReport, String> {
    let result = {
        let guard = state.last.read();
        guard
            .as_ref()
            .cloned()
            .ok_or_else(|| "no scan result available; call scan_path first".to_string())?
    };
    Ok(bds_bloat::detect(&result))
}

/// Headless entry point: run the shared [`bds_cli`] driver and exit the
/// process with its status. Never returns to the GUI path.
fn run_cli() -> ! {
    attach_console();
    let code = match bds_cli::run() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    };
    std::process::exit(code);
}

/// Reattach to the parent terminal's console on Windows.
///
/// The release build is compiled for the `windows` subsystem (no console),
/// so a process launched from a terminal starts detached and its stdout
/// would go nowhere. Reattaching before we print makes CLI output — and
/// clap's `--help` — visible when the user runs the exe from a shell.
#[cfg(windows)]
fn attach_console() {
    use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
    // SAFETY: AttachConsole takes only a process id and has no
    // memory-safety preconditions. Failure (already attached, or launched
    // without a parent console) is expected and deliberately ignored.
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_console() {}

fn main() {
    // Launched with arguments -> run headless like the `bds` CLI
    // (scan/bloat/treemap, plus `--help`/`--version`) and exit without
    // ever opening a window. A bare launch (double-click, no args) falls
    // through to the desktop shell below.
    if std::env::args_os().count() > 1 {
        run_cli();
    }

    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            scan_path,
            get_treemap,
            get_treemap_for,
            get_bloat,
            get_privileges,
            restart_as_admin,
            preview_delete,
            perform_delete,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
