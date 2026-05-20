// Thin wrappers around the Tauri commands defined in src-tauri/src/main.rs.
// Keeping the IPC surface in one file means any backend rename only
// touches this module.

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export interface ScanProgress {
  files_seen: number;
  dirs_seen: number;
  bytes_seen: number;
  current_path: string | null;
}

export interface AppPrivileges {
  is_elevated: boolean;
}

export function getPrivileges(): Promise<AppPrivileges> {
  return invoke("get_privileges");
}

export function restartAsAdmin(): Promise<void> {
  return invoke("restart_as_admin");
}

/** Subscribe to live progress while a scan runs. Returns an unlisten fn. */
export function onScanProgress(
  handler: (p: ScanProgress) => void,
): Promise<UnlistenFn> {
  return listen<ScanProgress>("scan-progress", (e) => handler(e.payload));
}

export interface ScanSummary {
  root_path: string;
  total_size_bytes: number;
  file_count: number;
  dir_count: number;
  errors: number;
  elapsed_ms: number;
  /** "mft" or "walker" — which backend produced this result. */
  backend: "mft" | "walker";
  /** True when restarting as admin would unlock the fast MFT path. */
  can_use_mft_with_admin: boolean;
  /** True when the current process is already elevated. */
  is_elevated: boolean;
}

export interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface Tile {
  node: number;
  depth: number;
  rect: Rect;
  name: string;
  size_bytes: number;
  is_dir: boolean;
  is_protected: boolean;
}

export interface TreemapResponse {
  root_path: string;
  tiles: Tile[];
}

export interface BloatMatch {
  node: number;
  path: string;
  size_bytes: number;
}

export interface BloatCategory {
  kind: string;
  display_name: string;
  description: string;
  bulk_select_ok: boolean;
  alternative_hint: string | null;
  matches: BloatMatch[];
  total_bytes: number;
}

export interface BloatReport {
  categories: BloatCategory[];
  total_bytes: number;
}

export function scanPath(path: string): Promise<ScanSummary> {
  return invoke("scan_path", { path });
}

export function getTreemap(
  width: number,
  height: number,
  maxDepth: number,
): Promise<TreemapResponse> {
  return invoke("get_treemap", { width, height, maxDepth });
}

export function getTreemapFor(
  node: number,
  width: number,
  height: number,
  maxDepth: number,
): Promise<TreemapResponse> {
  return invoke("get_treemap_for", { node, width, height, maxDepth });
}

export function getBloat(): Promise<BloatReport> {
  return invoke("get_bloat");
}

export interface DeleteItem {
  original_path: string;
  canonical_path: string;
  size_bytes: number;
  is_dir: boolean;
}

export interface DeletePlan {
  items: DeleteItem[];
  destination: "RecycleBin";
}

export interface DeleteOutcome {
  succeeded: boolean;
  bytes_reclaimed: number;
  items_processed: number;
}

export function previewDelete(nodes: number[]): Promise<DeletePlan> {
  return invoke("preview_delete", { nodes });
}

export function performDelete(nodes: number[]): Promise<DeleteOutcome> {
  return invoke("perform_delete", { nodes });
}
