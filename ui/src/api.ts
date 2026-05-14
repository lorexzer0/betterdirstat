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
