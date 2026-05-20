import {
  type BloatReport,
  type DeletePlan,
  type ScanProgress,
  type ScanSummary,
  type Tile,
  type TreemapResponse,
  getBloat,
  getTreemap,
  getTreemapFor,
  onScanProgress,
  performDelete,
  previewDelete,
  restartAsAdmin,
  scanPath,
} from "./api";
import { Treemap, formatBytes } from "./treemap";
import "./styles.css";

const $ = <T extends HTMLElement = HTMLElement>(id: string): T => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`#${id} missing`);
  return el as T;
};

const pathInput = $<HTMLInputElement>("path-input");
const scanBtn = $<HTMLButtonElement>("scan-btn");
const bloatBtn = $<HTMLButtonElement>("bloat-btn");
const statusEl = $("status");
const canvas = $<HTMLCanvasElement>("treemap");
const tooltip = $("tooltip");
const adminNag = $("admin-nag");
const adminNagText = $("admin-nag-text");
const adminNagBtn = $<HTMLButtonElement>("admin-nag-btn");
const adminNagClose = $<HTMLButtonElement>("admin-nag-close");

adminNagBtn.addEventListener("click", async () => {
  adminNagBtn.disabled = true;
  try {
    await restartAsAdmin();
  } catch (e) {
    setStatus(`restart failed: ${e}`, true);
    adminNagBtn.disabled = false;
  }
});
adminNagClose.addEventListener("click", () => {
  adminNagDismissed = true;
  hideAdminNag();
});
const breadcrumbs = $("breadcrumbs");
const bloatPanel = $("bloat-panel");
const bloatTotal = $("bloat-total");
const bloatList = $("bloat-list");
const selectionBar = $("selection-bar");
const selectionSummary = $("selection-summary");
const deleteBtn = $<HTMLButtonElement>("delete-btn");
const clearSelectionBtn = $<HTMLButtonElement>("clear-selection-btn");
const confirmModal = $("confirm-modal");
const confirmSummary = $("confirm-summary");
const confirmList = $("confirm-list");
const confirmOk = $<HTMLButtonElement>("confirm-ok");
const confirmCancel = $<HTMLButtonElement>("confirm-cancel");

// Selection state — set of NodeId.
const selection = new Set<number>();
// Map node id → tile so the selection bar can show size totals from
// the most recent treemap layout (the only place we have sizes per
// node on the frontend).
let nodeIndex: Map<number, Tile> = new Map();

// Drill-down stack: most recent on top. Each entry is the node we
// drilled INTO (so the topbar of breadcrumbs is current location).
type Crumb = { node: number; name: string; rootPath: string };
const stack: Crumb[] = [];
let currentRootPath = "";
let lastSummary: ScanSummary | null = null;

const tm = new Treemap(canvas, {
  onHover: (tile, x, y) => updateTooltip(tile, x, y),
  onDrillInto: (tile) => drillInto(tile),
  onToggleSelect: (tile) => {
    if (selection.has(tile.node)) selection.delete(tile.node);
    else selection.add(tile.node);
    syncSelection();
  },
  onSelectOnly: (tile) => {
    selection.clear();
    selection.add(tile.node);
    syncSelection();
  },
});

function syncSelection(): void {
  tm.setSelection(selection);
  if (selection.size === 0) {
    selectionBar.hidden = true;
    return;
  }
  let totalBytes = 0;
  for (const id of selection) {
    totalBytes += nodeIndex.get(id)?.size_bytes ?? 0;
  }
  selectionSummary.textContent =
    `${selection.size} selected · ${formatBytes(totalBytes)}`;
  selectionBar.hidden = false;
}

clearSelectionBtn.addEventListener("click", () => {
  selection.clear();
  syncSelection();
});

deleteBtn.addEventListener("click", () => void openConfirmModal());
confirmCancel.addEventListener("click", () => {
  confirmModal.hidden = true;
});
confirmModal.addEventListener("click", (e) => {
  // Click on backdrop closes; click inside the card doesn't.
  if (e.target === confirmModal) confirmModal.hidden = true;
});

async function openConfirmModal(): Promise<void> {
  if (selection.size === 0) return;
  deleteBtn.disabled = true;
  let plan: DeletePlan;
  try {
    plan = await previewDelete([...selection]);
  } catch (e) {
    setStatus(`delete preview failed: ${e}`, true);
    deleteBtn.disabled = false;
    return;
  }
  deleteBtn.disabled = false;
  const total = plan.items.reduce((acc, i) => acc + i.size_bytes, 0);
  confirmSummary.textContent =
    `Moving ${plan.items.length} item${plan.items.length === 1 ? "" : "s"} ` +
    `to the Recycle Bin · ${formatBytes(total)}`;
  confirmList.innerHTML = plan.items
    .map(
      (i) =>
        `<li><span class="size">${formatBytes(i.size_bytes)}</span> ${escapeHtml(i.canonical_path)}</li>`,
    )
    .join("");
  confirmModal.hidden = false;

  // Single-shot handler — re-bind each open so we capture the right
  // `plan` for this confirmation.
  const handler = async () => {
    confirmOk.removeEventListener("click", handler);
    confirmOk.disabled = true;
    setStatus("deleting…");
    try {
      const outcome = await performDelete([...selection]);
      confirmModal.hidden = true;
      selection.clear();
      syncSelection();
      setStatus(
        `freed ${formatBytes(outcome.bytes_reclaimed)} ` +
          `(${outcome.items_processed} item${outcome.items_processed === 1 ? "" : "s"})`,
      );
      // Refresh the current view — the cache + USN-delta path makes
      // this nearly instant.
      if (pathInput.value.trim()) await runScan();
    } catch (e) {
      setStatus(`delete failed: ${e}`, true);
    } finally {
      confirmOk.disabled = false;
    }
  };
  confirmOk.addEventListener("click", handler);
}

function updateTooltip(t: Tile | null, x: number, y: number): void {
  if (!t) {
    tooltip.hidden = true;
    return;
  }
  const lines = [
    `<strong>${escapeHtml(t.name)}</strong>`,
    `${formatBytes(t.size_bytes)}${t.is_dir ? " · dir" : ""}`,
  ];
  if (t.is_protected) lines.push(`<span class="protected">protected</span>`);
  tooltip.innerHTML = lines.join("<br>");

  // Position offscreen first so we can measure the rendered size
  // without flashing the old position. innerHTML may have changed
  // the dimensions; offsetWidth/Height require the element to be
  // in the layout, so we leave `hidden` cleared and rely on the
  // offscreen left/top to keep it invisible during measurement.
  tooltip.hidden = false;
  tooltip.style.left = "-9999px";
  tooltip.style.top = "-9999px";

  const margin = 14;
  const edge = 4;
  const tw = tooltip.offsetWidth;
  const th = tooltip.offsetHeight;
  const vw = window.innerWidth;
  const vh = window.innerHeight;

  // Default bottom-right of the cursor; flip when overflow would
  // hide content. Clamp to the viewport so the tooltip never
  // disappears off the top-left either.
  let left = x + margin;
  let top = y + margin;
  if (left + tw > vw - edge) left = x - tw - margin;
  if (top + th > vh - edge) top = y - th - margin;
  left = Math.max(edge, Math.min(left, vw - tw - edge));
  top = Math.max(edge, Math.min(top, vh - th - edge));

  tooltip.style.left = `${left}px`;
  tooltip.style.top = `${top}px`;
}

async function refreshTreemap(): Promise<void> {
  tm.resize();
  const { w, h } = tm.cssSize();
  if (w < 4 || h < 4) return;
  let resp: TreemapResponse;
  try {
    if (stack.length === 0) {
      resp = await getTreemap(w, h, 6);
    } else {
      const top = stack[stack.length - 1]!;
      resp = await getTreemapFor(top.node, w, h, 6);
    }
  } catch (e) {
    setStatus(`treemap failed: ${e}`, true);
    return;
  }
  currentRootPath = resp.root_path;
  tm.setTiles(resp.tiles);
  // Rebuild node-id → tile map for selection-summary size lookups.
  nodeIndex = new Map();
  for (const t of resp.tiles) {
    nodeIndex.set(t.node, t);
  }
  // Selection survives layout changes (drill-down etc.). Push it
  // back through the treemap so outlines re-render.
  tm.setSelection(selection);
  syncSelection();
  renderBreadcrumbs();
}

async function runScan(): Promise<void> {
  const path = pathInput.value.trim();
  if (!path) {
    setStatus("enter a path", true);
    return;
  }
  setStatus("scanning…");
  scanBtn.disabled = true;
  stack.length = 0;

  const unlisten = await onScanProgress((p: ScanProgress) => {
    setStatus(
      `scanning… ${p.files_seen.toLocaleString()} files · ` +
        `${p.dirs_seen.toLocaleString()} dirs · ` +
        `${formatBytes(p.bytes_seen)}`,
    );
  });

  let summary: ScanSummary;
  try {
    summary = await scanPath(path);
  } catch (e) {
    unlisten();
    setStatus(`scan failed: ${e}`, true);
    scanBtn.disabled = false;
    return;
  } finally {
    // Always remove the listener once the await resolves either way.
  }
  unlisten();
  lastSummary = summary;

  const backendBadge = summary.backend === "mft" ? "MFT" : "walker";
  setStatus(
    `${backendBadge} · ${summary.file_count.toLocaleString()} files · ` +
      `${summary.dir_count.toLocaleString()} dirs · ` +
      `${formatBytes(summary.total_size_bytes)} · ${summary.elapsed_ms} ms` +
      (summary.errors > 0 ? ` · ${summary.errors} skipped` : ""),
  );

  // Offer to restart as admin when we just ran the slow walker on a
  // volume root that COULD use MFT with elevation. One-shot prompt
  // per scan — dismissing is sticky for the rest of the session.
  if (summary.can_use_mft_with_admin && !adminNagDismissed) {
    showAdminNag(summary);
  } else {
    hideAdminNag();
  }

  await refreshTreemap();
  if (!bloatPanel.hidden) {
    await refreshBloat();
  }
  scanBtn.disabled = false;
}

let adminNagDismissed = false;

function showAdminNag(summary: ScanSummary): void {
  adminNag.hidden = false;
  adminNagText.textContent =
    `Scanned ${summary.root_path} with the walker in ${summary.elapsed_ms} ms. ` +
    `Restart as admin to use the MFT scanner — typically ~30× faster on full volumes.`;
}

function hideAdminNag(): void {
  adminNag.hidden = true;
}

function drillInto(t: Tile): void {
  stack.push({ node: t.node, name: t.name, rootPath: t.name });
  void refreshTreemap();
}

function popTo(idx: number): void {
  stack.length = idx;
  void refreshTreemap();
}

function renderBreadcrumbs(): void {
  const parts: string[] = [];
  parts.push(
    `<button class="crumb" data-idx="0">${escapeHtml(lastSummary?.root_path ?? currentRootPath)}</button>`,
  );
  for (let i = 0; i < stack.length; i++) {
    parts.push("<span class='sep'>›</span>");
    parts.push(
      `<button class="crumb" data-idx="${i + 1}">${escapeHtml(stack[i]!.name)}</button>`,
    );
  }
  breadcrumbs.innerHTML = parts.join("");
  for (const btn of breadcrumbs.querySelectorAll<HTMLButtonElement>(".crumb")) {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset["idx"] ?? 0);
      popTo(idx);
    });
  }
}

async function refreshBloat(): Promise<void> {
  let report: BloatReport;
  try {
    report = await getBloat();
  } catch (e) {
    bloatList.innerHTML = `<p class="error">${escapeHtml(String(e))}</p>`;
    return;
  }
  bloatTotal.textContent = `total reclaimable: ${formatBytes(report.total_bytes)}`;
  if (report.categories.length === 0) {
    bloatList.innerHTML = "<p class='muted'>no bloat detected here.</p>";
    return;
  }
  const html = report.categories
    .map((cat) => {
      const matches = cat.matches
        .slice(0, 5)
        .map(
          (m) =>
            `<li><span class='size'>${formatBytes(m.size_bytes)}</span> ${escapeHtml(m.path)}</li>`,
        )
        .join("");
      const more =
        cat.matches.length > 5
          ? `<li class='more'>… and ${cat.matches.length - 5} more</li>`
          : "";
      const lock = cat.bulk_select_ok
        ? ""
        : `<span class='os-tag' title='${escapeHtml(cat.alternative_hint ?? "")}'>OS tool</span>`;
      return `
        <section class="cat">
          <header>
            <span class="name">${escapeHtml(cat.display_name)}</span>
            <span class="total">${formatBytes(cat.total_bytes)}</span>
            ${lock}
          </header>
          <p class="desc">${escapeHtml(cat.description)}</p>
          ${cat.alternative_hint ? `<p class="hint">${escapeHtml(cat.alternative_hint)}</p>` : ""}
          <ul>${matches}${more}</ul>
        </section>
      `;
    })
    .join("");
  bloatList.innerHTML = html;
}

function setStatus(msg: string, isError = false): void {
  statusEl.textContent = msg;
  statusEl.classList.toggle("error", isError);
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

scanBtn.addEventListener("click", () => void runScan());
pathInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") void runScan();
});
bloatBtn.addEventListener("click", async () => {
  bloatPanel.hidden = !bloatPanel.hidden;
  bloatBtn.classList.toggle("active", !bloatPanel.hidden);
  if (!bloatPanel.hidden && lastSummary) {
    await refreshBloat();
  }
});

new ResizeObserver(() => void refreshTreemap()).observe(canvas);

// Convenience: pre-fill with D:\Transport so it's one click to validate.
pathInput.value = "D:\\Transport";
