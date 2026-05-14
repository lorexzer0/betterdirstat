import {
  type BloatReport,
  type ScanProgress,
  type ScanSummary,
  type Tile,
  type TreemapResponse,
  getBloat,
  getTreemap,
  getTreemapFor,
  onScanProgress,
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

// Drill-down stack: most recent on top. Each entry is the node we
// drilled INTO (so the topbar of breadcrumbs is current location).
type Crumb = { node: number; name: string; rootPath: string };
const stack: Crumb[] = [];
let currentRootPath = "";
let lastSummary: ScanSummary | null = null;

const tm = new Treemap(canvas, {
  onHover: (tile, x, y) => updateTooltip(tile, x, y),
  onDrillInto: (tile) => drillInto(tile),
});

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
