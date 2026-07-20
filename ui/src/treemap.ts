// Canvas treemap renderer.
//
// Tiles arrive from the backend already laid out (see
// bds-tree::layout). We only paint and hit-test here. Painting order
// is back-to-front (lowest depth first) so deeper tiles overlay their
// containers cleanly.

import type { Tile } from "./api";

export interface TreemapEventHandlers {
  onHover(tile: Tile | null, clientX: number, clientY: number): void;
  onDrillInto(tile: Tile): void;
  onToggleSelect(tile: Tile): void;
  onSelectOnly(tile: Tile): void;
}

export class Treemap {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D;
  private tiles: Tile[] = [];
  private hovered: Tile | null = null;
  private selection: Set<number> = new Set();
  private dpr = 1;

  constructor(
    canvas: HTMLCanvasElement,
    private readonly handlers: TreemapEventHandlers,
  ) {
    this.canvas = canvas;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("canvas 2d context not available");
    this.ctx = ctx;

    canvas.addEventListener("mousemove", (e) => this.onMouseMove(e));
    canvas.addEventListener("mouseleave", () => this.onMouseLeave());
    canvas.addEventListener("click", (e) => this.onClick(e));
  }

  setSelection(ids: Set<number>): void {
    this.selection = new Set(ids);
    this.draw();
  }

  /** Returns the current size of the *canvas* in CSS pixels. */
  cssSize(): { w: number; h: number } {
    const r = this.canvas.getBoundingClientRect();
    return { w: r.width, h: r.height };
  }

  resize(): void {
    const dpr = window.devicePixelRatio || 1;
    this.dpr = dpr;
    const { w, h } = this.cssSize();
    this.canvas.width = Math.max(1, Math.floor(w * dpr));
    this.canvas.height = Math.max(1, Math.floor(h * dpr));
  }

  setTiles(tiles: Tile[]): void {
    this.tiles = tiles;
    this.hovered = null;
    this.draw();
  }

  private draw(): void {
    const { ctx } = this;
    const { w, h } = this.cssSize();
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = "#0f172a";
    ctx.fillRect(0, 0, w, h);

    // Back-to-front: parents before children, leaves on top.
    const sorted = [...this.tiles].sort((a, b) => a.depth - b.depth);
    for (const t of sorted) {
      this.drawTile(t);
    }
    // Selection outlines on top of all fills.
    for (const t of this.tiles) {
      if (this.selection.has(t.node)) {
        this.drawSelectionOutline(t);
      }
    }
    if (this.hovered) {
      this.drawHoverOutline(this.hovered);
    }
  }

  private drawSelectionOutline(t: Tile): void {
    const { ctx } = this;
    const { rect } = t;
    ctx.lineWidth = 2;
    ctx.strokeStyle = "rgba(250, 204, 21, 0.95)";
    ctx.strokeRect(rect.x + 1, rect.y + 1, Math.max(0, rect.w - 2), Math.max(0, rect.h - 2));
  }

  private drawTile(t: Tile): void {
    const { ctx } = this;
    const { rect } = t;
    if (rect.w < 0.5 || rect.h < 0.5) return;

    ctx.fillStyle = tileColor(t);
    ctx.fillRect(rect.x, rect.y, rect.w, rect.h);

    // Border. Protected tiles get a red outline; otherwise hairline.
    ctx.lineWidth = 1;
    ctx.strokeStyle = t.is_protected
      ? "rgba(239, 68, 68, 0.85)"
      : "rgba(15, 23, 42, 0.55)";
    ctx.strokeRect(
      rect.x + 0.5,
      rect.y + 0.5,
      Math.max(0, rect.w - 1),
      Math.max(0, rect.h - 1),
    );

    if (t.is_protected) {
      this.drawHatching(rect);
    }

    if (rect.w > 60 && rect.h > 18) {
      ctx.fillStyle = "rgba(248, 250, 252, 0.92)";
      ctx.font = "11px ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto";
      ctx.textBaseline = "top";
      const label = clipLabel(ctx, t.name, rect.w - 8);
      ctx.fillText(label, rect.x + 4, rect.y + 4);
      if (rect.h > 36) {
        ctx.fillStyle = "rgba(248, 250, 252, 0.6)";
        ctx.fillText(formatBytes(t.size_bytes), rect.x + 4, rect.y + 18);
      }
    }
  }

  private drawHatching(r: { x: number; y: number; w: number; h: number }): void {
    const { ctx } = this;
    ctx.save();
    ctx.beginPath();
    ctx.rect(r.x, r.y, r.w, r.h);
    ctx.clip();
    ctx.strokeStyle = "rgba(239, 68, 68, 0.18)";
    ctx.lineWidth = 1;
    const step = 6;
    const end = r.x + r.w + r.h;
    for (let i = r.x - r.h; i < end; i += step) {
      ctx.beginPath();
      ctx.moveTo(i, r.y);
      ctx.lineTo(i + r.h, r.y + r.h);
      ctx.stroke();
    }
    ctx.restore();
  }

  private drawHoverOutline(t: Tile): void {
    const { ctx } = this;
    const { rect } = t;
    ctx.lineWidth = 2;
    ctx.strokeStyle = "rgba(56, 189, 248, 0.95)";
    ctx.strokeRect(rect.x + 1, rect.y + 1, rect.w - 2, rect.h - 2);
  }

  private onMouseMove(e: MouseEvent): void {
    const t = this.hitTest(e.offsetX, e.offsetY);
    if (t !== this.hovered) {
      this.hovered = t;
      this.draw();
    }
    this.handlers.onHover(t, e.clientX, e.clientY);
  }

  private onMouseLeave(): void {
    this.hovered = null;
    this.handlers.onHover(null, 0, 0);
    this.draw();
  }

  private onClick(e: MouseEvent): void {
    const t = this.hitTest(e.offsetX, e.offsetY);
    if (!t) return;
    if (t.is_protected) {
      // Protected tiles are visually hatched + ignored by selection.
      // Treat the click as a no-op so the user can't even queue one
      // up for deletion. Drilling into a protected dir is still fine.
      if (t.is_dir && !e.ctrlKey) this.handlers.onDrillInto(t);
      return;
    }
    if (e.ctrlKey || e.metaKey) {
      // Ctrl+Click → toggle in selection (multi-select).
      this.handlers.onToggleSelect(t);
      return;
    }
    if (t.is_dir) {
      // Bare click on a dir = drill in (existing behavior).
      this.handlers.onDrillInto(t);
    } else {
      // Bare click on a file = select that one (replaces selection).
      this.handlers.onSelectOnly(t);
    }
  }

  // Front-to-back hit test (deepest tile wins).
  private hitTest(x: number, y: number): Tile | null {
    let best: Tile | null = null;
    for (const t of this.tiles) {
      const r = t.rect;
      if (x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h) {
        if (!best || t.depth > best.depth) best = t;
      }
    }
    return best;
  }
}

function tileColor(t: Tile): string {
  if (t.is_protected) return "#4c1d24";
  // Color by depth: cool palette ascending.
  const palette = [
    "#0c4a6e", // root
    "#075985",
    "#0369a1",
    "#0284c7",
    "#0ea5e9",
    "#38bdf8",
    "#7dd3fc",
    "#bae6fd",
  ];
  return palette[Math.min(t.depth, palette.length - 1)] ?? "#0c4a6e";
}

function clipLabel(ctx: CanvasRenderingContext2D, text: string, maxW: number): string {
  if (ctx.measureText(text).width <= maxW) return text;
  const ellipsis = "…";
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    const w = ctx.measureText(text.slice(0, mid) + ellipsis).width;
    if (w <= maxW) lo = mid;
    else hi = mid - 1;
  }
  return text.slice(0, lo) + ellipsis;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  const digits = (x: number) => (x < 10 ? 2 : x < 100 ? 1 : 0);
  // Rounding to `digits` can itself carry a value up to the next unit's
  // threshold (e.g. 1048575 B is 1023.999... KiB, which rounds to "1024
  // KiB" instead of bumping to "1.00 MiB"). Re-check after rounding.
  if (Number(v.toFixed(digits(v))) >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(digits(v))} ${units[i]}`;
}
