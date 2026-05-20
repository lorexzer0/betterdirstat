# CLAUDE.md

Guidance for Claude Code working in this repo.

## Mission

Fast, safe Windows disk-usage analyzer. Replace WinDirStat. Three non-negotiables:
**stable, never writes outside its own AppData dir, and refuses to delete
anything in system paths.**

## Safety bar (do not break)

- Workspace is `#![forbid(unsafe_code)]`. Only `bds-ntfs` and `bds-delete`
  opt out — *never* introduce `unsafe` elsewhere.
- Volume handles open `GENERIC_READ` only. Never `GENERIC_WRITE`, never
  `LOCK_VOLUME`, never any `IOCTL_DISK_SET_*`.
- On-disk writes go *only* into `%LOCALAPPDATA%\BetterDirStat\`.
- Deletes go through `bds-delete::validate` (five checks) → `IFileOperation`
  with `FOFX_RECYCLEONDELETE`. Backend re-validates — never trust a preview.
- Protected nodes are tagged at scan time; the UI must refuse to select them.

## Layout

- `crates/bds-types` — pure data types
- `crates/bds-walk` — parallel directory walker
- `crates/bds-ntfs` — MFT reader (unsafe sliver #1)
- `crates/bds-scan` — backend selection
- `crates/bds-tree` — treemap layout
- `crates/bds-bloat` — bloat heuristics
- `crates/bds-cache` — binary cache + USN delta
- `crates/bds-delete` — Recycle-Bin deletes (unsafe sliver #2)
- `crates/bds-cli` — headless CLI
- `src-tauri/` — desktop shell + Tauri commands
- `ui/` — TypeScript + Vite frontend

## Commands

```powershell
# fast feedback
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
pnpm --dir ui build       # tsc + vite

# full release bundle
pnpm --dir src-tauri tauri build
```

## Conventions

- Edition 2024, rustc 1.94, `resolver = "3"`.
- Pedantic clippy with `-D warnings`. Per-crate `[lints.clippy]` blocks may
  allow specific lints (e.g. `cast_sign_loss` for FFI) — extend that list,
  don't sprinkle `#[allow]`.
- Tauri commands that touch the filesystem run in `spawn_blocking` and emit
  progress via `app.emit("scan-progress", ...)`.
- Test on `D:\Transport` — small fixture dir with three files. Don't test
  on system paths.

## What not to do

- Don't add features beyond what's asked. Don't pre-build abstractions for
  hypothetical future targets (Linux, network shares).
- Don't add chrono / time / once_cell / lazy_static. Use the stdlib.
- Don't write comments that narrate *what* the code does — only *why* if the
  why is non-obvious.
