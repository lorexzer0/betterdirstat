# BetterDirStat

A fast, safe, modern Windows disk-usage analyzer. Open-source replacement for
WinDirStat.

![status](https://img.shields.io/badge/status-alpha-orange)
![platform](https://img.shields.io/badge/platform-Windows-blue)
![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green)

## Mission

WinDirStat works but is slow, ugly, and old. BetterDirStat aims to be the tool
you actually *want* to open when your C: drive is full:

- **Fast.** Reads the NTFS MFT directly when run elevated — a full disk in
  seconds, not minutes. Falls back to a parallel walker otherwise.
- **Safe by construction.** Every crate is `#![forbid(unsafe_code)]` except
  two narrow FFI slivers (`bds-ntfs`, `bds-delete`). Every scanned-volume
  handle is opened `GENERIC_READ` only. A FSCTL allowlist makes destructive
  IOCTLs a compile error.
- **Honest about deletes.** System paths are tagged at scan time and *cannot*
  be selected for deletion in the UI. Deletes go through a five-check
  validation pipeline and land in the Recycle Bin by default. Every action
  is logged to `%LOCALAPPDATA%\BetterDirStat\delete.log`.
- **Pretty.** Tauri + canvas-rendered squarified treemap, dark mode, instant
  rescans via a USN-journal delta + binary cache.

## Install

Grab the latest [release](../../releases) and run either:

- `BetterDirStat_x64-setup.exe` (NSIS installer)
- `BetterDirStat_x64_en-US.msi` (MSI installer)
- or just the portable `betterdirstat.exe`

For the fast MFT backend, launch elevated. The app shows a "Restart as admin"
banner if it can speed things up by re-launching.

## Command-line usage

`betterdirstat.exe` opens the desktop window when launched with no arguments.
Pass any argument and it runs headless instead — same scanner, no window:

```powershell
betterdirstat.exe --help                 # list every command and flag
betterdirstat.exe scan D:\ --top 30       # top entries + summary
betterdirstat.exe bloat C:\dev            # Bloat Hunter findings
betterdirstat.exe treemap D:\ --json      # squarified layout as JSON
```

Global flags (`--backend`, `--no-cache`, `--refresh-cache`, `--no-delta`)
apply to every subcommand. The standalone `bds` dev binary accepts the exact
same interface.

## Build from source

Requirements: Rust 1.94+, Node 20+, pnpm.

```powershell
pnpm install
pnpm tauri build
```

Outputs land in `target/release/`.

## Safety model

1. Workspace-wide `#![forbid(unsafe_code)]`. Only `bds-ntfs` (MFT reads) and
   `bds-delete` (COM `IFileOperation`) opt out, with the unsafe surface tightly
   scoped within each.
2. Read-only access masks (`GENERIC_READ`) on every volume handle.
3. FSCTL allowlist — `LOCK_VOLUME`, `IOCTL_DISK_SET_*` etc. won't compile.
4. The only on-disk writes go into `%LOCALAPPDATA%\BetterDirStat\` (cache +
   audit log).
5. Delete pipeline runs five mandatory checks (canonicalize → protected-prefix
   → drive-root sanity → reparse-traversal → confirm) before any file is
   touched. Protected nodes are tagged at scan time; the UI refuses to even
   queue them.

## Layout

```
crates/
  bds-types     pure data types
  bds-walk      parallel directory walker (safe fallback)
  bds-ntfs      MFT reader (unsafe FFI, GENERIC_READ only)
  bds-scan      backend selection + scan orchestration
  bds-tree      squarified treemap layout
  bds-bloat     "bloat hunter" heuristics
  bds-cache     binary cache + USN-delta rescans
  bds-delete    Recycle-Bin deletes (unsafe COM, 5-check validate)
  bds-cli       headless CLI
src-tauri/      desktop shell + IPC commands
ui/             TypeScript + Vite frontend
```

## License

Dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE) at
your option.
