# BetterDirStat

A fast, safe Windows disk-usage analyzer. Modern replacement for WinDirStat.

**Status:** under construction (M1: scanner + CLI). Not yet usable.

## Goals

- **Fast.** MFT/USN-journal scanning on NTFS — full SSD in seconds, not minutes.
- **Safe by construction.** The scanner cannot write. Opens every handle with `GENERIC_READ` only. Every crate but the tiny NTFS FFI sliver has `#![forbid(unsafe_code)]`.
- **Honest about deletes.** When a delete feature lands (M5), system-owned paths (`C:\Windows`, `C:\Program Files`, `C:\ProgramData`, volume-root system files) are tagged at scan time and physically cannot be selected for deletion. Default destination is the Recycle Bin.
- **Pretty.** Tauri + canvas-rendered squarified treemap.

## Safety model

See [`docs/SAFETY.md`](docs/SAFETY.md) (TBD) for the full story. Short version:

1. `#![forbid(unsafe_code)]` on every crate except `bds-ntfs`.
2. Read-only access masks on every scanned-volume handle.
3. An allowlist of NTFS FSCTLs — anything else is a compile error.
4. Writes happen only inside `%LOCALAPPDATA%\BetterDirStat\`.
5. The delete pipeline runs five mandatory checks (canonicalization, protected-prefix, drive-root sanity, reparse-point traversal, user confirm) before any file is touched.

## License

MIT OR Apache-2.0 at your option.
