//! `bds` — standalone command-line driver for BetterDirStat.
//!
//! Thin wrapper over [`bds_cli::run`]; the same entry point also backs
//! the headless mode of the desktop `betterdirstat` executable.

fn main() -> anyhow::Result<()> {
    bds_cli::run()
}
