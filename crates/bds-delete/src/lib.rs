//! Delete subsystem — the only crate in BetterDirStat allowed to
//! remove files from disk.
//!
//! The trust model is **defense in depth**:
//!
//! 1. **Protected-prefix tag** is set at scan time (in `bds-scan`) and
//!    the UI must refuse to even select tiles marked
//!    `FileFlags::IS_PROTECTED`.
//! 2. **Five-check `validate()` pipeline** here re-verifies safety
//!    on a per-path basis regardless of what the UI claimed:
//!    canonicalize, protected-prefix check, drive-root sanity,
//!    reparse-point traversal, and "is this even a file/dir that
//!    exists." Returns a [`DeletePlan`] only when every check passes.
//! 3. **User confirmation** of the [`DeletePlan`] in the UI (with
//!    canonical paths + total reclaim size) is required before
//!    `execute()` is called.
//! 4. **`execute()`** runs `IFileOperation::DeleteItems` with
//!    `FOFX_RECYCLEONDELETE` so files land in the Recycle Bin and
//!    the user can recover them.
//! 5. **Audit log** at `%LOCALAPPDATA%\BetterDirStat\delete.log`
//!    records every attempt for forensics.
//!
//! `unsafe` lives only in [`exec`] (COM + `IFileOperation`).

pub mod audit;
pub mod exec;
pub mod validate;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum DeleteError {
    #[error("path is protected from deletion: {0}")]
    Protected(PathBuf),

    #[error("path is too short / looks like a drive root: {0}")]
    DriveRootOrTooShort(PathBuf),

    #[error("path does not exist: {0}")]
    NotFound(PathBuf),

    #[error("path contains a reparse point in its ancestry: {0}")]
    ReparseInPath(PathBuf),

    #[error("canonicalize failed for {path}: {source}")]
    Canonicalize {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Windows API failure ({context}): {source}")]
    Windows {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("file operation aborted (user cancellation or permission issue)")]
    OperationAborted,

    #[error("audit log error: {0}")]
    Audit(#[source] std::io::Error),
}

/// Where deleted items should go.
///
/// `Permanent` is intentionally NOT exposed in v1 — `bds-delete` only
/// supports Recycle-Bin deletes for now. When/if we add permanent
/// delete, it must be gated by a typed-phrase reconfirmation in the
/// UI per the project-wide safety bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeleteDestination {
    RecycleBin,
}

/// One path the caller wants to delete. The UI builds this from the
/// user's selection in the treemap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteCandidate {
    pub path: PathBuf,
    /// Size from the scan tree (display only — `validate` re-stats).
    pub size_hint: u64,
    /// Is this a directory? Display hint; `validate` re-checks.
    pub is_dir_hint: bool,
}

/// Validated, ready-to-execute description of one item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteItem {
    /// Original path as supplied by the UI.
    pub original_path: PathBuf,
    /// Canonical absolute path with junctions / symlinks resolved.
    /// This is what's actually passed to the delete syscall.
    pub canonical_path: PathBuf,
    pub size_bytes: u64,
    pub is_dir: bool,
}

/// Output of [`validate`]: a list of items that all passed the
/// five-check pipeline, plus the destination the UI is asking for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletePlan {
    pub items: Vec<DeleteItem>,
    pub destination: DeleteDestination,
}

impl DeletePlan {
    pub fn total_bytes(&self) -> u64 {
        self.items.iter().map(|i| i.size_bytes).sum()
    }
}

/// Result of one [`execute`] call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteOutcome {
    /// `true` when the OS reported the operation completed without
    /// aborting. Per-item granularity is M5.x.
    pub succeeded: bool,
    /// Bytes the user can expect to have freed up.
    pub bytes_reclaimed: u64,
    /// How many items the OS accepted into the operation.
    pub items_processed: u32,
}
