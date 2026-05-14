//! USN-journal delta apply.
//!
//! The pipeline:
//!
//! 1. The orchestrator hands us the cached [`RawScan`] and the USN
//!    journal records that landed since the cache was written.
//! 2. For each record:
//!    - `FILE_DELETE` → tombstone the entry; descendants get
//!      transitively removed during compaction.
//!    - `FILE_CREATE` / `RENAME_NEW_NAME` → re-read the file's MFT
//!      record via [`bds_ntfs::MftReader`] and insert (or update if
//!      the FRN was already in the tree, e.g. a pure rename).
//!    - `DATA_EXTEND` / `OVERWRITE` / `TRUNCATION` → re-read the MFT
//!      record and refresh `size` / `allocated`.
//! 3. Compact: any entry whose parent has been tombstoned is also
//!    tombstoned (cascade), then we rebuild a contiguous arena with
//!    parent indices remapped.
//!
//! Aggregation is re-done by `bds-tree::build` afterwards — the delta
//! pass only touches per-entry `size` / `allocated`, never the rolled-up
//! directory totals.

use bds_ntfs::{
    MftReader, REASON_DATA, USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE,
    USN_REASON_RENAME_NEW_NAME, UsnRecord,
};
use bds_types::{NO_PARENT, RawEntry, RawScan};
use std::collections::HashMap;

/// Result of applying a USN delta to a cached scan.
#[allow(dead_code)] // entries_added / entries_removed plumbed for future UI use
pub struct DeltaResult {
    pub scan: RawScan,
    /// Number of records the delta processed (regardless of whether
    /// they resulted in tree changes).
    pub records_seen: u64,
    /// Number of entries we *added* to the tree.
    pub entries_added: u64,
    /// Number of entries we *removed* (directly via DELETE or
    /// transitively via parent-cascade).
    pub entries_removed: u64,
}

/// Apply USN records to a cached scan.
///
/// Errors are folded into "delta failed, caller should full-rescan"
/// rather than returned — this function aims to make a best-effort
/// at correctness. The most common failure mode is an MFT record
/// read returning `None`, which we treat as "skip that record".
pub fn apply(scan: RawScan, records: &[UsnRecord], reader: &MftReader) -> DeltaResult {
    let RawScan {
        mut entries,
        root_path,
        errors,
        backend,
    } = scan;

    // FRN → arena index. Built once, mutated as we add/remove.
    let mut frn_to_idx: HashMap<u64, u32> = HashMap::with_capacity(entries.len());
    for (i, e) in entries.iter().enumerate() {
        if e.frn != 0 {
            frn_to_idx.insert(e.frn, u32::try_from(i).unwrap_or(u32::MAX));
        }
    }

    let mut tombstones: Vec<u32> = Vec::new();
    let mut added: u64 = 0;
    // Inserts whose parent we haven't seen yet — try again after a
    // first pass populates the FRN map.
    let mut deferred_inserts: Vec<u64> = Vec::new();

    for rec in records {
        if rec.frn == 0 {
            continue;
        }

        // Deletes always win — process them first regardless of any
        // other flags in the same coalesced record.
        if rec.reason & USN_REASON_FILE_DELETE != 0 {
            if let Some(idx) = frn_to_idx.remove(&rec.frn)
                && idx != 0
            {
                tombstones.push(idx);
            }
            continue;
        }

        let creates_or_renames =
            rec.reason & (USN_REASON_FILE_CREATE | USN_REASON_RENAME_NEW_NAME);
        if creates_or_renames != 0 {
            try_apply_create_or_update(rec.frn, &mut entries, &mut frn_to_idx, reader, &mut added)
                .unwrap_or_else(|| deferred_inserts.push(rec.frn));
            continue;
        }

        if rec.reason & REASON_DATA != 0
            && let Some(&idx) = frn_to_idx.get(&rec.frn)
            && let Some(summary) = reader.read_entry(rec.frn)
        {
            let e = &mut entries[idx as usize];
            e.size = summary.size;
            e.allocated = summary.allocated;
            e.attrs = summary.attrs;
            e.mtime_filetime = summary.mtime_filetime;
        }
    }

    // Retry deferred inserts: each pass might make new parents
    // available. Bounded by tree depth in the worst case.
    let mut attempts = 32;
    while !deferred_inserts.is_empty() && attempts > 0 {
        attempts -= 1;
        let mut still_deferred = Vec::new();
        let mut made_progress = false;
        for frn in deferred_inserts.drain(..) {
            let before = added;
            try_apply_create_or_update(frn, &mut entries, &mut frn_to_idx, reader, &mut added)
                .unwrap_or_else(|| still_deferred.push(frn));
            if added > before {
                made_progress = true;
            }
        }
        deferred_inserts = still_deferred;
        if !made_progress {
            break;
        }
    }

    let entries_removed_direct = tombstones.len() as u64;
    let (compacted, total_removed) = compact(entries, &tombstones);

    DeltaResult {
        scan: RawScan {
            entries: compacted,
            root_path,
            errors,
            backend,
        },
        records_seen: records.len() as u64,
        entries_added: added,
        entries_removed: total_removed.max(entries_removed_direct),
    }
}

/// Inserts a brand-new FRN OR refreshes an existing one (rename / etc.)
/// using a targeted MFT re-read. Returns `Some(())` if applied, `None`
/// if the parent FRN isn't currently in the tree (caller defers).
fn try_apply_create_or_update(
    frn: u64,
    entries: &mut Vec<RawEntry>,
    frn_to_idx: &mut HashMap<u64, u32>,
    reader: &MftReader,
    added: &mut u64,
) -> Option<()> {
    let summary = reader.read_entry(frn)?;
    let parent_idx = frn_to_idx.get(&summary.parent_frn).copied()?;

    if let Some(&idx) = frn_to_idx.get(&frn) {
        // Existing entry — refresh its mutable fields. Reparenting
        // here matters for renames into a different directory.
        let e = &mut entries[idx as usize];
        e.parent = parent_idx;
        e.name = summary.name;
        e.size = summary.size;
        e.allocated = summary.allocated;
        e.attrs = summary.attrs;
        e.mtime_filetime = summary.mtime_filetime;
    } else {
        let new_idx = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        entries.push(RawEntry {
            parent: parent_idx,
            name: summary.name,
            size: summary.size,
            allocated: summary.allocated,
            attrs: summary.attrs,
            mtime_filetime: summary.mtime_filetime,
            frn: summary.frn,
        });
        frn_to_idx.insert(frn, new_idx);
        *added += 1;
    }
    Some(())
}

/// Drop tombstoned entries and re-index parent pointers. Cascades:
/// any entry whose parent is tombstoned becomes a tombstone itself.
fn compact(entries: Vec<RawEntry>, tombstones: &[u32]) -> (Vec<RawEntry>, u64) {
    let n = entries.len();
    if tombstones.is_empty() {
        return (entries, 0);
    }
    let mut is_tomb = vec![false; n];
    for &idx in tombstones {
        if (idx as usize) < n {
            is_tomb[idx as usize] = true;
        }
    }
    // Cascade. Newly-inserted entries live past the original arena
    // length, but the parent-before-child invariant still holds for
    // both the old prefix (by RawScan contract) and any inserts (each
    // insert's parent existed when the insert was made, so parent
    // index < new index). A single forward pass suffices.
    for i in 1..n {
        let p = entries[i].parent;
        if p != NO_PARENT && (p as usize) < n && is_tomb[p as usize] {
            is_tomb[i] = true;
        }
    }

    let mut remap: Vec<u32> = vec![u32::MAX; n];
    let mut next_idx: u32 = 0;
    for (i, tomb) in is_tomb.iter().enumerate() {
        if !*tomb {
            remap[i] = next_idx;
            next_idx = next_idx.saturating_add(1);
        }
    }

    let mut out: Vec<RawEntry> = Vec::with_capacity(next_idx as usize);
    let mut removed: u64 = 0;
    for (i, mut e) in entries.into_iter().enumerate() {
        if is_tomb[i] {
            removed += 1;
            continue;
        }
        e.parent = if e.parent == NO_PARENT {
            NO_PARENT
        } else {
            remap[e.parent as usize]
        };
        out.push(e);
    }
    (out, removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bds_types::ScannerBackend;

    fn entry(frn: u64, parent: u32, name: &str, size: u64) -> RawEntry {
        RawEntry {
            parent,
            name: name.into(),
            size,
            allocated: size,
            attrs: 0,
            mtime_filetime: 0,
            frn,
        }
    }

    fn synthetic_scan() -> RawScan {
        // 0: D:\         (FRN 5)
        // 1:   a.txt     (FRN 100, size 10)
        // 2:   b.txt     (FRN 101, size 20)
        // 3:   sub       (FRN 200, dir)
        // 4:     c.txt   (FRN 300, size 30, parent FRN 200)
        let mut e0 = entry(5, NO_PARENT, "D:\\", 0);
        e0.attrs = 0x10; // dir
        let mut e3 = entry(200, 0, "sub", 0);
        e3.attrs = 0x10; // dir
        RawScan {
            entries: vec![
                e0,
                entry(100, 0, "a.txt", 10),
                entry(101, 0, "b.txt", 20),
                e3,
                entry(300, 3, "c.txt", 30),
            ],
            root_path: std::path::PathBuf::from(r"D:\"),
            errors: 0,
            backend: ScannerBackend::Mft,
        }
    }

    #[test]
    fn compact_drops_tombstoned_entry_and_remaps_parents() {
        let scan = synthetic_scan();
        // Tombstone index 1 (a.txt).
        let (compacted, removed) = compact(scan.entries.clone(), &[1]);
        assert_eq!(removed, 1);
        assert_eq!(compacted.len(), 4);
        // After removal, indices shift down. b.txt was idx 2 → 1, sub
        // was idx 3 → 2, c.txt was idx 4 → 3. c.txt's parent (was 3)
        // should now point to 2.
        let names: Vec<&str> = compacted.iter().map(|e| e.name.as_ref()).collect();
        assert_eq!(names, vec!["D:\\", "b.txt", "sub", "c.txt"]);
        assert_eq!(compacted[3].parent, 2);
    }

    #[test]
    fn compact_cascades_through_directory_tombstone() {
        let scan = synthetic_scan();
        // Tombstone idx 3 (sub) — c.txt should disappear too.
        let (compacted, removed) = compact(scan.entries.clone(), &[3]);
        assert_eq!(removed, 2);
        assert_eq!(compacted.len(), 3);
        let names: Vec<&str> = compacted.iter().map(|e| e.name.as_ref()).collect();
        assert_eq!(names, vec!["D:\\", "a.txt", "b.txt"]);
    }

    #[test]
    fn compact_no_tombstones_is_identity() {
        let scan = synthetic_scan();
        let original = scan.entries.clone();
        let (compacted, removed) = compact(scan.entries, &[]);
        assert_eq!(removed, 0);
        assert_eq!(compacted.len(), original.len());
    }
}
