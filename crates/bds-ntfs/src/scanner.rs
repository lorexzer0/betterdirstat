//! End-to-end MFT scanner.
//!
//! 1. Open the volume read-only.
//! 2. Read & parse boot sector.
//! 3. Read MFT record 0; parse its $DATA runs (these describe where
//!    the rest of the MFT lives).
//! 4. Walk every extent of the MFT in big chunks, slicing each chunk
//!    into individual records.
//! 5. For each used, non-extension record: apply fixup, find the best
//!    $FILE_NAME and the unnamed $DATA, collect (frn, parent, name,
//!    size, ...).
//! 6. Topologically order entries (parents first) and emit a `RawScan`.

use crate::attr::{has_attribute_list, parse_data, pick_best_file_name};
use crate::boot::{self, BootSector};
use crate::error::NtfsError;
use crate::ffi::{VolumeHandle, is_elevated, is_ntfs};
use crate::mft::{
    DataRun, RECORD_IS_DIRECTORY, apply_fixup, parse_data_runs, parse_header,
};
use bds_types::{NO_PARENT, RawEntry, RawScan, ScannerBackend};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

/// NTFS root directory always sits at MFT record number 5.
const ROOT_FRN: u64 = 5;

/// Win32 file attribute we synthesize so consumers can tell
/// directories from files (mirrors what the walker stores).
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// Tunables for the MFT scanner.
#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    /// Bytes to read from the MFT per `ReadFile` call. Bigger = fewer
    /// syscalls; smaller = lower peak RAM.
    pub chunk_bytes: u32,
}

impl Default for ScanOptions {
    fn default() -> Self {
        // ~1 MiB → ~1024 records per syscall at 1024-byte record size.
        Self {
            chunk_bytes: 1 << 20,
        }
    }
}

/// Scan an NTFS volume root (e.g. `C:\`) by direct MFT parsing.
///
/// Returns `NtfsError::AccessDenied` if not elevated, `NotNtfs` if
/// the volume isn't NTFS. Callers (the orchestrator in `bds-scan`)
/// fall back to the walker on either.
pub fn scan_volume_root(root: &Path, opts: ScanOptions) -> Result<RawScan, NtfsError> {
    let drive_letter = volume_drive_letter(root)?;
    if !is_ntfs(drive_letter) {
        return Err(NtfsError::NotNtfs(root.to_path_buf()));
    }
    if !is_elevated() {
        return Err(NtfsError::AccessDenied(PathBuf::from(format!(
            r"\\.\{drive_letter}:"
        ))));
    }

    let vol = VolumeHandle::open(drive_letter)?;

    // 1. Boot sector at offset 0.
    let mut bs_buf = vec![0u8; 4096];
    let n = vol.read_at(0, &mut bs_buf)?;
    if n < 512 {
        return Err(NtfsError::Malformed("short read on boot sector"));
    }
    let bs = boot::parse(&bs_buf[..n])?;

    // 2. MFT record 0 → tells us where the rest of the MFT is.
    let mft_runs = read_mft_data_runs(&vol, &bs)?;

    // 3. Iterate every MFT record via the runs, parsing as we go.
    let parsed = parse_all_records(&vol, &bs, &mft_runs, opts.chunk_bytes)?;

    // 4. Build the final RawEntry vector.
    let entries = build_entries(parsed, root.to_path_buf());

    Ok(RawScan {
        entries,
        root_path: root.to_path_buf(),
        errors: 0,
        backend: ScannerBackend::Mft,
    })
}

fn volume_drive_letter(root: &Path) -> Result<char, NtfsError> {
    let s = root.to_string_lossy();
    let chars: Vec<char> = s.chars().collect();
    match chars.as_slice() {
        [d, ':', '\\'] | [d, ':'] if d.is_ascii_alphabetic() => Ok(*d),
        _ => Err(NtfsError::NotVolumeRoot),
    }
}

/// Read MFT record 0 and return the data-run list describing where
/// the rest of the MFT lives on disk.
fn read_mft_data_runs(vol: &VolumeHandle, bs: &BootSector) -> Result<Vec<DataRun>, NtfsError> {
    let mft_record_size = bs.bytes_per_mft_record as usize;
    let mut record0 = vec![0u8; mft_record_size];
    let read = vol.read_at(bs.mft_byte_offset(), &mut record0)?;
    if read < mft_record_size {
        return Err(NtfsError::Malformed("short read on MFT record 0"));
    }

    let header = parse_header(&record0)?;
    if !header.signature_ok {
        return Err(NtfsError::Malformed("MFT record 0 has no FILE signature"));
    }
    apply_fixup(&mut record0, header.usa_offset, header.usa_count, bs.bytes_per_sector)?;

    // Find the $DATA attribute, which must be non-resident for record 0
    // (the MFT can be tens of GiB).
    for attr in crate::attr::AttrIter::new(&record0, header.first_attribute_offset) {
        if attr.type_code != crate::attr::ATTR_DATA {
            continue;
        }
        if !attr.non_resident {
            return Err(NtfsError::Malformed("MFT $DATA is resident — unsupported"));
        }
        // Skip named $DATAs.
        let name_length = attr.bytes.get(9).copied().unwrap_or(0);
        if name_length != 0 {
            continue;
        }
        // Non-resident header layout: data_runs_offset at 32..34.
        if attr.bytes.len() < 34 {
            return Err(NtfsError::Malformed("MFT $DATA header too short"));
        }
        let runs_offset = boot::le_u16(&attr.bytes[32..34]) as usize;
        if runs_offset > attr.bytes.len() {
            return Err(NtfsError::Malformed("MFT $DATA runs_offset out of range"));
        }
        return parse_data_runs(&attr.bytes[runs_offset..]);
    }
    Err(NtfsError::Malformed("MFT record 0 has no $DATA"))
}

#[derive(Debug)]
struct ParseResult {
    frn: u64,
    parent_frn: u64,
    name: String,
    size: u64,
    allocated: u64,
    attrs: u32,
    mtime_filetime: u64,
    is_dir: bool,
}

/// Iterate every MFT record described by `runs` and collect parse
/// results for the user-visible ones.
fn parse_all_records(
    vol: &VolumeHandle,
    bs: &BootSector,
    runs: &[DataRun],
    chunk_bytes: u32,
) -> Result<Vec<ParseResult>, NtfsError> {
    let bytes_per_cluster = bs.bytes_per_cluster();
    let record_size = bs.bytes_per_mft_record as usize;
    // Snap chunk size down to a multiple of record_size to keep the
    // record-extraction loop trivial.
    let chunk_bytes = ((chunk_bytes as usize) / record_size) * record_size;
    let chunk_bytes = chunk_bytes.max(record_size);
    let mut buf = vec![0u8; chunk_bytes];

    let mut out: Vec<ParseResult> = Vec::with_capacity(64_000);

    // The MFT is a single virtual stream concatenated from `runs`.
    // Within that stream, records sit at multiples of `record_size`.
    let mut absolute_record_index: u64 = 0;
    for run in runs {
        let Some(start_lcn) = run.start_lcn else {
            // Sparse hole inside MFT — would mean missing records; the
            // user-visible record index advances but bytes are zero.
            absolute_record_index += (run.cluster_count * bytes_per_cluster) / (record_size as u64);
            continue;
        };
        let mut bytes_left = run.cluster_count * bytes_per_cluster;
        let mut offset = start_lcn * bytes_per_cluster;
        while bytes_left > 0 {
            let want = std::cmp::min(bytes_left, buf.len() as u64) as usize;
            let got = vol.read_at(offset, &mut buf[..want])?;
            if got == 0 {
                break;
            }
            // Walk records inside the chunk.
            let usable = (got / record_size) * record_size;
            for i in (0..usable).step_by(record_size) {
                let record_buf = &mut buf[i..i + record_size];
                process_record(record_buf, bs, absolute_record_index, &mut out);
                absolute_record_index += 1;
            }
            offset += got as u64;
            bytes_left -= got as u64;
        }
    }

    Ok(out)
}

fn process_record(
    record: &mut [u8],
    bs: &BootSector,
    record_index: u64,
    out: &mut Vec<ParseResult>,
) {
    // Empty / zeroed records — common in pre-allocated MFT regions.
    if &record[0..4] != b"FILE" {
        return;
    }
    let Ok(header) = parse_header(record) else {
        return;
    };
    if !header.in_use() || header.is_extension() {
        return;
    }
    if apply_fixup(
        record,
        header.usa_offset,
        header.usa_count,
        bs.bytes_per_sector,
    )
    .is_err()
    {
        return;
    }
    if has_attribute_list(record, header.first_attribute_offset) {
        // v1: punt on records that spill across multiple MFT entries.
        return;
    }
    let Some(fname) = pick_best_file_name(record, header.first_attribute_offset) else {
        return;
    };
    let is_dir = (header.flags & RECORD_IS_DIRECTORY) != 0;
    let data = if is_dir {
        None
    } else {
        parse_data(record, header.first_attribute_offset)
    };
    let (size, allocated) = match data {
        Some(d) => (d.real_size, d.allocated_size.max(d.real_size)),
        None => (0, 0),
    };
    let attrs = if is_dir {
        fname.attrs | FILE_ATTRIBUTE_DIRECTORY
    } else {
        fname.attrs
    };
    out.push(ParseResult {
        frn: record_index,
        parent_frn: fname.parent_frn,
        name: fname.name,
        size,
        allocated,
        attrs,
        mtime_filetime: fname.mtime_filetime,
        is_dir,
    });
}

/// BFS from the NTFS root (FRN 5), turning parsed records into a
/// parent-before-child `Vec<RawEntry>`. Entry 0 is a synthetic root
/// holding `root_path` so the rest of the pipeline behaves identically
/// to the walker's output.
fn build_entries(records: Vec<ParseResult>, root_path: PathBuf) -> Vec<RawEntry> {
    // parent FRN → record indices
    let mut children_of: HashMap<u64, Vec<usize>> =
        HashMap::with_capacity(records.len() / 4 + 16);
    for (i, r) in records.iter().enumerate() {
        if r.frn == r.parent_frn {
            // Self-reference (root); don't add a self-edge.
            continue;
        }
        children_of.entry(r.parent_frn).or_default().push(i);
    }

    let mut entries: Vec<RawEntry> = Vec::with_capacity(records.len() + 1);
    entries.push(RawEntry {
        parent: NO_PARENT,
        name: root_path.to_string_lossy().into_owned(),
        size: 0,
        allocated: 0,
        attrs: FILE_ATTRIBUTE_DIRECTORY,
        mtime_filetime: 0,
    });

    let mut frn_to_entry: HashMap<u64, u32> = HashMap::with_capacity(records.len() + 1);
    frn_to_entry.insert(ROOT_FRN, 0);

    // BFS so parents are pushed before children. Queue holds FRNs of
    // directories whose children we still need to emit.
    let mut queue: VecDeque<u64> = VecDeque::new();
    queue.push_back(ROOT_FRN);

    while let Some(parent_frn) = queue.pop_front() {
        let parent_idx = *frn_to_entry.get(&parent_frn).expect("parent must be queued");
        let Some(child_indices) = children_of.get(&parent_frn) else {
            continue;
        };
        for &i in child_indices {
            let r = &records[i];
            // Skip names that NTFS treats as filesystem metadata. We
            // can't easily tell them apart by name alone, so we just
            // hide entries whose name starts with '$' AND whose FRN is
            // below 16 (the reserved range).
            if r.frn < 16 && r.name.starts_with('$') {
                continue;
            }
            let new_idx = u32::try_from(entries.len()).unwrap_or(u32::MAX);
            entries.push(RawEntry {
                parent: parent_idx,
                name: r.name.clone(),
                size: r.size,
                allocated: r.allocated,
                attrs: r.attrs,
                mtime_filetime: r.mtime_filetime,
            });
            frn_to_entry.insert(r.frn, new_idx);
            if r.is_dir {
                queue.push_back(r.frn);
            }
        }
    }

    entries
}
