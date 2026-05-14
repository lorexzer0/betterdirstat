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

use crate::attr::{
    ATTR_DATA, AttributeListEntry, find_attribute_list_attr, parse_attribute_list,
    parse_attribute_list_body, parse_data, pick_best_file_name,
};
use crate::boot::{self, BootSector};
use crate::error::NtfsError;
use crate::ffi::{UsnJournalState, VolumeHandle, is_elevated, is_ntfs, query_usn_journal, volume_serial};
use crate::mft::{
    DataRun, RECORD_IS_DIRECTORY, apply_fixup, parse_data_runs, parse_header,
};
use bds_types::{NO_PARENT, RawEntry, RawScan, ScanProgress, ScannerBackend};
use crossbeam_channel::Sender;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

/// NTFS root directory always sits at MFT record number 5.
const ROOT_FRN: u64 = 5;

/// Win32 file attribute we synthesize so consumers can tell
/// directories from files (mirrors what the walker stores).
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// Tunables for the MFT scanner.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Bytes to read from the MFT per `ReadFile` call. Bigger = fewer
    /// syscalls; smaller = lower peak RAM.
    pub chunk_bytes: u32,
    /// Optional sink for streaming progress snapshots. Snapshots are
    /// emitted every ~150 ms from a background ticker thread.
    pub progress: Option<Sender<ScanProgress>>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        // ~1 MiB → ~1024 records per syscall at 1024-byte record size.
        Self {
            chunk_bytes: 1 << 20,
            progress: None,
        }
    }
}

/// Output of a successful MFT scan, paired with the cache-relevant
/// metadata we observed at the time.
#[derive(Debug)]
pub struct ScanVolumeOutcome {
    pub scan: RawScan,
    pub volume_serial: u64,
    pub usn: Option<UsnJournalState>,
}

/// Lightweight summary of a single MFT record. Returned by the
/// [`MftReader`] when delta-apply code needs to fetch one file's
/// current state from the volume.
#[derive(Debug, Clone)]
pub struct MftRecordSummary {
    pub frn: u64,
    pub parent_frn: u64,
    pub name: String,
    pub size: u64,
    pub allocated: u64,
    pub attrs: u32,
    pub mtime_filetime: u64,
    pub is_dir: bool,
}

/// Stateful reader for targeted MFT records. The expensive setup
/// (opening the volume, parsing the boot sector, walking MFT record
/// 0 to discover the MFT's own data runs) is paid once per
/// [`MftReader`]; subsequent `read_entry` calls are one seek+read.
pub struct MftReader {
    vol: VolumeHandle,
    bs: BootSector,
    mft_runs: Vec<DataRun>,
}

impl MftReader {
    /// Open the volume and bootstrap the MFT reader. Requires the
    /// process to be elevated (same as a full MFT scan).
    pub fn open(drive_letter: char) -> Result<Self, NtfsError> {
        if !crate::ffi::is_elevated() {
            return Err(NtfsError::AccessDenied(PathBuf::from(format!(
                r"\\.\{drive_letter}:"
            ))));
        }
        let vol = VolumeHandle::open(drive_letter)?;
        let mut bs_buf = vec![0u8; 4096];
        let n = vol.read_at(0, &mut bs_buf)?;
        if n < 512 {
            return Err(NtfsError::Malformed("short read on boot sector"));
        }
        let bs = boot::parse(&bs_buf[..n])?;
        let mft_runs = read_mft_data_runs(&vol, &bs)?;
        Ok(Self { vol, bs, mft_runs })
    }

    /// Re-read one MFT record by FRN and return a digest of its
    /// `$FILE_NAME` + `$DATA`. Returns `None` for records that aren't
    /// in use, are extension records, are filesystem metadata, or
    /// fall outside the MFT's currently-allocated extents.
    pub fn read_entry(&self, frn: u64) -> Option<MftRecordSummary> {
        let record_size = self.bs.bytes_per_mft_record as usize;
        let offset = byte_offset_of_record(
            frn,
            &self.mft_runs,
            self.bs.bytes_per_mft_record,
            self.bs.bytes_per_cluster(),
        )?;
        let mut buf = vec![0u8; record_size];
        self.vol.read_at(offset, &mut buf).ok()?;
        if &buf[0..4] != b"FILE" {
            return None;
        }
        let header = parse_header(&buf).ok()?;
        if !header.in_use() || header.is_extension() {
            return None;
        }
        apply_fixup(
            &mut buf,
            header.usa_offset,
            header.usa_count,
            self.bs.bytes_per_sector,
        )
        .ok()?;
        let fname = pick_best_file_name(&buf, header.first_attribute_offset)?;
        let is_dir = (header.flags & RECORD_IS_DIRECTORY) != 0;

        // Same size-resolution order as process_record below.
        let (size, allocated) = if is_dir {
            (0u64, 0u64)
        } else {
            let base_data = parse_data(&buf, header.first_attribute_offset);
            if let Some(d) = base_data.as_ref().filter(|d| d.real_size > 0) {
                (d.real_size, d.allocated_size.max(d.real_size))
            } else if let Some(sa) = read_size_from_extension(
                &buf,
                header.first_attribute_offset,
                &self.bs,
                &self.mft_runs,
                &self.vol,
            ) {
                sa
            } else if fname.real_size_hint > 0 {
                (
                    fname.real_size_hint,
                    fname.alloc_size_hint.max(fname.real_size_hint),
                )
            } else if let Some(d) = base_data {
                (d.real_size, d.allocated_size.max(d.real_size))
            } else {
                (0, 0)
            }
        };

        let attrs = if is_dir {
            fname.attrs | FILE_ATTRIBUTE_DIRECTORY
        } else {
            fname.attrs
        };

        Some(MftRecordSummary {
            frn,
            parent_frn: fname.parent_frn,
            name: fname.name,
            size,
            allocated,
            attrs,
            mtime_filetime: fname.mtime_filetime,
            is_dir,
        })
    }

    /// Expose the volume handle so callers can read USN journal records
    /// against the same open device.
    pub fn volume(&self) -> &VolumeHandle {
        &self.vol
    }
}

/// Scan an NTFS volume root (e.g. `C:\`) by direct MFT parsing.
///
/// Returns `NtfsError::AccessDenied` if not elevated, `NotNtfs` if
/// the volume isn't NTFS. Callers (the orchestrator in `bds-scan`)
/// fall back to the walker on either.
pub fn scan_volume_root(
    root: &Path,
    opts: ScanOptions,
) -> Result<ScanVolumeOutcome, NtfsError> {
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

    // Capture cache-relevant identifiers up front, while the handle
    // is open. These are zero-cost extra calls.
    let serial = volume_serial(drive_letter).unwrap_or(0);
    let usn = query_usn_journal(&vol);

    // 1. Boot sector at offset 0.
    let mut bs_buf = vec![0u8; 4096];
    let n = vol.read_at(0, &mut bs_buf)?;
    if n < 512 {
        return Err(NtfsError::Malformed("short read on boot sector"));
    }
    let bs = boot::parse(&bs_buf[..n])?;

    // 2. MFT record 0 → tells us where the rest of the MFT is.
    let mft_runs = read_mft_data_runs(&vol, &bs)?;

    // 3. Iterate every MFT record via the runs, parsing as we go. Pass
    //    the run list through so we can do targeted re-reads when a
    //    record carries $ATTRIBUTE_LIST and we need the real $DATA size
    //    from an extension record.
    let parsed =
        parse_all_records(&vol, &bs, &mft_runs, opts.chunk_bytes, opts.progress)?;

    // 4. Build the final RawEntry vector.
    let entries = build_entries(parsed, root.to_path_buf());

    Ok(ScanVolumeOutcome {
        scan: RawScan {
            entries,
            root_path: root.to_path_buf(),
            errors: 0,
            backend: ScannerBackend::Mft,
        },
        volume_serial: serial,
        usn,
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
    progress: Option<Sender<ScanProgress>>,
) -> Result<Vec<ParseResult>, NtfsError> {
    let bytes_per_cluster = bs.bytes_per_cluster();
    let record_size = bs.bytes_per_mft_record as usize;
    // Snap chunk size down to a multiple of record_size to keep the
    // record-extraction loop trivial.
    let chunk_bytes = ((chunk_bytes as usize) / record_size) * record_size;
    let chunk_bytes = chunk_bytes.max(record_size);
    let mut buf = vec![0u8; chunk_bytes];

    let mut out: Vec<ParseResult> = Vec::with_capacity(64_000);

    // Atomic progress counters shared with the ticker. Bumped on every
    // user-visible record we parse out.
    let stats = Arc::new(ProgressStats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let ticker = progress.map(|tx| spawn_ticker(Arc::clone(&stats), Arc::clone(&stop), tx));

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
            let before = out.len();
            for i in (0..usable).step_by(record_size) {
                let record_buf = &mut buf[i..i + record_size];
                process_record(
                    record_buf,
                    bs,
                    runs,
                    vol,
                    absolute_record_index,
                    &mut out,
                );
                absolute_record_index += 1;
            }
            // Aggregate this chunk's additions in one go — cheaper than
            // bumping atomics per record.
            for r in &out[before..] {
                if r.is_dir {
                    stats.dirs_seen.fetch_add(1, Ordering::Relaxed);
                } else {
                    stats.files_seen.fetch_add(1, Ordering::Relaxed);
                    stats.bytes_seen.fetch_add(r.size, Ordering::Relaxed);
                }
            }
            offset += got as u64;
            bytes_left -= got as u64;
        }
    }

    stop.store(true, Ordering::Relaxed);
    if let Some(t) = ticker {
        let _ = t.join();
    }

    Ok(out)
}

#[derive(Default)]
#[allow(clippy::struct_field_names)]
struct ProgressStats {
    files_seen: AtomicU64,
    dirs_seen: AtomicU64,
    bytes_seen: AtomicU64,
}

fn spawn_ticker(
    stats: Arc<ProgressStats>,
    stop: Arc<AtomicBool>,
    tx: Sender<ScanProgress>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        loop {
            let snap = ScanProgress {
                files_seen: stats.files_seen.load(Ordering::Relaxed),
                dirs_seen: stats.dirs_seen.load(Ordering::Relaxed),
                bytes_seen: stats.bytes_seen.load(Ordering::Relaxed),
                current_path: None,
            };
            if tx.send(snap).is_err() {
                break;
            }
            if stop.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    })
}

fn process_record(
    record: &mut [u8],
    bs: &BootSector,
    mft_runs: &[DataRun],
    vol: &VolumeHandle,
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
    let Some(fname) = pick_best_file_name(record, header.first_attribute_offset) else {
        return;
    };
    let is_dir = (header.flags & RECORD_IS_DIRECTORY) != 0;

    // Size resolution, in order of preference:
    //   1. Unnamed $DATA in this base record *with real_size > 0*. NTFS
    //      sometimes leaves an empty resident $DATA stub in the base
    //      record for large fragmented files whose real $DATA lives in
    //      an extension record — we must NOT accept that stub as the
    //      authoritative size, or huge files report as zero bytes.
    //   2. Unnamed $DATA in the extension record pointed at by this
    //      record's $ATTRIBUTE_LIST. Common for large fragmented files
    //      where the $DATA's run list won't fit in one MFT record.
    //   3. The $FILE_NAME size hint. Set at create/rename and not
    //      updated on data writes — accurate only for write-once files.
    //   4. The base $DATA's value even if zero (i.e., the file really
    //      is empty and there's nothing better to report).
    let trace = std::env::var_os("BDS_NTFS_TRACE").is_some();
    let has_alist = trace
        && crate::attr::find_attribute_list_attr(record, header.first_attribute_offset)
            .is_some();
    let (size, allocated, source) = if is_dir {
        (0u64, 0u64, "dir")
    } else {
        let base_data = parse_data(record, header.first_attribute_offset);

        if let Some(d) = base_data.as_ref().filter(|d| d.real_size > 0) {
            (d.real_size, d.allocated_size.max(d.real_size), "base")
        } else if let Some(sa) = read_size_from_extension(
            record,
            header.first_attribute_offset,
            bs,
            mft_runs,
            vol,
        ) {
            (sa.0, sa.1, "ext")
        } else if fname.real_size_hint > 0 {
            let s = fname.real_size_hint;
            let a = fname.alloc_size_hint.max(s);
            (s, a, "hint")
        } else if let Some(d) = base_data {
            (d.real_size, d.allocated_size.max(d.real_size), "base_zero")
        } else {
            (0, 0, "none")
        }
    };
    if trace && has_alist && !is_dir {
        let alist_attr = crate::attr::find_attribute_list_attr(
            record,
            header.first_attribute_offset,
        );
        let alist_resident =
            alist_attr.is_some_and(|b| b.get(8).copied() == Some(0));
        let entries = read_attribute_list(record, header.first_attribute_offset, bs, vol);
        eprintln!(
            "TRACE frn={} name={:?} size={} source={} alist_resident={} entries={}",
            record_index,
            fname.name,
            size,
            source,
            alist_resident,
            entries.len(),
        );
    }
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

/// Compute the byte offset of the MFT record numbered `frn`, mapping
/// through the MFT's own data runs. Returns `None` if the offset would
/// fall in a sparse hole or past the end of the MFT.
fn byte_offset_of_record(
    frn: u64,
    runs: &[DataRun],
    record_size: u32,
    bytes_per_cluster: u64,
) -> Option<u64> {
    let target = frn.checked_mul(u64::from(record_size))?;
    let mut acc: u64 = 0;
    for run in runs {
        let run_bytes = run.cluster_count.checked_mul(bytes_per_cluster)?;
        if target < acc + run_bytes {
            let off_in_run = target - acc;
            return run
                .start_lcn
                .map(|lcn| lcn * bytes_per_cluster + off_in_run);
        }
        acc += run_bytes;
    }
    None
}

/// Read this record's `$ATTRIBUTE_LIST` entries. Handles both the
/// resident form (parsed inline) and the non-resident form (data
/// runs are followed off-volume to read the actual list bytes).
fn read_attribute_list(
    record: &[u8],
    first_attr_offset: u16,
    bs: &BootSector,
    vol: &VolumeHandle,
) -> Vec<AttributeListEntry> {
    let Some(attr_bytes) = find_attribute_list_attr(record, first_attr_offset) else {
        return Vec::new();
    };
    if attr_bytes.len() < 22 {
        return Vec::new();
    }
    let non_resident = attr_bytes[8] != 0;
    if !non_resident {
        return parse_attribute_list(attr_bytes);
    }

    // Non-resident: read the run-list and concatenate the bytes it
    // points to into one blob, then parse that blob.
    if attr_bytes.len() < 56 {
        return Vec::new();
    }
    let runs_offset = boot::le_u16(&attr_bytes[32..34]) as usize;
    let real_size = boot::le_u64(&attr_bytes[48..56]);
    if runs_offset >= attr_bytes.len() || real_size == 0 {
        return Vec::new();
    }
    let Ok(runs) = parse_data_runs(&attr_bytes[runs_offset..]) else {
        return Vec::new();
    };
    let mut blob: Vec<u8> = Vec::with_capacity(real_size as usize);
    let bytes_per_cluster = bs.bytes_per_cluster();
    let sector = bs.bytes_per_sector as usize;
    for run in &runs {
        let still_needed = (real_size as usize).saturating_sub(blob.len());
        if still_needed == 0 {
            break;
        }
        let run_bytes = run.cluster_count.saturating_mul(bytes_per_cluster) as usize;
        let want = std::cmp::min(run_bytes, still_needed);
        if let Some(start_lcn) = run.start_lcn {
            let off = start_lcn * bytes_per_cluster;
            let read_len = sector_aligned_read_len(want, run_bytes, sector);
            let mut tmp = vec![0u8; read_len];
            if vol.read_at(off, &mut tmp).is_err() {
                return Vec::new();
            }
            let copy_len = want.min(tmp.len());
            blob.extend_from_slice(&tmp[..copy_len]);
        } else {
            // Sparse — zero-fill.
            blob.resize(blob.len() + want, 0);
        }
    }
    parse_attribute_list_body(&blob)
}

/// Round `want` up to a multiple of `sector`, capped at `run_bytes`.
///
/// Raw-volume reads (`\\.\X:`) require **both** offset *and length* to
/// be a multiple of the disk sector size, regardless of
/// `FILE_FLAG_NO_BUFFERING`. Asking for a non-sector-aligned byte
/// count fails with `ERROR_INVALID_PARAMETER` (87). Anywhere we read
/// an arbitrary byte count off the volume (e.g. a non-resident
/// `$ATTRIBUTE_LIST` blob whose `real_size` isn't a multiple of 512)
/// we must round up, read into a slightly bigger buffer, then slice
/// to the exact size we wanted. Capping at `run_bytes` keeps us from
/// overshooting the current extent's allocation.
fn sector_aligned_read_len(want: usize, run_bytes: usize, sector: usize) -> usize {
    debug_assert!(sector > 0);
    want.next_multiple_of(sector).min(run_bytes)
}


/// If this record has an `$ATTRIBUTE_LIST` and the unnamed `$DATA`
/// lives in one of its extension records, fetch that record and
/// parse the real size out of it. Returns `(real_size, allocated)`.
fn read_size_from_extension(
    record: &[u8],
    first_attr_offset: u16,
    bs: &BootSector,
    mft_runs: &[DataRun],
    vol: &VolumeHandle,
) -> Option<(u64, u64)> {
    let entries = read_attribute_list(record, first_attr_offset, bs, vol);
    if entries.is_empty() {
        return None;
    }
    // The size lives on the *unnamed* $DATA entry starting at VCN 0
    // (the head of the run list). Files downloaded from the internet
    // pick up a named $DATA stream (`Zone.Identifier`, Mark of the
    // Web). NTFS doesn't guarantee that the unnamed stream's entry
    // appears first, so we must filter by name_length explicitly —
    // otherwise we follow the link to Zone.Identifier's extension,
    // find nothing useful there, and the file ends up reported as
    // zero bytes.
    let head = entries
        .iter()
        .find(|e| {
            e.type_code == ATTR_DATA && e.starting_vcn == 0 && e.name_length == 0
        })?;

    let offset = byte_offset_of_record(
        head.extension_frn,
        mft_runs,
        bs.bytes_per_mft_record,
        bs.bytes_per_cluster(),
    )?;
    let mut ext_buf = vec![0u8; bs.bytes_per_mft_record as usize];
    vol.read_at(offset, &mut ext_buf).ok()?;
    if &ext_buf[0..4] != b"FILE" {
        return None;
    }
    let ext_header = parse_header(&ext_buf).ok()?;
    apply_fixup(
        &mut ext_buf,
        ext_header.usa_offset,
        ext_header.usa_count,
        bs.bytes_per_sector,
    )
    .ok()?;
    let data = parse_data(&ext_buf, ext_header.first_attribute_offset)?;
    Some((data.real_size, data.allocated_size.max(data.real_size)))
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
        frn: ROOT_FRN,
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
                frn: r.frn,
            });
            frn_to_entry.insert(r.frn, new_idx);
            if r.is_dir {
                queue.push_back(r.frn);
            }
        }
    }

    entries
}

#[cfg(test)]
mod tests {
    use super::sector_aligned_read_len;

    #[test]
    fn already_aligned_unchanged() {
        assert_eq!(sector_aligned_read_len(4096, 8192, 512), 4096);
        assert_eq!(sector_aligned_read_len(512, 4096, 512), 512);
    }

    #[test]
    fn unaligned_rounds_up_to_sector() {
        // The Harry Potter Prisoner of Azkaban regression case:
        // 4736-byte $ATTRIBUTE_LIST inside an 8192-byte (2-cluster)
        // extent on a 512-byte-sector volume. Pre-fix this failed
        // with ERROR_INVALID_PARAMETER.
        assert_eq!(sector_aligned_read_len(4736, 8192, 512), 5120);
        assert_eq!(sector_aligned_read_len(100, 4096, 512), 512);
    }

    #[test]
    fn capped_at_run_bytes() {
        // Rounding up would exceed the extent — clamp.
        assert_eq!(sector_aligned_read_len(4000, 4096, 512), 4096);
        assert_eq!(sector_aligned_read_len(8000, 8192, 512), 8192);
    }

    #[test]
    fn larger_sector_sizes() {
        // 4K-native disks: 4096-byte sectors.
        assert_eq!(sector_aligned_read_len(100, 16_384, 4096), 4096);
        assert_eq!(sector_aligned_read_len(4096, 16_384, 4096), 4096);
        assert_eq!(sector_aligned_read_len(4097, 16_384, 4096), 8192);
    }
}

