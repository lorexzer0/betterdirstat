//! NTFS attribute parsing.
//!
//! Only the bits we need: header navigation, `$FILE_NAME` (0x30), and
//! `$DATA` (0x80). We also detect `$ATTRIBUTE_LIST` (0x20) so the
//! orchestrator can skip records that need it (~rare; v1 punts on those).

use crate::boot::{le_u16, le_u32, le_u64};

pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTR_FILE_NAME: u32 = 0x30;
pub const ATTR_DATA: u32 = 0x80;
pub const ATTR_END: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileNameNamespace {
    Posix,
    Win32,
    Dos,
    Win32AndDos,
}

impl FileNameNamespace {
    fn from(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Posix),
            1 => Some(Self::Win32),
            2 => Some(Self::Dos),
            3 => Some(Self::Win32AndDos),
            _ => None,
        }
    }

    /// Higher = more preferred when a record has multiple $FILE_NAMEs
    /// (one per hardlink namespace).
    fn rank(self) -> u8 {
        match self {
            Self::Win32AndDos => 4,
            Self::Win32 => 3,
            Self::Posix => 2,
            Self::Dos => 1, // 8.3 alias — last resort
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileNameAttr {
    pub parent_frn: u64,
    pub mtime_filetime: u64,
    /// Allocated size as reported by $FILE_NAME (often stale; prefer $DATA).
    pub alloc_size_hint: u64,
    /// Real size as reported by $FILE_NAME (often stale; prefer $DATA).
    pub real_size_hint: u64,
    pub attrs: u32,
    pub name: String,
    pub namespace: FileNameNamespace,
}

#[derive(Debug, Clone, Copy)]
pub struct DataAttr {
    /// Logical file size in bytes.
    pub real_size: u64,
    /// On-disk allocated size in bytes (cluster-rounded).
    pub allocated_size: u64,
    pub is_compressed: bool,
    pub is_sparse: bool,
    pub non_resident: bool,
}

/// Iterator over a record's attributes. Yields the raw type + slice
/// for each attribute. Callers parse the body based on type.
pub struct AttrIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> AttrIter<'a> {
    pub fn new(record: &'a [u8], first_attr_offset: u16) -> Self {
        let pos = first_attr_offset as usize;
        Self { buf: record, pos }
    }
}

pub struct Attribute<'a> {
    pub type_code: u32,
    pub non_resident: bool,
    /// Full attribute slice (header + body), bounded by attr length.
    pub bytes: &'a [u8],
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = Attribute<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        // Need at least 8 bytes for type+length to know if we should stop.
        if self.pos + 8 > self.buf.len() {
            return None;
        }
        let type_code = le_u32(&self.buf[self.pos..self.pos + 4]);
        if type_code == ATTR_END {
            return None;
        }
        let total_len = le_u32(&self.buf[self.pos + 4..self.pos + 8]) as usize;
        // Minimum attribute header is 16 bytes (common part).
        if total_len < 16 || self.pos + total_len > self.buf.len() {
            return None;
        }
        let non_resident = self.buf[self.pos + 8] != 0;
        let bytes = &self.buf[self.pos..self.pos + total_len];
        self.pos += total_len;
        Some(Attribute {
            type_code,
            non_resident,
            bytes,
        })
    }
}

/// True if this record has an `$ATTRIBUTE_LIST` attribute. Those records
/// have their attributes split across multiple MFT entries; callers
/// must follow `parse_attribute_list` to find the extension records.
pub fn has_attribute_list(record: &[u8], first_attr_offset: u16) -> bool {
    AttrIter::new(record, first_attr_offset).any(|a| a.type_code == ATTR_ATTRIBUTE_LIST)
}

/// One entry of an `$ATTRIBUTE_LIST`. Tells us which extension MFT
/// record holds a given attribute, and from which VCN it starts.
#[derive(Debug, Clone, Copy)]
pub struct AttributeListEntry {
    pub type_code: u32,
    pub starting_vcn: u64,
    /// Low 48 bits of the MFT reference of the extension record that
    /// holds this attribute.
    pub extension_frn: u64,
    /// Attribute name length, in u16 chars. 0 = unnamed (the main
    /// stream). Non-zero means it's an alternate data stream like
    /// `Zone.Identifier` — *not* the file's primary `$DATA`.
    pub name_length: u8,
}

/// Parse the body bytes of an `$ATTRIBUTE_LIST` (i.e. the value, not
/// the attribute header) into a list of entries.
pub fn parse_attribute_list_body(body: &[u8]) -> Vec<AttributeListEntry> {
    let mut entries = Vec::with_capacity(8);
    let mut pos = 0;
    while pos + 26 <= body.len() {
        let type_code = le_u32(&body[pos..pos + 4]);
        let record_length = le_u16(&body[pos + 4..pos + 6]) as usize;
        let name_length = body[pos + 6];
        // Per spec record_length is 8-byte aligned and ≥ 0x18.
        if record_length < 0x18 || pos + record_length > body.len() {
            break;
        }
        let starting_vcn = le_u64(&body[pos + 8..pos + 16]);
        let extension_frn = le_u64(&body[pos + 16..pos + 24]) & 0x0000_FFFF_FFFF_FFFF;
        entries.push(AttributeListEntry {
            type_code,
            starting_vcn,
            extension_frn,
            name_length,
        });
        pos += record_length;
    }
    entries
}

/// Parse a resident `$ATTRIBUTE_LIST` attribute. Returns empty if the
/// attribute is non-resident — callers must read the run-list off
/// the volume in that case (see `scanner::read_attribute_list`).
pub fn parse_attribute_list(attr_bytes: &[u8]) -> Vec<AttributeListEntry> {
    if attr_bytes.len() < 22 || attr_bytes[8] != 0 {
        return Vec::new();
    }
    let value_length = le_u32(&attr_bytes[16..20]) as usize;
    let value_offset = le_u16(&attr_bytes[20..22]) as usize;
    if value_offset.saturating_add(value_length) > attr_bytes.len() {
        return Vec::new();
    }
    parse_attribute_list_body(&attr_bytes[value_offset..value_offset + value_length])
}

/// Find the `$ATTRIBUTE_LIST` attribute in `record` and return its
/// raw bytes (header + body). Returns `None` if absent.
pub fn find_attribute_list_attr(record: &[u8], first_attr_offset: u16) -> Option<&[u8]> {
    AttrIter::new(record, first_attr_offset)
        .find(|a| a.type_code == ATTR_ATTRIBUTE_LIST)
        .map(|a| a.bytes)
}

/// Parse a `$FILE_NAME` attribute body. The attribute is always
/// resident; we already know the body offset and length from the
/// resident-attribute header.
pub fn parse_file_name(attr_bytes: &[u8]) -> Option<FileNameAttr> {
    // Resident header layout: value_length at 16..20, value_offset at 20..22.
    if attr_bytes.len() < 22 {
        return None;
    }
    let value_length = le_u32(&attr_bytes[16..20]) as usize;
    let value_offset = le_u16(&attr_bytes[20..22]) as usize;
    if value_offset + value_length > attr_bytes.len() {
        return None;
    }
    let body = &attr_bytes[value_offset..value_offset + value_length];
    if body.len() < 66 {
        return None;
    }
    let parent_frn = le_u64(&body[0..8]) & 0x0000_FFFF_FFFF_FFFF;
    let mtime_filetime = le_u64(&body[24..32]);
    let alloc_size_hint = le_u64(&body[40..48]);
    let real_size_hint = le_u64(&body[48..56]);
    let attrs = le_u32(&body[56..60]);
    let name_len_chars = body[64] as usize;
    let namespace_byte = body[65];
    let namespace = FileNameNamespace::from(namespace_byte)?;
    let name_bytes = 66 + name_len_chars * 2;
    if name_bytes > body.len() {
        return None;
    }
    let utf16: Vec<u16> = (0..name_len_chars)
        .map(|i| le_u16(&body[66 + i * 2..66 + i * 2 + 2]))
        .collect();
    let name = String::from_utf16_lossy(&utf16);
    Some(FileNameAttr {
        parent_frn,
        mtime_filetime,
        alloc_size_hint,
        real_size_hint,
        attrs,
        name,
        namespace,
    })
}

/// Pick the "best" `$FILE_NAME` from a record. Records can have
/// multiple — one per filename namespace and one per hardlink. Prefer
/// the highest namespace rank; ties broken by first-seen.
pub fn pick_best_file_name(record: &[u8], first_attr_offset: u16) -> Option<FileNameAttr> {
    let mut best: Option<FileNameAttr> = None;
    for attr in AttrIter::new(record, first_attr_offset) {
        if attr.type_code != ATTR_FILE_NAME || attr.non_resident {
            continue;
        }
        let Some(fname) = parse_file_name(attr.bytes) else {
            continue;
        };
        let take = match &best {
            None => true,
            Some(b) => fname.namespace.rank() > b.namespace.rank(),
        };
        if take {
            best = Some(fname);
        }
    }
    best
}

/// Parse the (unnamed) `$DATA` attribute. Records can have multiple
/// `$DATA`s (e.g. alternate data streams); we want the unnamed one
/// for file size.
pub fn parse_data(record: &[u8], first_attr_offset: u16) -> Option<DataAttr> {
    for attr in AttrIter::new(record, first_attr_offset) {
        if attr.type_code != ATTR_DATA {
            continue;
        }
        // Skip named $DATAs (alternate streams) — they don't represent
        // the file's primary size.
        let name_length = attr.bytes.get(9).copied().unwrap_or(0);
        if name_length != 0 {
            continue;
        }
        let flags = le_u16(&attr.bytes[12..14]);
        let is_compressed = flags & 0x0001 != 0;
        let is_sparse = flags & 0x8000 != 0;
        if attr.non_resident {
            // Non-resident extended header:
            // starting_vcn=16..24, alloc=40..48, real=48..56
            if attr.bytes.len() < 56 {
                continue;
            }
            // Skip continuation segments — only the head ($DATA whose
            // starting VCN is 0) carries the authoritative real_size
            // for the whole attribute. Encountered when an extension
            // record contains both head and continuation segments.
            let starting_vcn = le_u64(&attr.bytes[16..24]);
            if starting_vcn != 0 {
                continue;
            }
            let allocated_size = le_u64(&attr.bytes[40..48]);
            let real_size = le_u64(&attr.bytes[48..56]);
            return Some(DataAttr {
                real_size,
                allocated_size,
                is_compressed,
                is_sparse,
                non_resident: true,
            });
        }
        // Resident: value_length is at 16..20.
        if attr.bytes.len() < 20 {
            return None;
        }
        let value_length = u64::from(le_u32(&attr.bytes[16..20]));
        return Some(DataAttr {
            real_size: value_length,
            allocated_size: value_length, // small files: alloc ≈ size
            is_compressed,
            is_sparse,
            non_resident: false,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tiny synthetic MFT record with one $FILE_NAME attribute.
    /// The header isn't fully realistic but is enough to exercise the
    /// attribute iterator + parser.
    fn build_record_with_filename(name: &str, ns: u8, parent_frn: u64) -> Vec<u8> {
        let mut record = vec![0u8; 1024];
        // Header: signature "FILE", first_attr_offset at byte 20.
        record[0..4].copy_from_slice(b"FILE");
        let first_attr_offset: u16 = 56;
        record[20..22].copy_from_slice(&first_attr_offset.to_le_bytes());

        // Build a $FILE_NAME attribute starting at offset 56.
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let body_size = 66 + utf16.len() * 2;
        // Resident header is 24 bytes, then body, padded to 8-byte align.
        let body_offset_in_attr: u16 = 24;
        let attr_len = (24 + body_size).next_multiple_of(8);

        let attr_start = first_attr_offset as usize;
        let attr = &mut record[attr_start..attr_start + attr_len];

        // type
        attr[0..4].copy_from_slice(&ATTR_FILE_NAME.to_le_bytes());
        // total length
        attr[4..8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        attr[8] = 0; // resident
        attr[9] = 0; // name length (attr name, not filename)
        attr[10..12].copy_from_slice(&0u16.to_le_bytes()); // name offset
        attr[12..14].copy_from_slice(&0u16.to_le_bytes()); // flags
        attr[14..16].copy_from_slice(&0u16.to_le_bytes()); // attr id
        // resident continuation
        attr[16..20].copy_from_slice(&(body_size as u32).to_le_bytes()); // value length
        attr[20..22].copy_from_slice(&body_offset_in_attr.to_le_bytes());
        attr[22] = 0; // indexed
        attr[23] = 0;

        // body @ offset body_offset_in_attr
        let body = &mut attr[body_offset_in_attr as usize..body_offset_in_attr as usize + body_size];
        body[0..8].copy_from_slice(&parent_frn.to_le_bytes());
        body[40..48].copy_from_slice(&100u64.to_le_bytes()); // alloc hint
        body[48..56].copy_from_slice(&90u64.to_le_bytes()); // real hint
        body[56..60].copy_from_slice(&0u32.to_le_bytes()); // attrs
        body[64] = utf16.len() as u8;
        body[65] = ns;
        for (i, ch) in utf16.iter().enumerate() {
            body[66 + i * 2..66 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
        }

        // End-of-attribute marker right after.
        let end_off = attr_start + attr_len;
        record[end_off..end_off + 4].copy_from_slice(&ATTR_END.to_le_bytes());

        record
    }

    #[test]
    fn picks_win32_over_dos() {
        // Two file_name attrs in one record. Win32 should win.
        let mut record = build_record_with_filename("Hello.txt", 1, 5);
        // Append a second filename (namespace DOS=2) after the first.
        // Easiest: chain by walking attributes manually.
        // Find current end (it's where ATTR_END marker sits) and
        // overwrite the end with a new DOS-namespace filename.
        let first_off: u16 = le_u16(&record[20..22]);
        let mut cursor = first_off as usize;
        loop {
            let t = le_u32(&record[cursor..cursor + 4]);
            if t == ATTR_END {
                break;
            }
            let len = le_u32(&record[cursor + 4..cursor + 8]) as usize;
            cursor += len;
        }
        // Build a DOS variant ("HELLO~1.TXT") at `cursor`.
        let dos = build_record_with_filename("HELLO~1.TXT", 2, 5);
        let dos_first = le_u16(&dos[20..22]) as usize;
        let dos_len = le_u32(&dos[dos_first + 4..dos_first + 8]) as usize;
        record[cursor..cursor + dos_len]
            .copy_from_slice(&dos[dos_first..dos_first + dos_len]);
        record[cursor + dos_len..cursor + dos_len + 4]
            .copy_from_slice(&ATTR_END.to_le_bytes());

        let best = pick_best_file_name(&record, first_off).unwrap();
        assert_eq!(best.name, "Hello.txt");
        assert_eq!(best.namespace, FileNameNamespace::Win32);
        assert_eq!(best.parent_frn, 5);
    }

    #[test]
    fn parse_file_name_basic() {
        let record = build_record_with_filename("readme.md", 1, 42);
        let first_off: u16 = le_u16(&record[20..22]);
        let fname = pick_best_file_name(&record, first_off).unwrap();
        assert_eq!(fname.name, "readme.md");
        assert_eq!(fname.parent_frn, 42);
    }
}
