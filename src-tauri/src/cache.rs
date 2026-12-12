//! Schema-versioned on-disk scan cache for instant CoreClean startup.
//!
//! A completed `$MFT` scan (or an incremental USN replay) persists its contiguous
//! arenas, volume identity, and USN journal cursor in one compact binary file per
//! volume. Startup validates the schema, the volume serial number, and the journal
//! cursor before the cached index is trusted; anything stale is discarded so the
//! caller falls back to a full raw MFT scan.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::incremental::UsnJournalData;
use crate::mft::{FileNode, VolumeIndex};

/// Eight-byte file signature of a CoreClean scan cache.
pub const SCAN_CACHE_MAGIC: &[u8; 8] = b"CCIDXC01";

/// Current cache schema version; a mismatch invalidates the whole file.
pub const SCAN_CACHE_SCHEMA_VERSION: u32 = 1;

/// Cache file extension used under the CoreClean local app-data cache folder.
pub const SCAN_CACHE_EXTENSION: &str = "ccidx";

/// Upper bound accepted for a cached MFT node array (defensive decode limit).
pub const MAX_CACHED_NODES: u64 = 16_000_000;

/// Upper bound accepted for a cached filename arena (defensive decode limit).
pub const MAX_CACHED_ARENA_BYTES: u64 = 1 << 31;

/// Explicit little-endian wire size of one cached `FileNode` record.
///
/// `FileNode` is 22 bytes of payload plus 2 bytes of alignment padding, so the cache
/// serializes its fields explicitly instead of relying on the in-memory layout.
pub const FILE_NODE_WIRE_BYTES: usize = 24;

/// One decoded, schema-validated cache file.
#[derive(Debug)]
pub struct CachedScanIndex {
    pub schema_version: u32,
    pub index: VolumeIndex,
    pub saved_unix: i64,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_node(out: &mut Vec<u8>, node: &FileNode) {
    push_u64(out, node.size);
    push_u32(out, node.parent_frn);
    push_u32(out, node.name_offset);
    push_u16(out, node.name_len);
    push_u16(out, node.flags);
    push_u16(out, node.sequence);
    push_u16(out, 0);
}

fn decode_node(bytes: &[u8]) -> FileNode {
    let read_u16 =
        |offset: usize| -> u16 { u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) };
    let read_u32 = |offset: usize| -> u32 {
        u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ])
    };
    let mut size_bytes = [0u8; 8];
    size_bytes.copy_from_slice(&bytes[..8]);
    FileNode {
        size: u64::from_le_bytes(size_bytes),
        parent_frn: read_u32(8),
        name_offset: read_u32(12),
        name_len: read_u16(16),
        flags: read_u16(18),
        sequence: read_u16(20),
    }
}

/// Serializes one volume index into the cache wire format.
#[must_use]
pub fn encode_scan_cache(index: &VolumeIndex, saved_unix: i64) -> Vec<u8> {
    let root_bytes = index.volume_root.as_bytes();
    let mut out = Vec::with_capacity(
        8 + 4
            + 2
            + root_bytes.len()
            + 8 * 8
            + index.nodes.len() * FILE_NODE_WIRE_BYTES
            + index.name_arena.len(),
    );
    out.extend_from_slice(SCAN_CACHE_MAGIC);
    push_u32(&mut out, SCAN_CACHE_SCHEMA_VERSION);
    push_u16(
        &mut out,
        u16::try_from(root_bytes.len()).unwrap_or(u16::MAX),
    );
    out.extend_from_slice(root_bytes);
    push_u32(&mut out, index.volume_serial);
    push_u64(&mut out, index.journal_id);
    push_i64(&mut out, index.journal_next_usn);
    push_i64(&mut out, saved_unix);
    push_u64(&mut out, index.elapsed_ms);
    push_u64(&mut out, index.total_files);
    push_u64(&mut out, index.total_dirs);
    push_u64(&mut out, index.total_bytes);
    push_u64(&mut out, index.nodes.len() as u64);
    push_u64(&mut out, index.name_arena.len() as u64);
    for node in &index.nodes {
        encode_node(&mut out, node);
    }
    out.extend_from_slice(&index.name_arena);
    out
}

struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| String::from("The scan cache header overflows its buffer."))?;
        let slice = self.data.get(self.position..end).ok_or_else(|| {
            String::from("The scan cache file is truncated before its declared payload.")
        })?;
        self.position = end;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16, String> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(array))
    }

    fn i64(&mut self) -> Result<i64, String> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(i64::from_le_bytes(array))
    }
}

/// Decodes and validates one cache payload. Any structural mismatch is an error.
pub fn decode_scan_cache(bytes: &[u8]) -> Result<CachedScanIndex, String> {
    let mut cursor = Cursor::new(bytes);
    let magic = cursor.take(8)?;
    if magic != SCAN_CACHE_MAGIC {
        return Err(String::from(
            "The scan cache signature does not match the CoreClean index format.",
        ));
    }
    let schema_version = cursor.u32()?;
    if schema_version != SCAN_CACHE_SCHEMA_VERSION {
        return Err(format!(
            "The scan cache schema version {schema_version} does not match the expected version {SCAN_CACHE_SCHEMA_VERSION}."
        ));
    }
    let root_len = usize::from(cursor.u16()?);
    let volume_root = String::from_utf8(cursor.take(root_len)?.to_vec())
        .map_err(|_| String::from("The scan cache volume root is not valid UTF-8."))?;
    if volume_root.is_empty() {
        return Err(String::from("The scan cache volume root is empty."));
    }
    let volume_serial = cursor.u32()?;
    let journal_id = cursor.u64()?;
    let journal_next_usn = cursor.i64()?;
    let saved_unix = cursor.i64()?;
    let elapsed_ms = cursor.u64()?;
    let total_files = cursor.u64()?;
    let total_dirs = cursor.u64()?;
    let total_bytes = cursor.u64()?;
    let node_count = cursor.u64()?;
    let arena_len = cursor.u64()?;
    if node_count > MAX_CACHED_NODES {
        return Err(format!(
            "The scan cache declares {node_count} MFT nodes, above the {MAX_CACHED_NODES} limit."
        ));
    }
    if arena_len > MAX_CACHED_ARENA_BYTES {
        return Err(format!(
            "The scan cache declares a {arena_len}-byte name arena, above the {MAX_CACHED_ARENA_BYTES}-byte limit."
        ));
    }
    let node_count = usize::try_from(node_count)
        .map_err(|_| String::from("The scan cache node count does not fit this platform."))?;
    let arena_len = usize::try_from(arena_len)
        .map_err(|_| String::from("The scan cache arena length does not fit this platform."))?;
    let node_bytes = cursor.take(
        node_count
            .checked_mul(FILE_NODE_WIRE_BYTES)
            .ok_or_else(|| String::from("The scan cache node payload overflows."))?,
    )?;
    let nodes: Vec<FileNode> = node_bytes
        .as_chunks::<FILE_NODE_WIRE_BYTES>()
        .0
        .iter()
        .map(|record| decode_node(record))
        .collect();
    let name_arena = cursor.take(arena_len)?.to_vec();
    if cursor.position != bytes.len() {
        return Err(String::from(
            "The scan cache file carries trailing bytes beyond its declared payload.",
        ));
    }
    if nodes.is_empty() {
        return Err(String::from("The scan cache holds no MFT records."));
    }
    for node in &nodes {
        if node.name_offset as usize + node.name_len as usize > name_arena.len() {
            return Err(String::from(
                "The scan cache contains a filename range outside its arena.",
            ));
        }
    }
    Ok(CachedScanIndex {
        schema_version,
        index: VolumeIndex {
            volume_root,
            volume_serial,
            nodes,
            name_arena,
            total_files,
            total_dirs,
            total_bytes,
            elapsed_ms,
            journal_id,
            journal_next_usn,
        },
        saved_unix,
    })
}

/// Returns the per-volume cache file path under the CoreClean local app-data folder.
#[must_use]
pub fn cache_file_path(volume_serial: u32) -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("CoreClean").join("Cache").join(format!(
        "index_cache_{volume_serial:08X}.{SCAN_CACHE_EXTENSION}"
    ))
}

fn roots_match(left: &str, right: &str) -> bool {
    let normalize = |value: &str| -> String {
        let mut trimmed = value.trim().replace('/', "\\");
        if trimmed.len() == 2 && trimmed.ends_with(':') {
            trimmed.push('\\');
        }
        while trimmed.len() > 3 && trimmed.ends_with('\\') {
            trimmed.pop();
        }
        trimmed.to_ascii_uppercase()
    };
    normalize(left) == normalize(right)
}

/// Returns `true` when the cached USN cursor can still be replayed against the live journal.
#[must_use]
pub fn cache_cursor_is_valid(index: &VolumeIndex, journal: Option<&UsnJournalData>) -> bool {
    if index.journal_id == 0 || index.journal_next_usn <= 0 {
        return true;
    }
    let Some(journal) = journal else {
        return false;
    };
    journal.journal_id == index.journal_id
        && index.journal_next_usn >= journal.first_usn
        && index.journal_next_usn <= journal.next_usn
}

/// Persists the current index for its volume, replacing any earlier cache file.
pub fn save_scan_cache(index: &VolumeIndex) -> Result<PathBuf, String> {
    let path = cache_file_path(index.volume_serial);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("Failed to create the scan cache folder: {error}"))?;
    }
    let payload = encode_scan_cache(index, unix_now());
    let temporary = path.with_extension("ccidx.tmp");
    std::fs::write(&temporary, &payload)
        .map_err(|error| format!("Failed to write the scan cache: {error}"))?;
    let _ = std::fs::remove_file(&path);
    std::fs::rename(&temporary, &path)
        .map_err(|error| format!("Failed to publish the scan cache: {error}"))?;
    Ok(path)
}

/// Removes a cached index for one volume serial number.
pub fn discard_scan_cache(volume_serial: u32) {
    let _ = std::fs::remove_file(cache_file_path(volume_serial));
}

/// Loads a cache for `volume_root` only when schema, identity, and journal cursor all validate.
pub fn load_scan_cache(volume_root: &str) -> Result<Option<CachedScanIndex>, String> {
    let serial = match crate::identity::volume_serial_for_root(volume_root) {
        Ok(serial) => serial,
        Err(_) => return Ok(None),
    };
    let path = cache_file_path(serial);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "Failed to read the cached NTFS index at '{}': {error}",
                path.display()
            ))
        }
    };
    let cached = match decode_scan_cache(&bytes) {
        Ok(cached) => cached,
        Err(_) => {
            discard_scan_cache(serial);
            return Ok(None);
        }
    };
    if cached.index.volume_serial != serial || !roots_match(&cached.index.volume_root, volume_root)
    {
        discard_scan_cache(serial);
        return Ok(None);
    }
    let journal = crate::incremental::query_journal(volume_root).ok();
    if !cache_cursor_is_valid(&cached.index, journal.as_ref()) {
        discard_scan_cache(serial);
        return Ok(None);
    }
    Ok(Some(cached))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mft::{NODE_FLAG_DIR, NODE_FLAG_IN_USE, NTFS_ROOT_FRN};

    fn sample_index() -> VolumeIndex {
        let mut nodes = vec![FileNode::default(); 8];
        nodes[NTFS_ROOT_FRN as usize] = FileNode {
            size: 4096,
            parent_frn: NTFS_ROOT_FRN,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            sequence: 1,
            ..FileNode::default()
        };
        let name = b"cache_01.tmp";
        nodes[7] = FileNode {
            size: 4096,
            parent_frn: NTFS_ROOT_FRN,
            name_offset: 0,
            name_len: name.len() as u16,
            flags: NODE_FLAG_IN_USE,
            sequence: 3,
        };
        VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena: name.to_vec(),
            total_files: 1,
            total_dirs: 1,
            total_bytes: 4096,
            elapsed_ms: 42,
            journal_id: 7,
            journal_next_usn: 1_024,
        }
    }

    #[test]
    fn scan_cache_round_trips_arenas_and_cursor() {
        let index = sample_index();
        let payload = encode_scan_cache(&index, 1_700_000_000);
        let decoded = decode_scan_cache(&payload).expect("cache decodes");
        assert_eq!(decoded.schema_version, SCAN_CACHE_SCHEMA_VERSION);
        assert_eq!(decoded.saved_unix, 1_700_000_000);
        assert_eq!(decoded.index.volume_root, index.volume_root);
        assert_eq!(decoded.index.volume_serial, index.volume_serial);
        assert_eq!(decoded.index.nodes, index.nodes);
        assert_eq!(decoded.index.name_arena, index.name_arena);
        assert_eq!(decoded.index.journal_id, 7);
        assert_eq!(decoded.index.journal_next_usn, 1_024);
        assert_eq!(decoded.index.total_bytes, 4096);
        assert_eq!(decoded.index.node_name(7), "cache_01.tmp");
    }

    #[test]
    fn scan_cache_rejects_foreign_signature_schema_and_truncation() {
        let mut payload = encode_scan_cache(&sample_index(), 1);
        payload[0] ^= 0xFF;
        assert!(decode_scan_cache(&payload).is_err());

        let mut payload = encode_scan_cache(&sample_index(), 1);
        payload[8..12].copy_from_slice(&(SCAN_CACHE_SCHEMA_VERSION + 1).to_le_bytes());
        let error = decode_scan_cache(&payload).expect_err("schema mismatch must be rejected");
        assert!(error.contains("schema version"));

        let payload = encode_scan_cache(&sample_index(), 1);
        assert!(decode_scan_cache(&payload[..payload.len() - 3]).is_err());
    }

    #[test]
    fn scan_cache_rejects_node_ranges_outside_the_name_arena() {
        let mut index = sample_index();
        index.nodes[7].name_len = u16::MAX;
        let payload = encode_scan_cache(&index, 1);
        let error = decode_scan_cache(&payload).expect_err("dangling name range must be rejected");
        assert!(error.contains("filename range"));
    }

    #[test]
    fn journal_cursor_validation_detects_wrap_and_recreation() {
        let mut index = sample_index();
        let live = UsnJournalData {
            journal_id: 7,
            first_usn: 512,
            next_usn: 2_048,
            ..UsnJournalData::default()
        };
        assert!(cache_cursor_is_valid(&index, Some(&live)));

        let wrapped = UsnJournalData {
            first_usn: 4_096,
            ..live
        };
        assert!(!cache_cursor_is_valid(&index, Some(&wrapped)));

        let recreated = UsnJournalData {
            journal_id: 8,
            ..live
        };
        assert!(!cache_cursor_is_valid(&index, Some(&recreated)));
        assert!(!cache_cursor_is_valid(&index, None));

        index.journal_id = 0;
        assert!(cache_cursor_is_valid(&index, None));
    }

    #[test]
    fn volume_root_comparison_ignores_case_and_trailing_separators() {
        assert!(roots_match("c:\\", "C:\\"));
        assert!(roots_match("C:", "C:\\"));
        assert!(roots_match("C:/", "C:\\"));
        assert!(!roots_match("C:\\", "D:\\"));
    }
}
