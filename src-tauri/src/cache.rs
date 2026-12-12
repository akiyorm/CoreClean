//! Schema-versioned on-disk scan cache for instant CoreClean startup.
//!
//! A completed `$MFT` scan (or an incremental USN replay) persists its contiguous
//! arenas, volume identity, and USN journal cursor in one compact binary file per
//! volume. Startup validates the schema, the volume serial number, and the journal
//! cursor before the cached index is trusted; anything stale is a cache miss, so the
//! caller falls back to a full raw MFT scan.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;

use flate2::{write::ZlibEncoder, Compression, Decompress, FlushDecompress, Status};

use crate::incremental::UsnJournalData;
use crate::mft::{FileNode, VolumeIndex};

/// Eight-byte file signature of a CoreClean scan cache.
pub const SCAN_CACHE_MAGIC: &[u8; 8] = b"CCIDXC01";
const COMPRESSED_CACHE_MAGIC: &[u8; 8] = b"CCIDXZ01";
const MAX_DECOMPRESSED_BYTES: u64 =
    MAX_CACHED_NODES * FILE_NODE_WIRE_BYTES as u64 + MAX_CACHED_ARENA_BYTES
        + CACHE_HEADER_BYTES + u16::MAX as u64;
const CACHE_HEADER_BYTES: u64 = 8 + 4 + 2 + 4 + 9 * 8;
const MAX_CACHE_FILE_BYTES: u64 = MAX_DECOMPRESSED_BYTES + MAX_DECOMPRESSED_BYTES / 128 + 1024;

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

// A zlib stream has a bounded 32 KiB history. Pump it into the final arenas
// through fixed-size buffers, checking the actual stream end and checksum.
struct CacheInflater<R> {
    source: R,
    decoder: Decompress,
    remaining: u64,
    finished: bool,
}

impl<R: BufRead> Read for CacheInflater<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.finished || output.is_empty() {
            return Ok(0);
        }
        let limit = output.len().min((self.remaining + 1) as usize);
        loop {
            let input = self.source.fill_buf()?;
            let before_in = self.decoder.total_in();
            let before_out = self.decoder.total_out();
            let status = self.decoder.decompress(input, &mut output[..limit], FlushDecompress::None)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let consumed = (self.decoder.total_in() - before_in) as usize;
            let produced = (self.decoder.total_out() - before_out) as usize;
            self.source.consume(consumed);
            self.remaining = self.remaining.checked_sub(produced as u64)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Cache output exceeds its declared length."))?;
            if status == Status::StreamEnd {
                if self.remaining != 0 || !self.source.fill_buf()?.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "Cache length or zlib trailer is invalid."));
                }
                self.finished = true;
                return Ok(produced);
            }
            if produced > 0 {
                return Ok(produced);
            }
            if consumed == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Compressed cache ended before its checksum."));
            }
        }
    }
}

fn read_array<const N: usize>(source: &mut impl Read) -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    source.read_exact(&mut bytes).map_err(|error| format!("Failed to decode the scan cache: {error}"))?;
    Ok(bytes)
}

fn reserve_cache_space<T>(values: &mut Vec<T>, needed: usize, limit: usize) -> Result<(), String> {
    if needed > values.capacity() {
        let capacity = needed.max(values.capacity().saturating_mul(2)).min(limit);
        values.try_reserve_exact(capacity - values.len())
            .map_err(|error| format!("Failed to allocate the bounded scan cache arena: {error}"))?;
    }
    Ok(())
}

/// Decodes both legacy uncompressed and versioned zlib checkpoints.
pub fn decode_scan_cache(bytes: &[u8]) -> Result<CachedScanIndex, String> {
    decode_scan_cache_from(bytes, bytes.len() as u64)
}

fn decode_scan_cache_from<R: BufRead>(mut source: R, file_len: u64) -> Result<CachedScanIndex, String> {
    if file_len > MAX_CACHE_FILE_BYTES {
        return Err(String::from("The scan cache file exceeds its maximum encoded size."));
    }
    let magic = read_array::<8>(&mut source)?;
    if &magic == COMPRESSED_CACHE_MAGIC {
        let declared_len = u64::from_le_bytes(read_array(&mut source)?);
        if !(CACHE_HEADER_BYTES..=MAX_DECOMPRESSED_BYTES).contains(&declared_len) {
            return Err(String::from("The compressed scan cache declares an invalid decoded size."));
        }
        let mut payload = BufReader::new(CacheInflater {
            source, decoder: Decompress::new(true), remaining: declared_len, finished: false,
        });
        if &read_array::<8>(&mut payload)? != SCAN_CACHE_MAGIC {
            return Err(String::from("The compressed cache contains an invalid index signature."));
        }
        decode_scan_payload(payload, declared_len)
    } else if &magic == SCAN_CACHE_MAGIC {
        decode_scan_payload(source, file_len)
    } else {
        Err(String::from("The scan cache signature does not match the CoreClean index format."))
    }
}

fn decode_scan_payload(mut source: impl Read, expected_len: u64) -> Result<CachedScanIndex, String> {
    let schema_version = u32::from_le_bytes(read_array(&mut source)?);
    if schema_version != SCAN_CACHE_SCHEMA_VERSION {
        return Err(format!(
            "The scan cache schema version {schema_version} does not match the expected version {SCAN_CACHE_SCHEMA_VERSION}."
        ));
    }
    let root_len = usize::from(u16::from_le_bytes(read_array(&mut source)?));
    let mut root = vec![0; root_len];
    source.read_exact(&mut root).map_err(|error| format!("Failed to read the cached volume root: {error}"))?;
    let volume_root = String::from_utf8(root)
        .map_err(|_| String::from("The scan cache volume root is not valid UTF-8."))?;
    crate::mft::normalize_volume_spec(&volume_root)?;
    let volume_serial = u32::from_le_bytes(read_array(&mut source)?);
    let journal_id = u64::from_le_bytes(read_array(&mut source)?);
    let journal_next_usn = i64::from_le_bytes(read_array(&mut source)?);
    let saved_unix = i64::from_le_bytes(read_array(&mut source)?);
    let elapsed_ms = u64::from_le_bytes(read_array(&mut source)?);
    let total_files = u64::from_le_bytes(read_array(&mut source)?);
    let total_dirs = u64::from_le_bytes(read_array(&mut source)?);
    let total_bytes = u64::from_le_bytes(read_array(&mut source)?);
    let node_count = u64::from_le_bytes(read_array(&mut source)?);
    let arena_len = u64::from_le_bytes(read_array(&mut source)?);
    if !(1..=MAX_CACHED_NODES).contains(&node_count) || arena_len > MAX_CACHED_ARENA_BYTES {
        return Err(String::from("The scan cache declares node or filename counts outside the supported bounds."));
    }
    if CACHE_HEADER_BYTES + root_len as u64 + node_count * FILE_NODE_WIRE_BYTES as u64 + arena_len != expected_len {
        return Err(String::from("The scan cache declared length does not match its index layout."));
    }
    if (journal_id == 0 && journal_next_usn != 0) || (journal_id != 0 && journal_next_usn <= 0) {
        return Err(String::from("The scan cache contains an invalid journal baseline."));
    }

    let node_count = node_count as usize;
    let arena_len = arena_len as usize;
    let mut nodes = Vec::new();
    let mut chunk = [0; 64 * 1024];
    while nodes.len() < node_count {
        let count = (chunk.len() / FILE_NODE_WIRE_BYTES).min(node_count - nodes.len());
        let records = &mut chunk[..count * FILE_NODE_WIRE_BYTES];
        source.read_exact(records)
            .map_err(|error| format!("Failed to read the cached nodes: {error}"))?;
        let needed = nodes.len() + count;
        reserve_cache_space(&mut nodes, needed, node_count)?;
        nodes.extend(records.chunks_exact(FILE_NODE_WIRE_BYTES).map(decode_node));
    }
    let mut name_arena = Vec::new();
    while name_arena.len() < arena_len {
        let length = chunk.len().min(arena_len - name_arena.len());
        source.read_exact(&mut chunk[..length])
            .map_err(|error| format!("Failed to read the cached filename arena: {error}"))?;
        let needed = name_arena.len() + length;
        reserve_cache_space(&mut name_arena, needed, arena_len)?;
        name_arena.extend_from_slice(&chunk[..length]);
    }
    let mut end = [0; 1];
    if source.read(&mut end).map_err(|error| format!("Invalid scan cache trailer: {error}"))? != 0 {
        return Err(String::from("The scan cache file carries trailing bytes beyond its declared payload."));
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
        return index.journal_id == 0 && index.journal_next_usn == 0;
    }
    let Some(journal) = journal else {
        return false;
    };
    journal.journal_id == index.journal_id
        && index.journal_next_usn >= journal.first_usn.max(journal.lowest_valid_usn)
        && index.journal_next_usn <= journal.next_usn
}

pub fn compress_scan_cache(payload: &[u8]) -> Result<Vec<u8>, String> {
    write_compressed_cache(Vec::new(), payload)
        .map_err(|error| format!("Failed to compress the scan cache: {error}"))
}

pub fn save_compressed_scan_cache(
    volume_serial: u32,
    compressed: &[u8],
) -> Result<PathBuf, String> {
    let path = cache_file_path(volume_serial);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("Failed to create the scan cache folder: {error}"))?;
    }
    publish_scan_cache(&path, compressed)?;
    Ok(path)
}

fn publish_scan_cache(path: &std::path::Path, compressed: &[u8]) -> Result<(), String> {
    let temporary = path.with_extension(format!("ccidx.{}.tmp", std::process::id()));
    let mut file = std::fs::File::create(&temporary)
        .map_err(|error| format!("Failed to create the scan cache checkpoint: {error}"))?;
    file.write_all(compressed)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("Failed to write the scan cache: {error}"))?;
    drop(file);
    // Rename over the existing file. If publication fails, keep the last usable checkpoint.
    std::fs::rename(&temporary, path)
        .map_err(|error| format!("Failed to publish the scan cache: {error}"))?;
    Ok(())
}

fn write_compressed_cache<W: Write>(mut output: W, payload: &[u8]) -> std::io::Result<W> {
    output.write_all(COMPRESSED_CACHE_MAGIC)?;
    output.write_all(&(payload.len() as u64).to_le_bytes())?;
    let mut encoder = ZlibEncoder::new(output, Compression::fast());
    encoder.write_all(payload)?;
    encoder.finish()
}

pub(crate) fn scan_cache_matches(
    cached: &CachedScanIndex,
    volume_root: &str,
    serial: u32,
    journal: impl FnOnce() -> Option<UsnJournalData>,
) -> bool {
    cached.index.volume_serial == serial && roots_match(&cached.index.volume_root, volume_root)
        && cache_cursor_is_valid(&cached.index, journal().as_ref())
}

/// Loads a validated checkpoint, treating a damaged or stale checkpoint as a cache miss.
pub fn load_scan_cache(volume_root: &str) -> Result<Option<CachedScanIndex>, String> {
    let serial = match crate::identity::volume_serial_for_root(volume_root) {
        Ok(serial) => serial,
        Err(_) => return Ok(None),
    };
    load_scan_cache_at(&cache_file_path(serial), volume_root, serial, || {
        crate::incremental::query_journal(volume_root).ok()
    })
}

fn load_scan_cache_at(
    path: &std::path::Path,
    volume_root: &str,
    serial: u32,
    journal: impl FnOnce() -> Option<UsnJournalData>,
) -> Result<Option<CachedScanIndex>, String> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Failed to open the cached NTFS index at '{}': {error}", path.display())),
    };
    let length = file.metadata().map_err(|error| format!("Failed to inspect the scan cache: {error}"))?.len();
    let Ok(cached) = decode_scan_cache_from(BufReader::new(file.take(MAX_CACHE_FILE_BYTES + 1)), length) else {
        return Ok(None);
    };
    Ok(scan_cache_matches(&cached, volume_root, serial, journal).then_some(cached))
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
    fn compressed_checkpoint_preserves_the_legacy_index_payload() {
        let index = sample_index();
        let payload = encode_scan_cache(&index, 42);
        let compressed = write_compressed_cache(Vec::new(), &payload).expect("compress checkpoint");
        assert!(compressed.starts_with(COMPRESSED_CACHE_MAGIC));
        let cached = decode_scan_cache(&compressed).expect("load compressed checkpoint");
        assert_eq!(cached.index.nodes, index.nodes);
        assert_eq!(cached.index.name_arena, index.name_arena);
        assert_eq!(cached.index.journal_next_usn, index.journal_next_usn);
        assert_eq!(cached.saved_unix, 42);
        let mut invalid = compressed;
        invalid[8..16].copy_from_slice(&0u64.to_le_bytes());
        assert!(decode_scan_cache(&invalid).is_err());
    }

    #[test]
    fn versioned_cache_compresses_a_sparse_index_and_old_payloads_still_decode() {
        let mut index = sample_index();
        index.nodes.resize(16_384, FileNode::default());
        let legacy = encode_scan_cache(&index, 42);
        let compressed = compress_scan_cache(&legacy).unwrap();
        assert!(compressed.len() < legacy.len() / 4);
        for payload in [&legacy, &compressed] {
            let decoded = decode_scan_cache(payload).unwrap();
            assert_eq!(decoded.index.nodes, index.nodes);
            assert_eq!(decoded.index.name_arena, index.name_arena);
            assert_eq!(decoded.index.volume_serial, index.volume_serial);
            assert_eq!(decoded.index.journal_next_usn, index.journal_next_usn);
        }
    }

    #[test]
    fn corruption_is_a_cache_miss_and_a_new_checkpoint_recovers() {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let sandbox = std::env::temp_dir().join(format!("coreclean_verify_{stamp}_compressed_cache"));
        std::fs::create_dir(&sandbox).unwrap();
        let path = sandbox.join("index.ccidx");
        let index = sample_index();
        let valid = compress_scan_cache(&encode_scan_cache(&index, 42)).unwrap();
        let live = UsnJournalData {
            journal_id: index.journal_id, first_usn: 512, next_usn: 2048, ..Default::default()
        };
        let mut checksum_corrupt = valid.clone();
        *checksum_corrupt.last_mut().unwrap() ^= 1;
        let mut oversized = valid.clone();
        oversized[8..16].copy_from_slice(&(MAX_DECOMPRESSED_BYTES + 1).to_le_bytes());
        let mut trailing = valid.clone();
        trailing.push(0);
        for invalid in [&valid[..valid.len() - 1], &checksum_corrupt, &oversized, &trailing] {
            std::fs::write(&path, invalid).unwrap();
            assert!(load_scan_cache_at(&path, "C:\\", index.volume_serial, || Some(live)).unwrap().is_none());
        }
        publish_scan_cache(&path, &valid).unwrap();
        assert!(load_scan_cache_at(&path, "C:\\", index.volume_serial, || Some(live)).unwrap().is_some());
        assert!(load_scan_cache_at(&path, "D:\\", index.volume_serial, || Some(live)).unwrap().is_none());
        assert!(load_scan_cache_at(&path, "C:\\", index.volume_serial + 1, || Some(live)).unwrap().is_none());
        assert!(load_scan_cache_at(&path, "C:\\", index.volume_serial, || Some(UsnJournalData {
            lowest_valid_usn: index.journal_next_usn + 1, ..live
        })).unwrap().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), valid);
        std::fs::remove_dir_all(sandbox).unwrap();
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
        assert!(!cache_cursor_is_valid(&index, None));
        index.journal_next_usn = 0;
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
