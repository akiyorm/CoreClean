//! Duplicate file discovery with bounded memory.
//!
//! Candidates are narrowed on the existing MFT arenas by exact byte size and attribute class
//! (junk vs. user data) so the first pass never touches the disk. Content digests (SHA-256) are
//! only computed when the operator explicitly starts the hashing pass, and the result is always a
//! report: this module never deletes, moves, or modifies a file.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::time::Instant;

use serde::Serialize;

use crate::mft::{FileNode, VolumeIndex, NODE_FLAG_DIR, NODE_FLAG_JUNK};

/// Smallest file size considered a meaningful duplicate candidate (1 MiB).
pub const DEFAULT_MIN_DUPLICATE_BYTES: u64 = 1024 * 1024;
/// Upper bound on candidate files held in memory during narrowing.
pub const MAX_CANDIDATE_FILES: usize = 250_000;
/// Upper bound on files hashed during one operator-initiated pass.
pub const MAX_HASHED_FILES: usize = 20_000;
/// Upper bound on bytes read during one operator-initiated hashing pass (8 GiB).
pub const MAX_HASH_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// Upper bound on duplicate groups returned to the UI.
pub const MAX_DUPLICATE_GROUPS: usize = 100;
/// Upper bound on paths reported inside one duplicate group.
pub const MAX_FILES_PER_GROUP: usize = 12;
/// Streaming read buffer for digesting one file.
pub const HASH_CHUNK_BYTES: usize = 256 * 1024;

/// Result of the size/metadata narrowing pass (no file contents are read).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateCandidateReport {
    pub min_size_bytes: u64,
    pub files_considered: usize,
    pub candidate_files: usize,
    pub candidate_groups: usize,
    pub candidate_bytes: u64,
    pub redundant_bytes: u64,
    pub truncated: bool,
    pub elapsed_ms: u64,
}

/// One duplicate candidate path.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateFile {
    pub node_index: usize,
    pub path: String,
    pub size_bytes: u64,
}

/// Files that share an identical SHA-256 digest.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateGroup {
    pub sha256: String,
    pub size_bytes: u64,
    pub copies: usize,
    pub redundant_bytes: u64,
    pub files: Vec<DuplicateFile>,
}

/// Verified duplicate report. Reporting only: nothing is ever deleted automatically.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DuplicateReport {
    pub min_size_bytes: u64,
    pub candidate_files: usize,
    pub hashed_files: usize,
    pub hashed_bytes: u64,
    pub skipped_unreadable: usize,
    pub duplicate_groups: usize,
    pub duplicate_files: usize,
    pub redundant_bytes: u64,
    pub truncated: bool,
    pub elapsed_ms: u64,
    pub groups: Vec<DuplicateGroup>,
}

/// One candidate file with its resolved path, ready to be hashed outside the index lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateFile {
    pub node_index: usize,
    pub path: String,
    pub size_bytes: u64,
    pub junk: bool,
}

/// Resolves the candidate paths of an index; bounded to [`MAX_CANDIDATE_FILES`] entries.
#[must_use]
pub fn collect_candidate_files(index: &VolumeIndex, min_size_bytes: u64) -> Vec<CandidateFile> {
    let min_size_bytes = min_size_bytes.max(1);
    let mut candidates = Vec::new();
    for (node_idx, node) in index.nodes.iter().enumerate() {
        if !is_candidate_node(node) || node.size < min_size_bytes {
            continue;
        }
        if candidates.len() >= MAX_CANDIDATE_FILES {
            break;
        }
        candidates.push(CandidateFile {
            node_index: node_idx,
            path: index.build_full_path(node_idx),
            size_bytes: node.size,
            junk: node.flags & NODE_FLAG_JUNK != 0,
        });
    }
    candidates
}

/// One narrowed size/attribute bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SizeBucket {
    size_bytes: u64,
    junk: bool,
    nodes: Vec<usize>,
}

impl SizeBucket {
    fn redundant_bytes(&self) -> u64 {
        let copies = u64::try_from(self.nodes.len().saturating_sub(1)).unwrap_or(0);
        self.size_bytes.saturating_mul(copies)
    }
}

fn is_candidate_node(node: &FileNode) -> bool {
    node.is_in_use() && node.flags & NODE_FLAG_DIR == 0 && !node.is_reparse() && node.size > 0
}

fn bucket_key(node: &FileNode) -> (u64, bool) {
    (node.size, node.flags & NODE_FLAG_JUNK != 0)
}

/// Narrows candidates by exact size and attribute class, largest redundant footprint first.
///
/// Returns the buckets plus the number of files that passed the size/type filter.
fn narrow_candidates(index: &VolumeIndex, min_size_bytes: u64) -> (Vec<SizeBucket>, usize, bool) {
    let min_size_bytes = min_size_bytes.max(1);
    let mut grouped: BTreeMap<(u64, bool), Vec<usize>> = BTreeMap::new();
    let mut files_considered = 0usize;
    let mut kept_files = 0usize;
    let mut truncated = false;

    for (node_idx, node) in index.nodes.iter().enumerate() {
        if !is_candidate_node(node) || node.size < min_size_bytes {
            continue;
        }
        files_considered += 1;
        if kept_files >= MAX_CANDIDATE_FILES {
            truncated = true;
            continue;
        }
        grouped.entry(bucket_key(node)).or_default().push(node_idx);
        kept_files += 1;
    }

    let mut buckets: Vec<SizeBucket> = grouped
        .into_iter()
        .filter(|(_, nodes)| nodes.len() > 1)
        .map(|((size_bytes, junk), nodes)| SizeBucket {
            size_bytes,
            junk,
            nodes,
        })
        .collect();
    sort_buckets(&mut buckets);
    (buckets, files_considered, truncated)
}

/// Orders buckets by their redundant footprint so the largest wins are hashed first.
fn sort_buckets(buckets: &mut [SizeBucket]) {
    buckets.sort_unstable_by(|left, right| {
        right
            .redundant_bytes()
            .cmp(&left.redundant_bytes())
            .then_with(|| right.size_bytes.cmp(&left.size_bytes))
            .then_with(|| left.junk.cmp(&right.junk))
    });
}

/// Counts duplicate candidates using only the index (no disk I/O).
#[must_use]
pub fn scan_candidates(index: &VolumeIndex, min_size_bytes: u64) -> DuplicateCandidateReport {
    let start = Instant::now();
    let (buckets, files_considered, truncated) = narrow_candidates(index, min_size_bytes);
    let mut candidate_files = 0usize;
    let mut candidate_bytes = 0u64;
    let mut redundant_bytes = 0u64;
    for bucket in &buckets {
        candidate_files = candidate_files.saturating_add(bucket.nodes.len());
        candidate_bytes = candidate_bytes.saturating_add(
            bucket
                .size_bytes
                .saturating_mul(u64::try_from(bucket.nodes.len()).unwrap_or(0)),
        );
        redundant_bytes = redundant_bytes.saturating_add(bucket.redundant_bytes());
    }

    DuplicateCandidateReport {
        min_size_bytes: min_size_bytes.max(1),
        files_considered,
        candidate_files,
        candidate_groups: buckets.len(),
        candidate_bytes,
        redundant_bytes,
        truncated,
        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

/// Hashes every narrowed candidate of an index and reports byte-identical groups.
#[must_use]
pub fn find_duplicates(index: &VolumeIndex, min_size_bytes: u64) -> DuplicateReport {
    find_duplicates_in(
        collect_candidate_files(index, min_size_bytes),
        min_size_bytes,
    )
}

/// Hashes pre-resolved candidates (collected under the index lock) and reports duplicates.
///
/// Reporting only: the returned paths are never modified.
#[must_use]
pub fn find_duplicates_in(candidates: Vec<CandidateFile>, min_size_bytes: u64) -> DuplicateReport {
    let start = Instant::now();
    let mut paths: BTreeMap<usize, String> = BTreeMap::new();
    let mut grouped: BTreeMap<(u64, bool), Vec<usize>> = BTreeMap::new();
    for candidate in candidates {
        grouped
            .entry((candidate.size_bytes, candidate.junk))
            .or_default()
            .push(candidate.node_index);
        paths.insert(candidate.node_index, candidate.path);
    }
    let mut buckets: Vec<SizeBucket> = grouped
        .into_iter()
        .filter(|(_, nodes)| nodes.len() > 1)
        .map(|((size_bytes, junk), nodes)| SizeBucket {
            size_bytes,
            junk,
            nodes,
        })
        .collect();
    sort_buckets(&mut buckets);
    let narrowing_truncated = false;
    let mut candidate_files = 0usize;
    let mut hashed_files = 0usize;
    let mut hashed_bytes = 0u64;
    let mut skipped_unreadable = 0usize;
    let mut truncated = narrowing_truncated;
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    let mut chunk = vec![0u8; HASH_CHUNK_BYTES];

    'buckets: for bucket in &buckets {
        candidate_files = candidate_files.saturating_add(bucket.nodes.len());
        let mut by_digest: BTreeMap<[u8; 32], Vec<DuplicateFile>> = BTreeMap::new();
        for &node_idx in &bucket.nodes {
            if hashed_files >= MAX_HASHED_FILES || hashed_bytes >= MAX_HASH_BYTES {
                truncated = true;
                break 'buckets;
            }
            let Some(path) = paths.get(&node_idx).cloned() else {
                skipped_unreadable += 1;
                continue;
            };
            match sha256_file(&path, &mut chunk) {
                Some((len, digest)) if len == bucket.size_bytes => {
                    hashed_files += 1;
                    hashed_bytes = hashed_bytes.saturating_add(len);
                    by_digest.entry(digest).or_default().push(DuplicateFile {
                        node_index: node_idx,
                        path,
                        size_bytes: bucket.size_bytes,
                    });
                }
                // A file that vanished or changed size after the scan is skipped, never trusted.
                _ => skipped_unreadable += 1,
            }
        }

        for (digest, mut files) in by_digest {
            if files.len() < 2 {
                continue;
            }
            files.sort_unstable_by(|left, right| left.path.cmp(&right.path));
            let copies = files.len();
            let redundant_bytes = bucket
                .size_bytes
                .saturating_mul(u64::try_from(copies - 1).unwrap_or(0));
            if files.len() > MAX_FILES_PER_GROUP {
                files.truncate(MAX_FILES_PER_GROUP);
            }
            groups.push(DuplicateGroup {
                sha256: hex_digest(&digest),
                size_bytes: bucket.size_bytes,
                copies,
                redundant_bytes,
                files,
            });
        }
    }

    groups.sort_unstable_by(|left, right| {
        right
            .redundant_bytes
            .cmp(&left.redundant_bytes)
            .then_with(|| right.copies.cmp(&left.copies))
            .then_with(|| left.sha256.cmp(&right.sha256))
    });
    let mut duplicate_files: usize = groups.iter().map(|group| group.copies).sum();
    let mut redundant_bytes: u64 = groups.iter().map(|group| group.redundant_bytes).sum();
    if groups.len() > MAX_DUPLICATE_GROUPS {
        truncated = true;
        duplicate_files = groups
            .iter()
            .take(MAX_DUPLICATE_GROUPS)
            .map(|group| group.copies)
            .sum();
        redundant_bytes = groups
            .iter()
            .take(MAX_DUPLICATE_GROUPS)
            .map(|group| group.redundant_bytes)
            .sum();
        groups.truncate(MAX_DUPLICATE_GROUPS);
    }

    DuplicateReport {
        min_size_bytes: min_size_bytes.max(1),
        candidate_files,
        hashed_files,
        hashed_bytes,
        skipped_unreadable,
        duplicate_groups: groups.len(),
        duplicate_files,
        redundant_bytes,
        truncated,
        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        groups,
    }
}

/// Streams a file through SHA-256 once and returns both its live length and digest.
fn sha256_file(path: &str, chunk: &mut [u8]) -> Option<(u64, [u8; 32])> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    loop {
        let read = file.read(chunk).ok()?;
        if read == 0 {
            return Some((total, hasher.finish()));
        }
        total = total.saturating_add(u64::try_from(read).ok()?);
        hasher.update(&chunk[..read]);
    }
}

fn hex_digest(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0F), 16).unwrap_or('0'));
    }
    out
}

/// Minimal streaming SHA-256 (FIPS 180-4) so duplicate detection needs no extra dependency.
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

impl Sha256 {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.saturating_add(data.len() as u64);
        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    #[must_use]
    pub fn finish(mut self) -> [u8; 32] {
        let bit_len = self.total_len.saturating_mul(8);
        let mut padding = [0u8; 72];
        padding[0] = 0x80;
        let remainder = (self.total_len % 64) as usize;
        let pad_len = if remainder < 56 {
            56 - remainder
        } else {
            120 - remainder
        };
        self.update_no_len(&padding[..pad_len]);
        self.update_no_len(&bit_len.to_be_bytes());
        debug_assert_eq!(self.block_len, 0);

        let mut out = [0u8; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        out
    }

    fn update_no_len(&mut self, data: &[u8]) {
        let saved = self.total_len;
        self.update(data);
        self.total_len = saved;
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (index, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[index] = u32::from_be_bytes(*chunk);
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7)
                ^ w[index - 15].rotate_right(18)
                ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17)
                ^ w[index - 2].rotate_right(19)
                ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[index])
                .wrapping_add(w[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        for (slot, value) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

/// Convenience wrapper used by tests and callers that already hold the bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_digest(&hasher.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mft::{NODE_FLAG_IN_USE, NODE_FLAG_REPARSE, NTFS_ROOT_FRN};

    fn index_with_root(root: &str, files: &[(usize, &str, u64, u16)]) -> VolumeIndex {
        let max_index = files.iter().map(|(idx, ..)| *idx).max().unwrap_or(6);
        let mut nodes = vec![FileNode::default(); max_index + 1];
        nodes[NTFS_ROOT_FRN as usize] = FileNode {
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            parent_frn: NTFS_ROOT_FRN,
            ..FileNode::default()
        };
        let mut name_arena = Vec::new();
        for &(node_idx, name, size, flags) in files {
            nodes[node_idx] = FileNode {
                size,
                parent_frn: NTFS_ROOT_FRN,
                flags: NODE_FLAG_IN_USE | flags,
                name_offset: u32::try_from(name_arena.len()).unwrap(),
                name_len: u16::try_from(name.len()).unwrap(),
                ..FileNode::default()
            };
            name_arena.extend_from_slice(name.as_bytes());
        }
        VolumeIndex {
            volume_root: String::from(root),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena,
            total_files: u64::try_from(files.len()).unwrap_or(0),
            total_dirs: 1,
            total_bytes: 0,
            elapsed_ms: 0,
            journal_id: 0,
            journal_next_usn: 0,
        }
    }

    #[test]
    fn sha256_matches_fips_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"The quick brown fox jumps over the lazy dog"),
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
    }

    #[test]
    fn sha256_streams_across_block_boundaries() {
        let payload: Vec<u8> = (0..4096u32).map(|value| (value % 251) as u8).collect();
        let mut streaming = Sha256::new();
        for chunk in payload.chunks(7) {
            streaming.update(chunk);
        }
        assert_eq!(hex_digest(&streaming.finish()), sha256_hex(&payload));
    }

    #[test]
    fn candidates_are_narrowed_by_size_and_attribute_class_only() {
        let index = index_with_root(
            r"C:\Temp\",
            &[
                (6, "alpha.bin", 4096, 0),
                (7, "beta.bin", 4096, 0),
                (8, "gamma.tmp", 4096, NODE_FLAG_JUNK),
                (9, "tiny.bin", 512, 0),
                (10, "link.bin", 4096, NODE_FLAG_REPARSE),
            ],
        );

        let report = scan_candidates(&index, 1024);
        assert_eq!(
            report.files_considered, 3,
            "reparse points and small files are excluded"
        );
        assert_eq!(report.candidate_files, 2);
        assert_eq!(report.candidate_groups, 1);
        assert_eq!(report.redundant_bytes, 4096);
        assert!(!report.truncated);
    }

    #[test]
    fn narrow_phase_uses_no_disk_io_and_reports_zero_candidates_without_pairs() {
        let index = index_with_root(
            r"C:\Temp\",
            &[(6, "only.bin", 8192, 0), (7, "other.bin", 4096, 0)],
        );
        let report = scan_candidates(&index, 1);
        assert_eq!(report.candidate_files, 0);
        assert_eq!(report.candidate_groups, 0);
        assert_eq!(report.candidate_bytes, 0);
    }

    #[test]
    fn hashing_reports_byte_identical_groups_and_ignores_same_size_files() {
        let dir = std::env::temp_dir().join(format!(
            "coreclean_dup_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let payload = vec![0xABu8; 4096];
        std::fs::write(dir.join("copy_one.bin"), &payload).expect("write one");
        std::fs::write(dir.join("copy_two.bin"), &payload).expect("write two");
        std::fs::write(dir.join("different.bin"), vec![0xCDu8; 4096]).expect("write three");

        let mut root = dir.to_string_lossy().into_owned();
        root.push('\\');
        let index = index_with_root(
            &root,
            &[
                (6, "copy_one.bin", 4096, 0),
                (7, "copy_two.bin", 4096, 0),
                (8, "different.bin", 4096, 0),
            ],
        );

        let report = find_duplicates(&index, 1024);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(report.candidate_files, 3);
        assert_eq!(report.hashed_files, 3);
        assert_eq!(report.duplicate_groups, 1);
        assert_eq!(report.duplicate_files, 2);
        assert_eq!(report.redundant_bytes, 4096);
        assert_eq!(report.skipped_unreadable, 0);
        let group = &report.groups[0];
        assert_eq!(group.copies, 2);
        assert_eq!(group.sha256, sha256_hex(&payload));
        assert!(group.files.iter().all(|file| file.size_bytes == 4096));
        assert!(group
            .files
            .iter()
            .any(|file| file.path.ends_with("copy_one.bin")));
        assert!(group
            .files
            .iter()
            .any(|file| file.path.ends_with("copy_two.bin")));
    }

    #[test]
    fn missing_files_are_counted_as_unreadable_instead_of_aborting_the_run() {
        let index = index_with_root(
            r"C:\CoreClean\missing\",
            &[(6, "ghost_a.bin", 4096, 0), (7, "ghost_b.bin", 4096, 0)],
        );
        let report = find_duplicates(&index, 1024);
        assert_eq!(report.hashed_files, 0);
        assert_eq!(report.skipped_unreadable, 2);
        assert_eq!(report.duplicate_groups, 0);
    }
}
