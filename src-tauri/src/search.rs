//! Instant search over the contiguous MFT arenas.
//!
//! Searches run directly against [`VolumeIndex::nodes`] and
//! [`VolumeIndex::name_arena`] with no per-node allocation: names are compared in
//! place, multi-segment queries are validated against the parent chain, and full
//! paths are reconstructed only for the hits that are actually returned.

use std::time::Instant;

use serde::Serialize;

use crate::cleaner::is_safelisted_path;
use crate::gpu_layout::category_id_for_node;
use crate::mft::{VolumeIndex, NODE_FLAG_JUNK, NTFS_ROOT_FRN};

/// Maximum number of hits returned for one query.
pub const MAX_SEARCH_RESULTS: usize = 200;

/// Maximum accepted query length in bytes.
pub const MAX_SEARCH_QUERY_BYTES: usize = 256;

/// Upper bound of ranked candidates kept while scanning the arena.
const MAX_SEARCH_CANDIDATES: usize = 5_000;

/// Highest number of parent hops followed while matching a path query.
const MAX_ANCESTOR_HOPS: usize = 256;

/// One ranked search hit resolved from the MFT arenas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchHit {
    pub node_index: usize,
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub category_id: u8,
    pub junk: bool,
    pub reclaimable: bool,
    pub is_directory: bool,
    pub parent_node_index: u32,
}

/// Result of one arena search, including truncation metadata for the HUD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchReport {
    pub query: String,
    pub total_matches: u64,
    pub returned: usize,
    pub truncated: bool,
    pub elapsed_ms: u64,
    pub hits: Vec<SearchHit>,
}

/// Returns `true` when `haystack[offset..offset + len]` equals `needle` ignoring ASCII case.
fn bytes_match_at(haystack: &[u8], offset: usize, needle: &[u8]) -> bool {
    haystack
        .get(offset..offset.saturating_add(needle.len()))
        .is_some_and(|window| {
            window
                .iter()
                .zip(needle)
                .all(|(hay, expected)| hay.to_ascii_lowercase() == *expected)
        })
}

/// Case-insensitive (ASCII) substring test that never allocates.
#[must_use]
pub fn contains_ignore_ascii_case(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    let haystack = haystack.as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.len() > haystack.len() {
        return false;
    }
    (0..=haystack.len() - needle.len()).any(|offset| bytes_match_at(haystack, offset, needle))
}

/// Ranks a name match: `0` exact, `1` prefix, `2` substring, `None` no match.
fn name_match_rank(name: &str, needle_lower: &str) -> Option<u8> {
    let name_bytes = name.as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || needle.len() > name_bytes.len() {
        return None;
    }
    if name_bytes.len() == needle.len() && bytes_match_at(name_bytes, 0, needle) {
        return Some(0);
    }
    if bytes_match_at(name_bytes, 0, needle) {
        return Some(1);
    }
    if contains_ignore_ascii_case(name, needle_lower) {
        return Some(2);
    }
    None
}

/// Validates that the parent chain of `node_idx` contains every preceding query segment.
fn ancestors_match(index: &VolumeIndex, node_idx: usize, segments: &[&str]) -> bool {
    let mut cursor = index
        .nodes
        .get(node_idx)
        .map_or(0, |node| node.parent_frn as usize);
    for segment in segments.iter().rev().skip(1) {
        let mut matched = false;
        let mut hops = 0usize;
        while cursor != NTFS_ROOT_FRN as usize && cursor != 0 && hops < MAX_ANCESTOR_HOPS {
            if contains_ignore_ascii_case(index.node_name(cursor), segment) {
                matched = true;
                break;
            }
            let Some(node) = index.nodes.get(cursor) else {
                break;
            };
            let parent = node.parent_frn as usize;
            if parent == cursor || parent >= index.nodes.len() {
                break;
            }
            cursor = parent;
            hops += 1;
        }
        if !matched {
            return false;
        }
        let Some(node) = index.nodes.get(cursor) else {
            return false;
        };
        cursor = node.parent_frn as usize;
    }
    true
}

/// Searches file and directory names, and optionally the parent path chain.
pub fn search_index(
    index: &VolumeIndex,
    query: &str,
    limit: usize,
) -> Result<SearchReport, String> {
    let start = Instant::now();
    let trimmed = query.trim();
    if trimmed.len() > MAX_SEARCH_QUERY_BYTES {
        return Err(format!(
            "Search queries are limited to {MAX_SEARCH_QUERY_BYTES} characters."
        ));
    }
    let empty = SearchReport {
        query: trimmed.to_string(),
        total_matches: 0,
        returned: 0,
        truncated: false,
        elapsed_ms: 0,
        hits: Vec::new(),
    };
    if trimmed.is_empty() {
        return Ok(empty);
    }

    let segments: Vec<&str> = trimmed
        .split(['\\', '/'])
        .filter(|segment| !segment.is_empty())
        .collect();
    let Some(name_segment) = segments.last().map(|segment| segment.to_ascii_lowercase()) else {
        return Ok(empty);
    };
    let accepts_path = segments.len() > 1;
    let limit = limit.clamp(1, MAX_SEARCH_RESULTS);

    let mut candidates: Vec<(u8, u64, usize)> = Vec::with_capacity(64);
    let mut total_matches: u64 = 0;
    for (node_idx, node) in index.nodes.iter().enumerate() {
        if node_idx == NTFS_ROOT_FRN as usize || !node.is_in_use() {
            continue;
        }
        let Some(rank) = name_match_rank(index.node_name(node_idx), &name_segment) else {
            continue;
        };
        if accepts_path && !ancestors_match(index, node_idx, &segments) {
            continue;
        }
        total_matches = total_matches.saturating_add(1);
        if candidates.len() < MAX_SEARCH_CANDIDATES {
            candidates.push((rank, node.size, node_idx));
        }
    }

    candidates.sort_unstable_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| right.1.cmp(&left.1))
            .then_with(|| left.2.cmp(&right.2))
    });
    candidates.truncate(limit);

    let hits = candidates
        .into_iter()
        .filter_map(|(_, size, node_idx)| {
            let node = index.nodes.get(node_idx)?;
            let path = index.build_full_path(node_idx);
            Some(SearchHit {
                node_index: node_idx,
                name: index.node_name(node_idx).to_string(),
                reclaimable: node.flags & NODE_FLAG_JUNK != 0 && !is_safelisted_path(&path),
                junk: node.flags & NODE_FLAG_JUNK != 0,
                size_bytes: size,
                category_id: category_id_for_node(index, node_idx) as u8,
                is_directory: node.is_dir(),
                parent_node_index: node.parent_frn,
                path,
            })
        })
        .collect::<Vec<_>>();

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let returned = hits.len();
    Ok(SearchReport {
        query: trimmed.to_string(),
        total_matches,
        returned,
        truncated: total_matches > returned as u64,
        elapsed_ms,
        hits,
    })
}

/// Returns the directory whose layout must be displayed so that `node_idx` becomes visible.
pub fn resolve_layout_root(index: &VolumeIndex, node_idx: usize) -> Result<usize, String> {
    let node = index
        .nodes
        .get(node_idx)
        .filter(|node| node.is_in_use())
        .ok_or_else(|| String::from("The selected index entry is no longer available."))?;
    let parent = node.parent_frn as usize;
    if parent == node_idx
        || parent >= index.nodes.len()
        || !index.nodes[parent].is_in_use()
        || !index.nodes[parent].is_dir()
        || index.nodes[parent].is_reparse()
    {
        return Ok(NTFS_ROOT_FRN as usize);
    }
    Ok(parent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mft::{FileNode, NODE_FLAG_DIR, NODE_FLAG_IN_USE};

    /// Builds `C:\` with `Users\Emre\AppData\Local\Temp\cache_01.tmp` and `Windows\Temp\cache_02.tmp`.
    fn search_index_fixture() -> VolumeIndex {
        let mut nodes = vec![FileNode::default(); 12];
        nodes[5] = FileNode {
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            ..FileNode::default()
        };
        let entries = [
            (6u32, 5u32, "Users", true, 0u64),
            (7, 6, "Emre", true, 0),
            (8, 7, "AppData", true, 0),
            (9, 8, "Local", true, 0),
            (10, 9, "Temp", true, 0),
            (11, 10, "cache_01.tmp", false, 2048),
        ];
        let mut arena = Vec::new();
        for (idx, parent, name, is_dir, size) in entries {
            let offset = arena.len() as u32;
            arena.extend_from_slice(name.as_bytes());
            nodes[idx as usize] = FileNode {
                size,
                parent_frn: parent,
                name_offset: offset,
                name_len: name.len() as u16,
                flags: NODE_FLAG_IN_USE
                    | if is_dir { NODE_FLAG_DIR } else { 0 }
                    | if name.ends_with(".tmp") {
                        NODE_FLAG_JUNK
                    } else {
                        0
                    },
                sequence: 1,
            };
        }
        nodes[5].size = 2048;
        VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena: arena,
            total_files: 1,
            total_dirs: 5,
            total_bytes: 2048,
            elapsed_ms: 0,
            journal_id: 0,
            journal_next_usn: 0,
        }
    }

    #[test]
    fn finds_matches_by_name_ranked_before_size() {
        let index = search_index_fixture();
        let report = search_index(&index, "cache", 10).expect("search succeeds");
        assert_eq!(report.total_matches, 1);
        assert_eq!(report.hits[0].name, "cache_01.tmp");
        assert_eq!(report.hits[0].size_bytes, 2048);
        assert!(report.hits[0].junk);
        assert!(report.hits[0].reclaimable);
        assert_eq!(
            report.hits[0].path,
            r"C:\Users\Emre\AppData\Local\Temp\cache_01.tmp"
        );
    }

    #[test]
    fn ranks_exact_and_prefix_matches_ahead_of_substring_matches() {
        let mut index = search_index_fixture();
        index.nodes.resize(13, FileNode::default());
        for (idx, name, size) in [
            (11usize, "cache_02.bin", 16u64),
            (12, "mycache_02.tmp", 1024),
        ] {
            let offset = index.name_arena.len() as u32;
            index.name_arena.extend_from_slice(name.as_bytes());
            index.nodes[idx] = FileNode {
                size,
                parent_frn: 10,
                name_offset: offset,
                name_len: name.len() as u16,
                flags: NODE_FLAG_IN_USE,
                sequence: 1,
            };
        }
        let report = search_index(&index, "cache_02", 10).expect("search succeeds");
        let names: Vec<&str> = report.hits.iter().map(|hit| hit.name.as_str()).collect();
        assert_eq!(names, vec!["cache_02.bin", "mycache_02.tmp"]);
        assert_eq!(
            report.hits[0].size_bytes, 16,
            "prefix rank must win over a larger substring match"
        );
    }

    #[test]
    fn resolves_multi_segment_path_queries_through_the_parent_chain() {
        let index = search_index_fixture();
        let report = search_index(&index, r"appdata\local\temp\cache_01", 10).expect("search");
        assert_eq!(report.total_matches, 1);
        assert_eq!(report.hits[0].name, "cache_01.tmp");

        let mismatch = search_index(&index, r"windows\temp\cache_01", 10).expect("search");
        assert_eq!(mismatch.total_matches, 0);
        assert!(mismatch.hits.is_empty());
    }

    #[test]
    fn empty_and_oversized_queries_are_handled_without_touching_the_arena() {
        let index = search_index_fixture();
        let empty = search_index(&index, "   ", 10).expect("empty query is accepted");
        assert_eq!(empty.total_matches, 0);
        assert!(!empty.truncated);

        let oversized = "a".repeat(MAX_SEARCH_QUERY_BYTES + 1);
        let error = search_index(&index, &oversized, 10).expect_err("query must be rejected");
        assert!(error.contains("256 characters"));
    }

    #[test]
    fn search_results_are_capped_and_report_truncation() {
        let mut index = search_index_fixture();
        index.nodes.resize(600, FileNode::default());
        for node_idx in 12..600usize {
            let name = format!("duplicate_{node_idx}.log");
            let offset = index.name_arena.len() as u32;
            index.name_arena.extend_from_slice(name.as_bytes());
            index.nodes[node_idx] = FileNode {
                size: node_idx as u64,
                parent_frn: 10,
                name_offset: offset,
                name_len: name.len() as u16,
                flags: NODE_FLAG_IN_USE,
                sequence: 1,
            };
        }
        let report = search_index(&index, "duplicate_", MAX_SEARCH_RESULTS).expect("search");
        assert_eq!(report.total_matches, 588);
        assert_eq!(report.returned, MAX_SEARCH_RESULTS);
        assert!(report.truncated);
    }

    #[test]
    fn layout_root_resolution_targets_the_parent_directory() {
        let index = search_index_fixture();
        assert_eq!(resolve_layout_root(&index, 11).expect("resolve"), 10);
        assert_eq!(
            resolve_layout_root(&index, 6).expect("resolve"),
            5,
            "a top-level directory focuses the volume root"
        );
        assert!(resolve_layout_root(&index, 4).is_err());
    }
}
