//! Comparative scan view: match two verified NTFS snapshots by file reference number
//! and derive per-node size deltas for the HUD, the diff list, and the GPU metadata.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::mft::{FileNode, VolumeIndex, NTFS_ROOT_FRN};

/// No difference recorded for this node.
pub const DIFF_KIND_NONE: u8 = 0;
/// The file reference exists only in the current snapshot.
pub const DIFF_KIND_ADDED: u8 = 1;
/// The file reference exists only in the baseline snapshot.
pub const DIFF_KIND_REMOVED: u8 = 2;
/// The file reference exists in both snapshots with a larger logical size.
pub const DIFF_KIND_GROWN: u8 = 3;
/// The file reference exists in both snapshots with a smaller logical size.
pub const DIFF_KIND_SHRUNK: u8 = 4;

/// Maximum number of individual diff entries returned to the HUD.
pub const MAX_DIFF_ENTRIES: usize = 250;

/// Display label for one diff kind.
#[must_use]
pub const fn diff_kind_name(kind: u8) -> &'static str {
    match kind {
        DIFF_KIND_ADDED => "Added",
        DIFF_KIND_REMOVED => "Removed",
        DIFF_KIND_GROWN => "Grown",
        DIFF_KIND_SHRUNK => "Shrunk",
        _ => "Unchanged",
    }
}

/// Per-node difference carried into the GPU label metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeDiff {
    pub kind: u8,
    pub delta_bytes: i64,
}

/// One verified scan snapshot kept for comparison.
#[derive(Clone, Debug)]
pub struct ScanSnapshot {
    pub volume_root: String,
    pub volume_serial: u32,
    pub nodes: Vec<FileNode>,
    pub name_arena: Vec<u8>,
    pub total_bytes: u64,
    pub captured_unix: i64,
}

impl ScanSnapshot {
    /// Captures a verified snapshot of the current index (identity included).
    #[must_use]
    pub fn capture(index: &VolumeIndex) -> Self {
        Self {
            volume_root: index.volume_root.clone(),
            volume_serial: index.volume_serial,
            nodes: index.nodes.clone(),
            name_arena: index.name_arena.clone(),
            total_bytes: index.total_bytes,
            captured_unix: unix_now(),
        }
    }

    /// Returns the snapshot filename for a node index.
    #[must_use]
    pub fn node_name(&self, idx: usize) -> &str {
        let Some(node) = self.nodes.get(idx) else {
            return "";
        };
        let start = node.name_offset as usize;
        let end = start.saturating_add(node.name_len as usize);
        self.name_arena
            .get(start..end)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .unwrap_or("")
    }

    /// Reconstructs the baseline path for a node index without recursion.
    #[must_use]
    pub fn build_full_path(&self, idx: usize) -> String {
        if idx == NTFS_ROOT_FRN as usize {
            return self.volume_root.clone();
        }
        let mut chain: Vec<&str> = Vec::with_capacity(16);
        let mut cursor = idx;
        let mut guard = 0usize;
        while cursor != NTFS_ROOT_FRN as usize && guard < 256 {
            let Some(node) = self.nodes.get(cursor) else {
                break;
            };
            if !node.is_in_use() {
                break;
            }
            let name = self.node_name(cursor);
            if !name.is_empty() && name != "." {
                chain.push(name);
            }
            let parent = node.parent_frn as usize;
            if parent == cursor || parent >= self.nodes.len() {
                break;
            }
            cursor = parent;
            guard += 1;
        }
        let mut path = self.volume_root.clone();
        if !path.ends_with('\\') {
            path.push('\\');
        }
        for (position, segment) in chain.iter().rev().enumerate() {
            if position > 0 {
                path.push('\\');
            }
            path.push_str(segment);
        }
        path
    }
}

/// One rendered difference between the baseline snapshot and the live index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffEntry {
    pub kind: &'static str,
    pub kind_id: u8,
    pub node_index: u64,
    pub path: String,
    pub size_bytes: u64,
    pub delta_bytes: i64,
}

/// Serializable summary of a snapshot comparison.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanDiff {
    pub baseline_total_bytes: u64,
    pub current_total_bytes: u64,
    pub net_bytes: i64,
    pub added_count: u64,
    pub removed_count: u64,
    pub grown_count: u64,
    pub shrunk_count: u64,
    pub added_bytes: u64,
    pub removed_bytes: u64,
    pub grown_bytes: u64,
    pub shrunk_bytes: u64,
    pub entries: Vec<DiffEntry>,
    pub truncated: bool,
    pub baseline_captured_unix: i64,
    pub compared_unix: i64,
}

/// Lookup of every per-node difference keyed by MFT file reference (record index).
#[derive(Clone, Debug, Default)]
pub struct DiffIndex {
    deltas: BTreeMap<u32, NodeDiff>,
}

impl DiffIndex {
    /// Returns the recorded difference for one MFT record index.
    #[must_use]
    pub fn diff_for(&self, file_reference: u32) -> Option<NodeDiff> {
        self.deltas.get(&file_reference).copied()
    }

    /// Number of nodes that differ between the two snapshots.
    #[must_use]
    pub fn len(&self) -> usize {
        self.deltas.len()
    }

    /// Returns `true` when the two snapshots are identical.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.deltas.is_empty()
    }
}

/// Complete comparison result: HUD summary plus the GPU label lookup.
#[derive(Clone, Debug)]
pub struct DiffState {
    pub summary: ScanDiff,
    pub index: DiffIndex,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

/// Compares a verified baseline snapshot with the live index by file reference and sequence.
#[must_use]
pub fn compare(baseline: &ScanSnapshot, current: &VolumeIndex) -> DiffState {
    let mut added_count = 0u64;
    let mut removed_count = 0u64;
    let mut grown_count = 0u64;
    let mut shrunk_count = 0u64;
    let mut added_bytes = 0u64;
    let mut removed_bytes = 0u64;
    let mut grown_bytes = 0u64;
    let mut shrunk_bytes = 0u64;
    let mut index = DiffIndex::default();
    let mut candidates: Vec<(u32, u8, i64, u64)> = Vec::new();

    let record = |index: &mut DiffIndex,
                  candidates: &mut Vec<(u32, u8, i64, u64)>,
                  frn: u32,
                  kind: u8,
                  delta: i64,
                  size: u64| {
        index.deltas.insert(
            frn,
            NodeDiff {
                kind,
                delta_bytes: delta,
            },
        );
        candidates.push((frn, kind, delta, size));
    };

    for (node_idx, node) in current.nodes.iter().enumerate() {
        if !node.is_in_use() || node_idx == NTFS_ROOT_FRN as usize {
            continue;
        }
        let frn = u32::try_from(node_idx).unwrap_or(u32::MAX);
        match baseline.nodes.get(node_idx) {
            Some(base) if base.is_in_use() && base.sequence == node.sequence => {
                if node.size > base.size {
                    let delta = i64::try_from(node.size - base.size).unwrap_or(i64::MAX);
                    grown_count += 1;
                    grown_bytes = grown_bytes.saturating_add(node.size - base.size);
                    record(
                        &mut index,
                        &mut candidates,
                        frn,
                        DIFF_KIND_GROWN,
                        delta,
                        node.size,
                    );
                } else if node.size < base.size {
                    let delta = -i64::try_from(base.size - node.size).unwrap_or(i64::MAX);
                    shrunk_count += 1;
                    shrunk_bytes = shrunk_bytes.saturating_add(base.size - node.size);
                    record(
                        &mut index,
                        &mut candidates,
                        frn,
                        DIFF_KIND_SHRUNK,
                        delta,
                        node.size,
                    );
                }
            }
            _ => {
                added_count += 1;
                added_bytes = added_bytes.saturating_add(node.size);
                record(
                    &mut index,
                    &mut candidates,
                    frn,
                    DIFF_KIND_ADDED,
                    i64::try_from(node.size).unwrap_or(i64::MAX),
                    node.size,
                );
            }
        }
    }

    for (node_idx, base) in baseline.nodes.iter().enumerate() {
        if !base.is_in_use() || node_idx == NTFS_ROOT_FRN as usize {
            continue;
        }
        let still_present = current
            .nodes
            .get(node_idx)
            .is_some_and(|node| node.is_in_use() && node.sequence == base.sequence);
        if still_present {
            continue;
        }
        removed_count += 1;
        removed_bytes = removed_bytes.saturating_add(base.size);
        candidates.push((
            u32::try_from(node_idx).unwrap_or(u32::MAX),
            DIFF_KIND_REMOVED,
            -i64::try_from(base.size).unwrap_or(i64::MAX),
            base.size,
        ));
    }

    candidates.sort_unstable_by(|left, right| {
        right
            .2
            .unsigned_abs()
            .cmp(&left.2.unsigned_abs())
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.0.cmp(&right.0))
    });
    let truncated = candidates.len() > MAX_DIFF_ENTRIES;
    candidates.truncate(MAX_DIFF_ENTRIES);

    let entries = candidates
        .into_iter()
        .filter_map(|(frn, kind, delta, size)| {
            let node_index = frn as usize;
            let path = if kind == DIFF_KIND_REMOVED {
                baseline.build_full_path(node_index)
            } else {
                current.build_full_path(node_index)
            };
            if path.is_empty() {
                return None;
            }
            Some(DiffEntry {
                kind: diff_kind_name(kind),
                kind_id: kind,
                node_index: u64::from(frn),
                path,
                size_bytes: size,
                delta_bytes: delta,
            })
        })
        .collect::<Vec<_>>();

    DiffState {
        summary: ScanDiff {
            baseline_total_bytes: baseline.total_bytes,
            current_total_bytes: current.total_bytes,
            net_bytes: i64::try_from(current.total_bytes).unwrap_or(i64::MAX)
                - i64::try_from(baseline.total_bytes).unwrap_or(i64::MAX),
            added_count,
            removed_count,
            grown_count,
            shrunk_count,
            added_bytes,
            removed_bytes,
            grown_bytes,
            shrunk_bytes,
            entries,
            truncated,
            baseline_captured_unix: baseline.captured_unix,
            compared_unix: unix_now(),
        },
        index,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mft::{NODE_FLAG_DIR, NODE_FLAG_IN_USE};

    struct Entry {
        idx: usize,
        parent: u32,
        name: &'static str,
        size: u64,
        sequence: u16,
        is_dir: bool,
    }

    fn build_index(entries: &[Entry], total_bytes: u64) -> VolumeIndex {
        let max_idx = entries.iter().map(|entry| entry.idx).max().unwrap_or(5);
        let mut nodes = vec![FileNode::default(); max_idx + 1];
        nodes[5] = FileNode {
            size: total_bytes,
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            sequence: 1,
            ..FileNode::default()
        };
        let mut arena = Vec::new();
        for entry in entries {
            let offset = arena.len() as u32;
            arena.extend_from_slice(entry.name.as_bytes());
            nodes[entry.idx] = FileNode {
                size: entry.size,
                parent_frn: entry.parent,
                name_offset: offset,
                name_len: entry.name.len() as u16,
                flags: NODE_FLAG_IN_USE | if entry.is_dir { NODE_FLAG_DIR } else { 0 },
                sequence: entry.sequence,
            };
        }
        VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena: arena,
            total_files: 0,
            total_dirs: 0,
            total_bytes,
            elapsed_ms: 0,
            journal_id: 7,
            journal_next_usn: 100,
        }
    }

    fn baseline_entries() -> Vec<Entry> {
        vec![
            Entry {
                idx: 6,
                parent: 5,
                name: "Games",
                size: 0,
                sequence: 1,
                is_dir: true,
            },
            Entry {
                idx: 7,
                parent: 6,
                name: "pack.pak",
                size: 4_096,
                sequence: 3,
                is_dir: false,
            },
            Entry {
                idx: 8,
                parent: 6,
                name: "old.log",
                size: 512,
                sequence: 2,
                is_dir: false,
            },
            Entry {
                idx: 9,
                parent: 6,
                name: "stable.bin",
                size: 1_024,
                sequence: 4,
                is_dir: false,
            },
        ]
    }

    #[test]
    fn comparison_matches_file_references_and_classifies_every_difference() {
        let baseline = ScanSnapshot::capture(&build_index(&baseline_entries(), 4_608));
        let current = build_index(
            &[
                Entry {
                    idx: 6,
                    parent: 5,
                    name: "Games",
                    size: 0,
                    sequence: 1,
                    is_dir: true,
                },
                Entry {
                    idx: 7,
                    parent: 6,
                    name: "pack.pak",
                    size: 8_096,
                    sequence: 3,
                    is_dir: false,
                },
                Entry {
                    idx: 9,
                    parent: 6,
                    name: "stable.bin",
                    size: 256,
                    sequence: 4,
                    is_dir: false,
                },
                Entry {
                    idx: 10,
                    parent: 6,
                    name: "new.pak",
                    size: 2_048,
                    sequence: 1,
                    is_dir: false,
                },
            ],
            10_400,
        );

        let diff = compare(&baseline, &current);
        assert_eq!(diff.summary.added_count, 1);
        assert_eq!(diff.summary.removed_count, 1);
        assert_eq!(diff.summary.grown_count, 1);
        assert_eq!(diff.summary.shrunk_count, 1);
        assert_eq!(diff.summary.added_bytes, 2_048);
        assert_eq!(diff.summary.removed_bytes, 512);
        assert_eq!(diff.summary.grown_bytes, 4_000);
        assert_eq!(diff.summary.shrunk_bytes, 768);
        assert_eq!(diff.summary.net_bytes, 5_792);

        assert_eq!(
            diff.index.diff_for(7).map(|entry| entry.kind),
            Some(DIFF_KIND_GROWN)
        );
        assert_eq!(
            diff.index.diff_for(7).map(|entry| entry.delta_bytes),
            Some(4_000)
        );
        assert_eq!(
            diff.index.diff_for(9).map(|entry| entry.kind),
            Some(DIFF_KIND_SHRUNK)
        );
        assert_eq!(
            diff.index.diff_for(10).map(|entry| entry.kind),
            Some(DIFF_KIND_ADDED)
        );

        let removed = diff
            .summary
            .entries
            .iter()
            .find(|entry| entry.kind == "Removed")
            .expect("removed entry is reported");
        assert_eq!(removed.path, r"C:\Games\old.log");
        assert_eq!(removed.delta_bytes, -512);
        let added = diff
            .summary
            .entries
            .iter()
            .find(|entry| entry.kind == "Added")
            .expect("added entry is reported");
        assert_eq!(added.path, r"C:\Games\new.pak");
        assert_eq!(
            diff.summary.entries[0].delta_bytes, 4_000,
            "largest delta leads"
        );
    }

    #[test]
    fn reused_file_records_are_reported_as_removed_and_added() {
        let baseline = ScanSnapshot::capture(&build_index(&baseline_entries(), 4_608));
        let current = build_index(
            &[
                Entry {
                    idx: 6,
                    parent: 5,
                    name: "Games",
                    size: 0,
                    sequence: 1,
                    is_dir: true,
                },
                Entry {
                    idx: 7,
                    parent: 6,
                    name: "pack.pak",
                    size: 4_096,
                    sequence: 3,
                    is_dir: false,
                },
                Entry {
                    idx: 9,
                    parent: 6,
                    name: "stable.bin",
                    size: 1_024,
                    sequence: 4,
                    is_dir: false,
                },
                Entry {
                    idx: 8,
                    parent: 6,
                    name: "recycled.log",
                    size: 64,
                    sequence: 9,
                    is_dir: false,
                },
            ],
            4_608,
        );
        let diff = compare(&baseline, &current);
        assert_eq!(diff.summary.added_count, 1);
        assert_eq!(diff.summary.removed_count, 1);
        assert_eq!(diff.summary.grown_count, 0);
        assert_eq!(diff.summary.shrunk_count, 0);
        assert_eq!(
            diff.index.diff_for(8).map(|entry| entry.kind),
            Some(DIFF_KIND_ADDED)
        );
    }

    #[test]
    fn identical_snapshots_produce_an_empty_diff() {
        let index = build_index(&baseline_entries(), 4_608);
        let baseline = ScanSnapshot::capture(&index);
        let diff = compare(&baseline, &index);
        assert!(diff.index.is_empty());
        assert!(diff.summary.entries.is_empty());
        assert_eq!(diff.summary.net_bytes, 0);
        assert_eq!(diff.summary.added_count + diff.summary.removed_count, 0);
    }

    #[test]
    fn diff_entries_are_bounded_and_flagged_as_truncated() {
        let entries: Vec<Entry> = (6..(6 + MAX_DIFF_ENTRIES + 40))
            .map(|idx| Entry {
                idx,
                parent: 5,
                name: "churn.bin",
                size: 1,
                sequence: 1,
                is_dir: false,
            })
            .collect();
        let baseline = ScanSnapshot::capture(&build_index(&[], 0));
        let current = build_index(&entries, 0);
        let diff = compare(&baseline, &current);
        assert_eq!(diff.summary.added_count as usize, entries.len());
        assert_eq!(diff.summary.entries.len(), MAX_DIFF_ENTRIES);
        assert!(diff.summary.truncated);
        assert_eq!(diff.index.len(), entries.len());
    }

    #[test]
    fn snapshot_paths_and_names_survive_capture() {
        let index = build_index(&baseline_entries(), 4_608);
        let baseline = ScanSnapshot::capture(&index);
        assert_eq!(baseline.node_name(7), "pack.pak");
        assert_eq!(baseline.build_full_path(7), r"C:\Games\pack.pak");
        assert_eq!(baseline.volume_serial, index.volume_serial);
        assert!(baseline.captured_unix > 0);
    }
}
