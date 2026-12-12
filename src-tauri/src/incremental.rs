//! NTFS USN Journal incremental index updates.
//!
//! The first full `$MFT` scan stores the journal identifier and the next USN cursor
//! that must be replayed later. Subsequent syncs replay only the records created
//! after that cursor, updating the contiguous arenas in place. Any condition that
//! makes replay unsafe — a recreated journal, a cursor that fell behind
//! `FirstUsn` (journal wrap), or a changed volume identity — is
//! reported as [`UsnSyncOutcome::Stale`] so the caller performs an explicit full
//! rescan instead of trusting a partial index.

use std::collections::HashMap;
use std::ffi::c_void;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;

use crate::mft::{
    FileNode, VolumeIndex, NODE_FLAG_DIR, NODE_FLAG_HIDDEN, NODE_FLAG_IN_USE, NODE_FLAG_JUNK,
    NODE_FLAG_REPARSE, NODE_FLAG_SYSTEM, NTFS_ROOT_FRN,
};

/// `USN_REASON_DATA_OVERWRITE`
pub const USN_REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
/// `USN_REASON_DATA_EXTEND`
pub const USN_REASON_DATA_EXTEND: u32 = 0x0000_0002;
/// `USN_REASON_DATA_TRUNCATION`
pub const USN_REASON_DATA_TRUNCATION: u32 = 0x0000_0004;
/// `USN_REASON_FILE_CREATE`
pub const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
/// `USN_REASON_FILE_DELETE`
pub const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
/// `USN_REASON_RENAME_OLD_NAME`
pub const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
/// `USN_REASON_RENAME_NEW_NAME`
pub const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
/// `USN_REASON_BASIC_INFO_CHANGE`
pub const USN_REASON_BASIC_INFO_CHANGE: u32 = 0x0000_8000;
/// `USN_REASON_CLOSE`
pub const USN_REASON_CLOSE: u32 = 0x8000_0000;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const FSCTL_READ_USN_JOURNAL_CODE: u32 = 0x0009_00BB;
const FSCTL_QUERY_USN_JOURNAL_CODE: u32 = 0x0009_00F4;
const USN_READ_CHUNK_BYTES: usize = 256 * 1024;
const MAX_READ_CHUNKS: usize = 64;
const USN_RECORD_MIN_BYTES: usize = 60;
const USN_RECORD_V2_MAJOR_VERSION: u16 = 2;
const NTFS_FILE_ID_RECORD_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Target size of one replay batch. Always keep an entire kernel buffer together.
pub const MAX_INCREMENTAL_CHANGES: usize = 50_000;

/// Raw `USN_JOURNAL_DATA_V0` payload of `FSCTL_QUERY_USN_JOURNAL`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UsnJournalData {
    pub journal_id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
    pub lowest_valid_usn: i64,
    pub max_usn: i64,
    pub maximum_size: u64,
    pub allocation_delta: u64,
}

#[repr(C)]
struct ReadUsnJournalData {
    start_usn: i64,
    reason_mask: u32,
    return_only_on_close: u32,
    timeout: u64,
    bytes_to_wait_for: u64,
    journal_id: u64,
}

/// Journal cursor captured by the last full scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsnBaseline {
    pub journal_id: u64,
    pub next_usn: i64,
}

impl UsnBaseline {
    /// Baseline used when the volume has no usable journal.
    pub const UNAVAILABLE: Self = Self {
        journal_id: 0,
        next_usn: 0,
    };

    /// Returns `true` when the cursor can be replayed.
    #[must_use]
    pub const fn is_available(self) -> bool {
        self.journal_id != 0 && self.next_usn > 0
    }

    /// Builds the baseline stored inside a [`VolumeIndex`].
    #[must_use]
    pub fn from_index(index: &VolumeIndex) -> Self {
        Self {
            journal_id: index.journal_id,
            next_usn: index.journal_next_usn,
        }
    }
}

/// One decoded `USN_RECORD_V2` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsnChange {
    pub frn: u64,
    pub parent_frn: u64,
    pub reason: u32,
    pub attributes: u32,
    pub name: String,
}

/// Outcome of replaying the journal since the stored baseline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsnSyncOutcome {
    /// Records were read successfully and can be applied to the index.
    Applied {
        next_usn: i64,
        changes: Vec<UsnChange>,
    },
    /// The journal cannot be replayed safely; a full rescan is required.
    Stale { reason: String },
    /// The journal is not readable (for example without elevation).
    Unavailable { reason: String },
}

/// Counters returned after applying a replayed change set.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ApplyStats {
    pub created: u64,
    pub deleted: u64,
    pub renamed: u64,
    pub resized: u64,
    pub updated: u64,
    pub total_files: u64,
    pub total_dirs: u64,
    pub total_bytes: u64,
    pub changed_nodes: Vec<AppliedNode>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct AppliedNode {
    pub record: usize,
    pub previous: FileNode,
    pub affects_layout: bool,
}

struct VolumeHandle(HANDLE);

impl Drop for VolumeHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn device_path(volume_root: &str) -> Result<String, String> {
    let drive = volume_root
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .ok_or_else(|| String::from("The selected volume name is invalid."))?;
    Ok(format!(r"\\.\{drive}:"))
}

fn open_volume(volume_root: &str) -> Result<VolumeHandle, String> {
    let device = device_path(volume_root)?;
    let wide: Vec<u16> = device.encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|error| format!("USN Journal access unavailable without elevation: {error}"))?;
    if handle.is_invalid() {
        return Err(String::from(
            "USN Journal access returned an invalid volume handle.",
        ));
    }
    Ok(VolumeHandle(handle))
}

/// Queries the live `USN_JOURNAL_DATA_V0` of a volume.
pub fn query_journal(volume_root: &str) -> Result<UsnJournalData, String> {
    let handle = open_volume(volume_root)?;
    let mut journal = UsnJournalData::default();
    let mut bytes_returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_QUERY_USN_JOURNAL_CODE,
            None,
            0,
            Some((&mut journal as *mut UsnJournalData).cast::<c_void>()),
            u32::try_from(std::mem::size_of::<UsnJournalData>()).unwrap_or(u32::MAX),
            Some(&mut bytes_returned),
            None,
        )
    }
    .map_err(|error| format!("USN Journal query failed: {error}"))?;
    Ok(journal)
}

/// Captures the journal cursor that must be replayed after this scan.
#[must_use]
pub fn capture_baseline(volume_root: &str) -> UsnBaseline {
    match query_journal(volume_root) {
        Ok(journal) if journal.journal_id != 0 && journal.next_usn > 0 => UsnBaseline {
            journal_id: journal.journal_id,
            next_usn: journal.next_usn,
        },
        _ => UsnBaseline::UNAVAILABLE,
    }
}

/// Decodes the leading next-USN cursor and every `USN_RECORD_V2` in one buffer.
pub fn decode_usn_changes(buffer: &[u8]) -> Result<(i64, Vec<UsnChange>), String> {
    if buffer.len() < std::mem::size_of::<i64>() {
        return Err(String::from(
            "USN Journal returned a buffer without a next-cursor.",
        ));
    }
    let next_usn = i64::from_ne_bytes(
        buffer[..std::mem::size_of::<i64>()]
            .try_into()
            .map_err(|_| String::from("USN Journal returned a malformed cursor."))?,
    );

    let mut changes = Vec::new();
    let mut offset = std::mem::size_of::<i64>();
    while offset + USN_RECORD_MIN_BYTES <= buffer.len() {
        let record_length = u32::from_ne_bytes(
            buffer[offset..offset + 4]
                .try_into()
                .map_err(|_| String::from("USN Journal returned a malformed record length."))?,
        ) as usize;
        if record_length < USN_RECORD_MIN_BYTES || offset + record_length > buffer.len() {
            break;
        }
        let major_version = u16::from_ne_bytes([buffer[offset + 4], buffer[offset + 5]]);
        if major_version == USN_RECORD_V2_MAJOR_VERSION {
            let read_u64 = |field: usize| -> u64 {
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&buffer[offset + field..offset + field + 8]);
                u64::from_ne_bytes(bytes)
            };
            let read_u32 = |field: usize| -> u32 {
                let mut bytes = [0u8; 4];
                bytes.copy_from_slice(&buffer[offset + field..offset + field + 4]);
                u32::from_ne_bytes(bytes)
            };
            let name_length =
                u16::from_ne_bytes([buffer[offset + 56], buffer[offset + 57]]) as usize;
            let name_offset =
                u16::from_ne_bytes([buffer[offset + 58], buffer[offset + 59]]) as usize;
            if name_length > 0
                && name_offset.saturating_add(name_length) <= record_length
                && name_length.is_multiple_of(2)
            {
                let start = offset + name_offset;
                let units: Vec<u16> = buffer[start..start + name_length]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_le_bytes(*pair))
                    .collect();
                changes.push(UsnChange {
                    frn: read_u64(8),
                    parent_frn: read_u64(16),
                    reason: read_u32(40),
                    attributes: read_u32(52),
                    name: String::from_utf16_lossy(&units),
                });
            }
        }
        offset += record_length;
    }
    Ok((next_usn, changes))
}

/// Replays every journal record written after the stored baseline.
#[must_use]
pub fn read_changes(
    volume_root: &str,
    expected_volume_serial: u32,
    baseline: UsnBaseline,
) -> UsnSyncOutcome {
    let handle = match open_volume(volume_root) {
        Ok(handle) => handle,
        Err(reason) => return UsnSyncOutcome::Unavailable { reason },
    };
    let live_serial = match crate::identity::volume_serial_for_root(volume_root) {
        Ok(serial) => serial,
        Err(reason) => return UsnSyncOutcome::Unavailable { reason },
    };
    if live_serial != expected_volume_serial {
        return UsnSyncOutcome::Stale {
            reason: format!(
                "Volume identity changed (scan 0x{expected_volume_serial:08X}, live 0x{live_serial:08X})."
            ),
        };
    }
    if !baseline.is_available() {
        return UsnSyncOutcome::Stale {
            reason: String::from("No USN Journal baseline was captured for this scan."),
        };
    }
    let journal = match query_journal(volume_root) {
        Ok(journal) => journal,
        Err(reason) => return UsnSyncOutcome::Unavailable { reason },
    };
    if journal.journal_id != baseline.journal_id {
        return UsnSyncOutcome::Stale {
            reason: String::from("The NTFS USN Journal was recreated since the scan."),
        };
    }
    if baseline.next_usn < journal.first_usn {
        return UsnSyncOutcome::Stale {
            reason: String::from("The USN Journal wrapped past the saved cursor."),
        };
    }
    if baseline.next_usn > journal.next_usn {
        return UsnSyncOutcome::Stale {
            reason: String::from("The saved USN cursor is ahead of the volume journal."),
        };
    }

    let mut cursor = baseline.next_usn;
    let mut changes: Vec<UsnChange> = Vec::new();
    if cursor == journal.next_usn {
        return UsnSyncOutcome::Applied {
            next_usn: cursor,
            changes,
        };
    }
    let mut buffer = vec![0u8; USN_READ_CHUNK_BYTES];
    for _ in 0..MAX_READ_CHUNKS {
        if cursor >= journal.next_usn {
            break;
        }
        let request = ReadUsnJournalData {
            start_usn: cursor,
            reason_mask: u32::MAX,
            return_only_on_close: 0,
            timeout: 0,
            bytes_to_wait_for: 0,
            journal_id: journal.journal_id,
        };
        let mut bytes_read = 0u32;
        let result = unsafe {
            DeviceIoControl(
                handle.0,
                FSCTL_READ_USN_JOURNAL_CODE,
                Some((&request as *const ReadUsnJournalData).cast::<c_void>()),
                u32::try_from(std::mem::size_of::<ReadUsnJournalData>()).unwrap_or(u32::MAX),
                Some(buffer.as_mut_ptr().cast::<c_void>()),
                u32::try_from(buffer.len()).unwrap_or(u32::MAX),
                Some(&mut bytes_read),
                None,
            )
        };
        if let Err(error) = result {
            return UsnSyncOutcome::Unavailable {
                reason: format!("USN Journal read failed: {error}"),
            };
        }
        let filled = usize::try_from(bytes_read).unwrap_or(0).min(buffer.len());
        if filled < std::mem::size_of::<i64>() {
            break;
        }
        let (next_cursor, decoded) = match decode_usn_changes(&buffer[..filled]) {
            Ok(decoded) => decoded,
            Err(reason) => return UsnSyncOutcome::Unavailable { reason },
        };
        if decoded.is_empty() && next_cursor <= cursor {
            cursor = next_cursor.max(cursor);
            break;
        }
        changes.extend(decoded);
        if next_cursor <= cursor {
            break;
        }
        cursor = next_cursor;
        if changes.len() >= MAX_INCREMENTAL_CHANGES {
            break;
        }
    }

    UsnSyncOutcome::Applied {
        next_usn: cursor,
        changes,
    }
}

fn flags_for_attributes(attributes: u32) -> u16 {
    let mut flags = NODE_FLAG_IN_USE;
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        flags |= NODE_FLAG_DIR;
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        flags |= NODE_FLAG_REPARSE;
    }
    if attributes & FILE_ATTRIBUTE_HIDDEN != 0 {
        flags |= NODE_FLAG_HIDDEN;
    }
    if attributes & FILE_ATTRIBUTE_SYSTEM != 0 {
        flags |= NODE_FLAG_SYSTEM;
    }
    flags
}

fn record_name(arena: &[u8], node: FileNode) -> &[u8] {
    let start = node.name_offset as usize;
    arena
        .get(start..start + node.name_len as usize)
        .unwrap_or_default()
}

#[derive(Clone, Copy, Default)]
struct Totals {
    bytes: u64,
    files: u32,
    dirs: u32,
}

impl Totals {
    fn add(self, other: Self) -> Option<Self> {
        Some(Self {
            bytes: self.bytes.checked_add(other.bytes)?,
            files: self.files.checked_add(other.files)?,
            dirs: self.dirs.checked_add(other.dirs)?,
        })
    }

    fn subtract(self, other: Self) -> Option<Self> {
        Some(Self {
            bytes: self.bytes.checked_sub(other.bytes)?,
            files: self.files.checked_sub(other.files)?,
            dirs: self.dirs.checked_sub(other.dirs)?,
        })
    }

    fn branch(self, node: FileNode) -> Option<Self> {
        if !node.is_in_use() {
            return Some(Self::default());
        }
        let mut branch = if node.is_dir() && !node.is_reparse() {
            self
        } else {
            Self::default()
        };
        if node.is_dir() {
            branch.dirs = branch.dirs.checked_add(1)?;
        } else {
            branch.files = 1;
            branch.bytes = if node.is_reparse() { 0 } else { node.size };
        }
        Some(branch)
    }
}

fn parent_edge(record: usize, node: FileNode, limit: usize) -> Option<usize> {
    let parent = node.parent_frn as usize;
    (node.is_in_use() && record != NTFS_ROOT_FRN as usize && parent != record && parent < limit)
        .then_some(parent)
}

#[derive(Default)]
struct BranchPatch {
    old_walked: bool,
    new_walked: bool,
    children: Totals,
    waiting: u32,
}

/// Direct-child totals for each MFT slot. Built once at scan or cache load, then
/// maintained only for changed records and their previous and current ancestors.
#[derive(Default)]
pub struct TreeTotals {
    children: Vec<Totals>,
}

impl TreeTotals {
    pub fn new(index: &VolumeIndex) -> Result<Self, String> {
        let limit = index.nodes.len();
        let mut children = vec![Totals::default(); limit];
        let mut waiting = vec![0u32; limit];
        for (record, &node) in index.nodes.iter().enumerate() {
            if let Some(parent) = parent_edge(record, node, limit) {
                waiting[parent] += 1;
            }
        }
        let mut ready: Vec<usize> = waiting
            .iter()
            .enumerate()
            .filter_map(|(record, &count)| {
                (count == 0 && index.nodes[record].is_in_use()).then_some(record)
            })
            .collect();
        while let Some(record) = ready.pop() {
            let node = index.nodes[record];
            if let Some(parent) = parent_edge(record, node, limit) {
                children[parent] = children[record]
                    .branch(node)
                    .and_then(|branch| children[parent].add(branch))
                    .ok_or("NTFS directory totals overflowed.")?;
                waiting[parent] -= 1;
                if waiting[parent] == 0 {
                    ready.push(parent);
                }
            }
        }
        Ok(Self { children })
    }

    fn update(
        &mut self,
        index: &mut VolumeIndex,
        previous: &HashMap<usize, FileNode>,
        changed: &[AppliedNode],
    ) -> Option<()> {
        let limit = self.children.len().max(index.nodes.len());
        let old = |record: usize| {
            previous
                .get(&record)
                .copied()
                .or_else(|| index.nodes.get(record).copied())
                .unwrap_or_default()
        };
        let new = |record: usize| index.nodes.get(record).copied().unwrap_or_default();
        let mut patch = HashMap::<usize, BranchPatch>::new();
        for change in changed {
            for use_old in [true, false] {
                let mut record = change.record;
                loop {
                    let entry = patch.entry(record).or_insert_with(|| BranchPatch {
                        children: self.children.get(record).copied().unwrap_or_default(),
                        ..BranchPatch::default()
                    });
                    let walked = if use_old {
                        &mut entry.old_walked
                    } else {
                        &mut entry.new_walked
                    };
                    if std::mem::replace(walked, true) {
                        break;
                    }
                    let node = if use_old { old(record) } else { new(record) };
                    let Some(parent) = parent_edge(record, node, limit) else {
                        break;
                    };
                    record = parent;
                }
            }
        }

        // Remove the old contributions of patched branches, leaving unchanged siblings in place.
        let records: Vec<usize> = patch.keys().copied().collect();
        for &record in &records {
            let old_node = old(record);
            if let Some(parent) = parent_edge(record, old_node, self.children.len()) {
                let before = self
                    .children
                    .get(record)
                    .copied()
                    .unwrap_or_default()
                    .branch(old_node)?;
                let parent = patch.get_mut(&parent)?;
                parent.children = parent.children.subtract(before)?;
            }
            if let Some(parent) = parent_edge(record, new(record), limit) {
                patch.get_mut(&parent)?.waiting += 1;
            }
        }
        let mut ready: Vec<usize> = records
            .iter()
            .copied()
            .filter(|record| patch[record].waiting == 0)
            .collect();
        let mut processed = 0;
        while let Some(record) = ready.pop() {
            processed += 1;
            let node = new(record);
            if let Some(parent) = parent_edge(record, node, limit) {
                let branch = patch[&record].children.branch(node)?;
                let parent_patch = patch.get_mut(&parent)?;
                parent_patch.children = parent_patch.children.add(branch)?;
                parent_patch.waiting -= 1;
                if parent_patch.waiting == 0 {
                    ready.push(parent);
                }
            }
        }
        if processed != records.len() {
            return None;
        }

        // Publish only after the complete affected subgraph has been validated.
        self.children.resize(limit, Totals::default());
        for (record, branch) in patch {
            self.children[record] = branch.children;
            if let Some(node) = index.nodes.get_mut(record).filter(|node| node.is_dir()) {
                node.size = if node.is_reparse() {
                    0
                } else {
                    branch.children.bytes
                };
            }
        }
        if let Some(root) = self.children.get(NTFS_ROOT_FRN as usize) {
            index.total_bytes = root.bytes;
            index.total_files = u64::from(root.files);
            index.total_dirs = u64::from(root.dirs);
        }
        Some(())
    }
}

/// Applies a journal batch and keeps the volume index and its ancestor totals in sync.
pub fn apply_changes(
    index: &mut VolumeIndex,
    tree: &mut TreeTotals,
    changes: &[UsnChange],
) -> Result<ApplyStats, String> {
    let mut stats = ApplyStats::default();
    let mut original = HashMap::new();
    let mut size_refresh = Vec::new();
    let original_node_count = index.nodes.len();
    let original_arena_len = index.name_arena.len();

    for change in changes {
        let record_index = (change.frn & NTFS_FILE_ID_RECORD_MASK) as usize;
        if record_index == 0 || record_index == NTFS_ROOT_FRN as usize {
            continue;
        }
        let sequence = ((change.frn >> 48) & 0xFFFF) as u16;
        let old = index.nodes.get(record_index).copied().unwrap_or_default();
        let same_file = old.is_in_use() && old.sequence == sequence;

        if change.reason & USN_REASON_FILE_DELETE != 0 {
            if same_file {
                original.entry(record_index).or_insert(old);
                index.nodes[record_index] = FileNode::default();
            }
            continue;
        }

        let creating = change.reason & USN_REASON_FILE_CREATE != 0;
        let structural = creating
            || (change.reason & USN_REASON_RENAME_NEW_NAME != 0 && (!old.is_in_use() || same_file));
        if structural && !change.name.is_empty() {
            let Ok(name_len) = u16::try_from(change.name.len()) else {
                continue;
            };
            let parent_frn = (change.parent_frn & NTFS_FILE_ID_RECORD_MASK) as u32;
            let same_name =
                same_file && record_name(&index.name_arena, old) == change.name.as_bytes();
            let mut flags = flags_for_attributes(change.attributes);
            if same_name && parent_frn == old.parent_frn {
                flags |= old.flags & NODE_FLAG_JUNK;
            }
            let name_offset = if same_name {
                old.name_offset
            } else {
                let Ok(offset) = u32::try_from(index.name_arena.len()) else {
                    continue;
                };
                index.name_arena.extend_from_slice(change.name.as_bytes());
                offset
            };
            if record_index >= index.nodes.len() {
                index.nodes.resize(record_index + 1, FileNode::default());
            }
            original.entry(record_index).or_insert(old);
            index.nodes[record_index] = FileNode {
                size: if same_file && (flags ^ old.flags) & (NODE_FLAG_DIR | NODE_FLAG_REPARSE) == 0
                {
                    old.size
                } else {
                    0
                },
                parent_frn,
                name_offset,
                name_len,
                flags,
                sequence,
            };
            if !same_file || old.is_reparse() {
                size_refresh.push((record_index, sequence));
            }
        } else if same_file && change.reason & USN_REASON_BASIC_INFO_CHANGE != 0 {
            let visible_flags = NODE_FLAG_DIR | NODE_FLAG_REPARSE;
            let flags = (old.flags & !visible_flags)
                | (flags_for_attributes(change.attributes) & visible_flags);
            if old.flags != flags {
                original.entry(record_index).or_insert(old);
                let node = &mut index.nodes[record_index];
                node.flags = flags;
                if !node.is_dir() && node.is_reparse() {
                    node.size = 0;
                } else if old.is_reparse() {
                    size_refresh.push((record_index, sequence));
                }
            }
        }

        if (same_file || structural)
            && change.reason
                & (USN_REASON_DATA_OVERWRITE | USN_REASON_DATA_EXTEND | USN_REASON_DATA_TRUNCATION)
                != 0
        {
            size_refresh.push((record_index, sequence));
        }
    }

    size_refresh.sort_unstable();
    size_refresh.dedup();
    for (record_index, sequence) in size_refresh {
        let Some(node) = index.nodes.get(record_index).copied() else {
            continue;
        };
        if !node.is_in_use() || node.sequence != sequence || node.is_dir() || node.is_reparse() {
            continue;
        }
        let path = index.build_full_path(record_index);
        let Ok(metadata) = std::fs::metadata(&path) else {
            continue;
        };
        if metadata.len() != node.size {
            original.entry(record_index).or_insert(node);
            index.nodes[record_index].size = metadata.len();
        }
    }

    for (&record, &old) in &original {
        let new = index.nodes[record];
        let old_in_use = old.is_in_use();
        let new_in_use = new.is_in_use();
        let replaced = old_in_use && new_in_use && old.sequence != new.sequence;
        let moved = old.parent_frn != new.parent_frn;
        let renamed = record_name(&index.name_arena, old) != record_name(&index.name_arena, new);
        if old_in_use == new_in_use
            && !replaced
            && !moved
            && !renamed
            && old.flags == new.flags
            && old.size == new.size
        {
            continue;
        }
        if old_in_use && (!new_in_use || replaced) {
            stats.deleted += 1;
        }
        if new_in_use && (!old_in_use || replaced) {
            stats.created += 1;
        }
        if old_in_use && new_in_use && !replaced {
            stats.renamed += u64::from(moved || renamed);
            stats.resized += u64::from(!new.is_dir() && old.size != new.size);
            stats.updated += u64::from(old.flags != new.flags);
        }
        stats.changed_nodes.push(AppliedNode {
            record,
            previous: old,
            affects_layout: old_in_use != new_in_use
                || replaced
                || moved
                || renamed
                || old.size != new.size
                || (old.flags ^ new.flags) & (NODE_FLAG_DIR | NODE_FLAG_REPARSE | NODE_FLAG_JUNK)
                    != 0,
        });
    }

    if !stats.changed_nodes.is_empty()
        && tree
            .update(index, &original, &stats.changed_nodes)
            .is_none()
    {
        for (record, old) in original {
            index.nodes[record] = old;
        }
        index.nodes.truncate(original_node_count);
        index.name_arena.truncate(original_arena_len);
        return Err(String::from(
            "The USN batch could not be reconciled with the indexed directory tree.",
        ));
    }
    stats.total_files = index.total_files;
    stats.total_dirs = index.total_dirs;
    stats.total_bytes = index.total_bytes;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_usn_record(
        frn: u64,
        parent: u64,
        reason: u32,
        name: &str,
        attributes: u32,
    ) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = units.len() * 2;
        let record_length = (60 + name_bytes + 7) & !7;
        let mut record = vec![0u8; record_length];
        record[0..4].copy_from_slice(&(record_length as u32).to_ne_bytes());
        record[4..6].copy_from_slice(&USN_RECORD_V2_MAJOR_VERSION.to_ne_bytes());
        record[6..8].copy_from_slice(&0u16.to_ne_bytes());
        record[8..16].copy_from_slice(&frn.to_ne_bytes());
        record[16..24].copy_from_slice(&parent.to_ne_bytes());
        record[24..32].copy_from_slice(&42i64.to_ne_bytes());
        record[40..44].copy_from_slice(&reason.to_ne_bytes());
        record[52..56].copy_from_slice(&attributes.to_ne_bytes());
        record[56..58].copy_from_slice(&(name_bytes as u16).to_ne_bytes());
        record[58..60].copy_from_slice(&60u16.to_ne_bytes());
        for (position, unit) in units.iter().enumerate() {
            let start = 60 + position * 2;
            record[start..start + 2].copy_from_slice(&unit.to_le_bytes());
        }
        record
    }

    fn usn_buffer(next_usn: i64, records: &[Vec<u8>]) -> Vec<u8> {
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&next_usn.to_ne_bytes());
        for record in records {
            buffer.extend_from_slice(record);
        }
        buffer
    }

    fn empty_index() -> VolumeIndex {
        let mut nodes = vec![FileNode::default(); 6];
        nodes[5] = FileNode {
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            sequence: 1,
            ..FileNode::default()
        };
        VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena: Vec::new(),
            total_files: 0,
            total_dirs: 0,
            total_bytes: 0,
            elapsed_ms: 0,
            journal_id: 11,
            journal_next_usn: 42,
        }
    }

    #[test]
    fn decodes_usn_record_names_and_reasons() {
        let buffer = usn_buffer(
            4_096,
            &[
                synthetic_usn_record(
                    (3u64 << 48) | 42,
                    5,
                    USN_REASON_FILE_CREATE | USN_REASON_CLOSE,
                    "cache_01.tmp",
                    FILE_ATTRIBUTE_SYSTEM,
                ),
                synthetic_usn_record(
                    (1u64 << 48) | 7,
                    5,
                    USN_REASON_FILE_DELETE,
                    "old.log",
                    FILE_ATTRIBUTE_HIDDEN,
                ),
            ],
        );
        let (next_usn, changes) = decode_usn_changes(&buffer).expect("decode journal buffer");
        assert_eq!(next_usn, 4_096);
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].name, "cache_01.tmp");
        assert_eq!(changes[0].frn, (3u64 << 48) | 42);
        assert_eq!(changes[0].attributes, FILE_ATTRIBUTE_SYSTEM);
        assert_eq!(changes[1].name, "old.log");
        assert!(changes[1].reason & USN_REASON_FILE_DELETE != 0);
    }

    #[test]
    fn rejects_truncated_and_malformed_journal_buffers() {
        assert!(decode_usn_changes(&[0u8; 4]).is_err());
        let mut buffer = usn_buffer(64, &[]);
        buffer.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0x7F]);
        buffer.extend_from_slice(&[0u8; 60]);
        let (next_usn, changes) = decode_usn_changes(&buffer).expect("tolerates trailing garbage");
        assert_eq!(next_usn, 64);
        assert!(changes.is_empty());
    }

    #[test]
    fn applying_records_updates_totals_when_a_directory_branch_is_detached() {
        let mut index = empty_index();
        let mut tree = TreeTotals::new(&index).expect("initialize ancestor totals");
        let changes = vec![
            UsnChange {
                frn: (2u64 << 48) | 6,
                parent_frn: 5,
                reason: USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND,
                attributes: FILE_ATTRIBUTE_DIRECTORY,
                name: String::from("Cache"),
            },
            UsnChange {
                frn: (3u64 << 48) | 7,
                parent_frn: 6,
                reason: USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND,
                attributes: 0,
                name: String::from("produced.tmp"),
            },
        ];
        let stats = apply_changes(&mut index, &mut tree, &changes).expect("apply journal records");
        assert_eq!(stats.created, 2);
        assert_eq!(stats.deleted, 0);
        assert!(index.nodes[6].is_in_use() && index.nodes[6].is_dir());
        assert_eq!(index.node_name(6), "Cache");
        assert_eq!(index.build_full_path(7), r"C:\Cache\produced.tmp");
        assert_eq!(index.total_dirs, 1);
        assert_eq!(index.total_files, 1);

        let deletion = vec![UsnChange {
            frn: (2u64 << 48) | 6,
            parent_frn: 5,
            reason: USN_REASON_FILE_DELETE,
            attributes: FILE_ATTRIBUTE_DIRECTORY,
            name: String::from("Cache"),
        }];
        let stats = apply_changes(&mut index, &mut tree, &deletion).expect("apply journal records");
        assert_eq!(stats.deleted, 1);
        assert!(!index.nodes[6].is_in_use());
        assert_eq!(index.total_dirs, 0);
        assert_eq!(index.total_files, 0);
        assert_eq!(index.total_bytes, 0);
    }

    #[test]
    fn renamed_entries_replace_the_previous_name_in_the_arena() {
        let mut index = empty_index();
        let mut tree = TreeTotals::new(&index).expect("initialize ancestor totals");
        apply_changes(
            &mut index,
            &mut tree,
            &[UsnChange {
                frn: (1u64 << 48) | 9,
                parent_frn: 5,
                reason: USN_REASON_FILE_CREATE,
                attributes: 0,
                name: String::from("draft.tmp"),
            }],
        )
        .expect("apply journal records");
        let stats = apply_changes(
            &mut index,
            &mut tree,
            &[
                UsnChange {
                    frn: (1u64 << 48) | 9,
                    parent_frn: 5,
                    reason: USN_REASON_RENAME_OLD_NAME,
                    attributes: 0,
                    name: String::from("draft.tmp"),
                },
                UsnChange {
                    frn: (1u64 << 48) | 9,
                    parent_frn: 5,
                    reason: USN_REASON_RENAME_NEW_NAME,
                    attributes: 0,
                    name: String::from("final.tmp"),
                },
            ],
        )
        .expect("apply journal records");
        assert_eq!(stats.renamed, 1);
        assert_eq!(stats.created, 0);
        assert_eq!(index.node_name(9), "final.tmp");
    }

    #[test]
    fn file_replay_updates_both_parent_chains_and_ignores_stale_deletes() {
        let mut index = empty_index();
        index.nodes.extend([
            FileNode {
                parent_frn: 5,
                flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
                sequence: 1,
                ..FileNode::default()
            },
            FileNode {
                parent_frn: 5,
                flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
                sequence: 1,
                ..FileNode::default()
            },
            FileNode {
                size: 512,
                parent_frn: 6,
                name_len: 5,
                flags: NODE_FLAG_IN_USE,
                sequence: 3,
                ..FileNode::default()
            },
        ]);
        index.name_arena.extend_from_slice(b"a.bin");
        (index.total_files, index.total_dirs, index.total_bytes) =
            crate::mft::aggregate_directory_sizes(&mut index.nodes);
        let mut tree = TreeTotals::new(&index).expect("initialize ancestor totals");
        let moved = UsnChange {
            frn: (3u64 << 48) | 8,
            parent_frn: 7,
            reason: USN_REASON_RENAME_NEW_NAME,
            attributes: 0,
            name: String::from("a.bin"),
        };
        let stale_delete = UsnChange {
            frn: (2u64 << 48) | 8,
            reason: USN_REASON_FILE_DELETE,
            ..moved.clone()
        };
        let stats = apply_changes(&mut index, &mut tree, &[moved.clone(), stale_delete])
            .expect("apply journal records");
        assert_eq!((stats.renamed, stats.deleted, stats.total_files), (1, 0, 1));
        assert_eq!(index.nodes[6].size, 0);
        assert_eq!(index.nodes[7].size, 512);
        assert_eq!(index.total_bytes, 512);

        let stats = apply_changes(
            &mut index,
            &mut tree,
            &[UsnChange {
                reason: USN_REASON_BASIC_INFO_CHANGE,
                attributes: FILE_ATTRIBUTE_HIDDEN,
                ..moved
            }],
        )
        .expect("apply journal records");
        assert_eq!((stats.renamed, stats.updated), (0, 0));
        assert!(stats.changed_nodes.is_empty());
        assert_eq!(stats.total_bytes, 512);
        assert_eq!(index.name_arena, b"a.bin");

        let stats = apply_changes(
            &mut index,
            &mut tree,
            &[UsnChange {
                frn: (1u64 << 48) | 7,
                parent_frn: 6,
                reason: USN_REASON_RENAME_NEW_NAME,
                attributes: FILE_ATTRIBUTE_DIRECTORY,
                name: String::from("moved-folder"),
            }],
        )
        .expect("move a directory with its descendants");
        assert_eq!(
            (stats.renamed, stats.total_files, stats.total_dirs),
            (1, 1, 2)
        );
        assert_eq!(index.nodes[6].size, 512);
        assert_eq!(index.nodes[7].size, 512);
        assert_eq!(index.total_bytes, 512);
    }

    #[test]
    fn empty_change_sets_leave_the_arenas_and_totals_untouched() {
        let mut index = empty_index();
        index.total_files = 7;
        index.total_dirs = 3;
        index.total_bytes = 4_096;
        let before = index.nodes.clone();
        let mut tree = TreeTotals::new(&index).expect("initialize ancestor totals");

        let stats = apply_changes(&mut index, &mut tree, &[]).expect("apply journal records");

        assert_eq!(index.nodes, before);
        assert_eq!(stats.total_files, 7);
        assert_eq!(stats.total_dirs, 3);
        assert_eq!(stats.total_bytes, 4_096);
        assert_eq!(
            stats.created + stats.deleted + stats.renamed + stats.resized,
            0
        );
    }

    #[test]
    fn baseline_requires_a_journal_id_and_a_positive_cursor() {
        let index = empty_index();
        let baseline = UsnBaseline::from_index(&index);
        assert!(baseline.is_available());
        assert!(!UsnBaseline::UNAVAILABLE.is_available());
        assert_eq!(baseline.journal_id, 11);
        assert_eq!(baseline.next_usn, 42);
    }
}
