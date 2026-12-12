//! High-speed raw NTFS `$MFT` reader, contiguous arena memory pool,
//! and non-recursive bottom-up directory size aggregator.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::time::Instant;

use serde::Serialize;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, SetFilePointerEx, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{FSCTL_GET_NTFS_VOLUME_DATA, NTFS_VOLUME_DATA_BUFFER};
use windows::Win32::System::IO::DeviceIoControl;

/// NTFS root directory (`\`) always resides at MFT record index 5.
pub const NTFS_ROOT_FRN: u32 = 5;

/// Node bitmask flags stored inside [`FileNode::flags`].
pub const NODE_FLAG_IN_USE: u16 = 1 << 0;
pub const NODE_FLAG_DIR: u16 = 1 << 1;
pub const NODE_FLAG_REPARSE: u16 = 1 << 2;
pub const NODE_FLAG_HIDDEN: u16 = 1 << 3;
pub const NODE_FLAG_SYSTEM: u16 = 1 << 4;
pub const NODE_FLAG_JUNK: u16 = 1 << 5;

const MFT_RECORD_MAGIC: &[u8; 4] = b"FILE";
const MFT_RECORD_IN_USE: u16 = 0x0001;
const MFT_RECORD_IS_DIR: u16 = 0x0002;

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_END_MARKER: u32 = 0xFFFF_FFFF;

const FILE_ATTR_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTR_SYSTEM: u32 = 0x0000_0004;
const FILE_ATTR_REPARSE_POINT: u32 = 0x0000_0400;

const MFT_READ_CHUNK_BYTES: usize = 2 * 1024 * 1024; // 2 MiB sequential read buffer
const ACCESS_DENIED_PREFIX: &str = "ACCESS_DENIED:";
const MFT_PIPE_MAGIC: &[u8; 8] = b"CCMFT01\0";
const MAX_STREAM_NODES: usize = 64_000_000;
const MAX_STREAM_NAME_ARENA: usize = 512 * 1024 * 1024;

/// Compact 24-byte node stored in a flat contiguous arena (`Vec<FileNode>`).
///
/// Indexed directly by 32-bit MFT record number (FRN) for O(1) parent/child lookup
/// with zero per-file heap allocations.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FileNode {
    /// Logical byte size (for directories, aggregated subtree byte size).
    pub size: u64,
    /// Parent directory MFT record index.
    pub parent_frn: u32,
    /// Byte offset inside [`VolumeIndex::name_arena`].
    pub name_offset: u32,
    /// UTF-8 byte length inside [`VolumeIndex::name_arena`].
    pub name_len: u16,
    /// Bitmask of `NODE_FLAG_*` constants.
    pub flags: u16,
    /// NTFS sequence counter copied from the MFT record header (`0x10`).
    ///
    /// Together with the record index this forms the 64-bit NTFS file reference
    /// number that the cleaner re-validates before deleting a scanned target.
    pub sequence: u16,
}

const _: () = assert!(std::mem::size_of::<FileNode>() == 24);

impl FileNode {
    #[inline]
    #[must_use]
    pub const fn is_in_use(self) -> bool {
        (self.flags & NODE_FLAG_IN_USE) != 0
    }

    #[inline]
    #[must_use]
    pub const fn is_dir(self) -> bool {
        (self.flags & NODE_FLAG_DIR) != 0
    }

    #[inline]
    #[must_use]
    pub const fn is_reparse(self) -> bool {
        (self.flags & NODE_FLAG_REPARSE) != 0
    }
}

/// A contiguous run of logical clusters belonging to `$MFT`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MftRun {
    pub start_lcn: u64,
    pub cluster_count: u64,
}

/// Complete in-memory volume index backed by contiguous arenas.
#[derive(Debug)]
pub struct VolumeIndex {
    pub volume_root: String,
    /// Volume serial number owning `volume_root`, captured during the scan.
    pub volume_serial: u32,
    pub nodes: Vec<FileNode>,
    pub name_arena: Vec<u8>,
    pub total_files: u64,
    pub total_dirs: u64,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    /// USN Journal identifier captured by the scan (`0` when the journal is unavailable).
    pub journal_id: u64,
    /// Next USN cursor that an incremental sync must replay.
    pub journal_next_usn: i64,
}

impl VolumeIndex {
    /// Returns the UTF-8 filename slice for a given node index without allocating.
    #[inline]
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

    /// Reconstructs the full Windows path (e.g., `C:\Windows\explorer.exe`) for `idx`.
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
        for (i, segment) in chain.iter().rev().enumerate() {
            if i > 0 {
                path.push('\\');
            }
            path.push_str(segment);
        }
        path
    }

    /// Returns the top `limit` largest directories sorted descending by subtree size.
    #[must_use]
    pub fn top_directories(&self, limit: usize) -> Vec<DirectoryStat> {
        let mut dirs: Vec<(usize, u64)> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|&(idx, node)| {
                idx != NTFS_ROOT_FRN as usize
                    && node.is_in_use()
                    && node.is_dir()
                    && !node.is_reparse()
                    && node.size > 0
            })
            .map(|(idx, node)| (idx, node.size))
            .collect();

        dirs.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));
        dirs.truncate(limit);

        dirs.into_iter()
            .map(|(idx, size_bytes)| DirectoryStat {
                path: self.build_full_path(idx),
                size_bytes,
            })
            .collect()
    }

    /// Builds a serializable summary for IPC and CLI reporting.
    #[must_use]
    pub fn summary(&self, top_limit: usize) -> ScanSummary {
        ScanSummary {
            volume: self.volume_root.clone(),
            total_files: self.total_files,
            total_dirs: self.total_dirs,
            total_bytes: self.total_bytes,
            elapsed_ms: self.elapsed_ms,
            top_directories: self.top_directories(top_limit),
        }
    }
}

/// Summary of a single directory's aggregated byte footprint.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct DirectoryStat {
    pub path: String,
    pub size_bytes: u64,
}

/// Serializable volume scan report returned over IPC and CLI.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ScanSummary {
    pub volume: String,
    pub total_files: u64,
    pub total_dirs: u64,
    pub total_bytes: u64,
    pub elapsed_ms: u64,
    pub top_directories: Vec<DirectoryStat>,
}

/// Normalizes a volume input like `"C"`, `"c:"`, or `"C:\\"` into `("C:\\", "\\\\.\\C:")`.
pub fn normalize_volume_spec(input: &str) -> Result<(String, String), String> {
    let trimmed = input.trim();
    let drive_char = trimmed
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .ok_or_else(|| {
            format!(
                "Invalid NTFS volume identifier '{input}': expected a drive letter such as 'C:\\'."
            )
        })?
        .to_ascii_uppercase();

    let rest = &trimmed[1..];
    if !rest.is_empty() && rest != ":" && rest != ":\\" && rest != ":/" {
        return Err(format!(
            "Invalid NTFS volume path '{input}': expected drive root such as '{drive_char}:\\'."
        ));
    }

    Ok((format!("{drive_char}:\\"), format!(r"\\.\{drive_char}:")))
}

struct OwnedWinHandle(HANDLE);

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Scans an NTFS volume directly from its raw `$MFT` and computes subtree sizes.
pub fn scan_ntfs_volume(volume_input: &str) -> Result<VolumeIndex, String> {
    let start_time = Instant::now();
    let (volume_root, device_path) = normalize_volume_spec(volume_input)?;

    let wide_device: Vec<u16> = device_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let raw_handle = unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide_device.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|err| {
        let code = err.code().0 as u32;
        let access_denied_hresult = ERROR_ACCESS_DENIED.to_hresult().0 as u32;
        if code == access_denied_hresult || code == ERROR_ACCESS_DENIED.0 {
            format!(
                "{ACCESS_DENIED_PREFIX} Failed to open raw NTFS device '{device_path}' (Administrator privileges required): {err}"
            )
        } else {
            format!("Failed to open raw NTFS device '{device_path}': {err}")
        }
    })?;

    if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_invalid() {
        return Err(format!(
            "Received invalid OS handle when opening '{device_path}'."
        ));
    }
    let handle = OwnedWinHandle(raw_handle);

    let mut vol_data = NTFS_VOLUME_DATA_BUFFER::default();
    let mut bytes_returned: u32 = 0;
    unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_GET_NTFS_VOLUME_DATA,
            None,
            0,
            Some((&mut vol_data as *mut NTFS_VOLUME_DATA_BUFFER).cast()),
            u32::try_from(std::mem::size_of::<NTFS_VOLUME_DATA_BUFFER>()).unwrap_or(u32::MAX),
            Some(&mut bytes_returned),
            None,
        )
    }
    .map_err(|err| format!("FSCTL_GET_NTFS_VOLUME_DATA failed for '{volume_root}': {err}"))?;

    let bytes_per_cluster = u64::from(vol_data.BytesPerCluster.max(512));
    let bytes_per_record = (vol_data.BytesPerFileRecordSegment.max(1024)) as usize;
    let mft_start_lcn = u64::try_from(vol_data.MftStartLcn)
        .map_err(|_| String::from("Invalid negative MftStartLcn reported by NTFS."))?;
    let mft_valid_bytes = u64::try_from(vol_data.MftValidDataLength)
        .map_err(|_| String::from("Invalid negative MftValidDataLength reported by NTFS."))?;

    if mft_valid_bytes == 0 {
        return Err(format!("Volume '{volume_root}' reported an empty $MFT."));
    }

    let mft_start_offset = mft_start_lcn
        .checked_mul(bytes_per_cluster)
        .ok_or_else(|| String::from("Overflow computing $MFT starting byte offset."))?;

    let mut record0 = vec![0u8; bytes_per_record];
    read_volume_exact(handle.0, mft_start_offset, &mut record0)?;
    let runs =
        extract_mft_runs_from_record0(handle.0, &record0, bytes_per_cluster, bytes_per_record)?;

    let estimated_records = usize::try_from(mft_valid_bytes / (bytes_per_record as u64))
        .unwrap_or(262_144)
        .saturating_add(16);

    let mut nodes: Vec<FileNode> = Vec::with_capacity(estimated_records);
    let mut name_arena: Vec<u8> = Vec::with_capacity(estimated_records.saturating_mul(20));

    let aligned_chunk =
        ((MFT_READ_CHUNK_BYTES / bytes_per_record) * bytes_per_record).max(bytes_per_record);
    let mut read_buf = vec![0u8; aligned_chunk];

    let mut bytes_remaining = mft_valid_bytes;
    let mut current_frn: u32 = 0;

    'runs: for run in &runs {
        if bytes_remaining == 0 {
            break;
        }
        let run_bytes = run.cluster_count.saturating_mul(bytes_per_cluster);
        if run_bytes == 0 {
            continue;
        }

        let mut run_offset = run
            .start_lcn
            .checked_mul(bytes_per_cluster)
            .ok_or_else(|| String::from("Overflow computing $MFT run byte offset."))?;
        let mut run_left = run_bytes.min(bytes_remaining);

        seek_volume(handle.0, run_offset)?;

        while run_left > 0 {
            let to_read =
                usize::try_from(run_left.min(aligned_chunk as u64)).unwrap_or(aligned_chunk);
            let mut filled = 0usize;
            while filled < to_read {
                let mut got: u32 = 0;
                unsafe {
                    ReadFile(
                        handle.0,
                        Some(&mut read_buf[filled..to_read]),
                        Some(&mut got),
                        None,
                    )
                }
                .map_err(|err| format!("ReadFile failed while streaming $MFT: {err}"))?;
                if got == 0 {
                    break;
                }
                filled += got as usize;
            }

            if filled < bytes_per_record {
                break 'runs;
            }

            let complete_bytes = (filled / bytes_per_record) * bytes_per_record;
            for record_slice in read_buf[..complete_bytes].chunks_exact_mut(bytes_per_record) {
                if current_frn as usize >= nodes.len() {
                    nodes.resize(current_frn as usize + 1, FileNode::default());
                }
                parse_mft_record(record_slice, current_frn, &mut nodes, &mut name_arena);
                current_frn = current_frn.saturating_add(1);
            }

            let consumed = complete_bytes as u64;
            run_offset = run_offset.saturating_add(consumed);
            run_left = run_left.saturating_sub(consumed);
            bytes_remaining = bytes_remaining.saturating_sub(consumed);

            if filled < to_read {
                break 'runs;
            }
        }
    }

    let (total_files, total_dirs, total_bytes) = aggregate_directory_sizes(&mut nodes);
    let elapsed_ms = u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX);
    let volume_serial = crate::identity::volume_serial_for_root(&volume_root)?;
    let journal = crate::incremental::capture_baseline(&volume_root);

    Ok(VolumeIndex {
        volume_root,
        volume_serial,
        nodes,
        name_arena,
        total_files,
        total_dirs,
        total_bytes,
        elapsed_ms,
        journal_id: journal.journal_id,
        journal_next_usn: journal.next_usn,
    })
}

fn seek_volume(handle: HANDLE, offset: u64) -> Result<(), String> {
    let offset_i64 = i64::try_from(offset)
        .map_err(|_| format!("Volume byte offset {offset} exceeds signed 64-bit range."))?;
    unsafe { SetFilePointerEx(handle, offset_i64, None, FILE_BEGIN) }
        .map_err(|err| format!("SetFilePointerEx failed at offset {offset}: {err}"))
}

fn read_volume_exact(handle: HANDLE, offset: u64, dst: &mut [u8]) -> Result<(), String> {
    seek_volume(handle, offset)?;
    let mut filled = 0usize;
    while filled < dst.len() {
        let mut got: u32 = 0;
        unsafe { ReadFile(handle, Some(&mut dst[filled..]), Some(&mut got), None) }
            .map_err(|err| format!("ReadFile failed at offset {offset}: {err}"))?;
        if got == 0 {
            return Err(format!(
                "Unexpected EOF reading {} bytes at volume offset {offset}.",
                dst.len()
            ));
        }
        filled += got as usize;
    }
    Ok(())
}

/// Applies the NTFS Update Sequence Array (USA) fixup to an in-memory MFT record.
pub fn apply_usa_fixup(record: &mut [u8]) -> bool {
    if record.len() < 48 || &record[0..4] != MFT_RECORD_MAGIC {
        return false;
    }
    let usa_offset = u16::from_le_bytes([record[4], record[5]]) as usize;
    let usa_count = u16::from_le_bytes([record[6], record[7]]) as usize;

    if usa_count < 2 || usa_offset.saturating_add(usa_count * 2) > record.len() {
        return false;
    }

    let usn = [record[usa_offset], record[usa_offset + 1]];
    for sector_idx in 1..usa_count {
        let sector_end = sector_idx * 512 - 2;
        if sector_end + 1 >= record.len() {
            return false;
        }
        if [record[sector_end], record[sector_end + 1]] != usn {
            return false;
        }
        let fixup_pos = usa_offset + sector_idx * 2;
        record[sector_end] = record[fixup_pos];
        record[sector_end + 1] = record[fixup_pos + 1];
    }
    true
}

/// Decodes variable-length NTFS data runs from a non-resident `$DATA` attribute.
pub fn decode_data_runs(run_bytes: &[u8]) -> Result<Vec<MftRun>, String> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut current_lcn: i64 = 0;

    while pos < run_bytes.len() {
        let header = run_bytes[pos];
        pos += 1;
        if header == 0 {
            break;
        }

        let len_bytes = (header & 0x0F) as usize;
        let off_bytes = ((header >> 4) & 0x0F) as usize;

        if len_bytes == 0 || len_bytes > 8 || off_bytes > 8 {
            return Err(format!("Corrupt NTFS data run header byte 0x{header:02X}."));
        }
        if pos.saturating_add(len_bytes + off_bytes) > run_bytes.len() {
            return Err(String::from("Truncated NTFS data run stream."));
        }

        let mut cluster_count: u64 = 0;
        for (i, &b) in run_bytes[pos..pos + len_bytes].iter().enumerate() {
            cluster_count |= u64::from(b) << (i * 8);
        }
        pos += len_bytes;

        if off_bytes == 0 {
            // Sparse extent; skip physical disk read.
            continue;
        }

        let mut delta_raw: u64 = 0;
        for (i, &b) in run_bytes[pos..pos + off_bytes].iter().enumerate() {
            delta_raw |= u64::from(b) << (i * 8);
        }
        let sign_bit = 1u64 << (off_bytes * 8 - 1);
        if (delta_raw & sign_bit) != 0 && off_bytes < 8 {
            delta_raw |= !((1u64 << (off_bytes * 8)) - 1);
        }
        pos += off_bytes;

        let lcn_delta = i64::from_ne_bytes(delta_raw.to_ne_bytes());
        current_lcn = current_lcn.wrapping_add(lcn_delta);
        if current_lcn < 0 {
            return Err(String::from(
                "Negative LCN computed while decoding $MFT runs.",
            ));
        }

        runs.push(MftRun {
            start_lcn: current_lcn as u64,
            cluster_count,
        });
    }

    Ok(runs)
}

fn extract_mft_runs_from_record0(
    handle: HANDLE,
    record0: &[u8],
    bytes_per_cluster: u64,
    bytes_per_record: usize,
) -> Result<Vec<MftRun>, String> {
    let mut rec = record0.to_vec();
    if !apply_usa_fixup(&mut rec) {
        return Err(String::from(
            "MFT Record #0 failed signature or USA fixup check.",
        ));
    }

    let mut runs = extract_unnamed_data_runs(&rec)?;
    let ext_frns = extract_extension_frns_for_data(&rec);

    if !ext_frns.is_empty() && !runs.is_empty() {
        let mut ext_buf = vec![0u8; bytes_per_record];
        for ext_frn in ext_frns {
            if ext_frn == 0 {
                continue;
            }
            if let Some(byte_off) =
                locate_record_in_runs(&runs, ext_frn, bytes_per_cluster, bytes_per_record)
            {
                if read_volume_exact(handle, byte_off, &mut ext_buf).is_ok()
                    && apply_usa_fixup(&mut ext_buf)
                {
                    if let Ok(mut extra_runs) = extract_unnamed_data_runs(&ext_buf) {
                        runs.append(&mut extra_runs);
                    }
                }
            }
        }
    }

    if runs.is_empty() {
        return Err(String::from(
            "No non-resident $DATA runs found in MFT Record #0.",
        ));
    }
    Ok(runs)
}

fn locate_record_in_runs(
    runs: &[MftRun],
    frn: u64,
    bytes_per_cluster: u64,
    bytes_per_record: usize,
) -> Option<u64> {
    let mut target_byte = frn.checked_mul(bytes_per_record as u64)?;
    for run in runs {
        let run_bytes = run.cluster_count.checked_mul(bytes_per_cluster)?;
        if target_byte < run_bytes {
            return run
                .start_lcn
                .checked_mul(bytes_per_cluster)?
                .checked_add(target_byte);
        }
        target_byte -= run_bytes;
    }
    None
}

fn extract_unnamed_data_runs(record: &[u8]) -> Result<Vec<MftRun>, String> {
    let mut attr_off = u16::from_le_bytes([record[20], record[21]]) as usize;
    let mut all_runs = Vec::new();

    while attr_off.saturating_add(16) <= record.len() {
        let attr_type = u32::from_le_bytes([
            record[attr_off],
            record[attr_off + 1],
            record[attr_off + 2],
            record[attr_off + 3],
        ]);
        if attr_type == ATTR_END_MARKER {
            break;
        }
        let attr_len = u32::from_le_bytes([
            record[attr_off + 4],
            record[attr_off + 5],
            record[attr_off + 6],
            record[attr_off + 7],
        ]) as usize;
        if attr_len < 16 || attr_off.saturating_add(attr_len) > record.len() {
            break;
        }

        let non_resident = record[attr_off + 8];
        let name_len = record[attr_off + 9];

        if attr_type == ATTR_DATA && name_len == 0 && non_resident == 1 && attr_len >= 64 {
            let run_off =
                u16::from_le_bytes([record[attr_off + 32], record[attr_off + 33]]) as usize;
            if run_off < attr_len {
                let mut decoded =
                    decode_data_runs(&record[attr_off + run_off..attr_off + attr_len])?;
                all_runs.append(&mut decoded);
            }
        }

        attr_off += attr_len;
    }

    Ok(all_runs)
}

fn extract_extension_frns_for_data(record: &[u8]) -> Vec<u64> {
    let mut attr_off = u16::from_le_bytes([record[20], record[21]]) as usize;
    let mut frns = Vec::new();

    while attr_off.saturating_add(24) <= record.len() {
        let attr_type = u32::from_le_bytes([
            record[attr_off],
            record[attr_off + 1],
            record[attr_off + 2],
            record[attr_off + 3],
        ]);
        if attr_type == ATTR_END_MARKER {
            break;
        }
        let attr_len = u32::from_le_bytes([
            record[attr_off + 4],
            record[attr_off + 5],
            record[attr_off + 6],
            record[attr_off + 7],
        ]) as usize;
        if attr_len < 24 || attr_off.saturating_add(attr_len) > record.len() {
            break;
        }

        let non_resident = record[attr_off + 8];
        if attr_type == ATTR_ATTRIBUTE_LIST && non_resident == 0 {
            let val_len = u32::from_le_bytes([
                record[attr_off + 16],
                record[attr_off + 17],
                record[attr_off + 18],
                record[attr_off + 19],
            ]) as usize;
            let val_off =
                u16::from_le_bytes([record[attr_off + 20], record[attr_off + 21]]) as usize;
            if val_off.saturating_add(val_len) <= attr_len {
                let list = &record[attr_off + val_off..attr_off + val_off + val_len];
                let mut pos = 0usize;
                while pos.saturating_add(26) <= list.len() {
                    let entry_type = u32::from_le_bytes([
                        list[pos],
                        list[pos + 1],
                        list[pos + 2],
                        list[pos + 3],
                    ]);
                    let entry_len = u16::from_le_bytes([list[pos + 4], list[pos + 5]]) as usize;
                    let entry_name_len = list[pos + 6];
                    if entry_len < 26 || pos.saturating_add(entry_len) > list.len() {
                        break;
                    }
                    if entry_type == ATTR_DATA && entry_name_len == 0 {
                        let ref_raw = u64::from_le_bytes([
                            list[pos + 16],
                            list[pos + 17],
                            list[pos + 18],
                            list[pos + 19],
                            list[pos + 20],
                            list[pos + 21],
                            list[pos + 22],
                            list[pos + 23],
                        ]);
                        let base_frn = ref_raw & 0x0000_FFFF_FFFF_FFFF;
                        if !frns.contains(&base_frn) {
                            frns.push(base_frn);
                        }
                    }
                    pos += entry_len;
                }
            }
        }

        attr_off += attr_len;
    }

    frns
}

/// Parses a single 1024-byte MFT record in-place into the contiguous arenas.
pub fn parse_mft_record(
    record: &mut [u8],
    frn: u32,
    nodes: &mut Vec<FileNode>,
    name_arena: &mut Vec<u8>,
) {
    if !apply_usa_fixup(record) {
        return;
    }

    let rec_flags = u16::from_le_bytes([record[22], record[23]]);
    if (rec_flags & MFT_RECORD_IN_USE) == 0 {
        return;
    }

    let base_ref_raw = u64::from_le_bytes([
        record[32], record[33], record[34], record[35], record[36], record[37], record[38],
        record[39],
    ]);
    let base_frn = (base_ref_raw & 0x0000_FFFF_FFFF_FFFF) as u32;
    // Sequence counter at header offset 0x10; advanced by NTFS whenever a record is reused.
    let sequence = u16::from_le_bytes([record[16], record[17]]);

    let mut attr_off = u16::from_le_bytes([record[20], record[21]]) as usize;
    let mut data_size: u64 = 0;
    let mut parent_frn: u32 = NTFS_ROOT_FRN;
    let mut std_attrs: u32 = 0;
    let mut best_name_slice: Option<&[u8]> = None;
    let mut best_namespace: u8 = 255;

    while attr_off.saturating_add(16) <= record.len() {
        let attr_type = u32::from_le_bytes([
            record[attr_off],
            record[attr_off + 1],
            record[attr_off + 2],
            record[attr_off + 3],
        ]);
        if attr_type == ATTR_END_MARKER {
            break;
        }
        let attr_len = u32::from_le_bytes([
            record[attr_off + 4],
            record[attr_off + 5],
            record[attr_off + 6],
            record[attr_off + 7],
        ]) as usize;
        if attr_len < 16 || attr_off.saturating_add(attr_len) > record.len() {
            break;
        }

        let non_resident = record[attr_off + 8];
        let name_len = record[attr_off + 9];

        match attr_type {
            ATTR_STANDARD_INFORMATION if non_resident == 0 && attr_len >= 24 => {
                let val_len = u32::from_le_bytes([
                    record[attr_off + 16],
                    record[attr_off + 17],
                    record[attr_off + 18],
                    record[attr_off + 19],
                ]) as usize;
                let val_off =
                    u16::from_le_bytes([record[attr_off + 20], record[attr_off + 21]]) as usize;
                if val_len >= 36 && val_off.saturating_add(val_len) <= attr_len {
                    let body = &record[attr_off + val_off..attr_off + val_off + val_len];
                    std_attrs = u32::from_le_bytes([body[32], body[33], body[34], body[35]]);
                }
            }
            ATTR_FILE_NAME if non_resident == 0 && attr_len >= 24 => {
                let val_len = u32::from_le_bytes([
                    record[attr_off + 16],
                    record[attr_off + 17],
                    record[attr_off + 18],
                    record[attr_off + 19],
                ]) as usize;
                let val_off =
                    u16::from_le_bytes([record[attr_off + 20], record[attr_off + 21]]) as usize;
                if val_len >= 66 && val_off.saturating_add(val_len) <= attr_len {
                    let body = &record[attr_off + val_off..attr_off + val_off + val_len];
                    let char_len = body[64] as usize;
                    let namespace = body[65];
                    let utf16_end = 66usize.saturating_add(char_len * 2);
                    if utf16_end <= body.len() {
                        let namespace_priority = match namespace {
                            1 | 3 => 3,
                            0 => 2,
                            2 => 1,
                            _ => 0,
                        };
                        let best_priority = match best_namespace {
                            1 | 3 => 3,
                            0 => 2,
                            2 => 1,
                            _ => 0,
                        };
                        let is_better =
                            best_name_slice.is_none() || namespace_priority > best_priority;
                        if is_better {
                            let p_raw = u64::from_le_bytes([
                                body[0], body[1], body[2], body[3], body[4], body[5], body[6],
                                body[7],
                            ]);
                            parent_frn = (p_raw & 0x0000_FFFF_FFFF_FFFF) as u32;
                            best_namespace = namespace;
                            best_name_slice = Some(&body[66..utf16_end]);
                        }
                    }
                }
            }
            ATTR_DATA if name_len == 0 => {
                if non_resident == 0 && attr_len >= 24 {
                    let val_len = u32::from_le_bytes([
                        record[attr_off + 16],
                        record[attr_off + 17],
                        record[attr_off + 18],
                        record[attr_off + 19],
                    ]);
                    data_size = data_size.saturating_add(u64::from(val_len));
                } else if non_resident == 1 && attr_len >= 56 {
                    // Only accumulate on the first VCN extent (start_vcn == 0) to avoid multi-extent duplication.
                    let start_vcn = u64::from_le_bytes([
                        record[attr_off + 16],
                        record[attr_off + 17],
                        record[attr_off + 18],
                        record[attr_off + 19],
                        record[attr_off + 20],
                        record[attr_off + 21],
                        record[attr_off + 22],
                        record[attr_off + 23],
                    ]);
                    if start_vcn == 0 {
                        let real_size = u64::from_le_bytes([
                            record[attr_off + 48],
                            record[attr_off + 49],
                            record[attr_off + 50],
                            record[attr_off + 51],
                            record[attr_off + 52],
                            record[attr_off + 53],
                            record[attr_off + 54],
                            record[attr_off + 55],
                        ]);
                        data_size = data_size.saturating_add(real_size);
                    }
                }
            }
            _ => {}
        }

        attr_off += attr_len;
    }

    // Extension MFT record (`base_frn != 0`): fold any extra `$DATA` size into the base record.
    if base_frn != 0 {
        let base_idx = base_frn as usize;
        if base_idx >= nodes.len() {
            nodes.resize(base_idx + 1, FileNode::default());
        }
        nodes[base_idx].size = nodes[base_idx].size.saturating_add(data_size);
        return;
    }

    let mut flags = NODE_FLAG_IN_USE;
    if (rec_flags & MFT_RECORD_IS_DIR) != 0 {
        flags |= NODE_FLAG_DIR;
    }
    if (std_attrs & FILE_ATTR_REPARSE_POINT) != 0 {
        flags |= NODE_FLAG_REPARSE;
    }
    if (std_attrs & FILE_ATTR_HIDDEN) != 0 {
        flags |= NODE_FLAG_HIDDEN;
    }
    if (std_attrs & FILE_ATTR_SYSTEM) != 0 {
        flags |= NODE_FLAG_SYSTEM;
    }

    let name_offset = u32::try_from(name_arena.len()).unwrap_or(u32::MAX);
    if let Some(utf16_bytes) = best_name_slice {
        encode_utf16le_into_arena(utf16_bytes, name_arena);
    }
    let name_len =
        u16::try_from(name_arena.len().saturating_sub(name_offset as usize)).unwrap_or(u16::MAX);

    let idx = frn as usize;
    let existing_size = nodes[idx].size;
    nodes[idx] = FileNode {
        size: if (flags & NODE_FLAG_DIR) != 0 || (flags & NODE_FLAG_REPARSE) != 0 {
            0
        } else {
            existing_size.saturating_add(data_size)
        },
        parent_frn,
        name_offset,
        name_len,
        flags,
        sequence,
    };
}

fn encode_utf16le_into_arena(utf16_bytes: &[u8], arena: &mut Vec<u8>) {
    let units = utf16_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));

    let mut utf8_tmp = [0u8; 4];
    for decoded in std::char::decode_utf16(units) {
        let ch = decoded.unwrap_or('\u{FFFD}');
        let encoded = ch.encode_utf8(&mut utf8_tmp);
        arena.extend_from_slice(encoded.as_bytes());
    }
}

/// Performs non-recursive bottom-up directory size aggregation starting from `NTFS_ROOT_FRN` (`5`).
///
/// Returns `(total_files, total_dirs, total_bytes)`.
pub fn aggregate_directory_sizes(nodes: &mut [FileNode]) -> (u64, u64, u64) {
    let len = nodes.len();
    if len <= NTFS_ROOT_FRN as usize {
        return (0, 0, 0);
    }

    let mut child_counts = vec![0u32; len];
    for (idx, node) in nodes.iter().enumerate() {
        if idx == NTFS_ROOT_FRN as usize || !node.is_in_use() {
            continue;
        }
        let parent = node.parent_frn as usize;
        if parent < len && parent != idx && nodes[parent].is_in_use() && nodes[parent].is_dir() {
            child_counts[parent] = child_counts[parent].saturating_add(1);
        }
    }

    let mut offsets = vec![0u32; len + 1];
    let mut running: u32 = 0;
    for (dst, &cnt) in offsets[..len].iter_mut().zip(child_counts.iter()) {
        *dst = running;
        running = running.saturating_add(cnt);
    }
    offsets[len] = running;

    let mut children = vec![0u32; running as usize];
    let mut write_cursor = offsets[..len].to_vec();

    for (idx, node) in nodes.iter().enumerate() {
        if idx == NTFS_ROOT_FRN as usize || !node.is_in_use() {
            continue;
        }
        let parent = node.parent_frn as usize;
        if parent < len && parent != idx && nodes[parent].is_in_use() && nodes[parent].is_dir() {
            let pos = write_cursor[parent] as usize;
            children[pos] = u32::try_from(idx).unwrap_or(0);
            write_cursor[parent] += 1;
        }
    }

    let mut bfs_order: Vec<u32> = Vec::with_capacity(len);
    let mut queue: VecDeque<u32> = VecDeque::with_capacity(4096);
    let mut visited = vec![false; len];

    if nodes[NTFS_ROOT_FRN as usize].is_in_use() {
        visited[NTFS_ROOT_FRN as usize] = true;
        queue.push_back(NTFS_ROOT_FRN);
    }

    let mut total_files: u64 = 0;
    let mut total_dirs: u64 = 0;

    while let Some(curr) = queue.pop_front() {
        bfs_order.push(curr);
        let curr_idx = curr as usize;
        let node = nodes[curr_idx];

        if curr != NTFS_ROOT_FRN {
            if node.is_dir() {
                total_dirs += 1;
            } else {
                total_files += 1;
            }
        }

        // Do not descend into reparse points (junctions/symlinks) to prevent loops and double-counts.
        if node.is_dir() && !node.is_reparse() {
            let start = offsets[curr_idx] as usize;
            let end = offsets[curr_idx + 1] as usize;
            for &child in &children[start..end] {
                let c_idx = child as usize;
                if !visited[c_idx] {
                    visited[c_idx] = true;
                    queue.push_back(child);
                }
            }
        }
    }

    // Bottom-up size accumulation in reverse BFS topological order.
    for &curr in bfs_order.iter().rev() {
        if curr == NTFS_ROOT_FRN {
            continue;
        }
        let curr_idx = curr as usize;
        let size = nodes[curr_idx].size;
        let parent_idx = nodes[curr_idx].parent_frn as usize;
        if parent_idx < len && parent_idx != curr_idx {
            nodes[parent_idx].size = nodes[parent_idx].size.saturating_add(size);
        }
    }

    let total_bytes = nodes[NTFS_ROOT_FRN as usize].size;
    (total_files, total_dirs, total_bytes)
}

/// Returns `true` when an MFT scan error was caused by Win32 access denial (`ERROR_ACCESS_DENIED`).
#[must_use]
pub fn is_access_denied_error(message: &str) -> bool {
    message.starts_with(ACCESS_DENIED_PREFIX)
        || message.contains("0x80070005")
        || message.contains("Access is denied")
}

/// Encodes a [`VolumeIndex`] into a compact binary stream for isolated helper pipe transfer.
pub fn write_volume_index_stream<W: Write>(
    writer: &mut W,
    index: &VolumeIndex,
) -> Result<(), String> {
    let map_err = |err: std::io::Error| format!("Failed to write MFT stream: {err}");
    writer.write_all(MFT_PIPE_MAGIC).map_err(map_err)?;

    let root_bytes = index.volume_root.as_bytes();
    let root_len = u32::try_from(root_bytes.len())
        .map_err(|_| String::from("Volume root exceeds stream header limit."))?;
    writer.write_all(&root_len.to_le_bytes()).map_err(map_err)?;
    writer.write_all(root_bytes).map_err(map_err)?;
    writer
        .write_all(&index.volume_serial.to_le_bytes())
        .map_err(map_err)?;
    writer
        .write_all(&index.total_files.to_le_bytes())
        .map_err(map_err)?;
    writer
        .write_all(&index.total_dirs.to_le_bytes())
        .map_err(map_err)?;
    writer
        .write_all(&index.total_bytes.to_le_bytes())
        .map_err(map_err)?;
    writer
        .write_all(&index.elapsed_ms.to_le_bytes())
        .map_err(map_err)?;
    writer
        .write_all(&index.journal_id.to_le_bytes())
        .map_err(map_err)?;
    writer
        .write_all(&index.journal_next_usn.to_le_bytes())
        .map_err(map_err)?;

    let node_count = u64::try_from(index.nodes.len())
        .map_err(|_| String::from("Node count exceeds stream limit."))?;
    writer.write_all(&node_count.to_le_bytes()).map_err(map_err)?;
    let mut node_buf = [0u8; 22];
    for node in &index.nodes {
        node_buf[0..8].copy_from_slice(&node.size.to_le_bytes());
        node_buf[8..12].copy_from_slice(&node.parent_frn.to_le_bytes());
        node_buf[12..16].copy_from_slice(&node.name_offset.to_le_bytes());
        node_buf[16..18].copy_from_slice(&node.name_len.to_le_bytes());
        node_buf[18..20].copy_from_slice(&node.flags.to_le_bytes());
        node_buf[20..22].copy_from_slice(&node.sequence.to_le_bytes());
        writer.write_all(&node_buf).map_err(map_err)?;
    }

    let arena_len = u64::try_from(index.name_arena.len())
        .map_err(|_| String::from("Name arena exceeds stream limit."))?;
    writer.write_all(&arena_len.to_le_bytes()).map_err(map_err)?;
    writer.write_all(&index.name_arena).map_err(map_err)?;
    writer.flush().map_err(map_err)?;
    Ok(())
}

/// Decodes a [`VolumeIndex`] produced by [`write_volume_index_stream`].
pub fn read_volume_index_stream<R: Read>(reader: &mut R) -> Result<VolumeIndex, String> {
    let map_err = |err: std::io::Error| format!("Failed to read MFT stream: {err}");
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic).map_err(map_err)?;
    if &magic != MFT_PIPE_MAGIC {
        return Err(String::from("Invalid MFT helper stream header."));
    }

    let read_u32 = |r: &mut R| -> Result<u32, String> {
        let mut buf = [0u8; 4];
        r.read_exact(&mut buf).map_err(map_err)?;
        Ok(u32::from_le_bytes(buf))
    };
    let read_u64 = |r: &mut R| -> Result<u64, String> {
        let mut buf = [0u8; 8];
        r.read_exact(&mut buf).map_err(map_err)?;
        Ok(u64::from_le_bytes(buf))
    };
    let read_i64 = |r: &mut R| -> Result<i64, String> {
        let mut buf = [0u8; 8];
        r.read_exact(&mut buf).map_err(map_err)?;
        Ok(i64::from_le_bytes(buf))
    };

    let root_len = read_u32(reader)? as usize;
    if root_len == 0 || root_len > 256 {
        return Err(String::from("Invalid volume root length in MFT stream."));
    }
    let mut root_bytes = vec![0u8; root_len];
    reader.read_exact(&mut root_bytes).map_err(map_err)?;
    let volume_root = String::from_utf8(root_bytes)
        .map_err(|_| String::from("MFT stream volume root is not valid UTF-8."))?;

    let volume_serial = read_u32(reader)?;
    let total_files = read_u64(reader)?;
    let total_dirs = read_u64(reader)?;
    let total_bytes = read_u64(reader)?;
    let elapsed_ms = read_u64(reader)?;
    let journal_id = read_u64(reader)?;
    let journal_next_usn = read_i64(reader)?;

    let node_count = usize::try_from(read_u64(reader)?)
        .ok()
        .filter(|&count| count <= MAX_STREAM_NODES)
        .ok_or_else(|| String::from("MFT stream node count exceeds safety budget."))?;
    let mut nodes = Vec::with_capacity(node_count);
    let mut node_buf = [0u8; 22];
    for _ in 0..node_count {
        reader.read_exact(&mut node_buf).map_err(map_err)?;
        nodes.push(FileNode {
            size: u64::from_le_bytes([
                node_buf[0],
                node_buf[1],
                node_buf[2],
                node_buf[3],
                node_buf[4],
                node_buf[5],
                node_buf[6],
                node_buf[7],
            ]),
            parent_frn: u32::from_le_bytes([node_buf[8], node_buf[9], node_buf[10], node_buf[11]]),
            name_offset: u32::from_le_bytes([
                node_buf[12],
                node_buf[13],
                node_buf[14],
                node_buf[15],
            ]),
            name_len: u16::from_le_bytes([node_buf[16], node_buf[17]]),
            flags: u16::from_le_bytes([node_buf[18], node_buf[19]]),
            sequence: u16::from_le_bytes([node_buf[20], node_buf[21]]),
        });
    }

    let arena_len = usize::try_from(read_u64(reader)?)
        .ok()
        .filter(|&len| len <= MAX_STREAM_NAME_ARENA)
        .ok_or_else(|| String::from("MFT stream name arena exceeds safety budget."))?;
    let mut name_arena = vec![0u8; arena_len];
    reader.read_exact(&mut name_arena).map_err(map_err)?;

    Ok(VolumeIndex {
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sequence counter written into every synthetic MFT record header.
    const SYNTHETIC_SEQUENCE: u16 = 0x002A;

    fn append_file_name_attribute(record: &mut [u8], name: &str, namespace: u8) {
        let mut attr_off = u16::from_le_bytes([record[20], record[21]]) as usize;
        loop {
            let attr_type = u32::from_le_bytes([
                record[attr_off],
                record[attr_off + 1],
                record[attr_off + 2],
                record[attr_off + 3],
            ]);
            if attr_type == ATTR_END_MARKER {
                break;
            }
            attr_off += u32::from_le_bytes([
                record[attr_off + 4],
                record[attr_off + 5],
                record[attr_off + 6],
                record[attr_off + 7],
            ]) as usize;
        }

        let utf16_units: Vec<u16> = name.encode_utf16().collect();
        let body_len = 66 + utf16_units.len() * 2;
        let attr_len = 24 + ((body_len + 7) & !7);
        let attr = &mut record[attr_off..attr_off + attr_len];
        attr[0..4].copy_from_slice(&ATTR_FILE_NAME.to_le_bytes());
        attr[4..8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        attr[16..20].copy_from_slice(&(body_len as u32).to_le_bytes());
        attr[20..22].copy_from_slice(&24u16.to_le_bytes());
        let body = &mut attr[24..24 + body_len];
        body[0..8].copy_from_slice(&5u64.to_le_bytes());
        body[64] = utf16_units.len() as u8;
        body[65] = namespace;
        for (i, unit) in utf16_units.iter().enumerate() {
            let pos = 66 + i * 2;
            body[pos..pos + 2].copy_from_slice(&unit.to_le_bytes());
        }
        let end = attr_off + attr_len;
        record[end..end + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    }

    fn build_synthetic_mft_record(
        in_use: bool,
        is_dir: bool,
        parent_frn: u64,
        std_attrs: u32,
        name: &str,
        namespace: u8,
        resident_data_len: Option<u32>,
    ) -> Vec<u8> {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        // USA offset = 0x30 (48), USA count = 3 (header + two 512-byte sectors)
        rec[4..6].copy_from_slice(&48u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        // NTFS sequence counter (header offset 0x10)
        rec[16..18].copy_from_slice(&SYNTHETIC_SEQUENCE.to_le_bytes());
        // First attribute offset = 0x38 (56)
        rec[20..22].copy_from_slice(&56u16.to_le_bytes());
        let mut flags = 0u16;
        if in_use {
            flags |= MFT_RECORD_IN_USE;
        }
        if is_dir {
            flags |= MFT_RECORD_IS_DIR;
        }
        rec[22..24].copy_from_slice(&flags.to_le_bytes());

        // Write Update Sequence Number = 0x1234 and sector end markers
        rec[48..50].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[510..512].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&0x1234u16.to_le_bytes());

        let mut off = 56usize;

        // 1. $STANDARD_INFORMATION (0x10), resident, body len = 48
        let si_len = 24 + 48;
        rec[off..off + 4].copy_from_slice(&ATTR_STANDARD_INFORMATION.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(si_len as u32).to_le_bytes());
        rec[off + 16..off + 20].copy_from_slice(&48u32.to_le_bytes());
        rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
        rec[off + 24 + 32..off + 24 + 36].copy_from_slice(&std_attrs.to_le_bytes());
        off += si_len;

        // 2. $FILE_NAME (0x30), resident
        let utf16_units: Vec<u16> = name.encode_utf16().collect();
        let body_len = 66 + utf16_units.len() * 2;
        let padded_body = (body_len + 7) & !7;
        let fn_attr_len = 24 + padded_body;
        rec[off..off + 4].copy_from_slice(&ATTR_FILE_NAME.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(fn_attr_len as u32).to_le_bytes());
        rec[off + 16..off + 20].copy_from_slice(&(body_len as u32).to_le_bytes());
        rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
        let body = off + 24;
        rec[body..body + 8].copy_from_slice(&parent_frn.to_le_bytes());
        rec[body + 64] = utf16_units.len() as u8;
        rec[body + 65] = namespace;
        for (i, unit) in utf16_units.iter().enumerate() {
            let p = body + 66 + i * 2;
            rec[p..p + 2].copy_from_slice(&unit.to_le_bytes());
        }
        off += fn_attr_len;

        // 3. Optional $DATA (0x80)
        if let Some(dlen) = resident_data_len {
            let data_attr_len = 24;
            rec[off..off + 4].copy_from_slice(&ATTR_DATA.to_le_bytes());
            rec[off + 4..off + 8].copy_from_slice(&(data_attr_len as u32).to_le_bytes());
            rec[off + 16..off + 20].copy_from_slice(&dlen.to_le_bytes());
            rec[off + 20..off + 22].copy_from_slice(&24u16.to_le_bytes());
            off += data_attr_len;
        }

        rec[off..off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
        rec
    }

    #[test]
    fn normalizes_valid_volume_specs() {
        assert_eq!(
            normalize_volume_spec("c:").expect("c:"),
            (String::from("C:\\"), String::from(r"\\.\C:"))
        );
        assert_eq!(
            normalize_volume_spec("D:\\").expect("D:\\"),
            (String::from("D:\\"), String::from(r"\\.\D:"))
        );
        assert!(normalize_volume_spec("C:\\Windows").is_err());
        assert!(normalize_volume_spec("123").is_err());
    }

    #[test]
    fn decodes_signed_ntfs_data_runs() {
        // Run 1: 16 clusters at LCN 0x1000 (len=1 byte: 0x10, off=2 bytes: 0x1000 -> header 0x21)
        // Run 2: 8 clusters at LCN 0x1000 - 0x0100 = 0x0F00 (len=1 byte: 0x08, off=2 bytes: -256 -> 0xFF00 -> header 0x21)
        let stream = [0x21, 0x10, 0x00, 0x10, 0x21, 0x08, 0x00, 0xFF, 0x00];
        let runs = decode_data_runs(&stream).expect("valid runs");
        assert_eq!(
            runs,
            vec![
                MftRun {
                    start_lcn: 0x1000,
                    cluster_count: 16,
                },
                MftRun {
                    start_lcn: 0x0F00,
                    cluster_count: 8,
                },
            ]
        );
    }

    #[test]
    fn prefers_win32_filename_over_posix_filename() {
        let mut record = build_synthetic_mft_record(true, false, 5, 0, "posix_name", 0, None);
        append_file_name_attribute(&mut record, "Win32Name", 1);
        let mut nodes = vec![FileNode::default(); 7];
        let mut name_arena = Vec::new();

        parse_mft_record(&mut record, 6, &mut nodes, &mut name_arena);

        let index = VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena,
            total_files: 0,
            total_dirs: 0,
            total_bytes: 0,
            elapsed_ms: 0,
            journal_id: 0,
            journal_next_usn: 0,
        };
        assert_eq!(index.node_name(6), "Win32Name");
    }

    #[test]
    fn parses_mft_records_and_aggregates_bottom_up_with_reparse_guard() {
        let mut nodes = vec![FileNode::default(); 45];
        let mut arena = Vec::new();

        // FRN 5: Root directory "."
        let mut r5 = build_synthetic_mft_record(true, true, 5, 0, ".", 3, None);
        parse_mft_record(&mut r5, 5, &mut nodes, &mut arena);

        // FRN 30: "Games" directory under root
        let mut r30 = build_synthetic_mft_record(true, true, 5, 0, "Games", 1, None);
        parse_mft_record(&mut r30, 30, &mut nodes, &mut arena);

        // FRN 31: "archive.pak" (4096 bytes) under "Games"
        let mut r31 = build_synthetic_mft_record(true, false, 30, 0, "archive.pak", 1, Some(4096));
        parse_mft_record(&mut r31, 31, &mut nodes, &mut arena);

        // FRN 32: "JunctionLink" reparse directory under root (must not traverse children)
        let mut r32 = build_synthetic_mft_record(
            true,
            true,
            5,
            FILE_ATTR_REPARSE_POINT,
            "JunctionLink",
            1,
            None,
        );
        parse_mft_record(&mut r32, 32, &mut nodes, &mut arena);

        // FRN 33: file inside junction (must be ignored by BFS traversal)
        let mut r33 =
            build_synthetic_mft_record(true, false, 32, 0, "looped.bin", 1, Some(999_999));
        parse_mft_record(&mut r33, 33, &mut nodes, &mut arena);

        let (files, dirs, total) = aggregate_directory_sizes(&mut nodes);
        assert_eq!(files, 1);
        assert_eq!(dirs, 2); // Games + JunctionLink
        assert_eq!(total, 4096);
        assert_eq!(nodes[30].size, 4096);

        let index = VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena: arena,
            total_files: files,
            total_dirs: dirs,
            total_bytes: total,
            elapsed_ms: 1,
            journal_id: 0,
            journal_next_usn: 0,
        };
        assert_eq!(index.build_full_path(31), r"C:\Games\archive.pak");
        let top = index.top_directories(5);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].path, r"C:\Games");
        assert_eq!(top[0].size_bytes, 4096);
    }

    #[test]
    fn parses_the_mft_sequence_counter_inside_the_compact_file_node() {
        let mut nodes = vec![FileNode::default(); 8];
        let mut arena = Vec::new();
        let mut record = build_synthetic_mft_record(true, false, 5, 0, "cache.tmp", 1, Some(256));
        parse_mft_record(&mut record, 7, &mut nodes, &mut arena);

        assert_eq!(nodes[7].sequence, SYNTHETIC_SEQUENCE);
        assert_eq!(
            std::mem::size_of::<FileNode>(),
            24,
            "the sequence counter must stay inside the 24-byte arena record"
        );
        let index = VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena: arena,
            total_files: 1,
            total_dirs: 0,
            total_bytes: 256,
            elapsed_ms: 0,
            journal_id: 0,
            journal_next_usn: 0,
        };
        assert_eq!(
            crate::identity::identity_from_index(&index, 7),
            Some(crate::identity::TargetIdentity::new(
                0x1A2B_3C4D,
                crate::identity::TargetIdentity::compose_file_id(SYNTHETIC_SEQUENCE, 7)
            ))
        );
    }

    #[test]
    fn volume_index_binary_stream_round_trips_for_elevated_helper() {
        let mut nodes = vec![FileNode::default(); 8];
        let mut arena = Vec::new();
        let mut record = build_synthetic_mft_record(true, false, 5, 0, "pipe_test.bin", 1, Some(512));
        parse_mft_record(&mut record, 7, &mut nodes, &mut arena);

        let index = VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0xDEAD_BEEF,
            nodes,
            name_arena: arena,
            total_files: 1,
            total_dirs: 0,
            total_bytes: 512,
            elapsed_ms: 12,
            journal_id: 99,
            journal_next_usn: 4096,
        };

        let mut wire = Vec::new();
        write_volume_index_stream(&mut wire, &index).expect("encode stream");
        let decoded = read_volume_index_stream(&mut wire.as_slice()).expect("decode stream");

        assert_eq!(decoded.volume_root, index.volume_root);
        assert_eq!(decoded.volume_serial, index.volume_serial);
        assert_eq!(decoded.total_files, index.total_files);
        assert_eq!(decoded.total_bytes, index.total_bytes);
        assert_eq!(decoded.journal_id, index.journal_id);
        assert_eq!(decoded.journal_next_usn, index.journal_next_usn);
        assert_eq!(decoded.nodes, index.nodes);
        assert_eq!(decoded.name_arena, index.name_arena);
    }
}
