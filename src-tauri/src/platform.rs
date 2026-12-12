use std::ffi::c_void;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING, BusTypeUsb,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY,
    PropertyStandardQuery, STORAGE_PROPERTY_QUERY, StorageDeviceProperty,
    StorageDeviceSeekPenaltyProperty,
};
use windows::Win32::System::WindowsProgramming::DRIVE_REMOVABLE;
use windows::Win32::UI::Shell::Common::ITEMIDLIST;
use windows::Win32::UI::Shell::{
    ILClone, ILFindLastID, ILRemoveLastID, SHOpenFolderAndSelectItems, SHParseDisplayName,
};

use crate::ipc_types::{APP_NAME, APP_VERSION};

/// Locked runtime identity and local engine capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeMetadata {
    pub app: String,
    pub version: String,
    pub sqlite_version: String,
    pub ntfs_volumes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskTelemetry {
    pub volume: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub changed_items: u64,
    pub io_active: bool,
    pub journal_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveDisplayInfo {
    pub volume: String,
    pub model_code: String,
    pub title: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub file_system: String,
    pub drive_type: String,
}

struct DriveHardwareInfo {
    model_code: String,
    drive_type: String,
}

pub struct DiskMonitor {
    volume: String,
    stop: Sender<()>,
    snapshot: Arc<Mutex<DiskTelemetry>>,
    worker: Option<JoinHandle<()>>,
}

impl DiskMonitor {
    pub fn start(volume: String) -> Result<Self, String> {
        let snapshot = Arc::new(Mutex::new(DiskTelemetry {
            volume: volume.clone(),
            journal_status: String::from("Starting NTFS USN Journal monitor."),
            ..DiskTelemetry::default()
        }));
        let worker_snapshot = Arc::clone(&snapshot);
        let worker_volume = volume.clone();
        let (stop, receiver) = mpsc::channel();
        let worker = thread::Builder::new()
            .name(String::from("coreclean-disk-monitor"))
            .spawn(move || monitor_volume(worker_volume, receiver, worker_snapshot))
            .map_err(|error| format!("Failed to start NTFS monitor worker: {error}"))?;

        Ok(Self {
            volume,
            stop,
            snapshot,
            worker: Some(worker),
        })
    }

    #[must_use]
    pub fn volume(&self) -> &str {
        &self.volume
    }

    pub fn snapshot(&self) -> Result<DiskTelemetry, String> {
        self.snapshot
            .lock()
            .map(|snapshot| snapshot.clone())
            .map_err(|_| String::from("Failed to acquire disk telemetry state lock."))
    }

    pub fn acknowledge_scan(&self) -> Result<DiskTelemetry, String> {
        let mut snapshot = self
            .snapshot
            .lock()
            .map_err(|_| String::from("Failed to acquire disk telemetry state lock."))?;
        snapshot.changed_items = 0;
        snapshot.io_active = false;
        Ok(snapshot.clone())
    }
}

impl Drop for DiskMonitor {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

// Single source of truth for the FSCTL_QUERY_USN_JOURNAL payload layout.
use crate::incremental::UsnJournalData as UsnJournalDataV0;

#[repr(C)]
struct ReadUsnJournalDataV0 {
    start_usn: i64,
    reason_mask: u32,
    return_only_on_close: u32,
    timeout: u64,
    bytes_to_wait_for: u64,
    journal_id: u64,
}

const FSCTL_READ_USN_JOURNAL_CODE: u32 = 0x0009_00BB;
const FSCTL_QUERY_USN_JOURNAL_CODE: u32 = 0x0009_00F4;
/// Opens Windows Explorer at the parent folder with the target item selected.
///
/// Files and folders both use the exact `Open file location` behavior; the target is
/// never executed or launched, and any `\\?\` prefix is stripped first.
pub fn open_in_explorer(path: &str) -> Result<(), String> {
    let normalized_path = normalize_explorer_path(path)?;
    let wide_path: Vec<u16> = normalized_path.encode_utf16().chain([0]).collect();
    let mut target_pidl: *mut ITEMIDLIST = std::ptr::null_mut();
    unsafe {
        SHParseDisplayName(
            PCWSTR::from_raw(wide_path.as_ptr()),
            None,
            &mut target_pidl,
            0,
            None,
        )
        .map_err(|error| format!("Could not resolve the selected path for Explorer: {error}"))?;
        if target_pidl.is_null() {
            return Err(String::from(
                "Windows could not resolve the selected item for Explorer.",
            ));
        }
        let child_pidl = ILFindLastID(target_pidl);
        let parent_pidl = ILClone(target_pidl);
        if child_pidl.is_null() || parent_pidl.is_null() {
            CoTaskMemFree(Some(target_pidl.cast()));
            if !parent_pidl.is_null() {
                CoTaskMemFree(Some(parent_pidl.cast()));
            }
            return Err(String::from(
                "Windows could not prepare the selected item for Explorer.",
            ));
        }
        if !ILRemoveLastID(Some(parent_pidl)).as_bool() {
            CoTaskMemFree(Some(target_pidl.cast()));
            CoTaskMemFree(Some(parent_pidl.cast()));
            return Err(String::from(
                "Windows could not resolve the selected item's parent folder.",
            ));
        }
        let result = SHOpenFolderAndSelectItems(parent_pidl, Some(&[child_pidl]), 0)
            .map_err(|error| format!("Could not select the item in File Explorer: {error}"));
        CoTaskMemFree(Some(target_pidl.cast()));
        CoTaskMemFree(Some(parent_pidl.cast()));
        result?;
    }
    Ok(())
}

fn normalize_explorer_path(path: &str) -> Result<String, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.contains('"') {
        return Err(String::from("The selected Explorer path is invalid."));
    }
    let normalized = if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\\?\UNC\"))
    {
        format!(r"\\{}", &trimmed[8..])
    } else if trimmed.get(..4).is_some_and(|prefix| {
        prefix.eq_ignore_ascii_case(r"\\?\") || prefix.eq_ignore_ascii_case(r"\??\")
    }) {
        trimmed[4..].to_string()
    } else {
        trimmed.to_string()
    };
    Ok(normalized)
}

/// Returns the `(total_bytes, free_bytes)` capacity of one mounted volume root.
pub fn volume_capacity(volume_root: &str) -> Result<(u64, u64), String> {
    let wide_volume: Vec<u16> = volume_root.encode_utf16().chain([0]).collect();
    let mut free_bytes = 0u64;
    let mut total_bytes = 0u64;
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR::from_raw(wide_volume.as_ptr()),
            None,
            Some(&mut total_bytes),
            Some(&mut free_bytes),
        )
    }
    .map_err(|error| format!("Failed to read the capacity of '{volume_root}': {error}"))?;
    Ok((total_bytes, free_bytes.min(total_bytes)))
}

/// Reads the selected drive's hardware model, friendly name, capacity, and file system.
pub fn drive_display_info(volume_root: &str) -> Result<DriveDisplayInfo, String> {
    let drive = volume_root
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .ok_or_else(|| String::from("The selected volume name is invalid."))?;
    if volume_root.len() != 3
        || !volume_root
        .get(1..3)
        .is_some_and(|suffix| suffix == ":\\")
    {
        return Err(String::from("Select a drive root such as 'C:\\'."));
    }

    let (total_bytes, free_bytes) = volume_capacity(volume_root)?;
    let wide_root: Vec<u16> = volume_root.encode_utf16().chain([0]).collect();
    let mut file_system = [0u16; 32];
    unsafe {
        GetVolumeInformationW(
            PCWSTR::from_raw(wide_root.as_ptr()),
            None,
            None,
            None,
            None,
            Some(&mut file_system),
        )
    }
    .map_err(|error| format!("Failed to read the file system for '{volume_root}': {error}"))?;
    let file_system_len = file_system
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(file_system.len());
    let file_system = String::from_utf16_lossy(&file_system[..file_system_len]);

    let hardware = query_volume_disk_model(drive).unwrap_or_else(|| DriveHardwareInfo {
        model_code: format!("{drive}:"),
        drive_type: String::from("Drive"),
    });
    let title = bundled_drive_title(&hardware.model_code)
        .unwrap_or_else(|| hardware.model_code.clone());
    Ok(DriveDisplayInfo {
        volume: volume_root.to_string(),
        model_code: hardware.model_code,
        title,
        total_bytes,
        free_bytes,
        file_system,
        drive_type: hardware.drive_type,
    })
}

fn bundled_drive_title(model_code: &str) -> Option<String> {
    include_str!("../../windows_drive_names.txt")
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(code, _)| code.trim().eq_ignore_ascii_case(model_code.trim()))
        .map(|(_, title)| title.trim().to_string())
}

fn query_volume_disk_model(drive: char) -> Option<DriveHardwareInfo> {
    let drive_root = format!("{drive}:\\");
    let wide_drive_root: Vec<u16> = drive_root.encode_utf16().chain([0]).collect();
    let is_removable_drive = unsafe { GetDriveTypeW(PCWSTR::from_raw(wide_drive_root.as_ptr())) }
        == DRIVE_REMOVABLE;
    let volume_device = format!(r"\\.\{drive}:");
    let wide_volume: Vec<u16> = volume_device.encode_utf16().chain([0]).collect();
    let volume_handle = unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide_volume.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .ok()?;
    if volume_handle == INVALID_HANDLE_VALUE || volume_handle.is_invalid() {
        return None;
    }
    let volume_handle = VolumeHandle(volume_handle);
    let mut extents = vec![0u64; 512];
    let mut bytes_returned = 0u32;
    unsafe {
        DeviceIoControl(
            volume_handle.0,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            None,
            0,
            Some(extents.as_mut_ptr().cast::<c_void>()),
            u32::try_from(std::mem::size_of_val(extents.as_slice())).ok()?,
            Some(&mut bytes_returned),
            None,
        )
    }
    .ok()?;
    if bytes_returned < 12 {
        return None;
    }
    let disk_number = u32::from_ne_bytes(extents[1].to_ne_bytes()[..4].try_into().ok()?);

    let disk_device = format!(r"\\.\PhysicalDrive{disk_number}");
    let wide_disk: Vec<u16> = disk_device.encode_utf16().chain([0]).collect();
    let disk_handle = unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide_disk.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .ok()?;
    if disk_handle == INVALID_HANDLE_VALUE || disk_handle.is_invalid() {
        return None;
    }
    let disk_handle = VolumeHandle(disk_handle);
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        ..STORAGE_PROPERTY_QUERY::default()
    };
    let mut descriptor = vec![0u64; 512];
    let mut descriptor_bytes = 0u32;
    unsafe {
        DeviceIoControl(
            disk_handle.0,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>()),
            u32::try_from(std::mem::size_of::<STORAGE_PROPERTY_QUERY>()).ok()?,
            Some(descriptor.as_mut_ptr().cast::<c_void>()),
            u32::try_from(std::mem::size_of_val(descriptor.as_slice())).ok()?,
            Some(&mut descriptor_bytes),
            None,
        )
    }
    .ok()?;
    let descriptor_bytes = usize::try_from(descriptor_bytes).ok()?;
    if descriptor_bytes < 20 {
        return None;
    }
    let descriptor = bytemuck::cast_slice::<u64, u8>(&descriptor);
    let product_id_offset =
        usize::try_from(u32::from_ne_bytes(descriptor.get(16..20)?.try_into().ok()?)).ok()?;
    if product_id_offset == 0 || product_id_offset >= descriptor_bytes {
        return None;
    }
    let descriptor = descriptor.get(..descriptor_bytes)?;
    let bus_type = i32::from_ne_bytes(descriptor.get(28..32)?.try_into().ok()?);
    let is_removable_usb = bus_type == BusTypeUsb.0
        && (descriptor.get(10).copied()? != 0 || is_removable_drive);
    let product_id = descriptor
        .get(product_id_offset..)?
        .split(|byte| *byte == 0)
        .next()?;
    let model = String::from_utf8_lossy(product_id).trim().to_string();
    if model.is_empty() {
        return None;
    }
    let drive_type = if is_removable_usb {
        String::from("USB Flash")
    } else if let Some(has_seek_penalty) = query_disk_seek_penalty(disk_handle.0) {
        String::from(if has_seek_penalty { "HDD" } else { "SSD" })
    } else {
        let known_type = bundled_drive_title(&model).unwrap_or_else(|| model.clone());
        if known_type.to_ascii_uppercase().contains("HDD") {
            String::from("HDD")
        } else if known_type.to_ascii_uppercase().contains("SSD") {
            String::from("SSD")
        } else {
            String::from("Drive")
        }
    };
    Some(DriveHardwareInfo {
        model_code: model,
        drive_type,
    })
}

fn query_disk_seek_penalty(disk_handle: HANDLE) -> Option<bool> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        ..STORAGE_PROPERTY_QUERY::default()
    };
    let mut descriptor = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
    let mut bytes_returned = 0u32;
    unsafe {
        DeviceIoControl(
            disk_handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>()),
            u32::try_from(std::mem::size_of::<STORAGE_PROPERTY_QUERY>()).ok()?,
            Some((&mut descriptor as *mut DEVICE_SEEK_PENALTY_DESCRIPTOR).cast::<c_void>()),
            u32::try_from(std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()).ok()?,
            Some(&mut bytes_returned),
            None,
        )
    }
    .ok()?;
    (bytes_returned >= 9).then_some(descriptor.IncursSeekPenalty != 0)
}

fn monitor_volume(volume: String, stop: Receiver<()>, snapshot: Arc<Mutex<DiskTelemetry>>) {
    let wide_volume: Vec<u16> = volume.encode_utf16().chain([0]).collect();
    let mut next_usn = None;
    let journal_handle = open_volume_journal(&volume);
    if let Ok(mut state) = snapshot.lock() {
        if journal_handle.is_err() {
            state.journal_status = journal_handle
                .as_ref()
                .err()
                .map_or_else(String::new, ToString::to_string);
        }
    }

    loop {
        if stop.recv_timeout(Duration::from_millis(1200)) != Err(RecvTimeoutError::Timeout) {
            break;
        }
        let mut free_bytes = 0u64;
        let mut total_bytes = 0u64;
        let capacity = unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR::from_raw(wide_volume.as_ptr()),
                None,
                Some(&mut total_bytes),
                Some(&mut free_bytes),
            )
        };
        let (changed, io_active, journal_status) = if let Ok(handle) = journal_handle.as_ref() {
            match poll_usn_journal(handle.0, &mut next_usn) {
                Ok(changes) => (
                    changes,
                    changes > 0,
                    String::from("USN Journal monitoring active."),
                ),
                Err(error) => (0, false, format!("USN Journal unavailable: {error}")),
            }
        } else {
            (
                0,
                false,
                journal_handle.as_ref().err().cloned().unwrap_or_default(),
            )
        };
        if let Ok(mut state) = snapshot.lock() {
            if capacity.is_ok() {
                state.total_bytes = total_bytes;
                state.free_bytes = free_bytes.min(total_bytes);
            } else {
                state.journal_status = format!(
                    "Disk capacity unavailable: {}",
                    capacity
                        .err()
                        .map_or_else(String::new, |error| error.to_string())
                );
            }
            state.changed_items = state.changed_items.saturating_add(changed);
            state.io_active = io_active;
            if !journal_status.is_empty() {
                state.journal_status = journal_status;
            }
        }
    }
}

struct VolumeHandle(HANDLE);

impl Drop for VolumeHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn open_volume_journal(volume: &str) -> Result<VolumeHandle, String> {
    let drive = volume
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .ok_or_else(|| String::from("The selected volume name is invalid."))?;
    let device = format!(r"\\.\{drive}:");
    let wide_device: Vec<u16> = device.encode_utf16().chain([0]).collect();
    let handle = unsafe {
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
    .map_err(|error| format!("USN Journal access unavailable without elevation: {error}"))?;
    if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
        return Err(String::from(
            "USN Journal access returned an invalid volume handle.",
        ));
    }
    let handle = VolumeHandle(handle);
    let mut journal = UsnJournalDataV0::default();
    let mut bytes_returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_QUERY_USN_JOURNAL_CODE,
            None,
            0,
            Some((&mut journal as *mut UsnJournalDataV0).cast::<c_void>()),
            u32::try_from(std::mem::size_of::<UsnJournalDataV0>()).unwrap_or(u32::MAX),
            Some(&mut bytes_returned),
            None,
        )
    }
    .map_err(|error| format!("USN Journal query unavailable: {error}"))?;
    Ok(handle)
}

fn poll_usn_journal(handle: HANDLE, next_usn: &mut Option<i64>) -> Result<u64, String> {
    let mut journal = UsnJournalDataV0::default();
    let mut bytes_returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            FSCTL_QUERY_USN_JOURNAL_CODE,
            None,
            0,
            Some((&mut journal as *mut UsnJournalDataV0).cast::<c_void>()),
            u32::try_from(std::mem::size_of::<UsnJournalDataV0>()).unwrap_or(u32::MAX),
            Some(&mut bytes_returned),
            None,
        )
    }
    .map_err(|error| error.to_string())?;
    let Some(start_usn) = *next_usn else {
        *next_usn = Some(journal.next_usn);
        return Ok(0);
    };
    if start_usn < journal.first_usn || start_usn > journal.next_usn {
        *next_usn = Some(journal.next_usn);
        return Ok(0);
    }
    let request = ReadUsnJournalDataV0 {
        start_usn,
        reason_mask: u32::MAX,
        return_only_on_close: 0,
        timeout: 0,
        bytes_to_wait_for: 0,
        journal_id: journal.journal_id,
    };
    let mut buffer = vec![0u8; 64 * 1024];
    let mut bytes_read = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            FSCTL_READ_USN_JOURNAL_CODE,
            Some((&request as *const ReadUsnJournalDataV0).cast::<c_void>()),
            u32::try_from(std::mem::size_of::<ReadUsnJournalDataV0>()).unwrap_or(u32::MAX),
            Some(buffer.as_mut_ptr().cast::<c_void>()),
            u32::try_from(buffer.len()).unwrap_or(u32::MAX),
            Some(&mut bytes_read),
            None,
        )
    }
    .map_err(|error| error.to_string())?;
    let bytes_read = usize::try_from(bytes_read).unwrap_or(0).min(buffer.len());
    if bytes_read < std::mem::size_of::<i64>() {
        return Ok(0);
    }
    let returned_next_usn = i64::from_ne_bytes(
        buffer[..std::mem::size_of::<i64>()]
            .try_into()
            .map_err(|_| String::from("USN Journal returned a malformed cursor."))?,
    );
    let mut offset = std::mem::size_of::<i64>();
    let mut records = 0u64;
    while offset + std::mem::size_of::<u32>() <= bytes_read {
        let record_length = u32::from_ne_bytes(
            buffer[offset..offset + std::mem::size_of::<u32>()]
                .try_into()
                .map_err(|_| String::from("USN Journal returned a malformed record."))?,
        ) as usize;
        if record_length < 8 || offset + record_length > bytes_read {
            break;
        }
        records = records.saturating_add(1);
        offset += record_length;
    }
    *next_usn = Some(returned_next_usn);
    Ok(records)
}

impl RuntimeMetadata {
    /// Collects current host NTFS volumes and embedded SQLite runtime version.
    #[must_use]
    pub fn collect() -> Self {
        Self {
            app: String::from(APP_NAME),
            version: String::from(APP_VERSION),
            sqlite_version: String::from(sqlite_engine_version()),
            ntfs_volumes: list_ntfs_volumes(),
        }
    }

    /// Serializes metadata to TOML format for diagnostics and configuration export.
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }
}

/// Returns the bundled SQLite engine version string.
#[must_use]
pub fn sqlite_engine_version() -> &'static str {
    rusqlite::version()
}

/// Enumerates mounted NTFS drive roots (`"C:\\"`, `"D:\\"`, ...) using Win32 APIs.
#[must_use]
pub fn list_ntfs_volumes() -> Vec<String> {
    // SAFETY: GetLogicalDrives takes no pointers and returns a 26-bit drive mask.
    let mask = unsafe { GetLogicalDrives() };
    let mut volumes = Vec::new();

    for index in 0..26u8 {
        if (mask & (1u32 << index)) == 0 {
            continue;
        }
        let letter = (b'A' + index) as char;
        let root = format!("{letter}:\\");
        if is_ntfs_volume(&root) {
            volumes.push(root);
        }
    }

    volumes
}

fn is_ntfs_volume(root: &str) -> bool {
    let wide_root: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
    let mut fs_name = [0u16; 32];

    // SAFETY: `wide_root` is null-terminated UTF-16 and `fs_name` is a valid mutable buffer.
    let res = unsafe {
        GetVolumeInformationW(
            PCWSTR(wide_root.as_ptr()),
            None,
            None,
            None,
            None,
            Some(&mut fs_name),
        )
    };

    if res.is_err() {
        return false;
    }

    let len = fs_name
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(fs_name.len());
    String::from_utf16_lossy(&fs_name[..len]).eq_ignore_ascii_case("NTFS")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explorer_selects_files_and_directories_in_their_parent_folder() {
        assert_eq!(
            normalize_explorer_path(r"\\?\C:\Program Files\app.exe").expect("file path is valid"),
            r"C:\Program Files\app.exe"
        );
        assert_eq!(
            normalize_explorer_path(r"\\?\C:\Users\Emre").expect("directory path is valid"),
            r"C:\Users\Emre"
        );
        assert_eq!(
            normalize_explorer_path(r"\\?\UNC\server\share\file.txt")
                .expect("UNC file path is valid"),
            r"\\server\share\file.txt"
        );
        assert_eq!(
            normalize_explorer_path(r"C:\Users\Emre\AppData").expect("plain path is valid"),
            r"C:\Users\Emre\AppData"
        );
        assert!(normalize_explorer_path(r#"C:\bad"name.txt"#).is_err());
        assert!(normalize_explorer_path("   ").is_err());
    }

    #[test]
    fn volume_capacity_reports_a_consistent_system_volume() {
        let (total, free) = volume_capacity(r"C:\").expect("system volume capacity");
        assert!(total > 0, "the system volume must report a capacity");
        assert!(free <= total);
    }

    #[test]
    fn sqlite_version_is_non_empty() {
        let ver = sqlite_engine_version();
        assert!(ver.starts_with('3'), "expected SQLite 3.x, got {ver}");
    }

    #[test]
    fn ntfs_volumes_include_system_drive_on_windows() {
        let volumes = list_ntfs_volumes();
        assert!(
            !volumes.is_empty(),
            "expected at least one mounted NTFS volume"
        );
        for vol in &volumes {
            assert!(vol.ends_with(":\\"));
        }
    }

    #[test]
    fn runtime_metadata_serializes_with_locked_version() {
        let meta = RuntimeMetadata::collect();
        assert_eq!(meta.app, "CoreClean");
        assert_eq!(meta.version, "1.0.0");
        let serialized = meta.to_toml().expect("TOML serialization must succeed");
        assert!(serialized.contains("version = \"1.0.0\""));
    }
}
