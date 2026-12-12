use std::ffi::c_void;
use std::io::{BufReader, BufWriter, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, ERROR_PIPE_CONNECTED, GENERIC_READ,
    HANDLE, INVALID_HANDLE_VALUE, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ADJUST_DEFAULT,
    TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    BusTypeUsb, CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
    GetVolumeInformationW, ReadFile, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Com::{
    CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::IO::{CancelSynchronousIo, DeviceIoControl};
use windows::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty,
    DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROPERTY_QUERY,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateProcessWithTokenW, GetCurrentProcess, GetCurrentThread, GetExitCodeProcess, OpenProcess,
    OpenProcessToken, WaitForSingleObject, CREATE_PROCESS_LOGON_FLAGS, CREATE_UNICODE_ENVIRONMENT,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
};
use windows::Win32::System::WindowsProgramming::DRIVE_REMOVABLE;
use windows::Win32::UI::Shell::Common::ITEMIDLIST;
use windows::Win32::UI::Shell::{
    ILClone, ILFindLastID, ILRemoveLastID, SHOpenFolderAndSelectItems, SHParseDisplayName,
    ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetShellWindow, GetWindowThreadProcessId, SW_HIDE, SW_SHOWNORMAL,
};

use crate::ipc_types::{APP_NAME, APP_VERSION};
use crate::mft;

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
struct ComApartmentGuard {
    should_uninitialize: bool,
}

impl ComApartmentGuard {
    fn enter_sta() -> Result<Self, String> {
        // SAFETY: Passing `None` and `COINIT_APARTMENTTHREADED` initializes COM STA for the
        // current worker thread. `S_OK` / `S_FALSE` require a paired `CoUninitialize`.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninitialize: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninitialize: false,
            })
        } else {
            Err(format!(
                "Failed to initialize Windows COM apartment for File Explorer: HRESULT 0x{:08X}",
                hr.0 as u32
            ))
        }
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.should_uninitialize {
            // SAFETY: Paired with a successful `CoInitializeEx` on this thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// When CoreClean is explicitly run elevated, launches `explorer.exe /select` using the
/// desktop shell window's medium-integrity token so File Explorer never inherits elevation.
/// Returns `None` when running unelevated (without `SeImpersonatePrivilege`) or if no shell
/// desktop window is present, allowing the standard COM shell call to proceed directly.
fn try_launch_explorer_via_shell_token(normalized_path: &str) -> Option<Result<(), String>> {
    // SAFETY: `GetShellWindow` returns the desktop shell HWND or null when unavailable.
    let shell_hwnd = unsafe { GetShellWindow() };
    if shell_hwnd.0.is_null() {
        return None;
    }

    let mut shell_pid = 0u32;
    // SAFETY: `shell_hwnd` is non-null and `shell_pid` is a valid stack slot.
    unsafe { GetWindowThreadProcessId(shell_hwnd, Some(&mut shell_pid)) };
    if shell_pid == 0 {
        return None;
    }

    // SAFETY: Opening the desktop shell process only for token query.
    let shell_proc =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, shell_pid) }.ok()?;
    let shell_proc = VolumeHandle(shell_proc);

    let mut shell_token = HANDLE::default();
    // SAFETY: `shell_proc` is a valid process handle and `shell_token` is writable.
    unsafe {
        OpenProcessToken(
            shell_proc.0,
            TOKEN_DUPLICATE | TOKEN_QUERY,
            &mut shell_token,
        )
    }
    .ok()?;
    let shell_token = VolumeHandle(shell_token);

    let mut primary_token = HANDLE::default();
    // SAFETY: Duplicates the desktop shell token into a primary token for `CreateProcessWithTokenW`.
    unsafe {
        DuplicateTokenEx(
            shell_token.0,
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_token,
        )
    }
    .ok()?;
    let primary_token = VolumeHandle(primary_token);

    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| String::from(r"C:\Windows"));
    let explorer_exe = format!(r"{sys_root}\explorer.exe");
    let mut cmd_line: Vec<u16> = format!(r#""{explorer_exe}" /select,"{normalized_path}""#)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let startup = STARTUPINFOW {
        cb: u32::try_from(std::mem::size_of::<STARTUPINFOW>()).unwrap_or(0),
        dwFlags: STARTF_USESHOWWINDOW,
        wShowWindow: SW_SHOWNORMAL.0 as u16,
        ..STARTUPINFOW::default()
    };
    let mut proc_info = PROCESS_INFORMATION::default();

    // SAFETY: `primary_token` is a valid primary token and `cmd_line` is a mutable NUL-terminated
    // UTF-16 buffer. When running unelevated, Windows rejects this with `ERROR_PRIVILEGE_NOT_HELD`,
    // in which case we return `None` so standard COM shell selection runs instead.
    let launched = unsafe {
        CreateProcessWithTokenW(
            primary_token.0,
            CREATE_PROCESS_LOGON_FLAGS(0),
            None,
            Some(PWSTR(cmd_line.as_mut_ptr())),
            CREATE_UNICODE_ENVIRONMENT,
            None,
            None,
            &startup,
            &mut proc_info,
        )
    };
    match launched {
        Ok(()) => {
            if !proc_info.hThread.is_invalid() {
                let _ = VolumeHandle(proc_info.hThread);
            }
            if !proc_info.hProcess.is_invalid() {
                let _ = VolumeHandle(proc_info.hProcess);
            }
            Some(Ok(()))
        }
        Err(_) => None,
    }
}

/// Opens Windows Explorer at the parent folder with the target item selected.
///
/// Files and folders both use the exact `Open file location` behavior; the target is
/// never executed or launched, any `\\?\` prefix is stripped first, and an elevated process
/// explicitly de-elevates Explorer via the desktop shell token so Explorer stays at Medium IL.
pub fn open_in_explorer(path: &str) -> Result<(), String> {
    let normalized_path = normalize_explorer_path(path)?;
    if !std::path::Path::new(&normalized_path).exists() {
        return Err(format!(
            "The selected item no longer exists on disk: '{normalized_path}'."
        ));
    }

    if let Some(result) = try_launch_explorer_via_shell_token(&normalized_path) {
        return result;
    }

    let _com_guard = ComApartmentGuard::enter_sta()?;
    let wide_path: Vec<u16> = normalized_path.encode_utf16().chain([0]).collect();
    let mut target_pidl: *mut ITEMIDLIST = std::ptr::null_mut();
    // SAFETY: COM STA is initialized for this thread, `wide_path` is NUL-terminated UTF-16,
    // and every returned `ITEMIDLIST` is freed via `CoTaskMemFree` before returning.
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
    if trimmed.is_empty()
        || trimmed.contains('"')
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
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
    // Desired access `0` is enough for `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` and works for the
    // unelevated `asInvoker` UI process, where `GENERIC_READ` is rejected with `ERROR_ACCESS_DENIED`.
    let volume_handle = unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide_volume.as_ptr()),
            0,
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
    // Desired access `0` still allows `IOCTL_STORAGE_QUERY_PROPERTY` (bus type, model, seek
    // penalty) without the Administrator token the UI process no longer holds.
    let disk_handle = unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide_disk.as_ptr()),
            0,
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

const HELPER_FRAME_MAGIC: &[u8; 8] = b"CCHLP01\0";

struct PipeReader(HANDLE);

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut bytes_read = 0u32;
        let max_len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `self.0` is a valid open pipe handle and `buf[..max_len]` is writable.
        unsafe { ReadFile(self.0, Some(&mut buf[..max_len as usize]), Some(&mut bytes_read), None) }
            .map_err(|err| std::io::Error::from_raw_os_error(err.code().0))?;
        Ok(bytes_read as usize)
    }
}

struct SendRawHandle(usize);

impl SendRawHandle {
    fn as_handle(&self) -> HANDLE {
        HANDLE(self.0 as *mut c_void)
    }
}

fn build_helper_pipe_and_token() -> (String, String) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let pid = std::process::id();
    let pipe_name = format!(r"\\.\pipe\CoreCleanMft_{pid}_{nanos}");
    let mix = (nanos as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ u64::from(pid).rotate_left(17);
    let token = format!("{:016x}{:016x}", nanos as u64, mix);
    (pipe_name, token)
}

fn write_helper_frame<W: Write>(
    writer: &mut W,
    token: &str,
    scan_result: Result<&mft::VolumeIndex, &str>,
) -> Result<(), String> {
    let map_err = |err: std::io::Error| format!("Failed to write helper pipe frame: {err}");
    writer.write_all(HELPER_FRAME_MAGIC).map_err(map_err)?;
    let token_bytes = token.as_bytes();
    let token_len = u32::try_from(token_bytes.len())
        .map_err(|_| String::from("Helper token length overflow."))?;
    writer.write_all(&token_len.to_le_bytes()).map_err(map_err)?;
    writer.write_all(token_bytes).map_err(map_err)?;

    match scan_result {
        Ok(index) => {
            writer.write_all(&[0u8]).map_err(map_err)?;
            mft::write_volume_index_stream(writer, index)?;
        }
        Err(err_msg) => {
            writer.write_all(&[1u8]).map_err(map_err)?;
            let err_bytes = err_msg.as_bytes();
            let err_len = u32::try_from(err_bytes.len()).unwrap_or(u32::MAX);
            writer.write_all(&err_len.to_le_bytes()).map_err(map_err)?;
            writer
                .write_all(&err_bytes[..err_len as usize])
                .map_err(map_err)?;
        }
    }
    writer.flush().map_err(map_err)?;
    Ok(())
}

fn read_helper_frame<R: Read>(reader: &mut R, expected_token: &str) -> Result<mft::VolumeIndex, String> {
    let map_err = |err: std::io::Error| format!("Failed to read helper pipe frame: {err}");
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic).map_err(map_err)?;
    if &magic != HELPER_FRAME_MAGIC {
        return Err(String::from("Elevated MFT helper returned an invalid frame header."));
    }

    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).map_err(map_err)?;
    let token_len = u32::from_le_bytes(len_buf) as usize;
    if token_len == 0 || token_len > 256 {
        return Err(String::from("Elevated MFT helper returned an invalid session token."));
    }
    let mut token_bytes = vec![0u8; token_len];
    reader.read_exact(&mut token_bytes).map_err(map_err)?;
    if token_bytes.as_slice() != expected_token.as_bytes() {
        return Err(String::from("Elevated MFT helper session token mismatch."));
    }

    let mut status = [0u8; 1];
    reader.read_exact(&mut status).map_err(map_err)?;
    match status[0] {
        0 => mft::read_volume_index_stream(reader),
        1 => {
            reader.read_exact(&mut len_buf).map_err(map_err)?;
            let err_len = (u32::from_le_bytes(len_buf) as usize).min(16 * 1024);
            let mut err_bytes = vec![0u8; err_len];
            reader.read_exact(&mut err_bytes).map_err(map_err)?;
            Err(String::from_utf8_lossy(&err_bytes).into_owned())
        }
        other => Err(format!("Elevated MFT helper returned unknown status code {other}.")),
    }
}

/// Runs inside the short-lived elevated `--mft-helper` worker process, writes the scanned
/// [`mft::VolumeIndex`] to the parent's named pipe, and exits immediately without starting UI.
pub fn serve_mft_helper_pipe(pipe_name: &str, volume: &str, token: &str) -> Result<(), String> {
    let result = run_mft_helper_pipe(pipe_name, volume, token);
    if let Err(err) = &result {
        log_helper_failure(err);
    }
    result
}

fn run_mft_helper_pipe(pipe_name: &str, volume: &str, token: &str) -> Result<(), String> {
    if !pipe_name.starts_with(r"\\.\pipe\CoreCleanMft_") {
        return Err(String::from("Invalid MFT helper pipe target."));
    }
    let pipe_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pipe_name)
        .map_err(|err| format!("Failed to connect to CoreClean MFT parent pipe: {err}"))?;
    let mut writer = BufWriter::new(pipe_file);
    match mft::scan_ntfs_volume(volume) {
        Ok(index) => write_helper_frame(&mut writer, token, Ok(&index)),
        Err(err) => {
            let _ = write_helper_frame(&mut writer, token, Err(&err));
            Err(err)
        }
    }
}

/// Quotes one Windows command-line argument so that `CommandLineToArgvW` decodes it verbatim.
/// Backslashes are doubled whenever they precede a double quote, because Windows treats a
/// backslash before a quote as an escape character (a trailing `C:\` would otherwise swallow
/// the closing quote and merge the following argument into the volume).
fn quote_windows_arg(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    let mut pending_backslashes = 0usize;
    for ch in value.chars() {
        match ch {
            '\\' => {
                pending_backslashes += 1;
                quoted.push('\\');
            }
            '"' => {
                for _ in 0..=pending_backslashes {
                    quoted.push('\\');
                }
                quoted.push('"');
                pending_backslashes = 0;
            }
            other => {
                pending_backslashes = 0;
                quoted.push(other);
            }
        }
    }
    for _ in 0..pending_backslashes {
        quoted.push('\\');
    }
    quoted.push('"');
    quoted
}

/// Builds the `lpParameters` string for the elevated `--mft-helper` worker process.
fn helper_command_line(pipe_name: &str, volume_root: &str, token: &str) -> String {
    format!(
        "--mft-helper {} {} {}",
        quote_windows_arg(pipe_name),
        quote_windows_arg(volume_root),
        quote_windows_arg(token)
    )
}

fn helper_log_file() -> std::path::PathBuf {
    std::env::var_os("TEMP")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("coreclean_mft_helper.log")
}

/// Records an elevated helper failure because the worker runs without a console in release
/// builds, so its `stderr` output is never visible.
fn log_helper_failure(message: &str) {
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(helper_log_file())
    {
        let _ = writeln!(file, "MFT helper error: {message}");
    }
}

/// Requests an on-demand elevated headless MFT helper (`--mft-helper`) over a local named pipe
/// so the WebView2 UI process remains unelevated (`asInvoker`).
pub fn scan_ntfs_volume_via_elevated_helper(volume: &str) -> Result<mft::VolumeIndex, String> {
    let (volume_root, _) = mft::normalize_volume_spec(volume)?;
    let exe_path = std::env::current_exe()
        .map_err(|err| format!("Failed to resolve CoreClean executable path: {err}"))?;
    let (pipe_name, token) = build_helper_pipe_and_token();
    let wide_pipe: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();

    // SAFETY: `wide_pipe` is NUL-terminated UTF-16 and `PIPE_REJECT_REMOTE_CLIENTS` restricts the
    // single-instance named pipe to local connections only.
    let pipe_handle = unsafe {
        CreateNamedPipeW(
            PCWSTR::from_raw(wide_pipe.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            30_000,
            None,
        )
    };
    if pipe_handle == INVALID_HANDLE_VALUE || pipe_handle.is_invalid() {
        return Err(String::from("Failed to create the isolated MFT helper pipe."));
    }
    let pipe = VolumeHandle(pipe_handle);

    let wide_verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let wide_exe: Vec<u16> = exe_path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params = helper_command_line(&pipe_name, &volume_root, &token);
    let wide_params: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR::from_raw(wide_verb.as_ptr()),
        lpFile: PCWSTR::from_raw(wide_exe.as_ptr()),
        lpParameters: PCWSTR::from_raw(wide_params.as_ptr()),
        nShow: SW_HIDE.0,
        ..SHELLEXECUTEINFOW::default()
    };

    // SAFETY: Every pointer in `sei` points to live stack UTF-16 buffers for the duration of the call.
    unsafe { ShellExecuteExW(&mut sei) }.map_err(|err| {
        format!("Administrator elevation is required to read raw '$MFT' records: {err}")
    })?;
    let helper_process = (!sei.hProcess.is_invalid()).then_some(VolumeHandle(sei.hProcess));

    let mut thread_dup = HANDLE::default();
    // SAFETY: Duplicates the current thread handle so the watcher can cancel `ConnectNamedPipe`
    // if the elevated helper exits or is terminated before connecting.
    let dup_ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            GetCurrentThread(),
            GetCurrentProcess(),
            &mut thread_dup,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
    }
    .is_ok();
    let thread_dup = dup_ok.then_some(VolumeHandle(thread_dup));

    let connected = Arc::new(AtomicBool::new(false));
    let watcher = if let (Some(proc_handle), Some(thread_handle)) =
        (helper_process.as_ref(), thread_dup.as_ref())
    {
        let raw_proc = SendRawHandle(proc_handle.0 .0 as usize);
        let raw_thread = SendRawHandle(thread_handle.0 .0 as usize);
        let flag = Arc::clone(&connected);
        Some(thread::spawn(move || {
            // SAFETY: Handles stay open in the parent until this watcher thread is joined.
            unsafe {
                let _ = WaitForSingleObject(raw_proc.as_handle(), 120_000);
                if !flag.load(Ordering::Acquire) {
                    let _ = CancelSynchronousIo(raw_thread.as_handle());
                }
            }
        }))
    } else {
        None
    };

    // SAFETY: `pipe.0` is an open server-side named pipe handle.
    let connect_res = unsafe { ConnectNamedPipe(pipe.0, None) };
    let connect_ok = match connect_res {
        Ok(()) => true,
        Err(err) => {
            let code = err.code().0 as u32;
            code == ERROR_PIPE_CONNECTED.to_hresult().0 as u32 || code == ERROR_PIPE_CONNECTED.0
        }
    };
    connected.store(true, Ordering::Release);

    let read_result = if connect_ok {
        let mut reader = BufReader::new(PipeReader(pipe.0));
        read_helper_frame(&mut reader, &token)
    } else {
        let exit_status = helper_process
            .as_ref()
            .and_then(|proc_handle| {
                let mut code = 0u32;
                // SAFETY: `proc_handle.0` is the open process handle from `ShellExecuteExW`.
                unsafe { GetExitCodeProcess(proc_handle.0, &mut code) }
                    .ok()
                    .map(|()| code)
            })
            .map(|code| format!("exit code {code}"))
            .unwrap_or_else(|| String::from("exit code unavailable"));
        Err(format!(
            "Elevated MFT helper closed before transmitting the NTFS index ({exit_status})."
        ))
    };

    if let Some(handle) = watcher {
        let _ = handle.join();
    }
    read_result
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
        assert!(normalize_explorer_path("C:\\bad\0name.txt").is_err());
        assert!(normalize_explorer_path("C:\\bad\nname.txt").is_err());
        assert!(normalize_explorer_path("   ").is_err());
    }

    #[test]
    fn helper_pipe_frame_round_trips_and_rejects_token_mismatch() {
        let index = mft::VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0xABCD_1234,
            nodes: vec![mft::FileNode::default(); 6],
            name_arena: Vec::new(),
            total_files: 0,
            total_dirs: 0,
            total_bytes: 0,
            elapsed_ms: 5,
            journal_id: 0,
            journal_next_usn: 0,
        };
        let mut wire = Vec::new();
        write_helper_frame(&mut wire, "token_abc", Ok(&index)).expect("write helper frame");

        let decoded = read_helper_frame(&mut wire.as_slice(), "token_abc").expect("read valid frame");
        assert_eq!(decoded.volume_serial, 0xABCD_1234);
        assert!(read_helper_frame(&mut wire.as_slice(), "wrong_token").is_err());
    }

    #[test]
    fn helper_command_line_dispatches_four_arguments_through_command_line_to_argv() {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::UI::Shell::CommandLineToArgvW;

        let params = helper_command_line(r"\\.\pipe\CoreCleanMft_1_2", r"C:\", "token_abc");
        let wide: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();
        let mut arg_count = 0i32;
        // SAFETY: `wide` is NUL-terminated and stays alive for the duration of the call.
        let argv = unsafe { CommandLineToArgvW(PCWSTR::from_raw(wide.as_ptr()), &mut arg_count) };
        assert!(
            !argv.is_null(),
            "Windows must parse the generated helper command line"
        );

        let mut parsed = Vec::with_capacity(arg_count as usize);
        for index in 0..arg_count as usize {
            // SAFETY: `index` stays below the argument count reported by Windows.
            let ptr = unsafe { *argv.add(index) };
            let mut len = 0usize;
            // SAFETY: every parsed argument is NUL-terminated.
            while unsafe { *ptr.0.add(len) } != 0 {
                len += 1;
            }
            // SAFETY: `len` counts the UTF-16 units before the terminator.
            let arg = unsafe { std::slice::from_raw_parts(ptr.0, len) };
            parsed.push(String::from_utf16_lossy(arg));
        }
        // SAFETY: `argv` is the non-null block allocated by `CommandLineToArgvW`.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(argv.cast())));
        }

        assert_eq!(
            parsed,
            vec![
                String::from("--mft-helper"),
                String::from(r"\\.\pipe\CoreCleanMft_1_2"),
                String::from(r"C:\"),
                String::from("token_abc"),
            ]
        );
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
    fn runtime_metadata_serializes_the_package_version() {
        let meta = RuntimeMetadata::collect();
        assert_eq!(meta.app, "CoreClean");
        assert_eq!(meta.version, env!("CARGO_PKG_VERSION"));
        let serialized = meta.to_toml().expect("TOML serialization must succeed");
        assert!(serialized.contains(&format!("version = \"{}\"", env!("CARGO_PKG_VERSION"))));
    }
}
