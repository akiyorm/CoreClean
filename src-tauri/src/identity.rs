//! Pre-operation target identity verification for the deterministic cleaner.
//!
//! A path alone never authorizes a deletion. Every cleaning action re-opens the
//! target and re-reads its NTFS identity — the owning volume serial number plus
//! the 64-bit file reference number (`sequence << 48 | MFT record index`) — and
//! compares it with the identity captured during the MFT scan. A target whose
//! volume or file identity no longer matches the scan snapshot is never deleted;
//! it is reported as a skip record instead.

use std::fmt;
use std::path::Path;

use windows::core::{PCWSTR, PWSTR};
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    NtOpenFile, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows::Win32::Foundation::{
    CloseHandle, RtlNtStatusToDosError, HANDLE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
    UNICODE_STRING, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FileDispositionInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, DELETE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    SYNCHRONIZE,
};

use windows::Win32::System::IO::IO_STATUS_BLOCK;

use crate::mft::VolumeIndex;

/// `FILE_READ_ATTRIBUTES` access right (`FILE_ACCESS_RIGHTS(0x0080)`).
pub const ACCESS_FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;

/// Lower 48 bits of an NTFS file reference number hold the MFT record index.
pub const NTFS_FILE_ID_RECORD_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// NTFS file reference numbers store the sequence counter in the upper 16 bits.
pub const NTFS_FILE_ID_SEQUENCE_SHIFT: u32 = 48;

/// NTFS sequence counter mask (16 bits).
pub const NTFS_FILE_ID_SEQUENCE_MASK: u16 = 0xFFFF;

/// Volume serial number plus NTFS file reference number identifying one exact file object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetIdentity {
    pub volume_serial: u32,
    pub file_id: u64,
}

impl TargetIdentity {
    #[must_use]
    pub const fn new(volume_serial: u32, file_id: u64) -> Self {
        Self {
            volume_serial,
            file_id,
        }
    }

    /// Builds the 64-bit NTFS file reference number from a sequence counter and MFT record index.
    #[must_use]
    pub const fn compose_file_id(sequence: u16, record_index: u64) -> u64 {
        ((sequence as u64) << NTFS_FILE_ID_SEQUENCE_SHIFT)
            | (record_index & NTFS_FILE_ID_RECORD_MASK)
    }

    /// Returns the MFT record index (`FRN`) encoded inside this identity.
    #[must_use]
    pub const fn record_index(self) -> u64 {
        self.file_id & NTFS_FILE_ID_RECORD_MASK
    }

    /// Returns the NTFS sequence counter encoded inside this identity.
    #[must_use]
    pub const fn sequence(self) -> u16 {
        ((self.file_id >> NTFS_FILE_ID_SEQUENCE_SHIFT) & NTFS_FILE_ID_SEQUENCE_MASK as u64) as u16
    }
}

impl fmt::Display for TargetIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "volume 0x{:08X}, file id 0x{:016X}",
            self.volume_serial, self.file_id
        )
    }
}

/// Result of re-validating one cleaning target against its scan-time identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityVerdict {
    /// Live volume serial and file reference number still match the scan snapshot.
    Verified,
    /// The path now resolves to a different volume or a different file object.
    Changed {
        expected: TargetIdentity,
        observed: TargetIdentity,
    },
    /// The target could not be reopened or its identity could not be read.
    Unavailable(String),
}

pub(crate) struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns a successfully opened handle and closes it once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn open_for_attributes(path: &Path) -> Result<OwnedHandle, String> {
    let wide: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide.as_ptr()),
            ACCESS_FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .map_err(|error| {
        format!(
            "Failed to reopen '{}' for identity verification: {error}",
            path.display()
        )
    })?;
    if handle.is_invalid() {
        return Err(format!(
            "Reopening '{}' for identity verification returned an invalid handle.",
            path.display()
        ));
    }
    Ok(OwnedHandle(handle))
}

/// Re-reads the live volume serial number and NTFS file reference number of `path`.
pub fn capture_path_identity(path: &Path) -> Result<TargetIdentity, String> {
    let handle = open_for_attributes(path)?;
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(handle.0, &mut information) }.map_err(|error| {
        format!(
            "Failed to read the NTFS identity of '{}': {error}",
            path.display()
        )
    })?;
    Ok(file_information_identity(&information))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeletionKind {
    File,
    Directory,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeletionSnapshot {
    pub(crate) identity: TargetIdentity,
    pub(crate) resolved_path: String,
    pub(crate) kind: DeletionKind,
}

#[derive(Debug)]
pub(crate) enum DeletionError {
    UnsafePath(String),
    Changed(String),
    Windows(windows::core::Error),
}

impl fmt::Display for DeletionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafePath(reason) | Self::Changed(reason) => formatter.write_str(reason),
            Self::Windows(error) => error.fmt(formatter),
        }
    }
}

impl From<windows::core::Error> for DeletionError {
    fn from(error: windows::core::Error) -> Self {
        Self::Windows(error)
    }
}

fn direct_dos_path(path: &Path) -> Result<String, DeletionError> {
    let path = path.to_str().ok_or_else(|| {
        DeletionError::UnsafePath(String::from(
            "The target path cannot be represented unambiguously.",
        ))
    })?;
    let path = path.replace('/', "\\");
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    let bytes = path.as_bytes();
    if bytes.len() <= 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1..3] != *b":\\"
        || path[3..].split('\\').any(|part| {
            part.is_empty()
                || part.ends_with(['.', ' '])
                || part
                    .chars()
                    .any(|character| character.is_control() || ":*?\"<>|".contains(character))
        })
    {
        return Err(DeletionError::UnsafePath(String::from(
            "Deletion requires an unambiguous absolute path on a local drive.",
        )));
    }
    Ok(path.to_owned())
}

fn open_deletion_entry(path: &str, delete: bool, share_delete: bool) -> Result<OwnedHandle, DeletionError> {
    let root_path = format!(r"\\?\{}", &path[..3]);
    let wide_root: Vec<u16> = root_path.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: The validated drive root is NUL-terminated and the returned handle is owned here.
    let root = OwnedHandle(unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide_root.as_ptr()),
            ACCESS_FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }?);
    let resolved_root = handle_final_name(&root, 16)?;
    if !resolved_root
        .trim_end_matches('\\')
        .eq_ignore_ascii_case(root_path.trim_end_matches('\\'))
    {
        return Err(DeletionError::UnsafePath(String::from(
            "The drive root resolved to an alias.",
        )));
    }
    // Drive letters are object-manager aliases. Open relative to the verified root so
    // OBJ_DONT_REPARSE can reject every filesystem reparse point along the target path.
    let mut wide: Vec<u16> = path[3..].encode_utf16().collect();
    let length = u16::try_from(wide.len() * size_of::<u16>())
        .map_err(|_| DeletionError::UnsafePath(String::from("The target path is too long.")))?;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: PWSTR(wide.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root.0,
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..Default::default()
    };
    let mut handle = HANDLE::default();
    let mut io_status = IO_STATUS_BLOCK::default();
    let access = ACCESS_FILE_READ_ATTRIBUTES | SYNCHRONIZE.0 | if delete { DELETE.0 } else { 0 };
    let share = FILE_SHARE_READ
        | FILE_SHARE_WRITE
        | if share_delete {
            FILE_SHARE_DELETE
        } else {
            Default::default()
        };
    // SAFETY: The counted UTF-16 name and its object attributes live until the synchronous
    // open returns. Windows initializes the writable handle and I/O status block.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            access,
            &attributes,
            &mut io_status,
            share.0,
            (FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).0,
        )
    };
    if !status.is_ok() {
        // SAFETY: NTSTATUS is the value returned by the immediately preceding native open.
        let error = unsafe { RtlNtStatusToDosError(status) };
        return Err(DeletionError::Windows(
            WIN32_ERROR(error).to_hresult().into(),
        ));
    }
    if handle.is_invalid() {
        return Err(DeletionError::UnsafePath(String::from(
            "The target open returned an invalid handle.",
        )));
    }
    Ok(OwnedHandle(handle))
}

fn describe_deletion_entry(
    handle: &OwnedHandle,
    path: &str,
) -> Result<DeletionSnapshot, DeletionError> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The owned handle is live and the output points to a correctly sized struct.
    unsafe { GetFileInformationByHandle(handle.0, &mut information) }?;
    if information.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(DeletionError::UnsafePath(String::from(
            "Reparse points cannot be deleted by a cleanup plan.",
        )));
    }
    let mut filesystem = [0u16; 32];
    // SAFETY: The live handle and filesystem name buffer remain valid for the entire call.
    unsafe {
        GetVolumeInformationByHandleW(handle.0, None, None, None, None, Some(&mut filesystem))
    }?;
    if !filesystem.starts_with(&[b'N' as u16, b'T' as u16, b'F' as u16, b'S' as u16, 0]) {
        return Err(DeletionError::UnsafePath(String::from(
            "The target is outside an NTFS volume.",
        )));
    }

    let resolved = handle_final_name(handle, path.encode_utf16().count() + 8)?;
    let resolved_path = direct_dos_path(Path::new(&resolved))?;
    if !resolved_path.eq_ignore_ascii_case(path) {
        return Err(DeletionError::Changed(String::from(
            "The target resolved to a different path.",
        )));
    }
    Ok(DeletionSnapshot {
        identity: file_information_identity(&information),
        resolved_path,
        kind: if information.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
            DeletionKind::Directory
        } else {
            DeletionKind::File
        },
    })
}

fn handle_final_name(handle: &OwnedHandle, capacity: usize) -> Result<String, DeletionError> {
    let mut buffer = vec![0u16; capacity];
    // SAFETY: Windows receives a live handle and a writable UTF-16 slice with its length.
    // Leaving the volume flags at their default requests a DOS drive letter.
    let length =
        unsafe { GetFinalPathNameByHandleW(handle.0, &mut buffer, FILE_NAME_NORMALIZED) } as usize;
    if length == 0 {
        return Err(windows::core::Error::from_thread().into());
    }
    buffer
        .get(..length)
        .filter(|_| length < buffer.len())
        .and_then(|name| String::from_utf16(name).ok())
        .ok_or_else(|| {
            DeletionError::UnsafePath(String::from("The resolved target path is ambiguous."))
        })
}

pub(crate) fn preview_deletion_entry(path: &Path) -> Result<DeletionSnapshot, DeletionError> {
    let path = direct_dos_path(path)?;
    let handle = open_deletion_entry(&path, false, true)?;
    describe_deletion_entry(&handle, &path)
}

/// Owns the exact delete-capable handle that was validated against the preview.
pub(crate) struct VerifiedDeletion(OwnedHandle);

impl VerifiedDeletion {
    pub(crate) fn open(
        path: &Path,
        expected: &DeletionSnapshot,
        is_safelisted: impl FnOnce(&str) -> bool,
    ) -> Result<Self, DeletionError> {
        open_verified_entry(path, expected, true, is_safelisted).map(Self)
    }

    pub(crate) fn delete(self) -> Result<(), windows::core::Error> {
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: This is the same live, verified handle opened with DELETE access. The input
        // points to a complete FILE_DISPOSITION_INFO for the requested information class.
        unsafe {
            SetFileInformationByHandle(
                self.0 .0,
                FileDispositionInfo,
                std::ptr::from_ref(&disposition).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        }
    }
}

/// Holds the verified file open without delete sharing while SQLite opens it for maintenance.
pub(crate) fn pin_verified_file(
    path: &Path,
    expected: &DeletionSnapshot,
    is_safelisted: impl FnOnce(&str) -> bool,
) -> Result<OwnedHandle, DeletionError> {
    open_verified_entry(path, expected, false, is_safelisted)
}

fn open_verified_entry(
    path: &Path,
    expected: &DeletionSnapshot,
    delete: bool,
    is_safelisted: impl FnOnce(&str) -> bool,
) -> Result<OwnedHandle, DeletionError> {
    let path = direct_dos_path(path)?;
    let handle = open_deletion_entry(&path, delete, false)?;
    let live = describe_deletion_entry(&handle, &path)?;
    if is_safelisted(&live.resolved_path) {
        return Err(DeletionError::UnsafePath(String::from("The resolved target is safelisted.")));
    }
    if &live != expected {
        return Err(DeletionError::Changed(format!(
            "The target identity, type, or path changed (preview {}; live {}).",
            expected.identity, live.identity
        )));
    }
    Ok(handle)
}

fn file_information_identity(information: &BY_HANDLE_FILE_INFORMATION) -> TargetIdentity {
    TargetIdentity::new(
        information.dwVolumeSerialNumber,
        (u64::from(information.nFileIndexHigh) << 32) | u64::from(information.nFileIndexLow),
    )
}

/// Reads the volume serial number that owns `root` (for example `C:\`).
pub fn volume_serial_for_root(root: &str) -> Result<u32, String> {
    capture_path_identity(Path::new(root)).map(|identity| identity.volume_serial)
}

/// Returns the identity captured for an MFT node during the volume scan.
#[must_use]
pub fn identity_from_index(index: &VolumeIndex, node_idx: usize) -> Option<TargetIdentity> {
    let node = index.nodes.get(node_idx).filter(|node| node.is_in_use())?;
    Some(TargetIdentity::new(
        index.volume_serial,
        TargetIdentity::compose_file_id(node.sequence, node_idx as u64),
    ))
}

/// Re-validates `path` against the identity captured at scan time.
#[must_use]
pub fn verify_path_identity(path: &Path, expected: TargetIdentity) -> IdentityVerdict {
    match capture_path_identity(path) {
        Ok(observed) if observed == expected => IdentityVerdict::Verified,
        Ok(observed) => IdentityVerdict::Changed { expected, observed },
        Err(reason) => IdentityVerdict::Unavailable(reason),
    }
}

/// Confirms that the target still resolves to an existing NTFS object when no scan snapshot exists.
#[must_use]
pub fn verify_path_available(path: &Path) -> IdentityVerdict {
    match capture_path_identity(path) {
        Ok(_) => IdentityVerdict::Verified,
        Err(reason) => IdentityVerdict::Unavailable(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sandbox_dir(tag: &str) -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("coreclean_identity_{tag}_{stamp}"));
        std::fs::create_dir_all(&dir).expect("create identity sandbox");
        dir
    }

    #[test]
    fn file_reference_number_round_trips_sequence_and_record_index() {
        let file_id = TargetIdentity::compose_file_id(0xBEEF, 123_456);
        assert_eq!(file_id >> NTFS_FILE_ID_SEQUENCE_SHIFT, 0xBEEF);
        let identity = TargetIdentity::new(0x1234_5678, file_id);
        assert_eq!(identity.sequence(), 0xBEEF);
        assert_eq!(identity.record_index(), 123_456);
        assert_eq!(
            identity.to_string(),
            "volume 0x12345678, file id 0xBEEF00000001E240"
        );
    }

    #[test]
    fn file_reference_number_masks_record_bits_to_forty_eight_bits() {
        let composed = TargetIdentity::compose_file_id(1, u64::MAX);
        assert_eq!(
            composed,
            (1 << NTFS_FILE_ID_SEQUENCE_SHIFT) | NTFS_FILE_ID_RECORD_MASK
        );
        assert_eq!(
            TargetIdentity::new(0, composed).record_index(),
            NTFS_FILE_ID_RECORD_MASK
        );
    }

    #[test]
    fn live_file_identity_verifies_then_breaks_when_the_target_is_replaced() {
        let sandbox = sandbox_dir("replace");
        let target = sandbox.join("cache.bin");
        std::fs::write(&target, vec![0u8; 512]).expect("write identity target");

        let baseline = capture_path_identity(&target).expect("capture identity");
        assert_eq!(
            verify_path_identity(&target, baseline),
            IdentityVerdict::Verified
        );
        assert!(baseline.volume_serial != 0);

        std::fs::remove_file(&target).expect("remove identity target");
        std::fs::write(&target, vec![1u8; 512]).expect("recreate identity target");

        match verify_path_identity(&target, baseline) {
            IdentityVerdict::Changed { expected, observed } => {
                assert_eq!(expected, baseline);
                assert_ne!(observed, baseline);
            }
            other => panic!("expected a changed identity verdict, received {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn missing_targets_report_identity_unavailable_instead_of_verifying() {
        let sandbox = sandbox_dir("missing");
        let target = sandbox.join("already_deleted.bin");

        match verify_path_identity(&target, TargetIdentity::new(1, 2)) {
            IdentityVerdict::Unavailable(reason) => {
                assert!(reason.contains("identity verification"));
            }
            other => panic!("expected an unavailable identity verdict, received {other:?}"),
        }
        assert!(matches!(
            verify_path_available(&target),
            IdentityVerdict::Unavailable(_)
        ));

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn directory_identities_share_the_volume_serial_and_differ_per_object() {
        let sandbox = sandbox_dir("volume");
        let root =
            capture_path_identity(Path::new(r"C:\")).expect("capture system volume identity");
        let directory = capture_path_identity(&sandbox).expect("capture sandbox identity");
        let file = sandbox.join("probe.tmp");
        std::fs::write(&file, b"probe").expect("write probe file");
        let file_identity = capture_path_identity(&file).expect("capture probe identity");

        assert_eq!(root.volume_serial, directory.volume_serial);
        assert_eq!(directory.volume_serial, file_identity.volume_serial);
        assert_ne!(directory.file_id, file_identity.file_id);
        assert_eq!(
            volume_serial_for_root(r"C:\").expect("read root volume serial"),
            root.volume_serial
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
