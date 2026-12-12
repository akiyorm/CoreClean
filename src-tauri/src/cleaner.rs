//! Deterministic BleachBit-grade TOML rule engine, compile-time Hardcoded Safelist,
//! process-guarded SQLite VACUUM, and SQLite audit logger.

use std::collections::{BTreeMap, HashSet};
use std::hash::{Hash, Hasher};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use regex::{Regex, RegexBuilder};
use rusqlite::{params, Connection, OpenFlags, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_DIR_NOT_EMPTY, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, HANDLE,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

use crate::identity::{
    identity_from_index, pin_verified_file, preview_deletion_entry,
    DeletionError, DeletionKind, DeletionSnapshot, TargetIdentity,
    VerifiedDeletion,
};
use crate::ipc_types::{APP_NAME, APP_VERSION};
pub use crate::ipc_types::CleanerRuleView;
use crate::ipc_types::CleanerCautionLevel;
use crate::mft::{VolumeIndex, NODE_FLAG_JUNK, NTFS_ROOT_FRN};
use crate::rule_overrides::{RuleOverride, ScopeFilter, MAX_SCOPE_PATHS};

/// Maximum number of identity-rejection records kept in memory for one cleaning run.
///
/// The rule totals always carry the full count; only the per-item detail list is bounded.
pub const MAX_RECORDED_IDENTITY_ISSUES: usize = 2_000;

/// Embedded default TOML rule catalog so the binary runs deterministically even standalone.
pub const DEFAULT_CLEANERS_TOML: &str = include_str!("../../rules/cleaners.toml");

/// Immutable compile-time protected path prefixes (normalized lowercase without `\\?\`).
pub const HARDCODED_SAFELIST_PREFIXES: &[&str] = &[
    r"c:\windows\system32",
    r"c:\windows\syswow64",
    r"c:\windows\winsxs",
    r"c:\windows\boot",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\boot",
    r"c:\recovery",
];

// A finite depth protects a container without blanket-blocking its dedicated caches.
const PROTECTED_WINDOWS_ROOTS: &[(&str, usize)] = &[
    ("%WINDIR%", 0), ("%SYSTEMROOT%", 0), ("%USERPROFILE%", 0),
    ("%LOCALAPPDATA%", 0), (r"%USERPROFILE%\Searches", 0),
    ("%APPDATA%", 1), ("%PROGRAMDATA%", 1), ("%LOCALAPPDATALOW%", 1),
    ("%DOCUMENTS%", 1), ("%PUBLIC%", 1),
    ("%DESKTOP%", usize::MAX), ("%MUSIC%", usize::MAX),
    ("%PICTURES%", usize::MAX), ("%VIDEO%", usize::MAX),
    (r"%WINDIR%\System32", usize::MAX), (r"%WINDIR%\SysWOW64", usize::MAX),
    (r"%WINDIR%\WinSxS", usize::MAX), (r"%WINDIR%\Boot", usize::MAX),
    ("%PROGRAMFILES%", usize::MAX), ("%PROGRAMFILES(X86)%", usize::MAX),
];

const PROTECTED_PROFILE_TREES: &[&str] = &[
    "Box", "Creative Cloud Files", "Dropbox", "Favorites", "Google Drive", "Links",
    "My Virtual Machines", "OneDrive", "Saved Games", "Nextcloud", "ownCloud", "sync",
    "Virtualbox VMs", "VMs", "backup", "backups", "dev", "code", "projects", ".ansible",
    ".aws", ".azure", ".env", ".gcloud", ".git-credentials", ".gnupg", ".idea", ".kube",
    ".netrc", ".ssh",
];

/// Immutable compile-time protected root system files.
pub const HARDCODED_SAFELIST_ROOT_FILES: &[&str] = &[
    "$mft",
    "$mftmirr",
    "$logfile",
    "$volume",
    "$attrdef",
    "$bitmap",
    "$boot",
    "$badclus",
    "$secure",
    "$upcase",
    "$extend",
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
];

#[derive(Debug, Clone, Deserialize)]
pub struct CleanerRuleSet {
    #[serde(default)]
    pub cleaner: Vec<CleanerRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CleanerRule {
    pub id: String,
    #[serde(default)]
    pub legacy_ids: Vec<String>,
    pub name: String,
    pub category: String,
    pub description: String,
    #[serde(default)]
    pub caution_note: Option<String>,
    #[serde(default)]
    pub caution_level: Option<CleanerCautionLevel>,
    #[serde(default = "default_true")]
    pub default_enabled: bool,
    #[serde(default)]
    pub targets: Vec<CleanerTarget>,
    /// Optional include-only scope prefixes declared by the rule catalog.
    #[serde(default)]
    pub include: Vec<String>,
    /// Optional exception prefixes declared by the rule catalog.
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub min_size_bytes: Option<u64>,
    #[serde(default)]
    pub max_size_bytes: Option<u64>,
    #[serde(default)]
    pub min_age_days: Option<u32>,
    /// Capability key (browser, application family, or GPU vendor) that must exist on this host.
    #[serde(default)]
    pub requires: Option<String>,
    /// Optional sub-group shown inside a category (for example the browser name).
    #[serde(default)]
    pub group: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CleanerTarget {
    pub path: String,
    #[serde(default)]
    pub glob: Option<String>,
    #[serde(default = "default_true")]
    pub recursive: bool,
    #[serde(default)]
    pub delete_empty_dirs: bool,
    #[serde(default = "default_action_delete", deserialize_with = "parse_target_action")]
    pub action: String,
    #[serde(default)]
    pub process_guard: Option<String>,
    #[serde(default)]
    pub file_only: bool,
    #[serde(default)]
    pub remove_root: bool,
    #[serde(default, deserialize_with = "parse_target_regex")]
    pub regex: Option<Regex>,
    #[serde(default, deserialize_with = "parse_target_regex")]
    pub nregex: Option<Regex>,
    #[serde(default, deserialize_with = "parse_target_regex")]
    pub wholeregex: Option<Regex>,
    #[serde(default, deserialize_with = "parse_target_regex")]
    pub nwholeregex: Option<Regex>,
}

impl CleanerRule {
    fn enabled_by_default(&self) -> bool {
        self.default_enabled && self.caution_level != Some(CleanerCautionLevel::Warning)
    }
}

fn parse_target_regex<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Regex>, D::Error> {
    Option::<String>::deserialize(deserializer)?
        .map(|pattern| RegexBuilder::new(&pattern).case_insensitive(true).build())
        .transpose()
        .map_err(serde::de::Error::custom)
}

fn parse_target_action<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let action = String::deserialize(deserializer)?.to_ascii_lowercase();
    match action.as_str() {
        "delete" | "vacuum" | "flush_dns" => Ok(action),
        _ => Err(serde::de::Error::custom(format!("Unsupported cleanup action '{action}'"))),
    }
}

impl CleanerTarget {
    fn display_path(&self) -> String {
        if self.action == "flush_dns" {
            return "Windows DNS resolver cache".into();
        }
        let path = expand_env_vars(&self.path).replace('/', "\\");
        match &self.glob {
            Some(glob) => format!(r"{}\{glob}", path.trim_end_matches('\\')),
            None => path,
        }
    }

    fn matches_entry(&self, path: &Path, name: &str) -> bool {
        self.glob.as_deref().is_none_or(|pattern| glob_matches_ci(pattern, name))
            && self.regex.as_ref().is_none_or(|regex| regex.is_match(name))
            && self.nregex.as_ref().is_none_or(|regex| !regex.is_match(name))
            && self.wholeregex.as_ref().is_none_or(|regex| regex.is_match(&path.to_string_lossy()))
            && self.nwholeregex.as_ref().is_none_or(|regex| !regex.is_match(&path.to_string_lossy()))
    }
}

const fn default_true() -> bool {
    true
}

fn default_action_delete() -> String {
    String::from("delete")
}

/// Options for the read-only Dry-Run preview command (cannot execute deletions).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PreviewCleanOptions {
    /// Optional subset of rule IDs to evaluate. Empty means all enabled rules.
    #[serde(default)]
    pub rule_ids: Vec<String>,
}

/// Options for executing a previously previewed and verified Dry-Run plan.
#[derive(Debug, Clone, Deserialize)]
pub struct ExecuteCleanOptions {
    /// Plan token issued by [`preview_cleaner`].
    pub plan_token: String,
    /// Legacy option. Locked files are skipped and must be verified again on retry.
    #[serde(default)]
    pub schedule_locked_on_reboot: bool,
}

/// Options controlling CLI and test clean evaluation and execution.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CleanOptions {
    /// Must be explicitly `true` to modify or delete files; defaults to `false` (Dry-Run).
    #[serde(default)]
    pub execute: bool,
    /// Optional subset of rule IDs to evaluate. Empty means all `default_enabled` rules.
    #[serde(default)]
    pub rule_ids: Vec<String>,
    /// Legacy option. Locked files are skipped and must be verified again on retry.
    #[serde(default)]
    pub schedule_locked_on_reboot: bool,
    /// Optional override directory for rules/audit DB (used for isolated testing).
    #[serde(default)]
    pub custom_rules_toml: Option<String>,
    /// Optional custom SQLite audit database path.
    #[serde(default)]
    pub audit_db_path: Option<String>,
}

/// Exact file target snapshot bound to a Dry-Run plan.
#[derive(Debug, Clone)]
pub struct PlannedFileTarget {
    pub rule_idx: usize,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub(crate) entry: DeletionSnapshot,
}

/// Exact SQLite vacuum target snapshot bound to a Dry-Run plan.
#[derive(Debug, Clone)]
pub struct PlannedVacuumTarget {
    pub rule_idx: usize,
    pub path: PathBuf,
    pub process_guard: Option<String>,
    pub(crate) entry: DeletionSnapshot,
}

/// Exact directory deletion target snapshot bound to a Dry-Run plan.
#[derive(Debug, Clone)]
pub struct PlannedDirTarget {
    pub rule_idx: usize,
    pub path: PathBuf,
    pub(crate) entry: DeletionSnapshot,
}

/// Per-rule baseline counters already recorded during Dry-Run plan generation.
#[derive(Debug, Clone)]
pub struct PlannedRuleBaseline {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub blocked_safelist: u64,
    pub skipped_filtered: u64,
    pub identity_mismatches: u64,
}

/// Immutable execution plan produced by [`preview_cleaner`] and consumed by [`execute_planned_clean`].
#[derive(Debug, Clone)]
pub struct PendingCleanPlan {
    pub plan_token: String,
    pub overrides_digest: u64,
    pub audit_db_path: PathBuf,
    pub rule_baselines: Vec<PlannedRuleBaseline>,
    pub planned_files: Vec<PlannedFileTarget>,
    pub planned_vacuums: Vec<PlannedVacuumTarget>,
    pub planned_dirs: Vec<PlannedDirTarget>,
    pub flush_dns_targets: Vec<(usize, String)>,
    pub baseline_issue_items: Vec<CleanCandidateItem>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CleanCandidateItem {
    pub rule_id: String,
    pub rule_name: String,
    pub path: String,
    pub size_bytes: u64,
    pub action: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RuleCleanSummary {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub matched_files: u64,
    pub bytes_targeted: u64,
    pub bytes_freed: u64,
    pub skipped_locked: u64,
    pub failed: u64,
    pub blocked_safelist: u64,
    /// Targets whose scanned volume and NTFS file identity still matched at operation time.
    pub identity_verified: u64,
    /// Targets rejected because their volume or file identity changed after the scan.
    pub identity_mismatches: u64,
    /// Targets skipped by this rule's include/exclude or size/age scope.
    pub skipped_filtered: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CleanReport {
    pub dry_run: bool,
    #[serde(default)]
    pub plan_token: Option<String>,
    pub total_matched_files: u64,
    pub total_bytes_targeted: u64,
    pub total_bytes_freed: u64,
    pub total_skipped_locked: u64,
    pub total_failed: u64,
    pub total_blocked_safelist: u64,
    pub total_identity_verified: u64,
    pub total_identity_mismatches: u64,
    pub total_skipped_filtered: u64,
    pub elapsed_ms: u64,
    pub audit_log_path: String,
    pub rules: Vec<RuleCleanSummary>,
    pub sample_items: Vec<CleanCandidateItem>,
    pub issue_items: Vec<CleanCandidateItem>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuditHistoryEntry {
    pub id: i64,
    pub timestamp_unix: i64,
    pub dry_run: bool,
    pub matched_files: u64,
    pub bytes_targeted: u64,
    pub bytes_freed: u64,
    pub skipped_locked: u64,
    pub failed: u64,
    pub blocked_safelist: u64,
    pub identity_verified: u64,
    pub identity_mismatches: u64,
    pub skipped_filtered: u64,
    pub elapsed_ms: u64,
    pub issue_count: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuditIssueEntry {
    pub rule_id: String,
    pub path: String,
    pub action: String,
    pub status: String,
    pub size_bytes: u64,
}

/// Normalizes a Windows path for canonical comparison (strips `\\?\`, converts `/` -> `\`, trims trailing `\`, lowercases).
#[must_use]
pub fn canonicalize_win_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"//?/"))
        .unwrap_or(trimmed);
    let mut normalized = stripped.replace('/', "\\").to_ascii_lowercase();
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

struct MftPathLookup {
    offsets: Vec<usize>,
    children: Vec<usize>,
}

impl MftPathLookup {
    fn new(index: &VolumeIndex) -> Self {
        let nodes = &index.nodes;
        let mut child_counts = vec![0usize; nodes.len()];
        for (idx, node) in nodes.iter().enumerate() {
            if idx == NTFS_ROOT_FRN as usize || !node.is_in_use() {
                continue;
            }
            let parent = node.parent_frn as usize;
            if parent < nodes.len()
                && parent != idx
                && nodes[parent].is_in_use()
                && nodes[parent].is_dir()
                && !nodes[parent].is_reparse()
            {
                child_counts[parent] = child_counts[parent].saturating_add(1);
            }
        }

        let mut offsets = vec![0usize; nodes.len() + 1];
        for idx in 0..nodes.len() {
            offsets[idx + 1] = offsets[idx].saturating_add(child_counts[idx]);
        }
        let mut children = vec![0usize; offsets[nodes.len()]];
        let mut write_cursor = offsets[..nodes.len()].to_vec();
        for (idx, node) in nodes.iter().enumerate() {
            if idx == NTFS_ROOT_FRN as usize || !node.is_in_use() {
                continue;
            }
            let parent = node.parent_frn as usize;
            if parent < nodes.len()
                && parent != idx
                && nodes[parent].is_in_use()
                && nodes[parent].is_dir()
                && !nodes[parent].is_reparse()
            {
                let slot = write_cursor[parent];
                children[slot] = idx;
                write_cursor[parent] += 1;
            }
        }

        Self { offsets, children }
    }

    fn find_node(&self, index: &VolumeIndex, path: &str) -> Option<usize> {
        let canonical_path = canonicalize_win_path(path);
        let canonical_root = canonicalize_win_path(&index.volume_root);
        let relative_path = canonical_path.strip_prefix(&canonical_root)?;
        let mut parent = NTFS_ROOT_FRN as usize;

        for segment in relative_path
            .split('\\')
            .filter(|segment| !segment.is_empty())
        {
            let start = *self.offsets.get(parent)?;
            let end = *self.offsets.get(parent + 1)?;
            parent = self
                .children
                .get(start..end)?
                .iter()
                .copied()
                .find(|&child| index.node_name(child).eq_ignore_ascii_case(segment))?;
        }

        Some(parent)
    }
}

/// Returns `true` if `path` is protected by the compile-time Hardcoded Safelist.
#[must_use]
pub fn is_safelisted_path(path: &str) -> bool {
    let canon = canonicalize_win_path(path);
    if canon.is_empty() {
        return true;
    }

    // Never allow deleting a drive root itself (e.g., "c:" or "c:\").
    if canon.len() <= 3 && canon.as_bytes().get(1) == Some(&b':') {
        return true;
    }

    if canon.split('\\').any(|part| matches!(part, ".git" | ".hg" | ".bzr" | ".svn")) {
        return true;
    }
    static PROTECTED: OnceLock<Vec<(String, usize)>> = OnceLock::new();
    let protected = PROTECTED.get_or_init(|| {
        PROTECTED_WINDOWS_ROOTS.iter().map(|(path, depth)| (expand_env_vars(path), *depth))
            .chain(PROTECTED_PROFILE_TREES.iter().map(|folder| {
                (expand_env_vars(&format!(r"%USERPROFILE%\{folder}")), usize::MAX)
            }))
            .filter(|(path, _)| Path::new(path).is_absolute())
            .map(|(path, depth)| (canonicalize_win_path(&path), depth))
            .collect()
    });
    if protected.iter().any(|(root, depth)| {
        canon == *root || canon.strip_prefix(root.as_str()).and_then(|tail| tail.strip_prefix('\\'))
            .is_some_and(|relative| relative.split('\\').take(depth.saturating_add(1)).count() <= *depth)
    }) {
        return true;
    }

    if let Some(relative) = canon.get(2..).filter(|_| {
        canon
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
            && canon.as_bytes().get(1) == Some(&b':')
    }) {
        if relative == r"\users"
            || relative.strip_prefix(r"\users\").is_some_and(|profile| !profile.contains('\\'))
        {
            return true;
        }
        for &prefix in HARDCODED_SAFELIST_PREFIXES {
            let suffix = &prefix[2..];
            if relative == suffix
                || relative
                    .strip_prefix(suffix)
                    .is_some_and(|rest| rest.starts_with('\\'))
            {
                return true;
            }
        }
    }

    // Check root NTFS metadata / paging / hibernation files on any drive (e.g., "c:\pagefile.sys").
    if canon.len() > 3
        && canon.as_bytes().get(1) == Some(&b':')
        && canon.as_bytes().get(2) == Some(&b'\\')
    {
        let rest = &canon[3..];
        if !rest.contains('\\') && HARDCODED_SAFELIST_ROOT_FILES.contains(&rest) {
            return true;
        }
    }

    false
}

/// Expands `%VAR%` environment placeholders in a rule path using process environment variables.
#[must_use]
pub fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 32);
    let mut rest = input;

    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() {
                if let Some(val) = rule_path_variable(var_name) {
                    out.push_str(&val);
                } else {
                    out.push('%');
                    out.push_str(var_name);
                    out.push('%');
                }
                rest = &after_start[end + 1..];
                continue;
            }
        }
        out.push('%');
        rest = after_start;
    }
    out.push_str(rest);
    out
}

fn rule_path_variable(name: &str) -> Option<String> {
    use windows::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_LocalAppDataLow, FOLDERID_Music,
        FOLDERID_Pictures, FOLDERID_Recent, FOLDERID_Videos, SHGetKnownFolderPath, KF_FLAG_DONT_VERIFY,
    };
    let key = name.to_ascii_uppercase();
    let folder = match key.as_str() {
        "DESKTOP" => &FOLDERID_Desktop,
        "DOCUMENTS" => &FOLDERID_Documents,
        "LOCALAPPDATALOW" => &FOLDERID_LocalAppDataLow,
        "MUSIC" => &FOLDERID_Music,
        "PICTURES" => &FOLDERID_Pictures,
        "RECENT" => &FOLDERID_Recent,
        "VIDEO" => &FOLDERID_Videos,
        "COMMONAPPDATA" => return std::env::var("PROGRAMDATA").ok(),
        "CURRENT_USER_SID" => return current_user_sid().map(str::to_owned),
        _ => return std::env::var(name).ok(),
    };
    // SAFETY: The folder ID is a Windows constant. The shell allocates the returned string.
    unsafe {
        let path = SHGetKnownFolderPath(folder, KF_FLAG_DONT_VERIFY, None).ok()?;
        let value = path.to_string().ok();
        windows::Win32::System::Com::CoTaskMemFree(Some(path.0.cast()));
        value
    }
}

fn current_user_sid() -> Option<&'static str> {
    use windows::Win32::{
        Foundation::LocalFree,
        Security::{Authorization::ConvertSidToStringSidW, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    static SID: OnceLock<Option<String>> = OnceLock::new();
    SID.get_or_init(|| {
        let mut token = HANDLE::default();
        let mut storage = [0usize; 32];
        let mut bytes_written = 0;
        // SAFETY: Storage is aligned for TOKEN_USER and sized by the supplied buffer length.
        // The SID pointer stays within storage until conversion. Both OS allocations are released.
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
            let result = GetTokenInformation(token, TokenUser, Some(storage.as_mut_ptr().cast()),
                size_of_val(&storage) as u32, &mut bytes_written);
            let _ = CloseHandle(token);
            result.ok()?;
            let user = &*storage.as_ptr().cast::<TOKEN_USER>();
            let mut sid = windows::core::PWSTR::null();
            ConvertSidToStringSidW(user.User.Sid, &mut sid).ok()?;
            let value = sid.to_string().ok();
            let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(sid.0.cast())));
            value
        }
    }).as_deref()
}

/// Simple case-insensitive glob matcher supporting `*` and `?` wildcards.
#[must_use]
pub fn glob_matches_ci(pattern: &str, candidate: &str) -> bool {
    if pattern.contains('[') {
        return glob::Pattern::new(pattern).is_ok_and(|pattern| {
            pattern.matches_with(candidate, glob::MatchOptions {
                case_sensitive: false,
                ..glob::MatchOptions::new()
            })
        });
    }
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let s: Vec<char> = candidate.to_ascii_lowercase().chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = si;
            pi += 1;
        } else if let Some(st) = star_idx {
            pi = st + 1;
            match_idx += 1;
            si = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Maximum number of concrete directories one wildcard target may expand to.
const MAX_WILDCARD_TARGETS: usize = 32;

/// Resolves `*` / `?` path segments (browser profiles, user-specific folders) to existing paths.
///
/// Targets without wildcards are returned unchanged so the common path stays allocation-cheap.
fn expand_target_paths(pattern: &str) -> Vec<PathBuf> {
    if !pattern.contains(['*', '?', '[']) {
        return vec![PathBuf::from(pattern)];
    }
    if pattern.starts_with(r"\\") {
        return Vec::new();
    }

    let mut current: Vec<String> = vec![String::new()];
    let mut components = pattern.split(['\\', '/']).filter(|part| !part.is_empty()).peekable();
    while let Some(component) = components.next() {
        let wildcard = component.contains(['*', '?', '[']);
        let is_last = components.peek().is_none();
        let mut next: Vec<String> = Vec::new();
        for base in &current {
            if wildcard {
                let Ok(entries) = std::fs::read_dir(base) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !plain_metadata(&path).is_some_and(|metadata| is_last || metadata.is_dir()) {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if glob_matches_ci(component, &name) {
                        next.push(path.to_string_lossy().into_owned());
                        if next.len() >= MAX_WILDCARD_TARGETS {
                            break;
                        }
                    }
                }
            } else {
                let mut joined = base.clone();
                if !joined.is_empty() {
                    joined.push('\\');
                }
                joined.push_str(component);
                next.push(joined);
            }
            if next.len() >= MAX_WILDCARD_TARGETS {
                break;
            }
        }
        current = next;
        if current.is_empty() {
            return Vec::new();
        }
    }

    current.sort();
    current.dedup();
    current.into_iter().map(PathBuf::from).collect()
}

fn plain_metadata(path: &Path) -> Option<std::fs::Metadata> {
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    std::fs::symlink_metadata(path).ok().filter(|metadata| {
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
    })
}

/// Clears the Windows DNS resolver cache without ever showing a console window.
fn flush_dns_resolver_cache() -> Result<(), String> {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let status = std::process::Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|err| format!("failed to run ipconfig /flushdns: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("ipconfig /flushdns exited with {status}"))
    }
}

/// Loads cleaner rules from `rules/cleaners.toml` on disk if present, falling back to `DEFAULT_CLEANERS_TOML`.
pub fn load_cleaner_ruleset(custom_toml: Option<&str>) -> Result<CleanerRuleSet, String> {
    if let Some(raw) = custom_toml {
        return toml::from_str::<CleanerRuleSet>(raw)
            .map_err(|err| format!("Failed to parse custom cleaners TOML: {err}"));
    }

    let disk_candidates = [
        Path::new("rules/cleaners.toml"),
        Path::new("../rules/cleaners.toml"),
    ];
    for candidate in disk_candidates {
        if candidate.is_file() {
            let content = std::fs::read_to_string(candidate)
                .map_err(|err| format!("Failed to read '{}': {err}", candidate.display()))?;
            return toml::from_str::<CleanerRuleSet>(&content)
                .map_err(|err| format!("Failed to parse '{}': {err}", candidate.display()));
        }
    }

    toml::from_str::<CleanerRuleSet>(DEFAULT_CLEANERS_TOML)
        .map_err(|err| format!("Failed to parse embedded cleaners.toml: {err}"))
}

fn effective_override<'a>(
    rule: &CleanerRule,
    overrides: &'a BTreeMap<String, RuleOverride>,
) -> Option<&'a RuleOverride> {
    overrides.get(&rule.id.to_ascii_lowercase()).or_else(|| {
        rule.legacy_ids
            .iter()
            .filter_map(|id| overrides.get(id))
            .filter(|entry| rule.enabled_by_default() || entry.enabled != Some(true))
            .min_by_key(|entry| match entry.enabled {
                Some(false) => 0,
                Some(true) => 1,
                None => 2,
            })
    })
}

/// Lists every cleaner rule with the scope that would actually be applied.
pub fn list_rule_views(
    custom_rules_toml: Option<&str>,
    audit_db_path: Option<&str>,
) -> Result<Vec<CleanerRuleView>, String> {
    let ruleset = load_cleaner_ruleset(custom_rules_toml)?;
    let overrides =
        crate::rule_overrides::load_overrides_from(&resolve_audit_db_path(audit_db_path))?;
    let presence = crate::detect::settings_presence(&ruleset.cleaner);
    Ok(ruleset
        .cleaner
        .iter()
        .map(|rule| {
            let rule_override = effective_override(rule, &overrides);
            let scope = build_scope(rule, rule_override);
            let default_enabled = rule.enabled_by_default();
            let caution_level = rule.caution_level.or_else(|| {
                rule.caution_note.as_ref().map(|_| {
                    if default_enabled { CleanerCautionLevel::Info } else { CleanerCautionLevel::Warning }
                })
            });
            let mut seen = HashSet::new();
            let targets: Vec<_> = rule.targets.iter().map(CleanerTarget::display_path)
                .filter(|path| seen.insert(path.to_ascii_lowercase()))
                .collect();
            CleanerRuleView {
                rule_id: rule.id.clone(),
                name: rule.name.clone(),
                category: rule.category.clone(),
                group: rule.group.clone(),
                description: rule.description.clone(),
                caution_note: rule.caution_note.clone(),
                caution_level,
                detected: presence[crate::detect::presence_key(rule)],
                default_enabled,
                enabled: rule_override
                    .and_then(|entry| entry.enabled)
                    .unwrap_or(default_enabled),
                overridden: rule_override.is_some(),
                primary_target_path: targets.first().cloned(),
                additional_target_count: targets.len().saturating_sub(1),
                targets,
                include: scope.include,
                exclude: scope.exclude,
                min_size_bytes: scope.min_size_bytes,
                max_size_bytes: scope.max_size_bytes,
                min_age_days: scope.min_age_days,
            }
        })
        .collect())
}

/// Merges catalog scope with the stored override (override wins when it sets a value).
fn build_scope(rule: &CleanerRule, override_entry: Option<&RuleOverride>) -> ScopeFilter {
    let include = match override_entry {
        Some(entry) if !entry.include.is_empty() => entry.include.clone(),
        _ => scope_paths(&rule.include),
    };
    let exclude = match override_entry {
        Some(entry) if !entry.exclude.is_empty() => entry.exclude.clone(),
        _ => scope_paths(&rule.exclude),
    };
    ScopeFilter {
        include,
        exclude,
        min_size_bytes: override_entry
            .and_then(|entry| entry.min_size_bytes)
            .or(rule.min_size_bytes),
        max_size_bytes: override_entry
            .and_then(|entry| entry.max_size_bytes)
            .or(rule.max_size_bytes),
        min_age_days: override_entry
            .and_then(|entry| entry.min_age_days)
            .or(rule.min_age_days),
    }
}

fn scope_paths(paths: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = paths
        .iter()
        .map(|path| canonicalize_win_path(&expand_env_vars(path)))
        .filter(|path| !path.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();
    normalized.truncate(MAX_SCOPE_PATHS);
    normalized
}

/// Returns a lowercase set of currently running Windows process executable names (e.g., `"chrome.exe"`).
#[must_use]
pub fn running_process_names() -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(snapshot) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return set;
    };
    if snapshot.is_invalid() {
        return set;
    }

    struct SnapshotGuard(HANDLE);
    impl Drop for SnapshotGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
    let _guard = SnapshotGuard(snapshot);

    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..Default::default()
    };

    if unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok() {
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
            if !name.is_empty() {
                set.insert(name);
            }
            if unsafe { Process32NextW(snapshot, &mut entry) }.is_err() {
                break;
            }
        }
    }

    set
}

static NEXT_PLAN_ID: AtomicU64 = AtomicU64::new(1);

fn generate_plan_token() -> String {
    let seq = NEXT_PLAN_ID.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    format!("plan-{seq}-{nanos:x}")
}

fn compute_overrides_digest(overrides: &BTreeMap<String, RuleOverride>) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    overrides.len().hash(&mut hasher);
    for (key, entry) in overrides {
        key.hash(&mut hasher);
        entry.rule_id.hash(&mut hasher);
        entry.enabled.hash(&mut hasher);
        entry.include.hash(&mut hasher);
        entry.exclude.hash(&mut hasher);
        entry.min_size_bytes.hash(&mut hasher);
        entry.max_size_bytes.hash(&mut hasher);
        entry.min_age_days.hash(&mut hasher);
    }
    hasher.finish()
}

/// Evaluates rules against an optional [`VolumeIndex`] in Dry-Run mode and returns both the
/// user-facing preview [`CleanReport`] and an immutable [`PendingCleanPlan`] bound to exact
/// file/directory NTFS identities and rule overrides.
pub fn preview_cleaner(
    index: Option<&mut VolumeIndex>,
    options: &PreviewCleanOptions,
) -> Result<(CleanReport, PendingCleanPlan), String> {
    let internal = CleanOptions {
        execute: false,
        rule_ids: options.rule_ids.clone(),
        schedule_locked_on_reboot: false,
        custom_rules_toml: None,
        audit_db_path: None,
    };
    build_preview_and_plan(index, &internal, true)
}

/// Executes a previously verified [`PendingCleanPlan`] without re-expanding directory globs,
/// rejecting execution if rule overrides changed, the plan token mismatches, or any target's
/// NTFS identity changed since the Dry-Run preview.
pub fn execute_planned_clean(
    index: Option<&mut VolumeIndex>,
    plan: PendingCleanPlan,
    options: &ExecuteCleanOptions,
    on_delete: impl FnMut(TargetIdentity),
) -> Result<CleanReport, String> {
    if plan.plan_token != options.plan_token {
        return Err(String::from(
            "Clean execution rejected: Dry-Run preview token is missing or stale. Run a fresh Dry-Run Preview first.",
        ));
    }
    execute_planned_clean_inner(index, plan, true, on_delete)
}

/// Evaluates rules against an optional [`VolumeIndex`] (marking `NODE_FLAG_JUNK` on matched nodes)
/// or directly against resolved filesystem targets when running standalone CLI sandbox cleanups.
pub fn run_cleaner(
    mut index: Option<&mut VolumeIndex>,
    options: &CleanOptions,
) -> Result<CleanReport, String> {
    if !options.execute {
        let (mut report, _) = build_preview_and_plan(index, options, true)?;
        report.plan_token = None;
        return Ok(report);
    }

    let (_, plan) = build_preview_and_plan(index.as_deref_mut(), options, false)?;
    execute_planned_clean_inner(index, plan, false, |_| {})
}

fn snapshot_deletion(
    path: &Path,
    kind: DeletionKind,
    scan_identity: Option<TargetIdentity>,
    scanned_index: bool,
) -> Result<DeletionSnapshot, String> {
    if scanned_index && scan_identity.is_none() {
        return Err(String::from(
            "SKIPPED_UNSCANNED_TARGET (path is not part of the MFT scan)",
        ));
    }
    let entry = preview_deletion_entry(path).map_err(identity_skip)?;
    if let Some(expected) = scan_identity.filter(|&expected| expected != entry.identity) {
        return Err(format!(
            "SKIPPED_IDENTITY_CHANGED (scan {expected}; live {})",
            entry.identity
        ));
    }
    if entry.kind != kind {
        return Err(String::from(
            "SKIPPED_IDENTITY_CHANGED (the target has a different object type)",
        ));
    }
    if is_safelisted_path(&entry.resolved_path) {
        return Err(String::from(
            "SKIPPED_IDENTITY_UNAVAILABLE (resolved target is safelisted)",
        ));
    }
    Ok(entry)
}

fn identity_skip(error: DeletionError) -> String {
    let status = match &error {
        DeletionError::Changed(_) => "SKIPPED_IDENTITY_CHANGED",
        _ => "SKIPPED_IDENTITY_UNAVAILABLE",
    };
    format!("{status} ({error})")
}

fn build_preview_and_plan(
    mut index: Option<&mut VolumeIndex>,
    options: &CleanOptions,
    record_audit: bool,
) -> Result<(CleanReport, PendingCleanPlan), String> {
    let start_time = Instant::now();
    let ruleset = load_cleaner_ruleset(options.custom_rules_toml.as_deref())?;
    let presence = options.custom_rules_toml.is_none().then(|| crate::detect::settings_presence(&ruleset.cleaner));
    let capabilities = presence.is_none().then(crate::detect::detect_capabilities);
    let active_procs = running_process_names();
    let override_path = resolve_audit_db_path(options.audit_db_path.as_deref());
    let scope_overrides = crate::rule_overrides::load_overrides_from(&override_path)?;
    let overrides_digest = compute_overrides_digest(&scope_overrides);

    let selected_ids: HashSet<String> = options
        .rule_ids
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mft_path_lookup = index.as_deref().map(MftPathLookup::new);
    let scanned_index = index.is_some();

    let mut rule_summaries = Vec::new();
    let mut rule_baselines = Vec::new();
    let mut sample_items = Vec::new();
    let mut issue_items = Vec::new();
    let mut planned_files = Vec::new();
    let mut planned_vacuums = Vec::new();
    let mut planned_dirs = Vec::new();
    let mut flush_dns_targets = Vec::new();
    let mut seen_file_paths: HashSet<String> = HashSet::new();
    let mut seen_dir_paths: HashSet<String> = HashSet::new();
    let mut seen_vacuum_paths = HashSet::new();

    let mut total_matched_files: u64 = 0;
    let mut total_bytes_targeted: u64 = 0;
    let mut total_skipped_locked: u64 = 0;
    let mut total_blocked_safelist: u64 = 0;
    let mut total_identity_verified: u64 = 0;
    let mut total_identity_mismatches: u64 = 0;
    let mut total_skipped_filtered: u64 = 0;

    for rule in &ruleset.cleaner {
        if capabilities.as_ref().is_some_and(|capabilities| !crate::detect::capability_available(rule.requires.as_deref(), capabilities)) {
            continue;
        }
        let rule_override = effective_override(rule, &scope_overrides);
        let enabled = if selected_ids.is_empty() {
            let detected = presence.as_ref().is_none_or(|presence| presence[crate::detect::presence_key(rule)]);
            detected && rule_override
                .and_then(|entry| entry.enabled)
                .unwrap_or_else(|| rule.enabled_by_default())
        } else {
            selected_ids.contains(&rule.id.to_ascii_lowercase())
                || (rule.enabled_by_default() && rule.legacy_ids.iter().any(|id| selected_ids.contains(id)))
        };
        if !enabled {
            continue;
        }
        let scope = build_scope(rule, rule_override);
        let rule_idx = rule_baselines.len();

        let mut summary = RuleCleanSummary {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            category: rule.category.clone(),
            matched_files: 0,
            bytes_targeted: 0,
            bytes_freed: 0,
            skipped_locked: 0,
            failed: 0,
            blocked_safelist: 0,
            identity_verified: 0,
            identity_mismatches: 0,
            skipped_filtered: 0,
        };

        for target in &rule.targets {
            let expanded = expand_env_vars(&target.path);
            if expanded.contains('%') {
                // Unresolved environment variable on this host; skip safely.
                continue;
            }

            if target.action == "flush_dns" {
                flush_dns_targets.push((rule_idx, expanded));
                continue;
            }

            if is_safelisted_path(&expanded) {
                summary.blocked_safelist += 1;
                if sample_items.len() < 120 {
                    sample_items.push(CleanCandidateItem {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        path: expanded,
                        size_bytes: 0,
                        action: target.action.clone(),
                        status: String::from("BLOCKED_SAFELIST"),
                    });
                }
                continue;
            }

            if !Path::new(&expanded).is_absolute() || Path::new(&expanded).components().any(|part| part == std::path::Component::ParentDir) {
                continue;
            }

            for target_path in expand_target_paths(&expanded) {
                if !target_path.exists() {
                    continue;
                }
                let resolved = target_path.to_string_lossy().into_owned();
                if is_safelisted_path(&resolved) {
                    summary.blocked_safelist += 1;
                    continue;
                }
                let target_path = target_path.as_path();

                if target.action.eq_ignore_ascii_case("vacuum") {
                    let vacuum_canon = canonicalize_win_path(&resolved);
                    let name = target_path.file_name().and_then(|name| name.to_str()).unwrap_or("");
                    if seen_vacuum_paths.contains(&vacuum_canon) || !target.matches_entry(target_path, name)
                        || scope.is_excluded(&vacuum_canon) || !scope.is_included(&vacuum_canon) {
                        continue;
                    }
                    let mut vacuum_identity: Option<TargetIdentity> = None;
                    if let (Some(idx_mut), Some(path_lookup)) =
                        (index.as_deref_mut(), mft_path_lookup.as_ref())
                    {
                        if let Some(node_idx) = path_lookup.find_node(idx_mut, &vacuum_canon) {
                            vacuum_identity = identity_from_index(idx_mut, node_idx);
                        }
                    }
                    if let Some(planned) = preview_vacuum_target(
                        rule,
                        rule_idx,
                        target,
                        target_path,
                        &active_procs,
                        IdentitySnapshot {
                            expected: vacuum_identity,
                            scanned: scanned_index,
                        },
                        &mut RuleAccounting {
                            summary: &mut summary,
                            sample_items: &mut sample_items,
                            issue_items: &mut issue_items,
                        },
                    ) {
                        seen_vacuum_paths.insert(vacuum_canon);
                        planned_vacuums.push(planned);
                    }
                    continue;
                }

                let mut candidate_files: Vec<PathBuf> = Vec::new();
                let mut candidate_dirs: Vec<PathBuf> = Vec::new();
                collect_target_entries(
                    target_path,
                    target,
                    &mut candidate_files,
                    &mut candidate_dirs,
                    &mut summary,
                    &mut issue_items,
                    rule,
                );

                for file_path in candidate_files {
                    let file_str = file_path.to_string_lossy().into_owned();
                    if is_safelisted_path(&file_str) {
                        summary.blocked_safelist += 1;
                        continue;
                    }

                    let canon = canonicalize_win_path(&file_str);
                    if seen_file_paths.contains(&canon) {
                        continue;
                    }

                    let metadata = std::fs::symlink_metadata(&file_path).ok();
                    let candidate_size = metadata.as_ref().map(|entry| entry.len()).unwrap_or(0);
                    if scope.is_excluded(&canon)
                        || !scope.is_included(&canon)
                        || !scope.size_allowed(candidate_size)
                        || !scope
                            .age_allowed(metadata.as_ref().and_then(|entry| entry.modified().ok()))
                    {
                        summary.skipped_filtered += 1;
                        if sample_items.len() < 120 {
                            sample_items.push(CleanCandidateItem {
                                rule_id: rule.id.clone(),
                                rule_name: rule.name.clone(),
                                path: file_str.clone(),
                                size_bytes: candidate_size,
                                action: target.action.clone(),
                                status: String::from("FILTERED_BY_SCOPE"),
                            });
                        }
                        continue;
                    }

                    let mut scan_identity: Option<TargetIdentity> = None;
                    if let (Some(idx_mut), Some(path_lookup)) =
                        (index.as_deref_mut(), mft_path_lookup.as_ref())
                    {
                        if let Some(node_idx) = path_lookup.find_node(idx_mut, &canon) {
                            scan_identity = identity_from_index(idx_mut, node_idx);
                            if let Some(node) = idx_mut.nodes.get_mut(node_idx) {
                                node.flags |= NODE_FLAG_JUNK;
                            }
                        }
                    }

                    let entry = match snapshot_deletion(
                        &file_path,
                        DeletionKind::File,
                        scan_identity,
                        scanned_index,
                    ) {
                        Ok(entry) => {
                            summary.identity_verified += 1;
                            entry
                        }
                        Err(status) => {
                            record_identity_rejection(
                                rule,
                                &file_str,
                                candidate_size,
                                "delete",
                                status,
                                &mut summary,
                                &mut issue_items,
                            );
                            continue;
                        }
                    };

                    summary.matched_files += 1;
                    seen_file_paths.insert(canon);
                    summary.bytes_targeted = summary.bytes_targeted.saturating_add(candidate_size);
                    planned_files.push(PlannedFileTarget {
                        rule_idx,
                        path: file_path,
                        size_bytes: candidate_size,
                        entry,
                    });

                    if sample_items.len() < 120 {
                        sample_items.push(CleanCandidateItem {
                            rule_id: rule.id.clone(),
                            rule_name: rule.name.clone(),
                            path: file_str,
                            size_bytes: candidate_size,
                            action: String::from("delete"),
                            status: String::from("DRY_RUN_READY"),
                        });
                    }
                }

                if target.delete_empty_dirs {
                    candidate_dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
                    for dir in candidate_dirs {
                        let dir_str = dir.to_string_lossy().into_owned();
                        if is_safelisted_path(&dir_str) {
                            continue;
                        }
                        let canon_dir = canonicalize_win_path(&dir_str);
                        if scope.is_excluded(&canon_dir) || !scope.is_included(&canon_dir) {
                            continue;
                        }
                        if !seen_dir_paths.insert(canon_dir.clone()) {
                            continue;
                        }
                        let mut dir_scan_identity: Option<TargetIdentity> = None;
                        if let (Some(idx_mut), Some(path_lookup)) =
                            (index.as_deref_mut(), mft_path_lookup.as_ref())
                        {
                            if let Some(node_idx) = path_lookup.find_node(idx_mut, &canon_dir) {
                                dir_scan_identity = identity_from_index(idx_mut, node_idx);
                            }
                        }
                        match snapshot_deletion(
                            &dir,
                            DeletionKind::Directory,
                            dir_scan_identity,
                            scanned_index,
                        ) {
                            Ok(entry) => planned_dirs.push(PlannedDirTarget {
                                rule_idx,
                                path: dir,
                                entry,
                            }),
                            Err(status) => record_identity_rejection(
                                rule,
                                &dir_str,
                                0,
                                "rmdir",
                                status,
                                &mut summary,
                                &mut issue_items,
                            ),
                        }
                    }
                }
            }
        }

        total_matched_files += summary.matched_files;
        total_bytes_targeted += summary.bytes_targeted;
        total_skipped_locked += summary.skipped_locked;
        total_blocked_safelist += summary.blocked_safelist;
        total_identity_verified += summary.identity_verified;
        total_identity_mismatches += summary.identity_mismatches;
        total_skipped_filtered += summary.skipped_filtered;
        rule_baselines.push(PlannedRuleBaseline {
            rule_id: summary.rule_id.clone(),
            rule_name: summary.rule_name.clone(),
            category: summary.category.clone(),
            blocked_safelist: summary.blocked_safelist,
            skipped_filtered: summary.skipped_filtered,
            identity_mismatches: summary.identity_mismatches,
        });
        rule_summaries.push(summary);
    }

    planned_dirs.sort_by_key(|entry| std::cmp::Reverse(entry.path.components().count()));

    let plan_token = generate_plan_token();
    let elapsed_ms = u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX);

    let mut report = CleanReport {
        dry_run: true,
        plan_token: Some(plan_token.clone()),
        total_matched_files,
        total_bytes_targeted,
        total_bytes_freed: 0,
        total_skipped_locked,
        total_failed: 0,
        total_blocked_safelist,
        total_identity_verified,
        total_identity_mismatches,
        total_skipped_filtered,
        elapsed_ms,
        audit_log_path: override_path.to_string_lossy().into_owned(),
        rules: rule_summaries,
        sample_items,
        issue_items: issue_items.clone(),
    };

    if record_audit {
        if let Err(err) = record_audit_log(&override_path, &report) {
            report.audit_log_path = format!("audit_log_skipped ({err})");
        }
    }

    let plan = PendingCleanPlan {
        plan_token,
        overrides_digest,
        audit_db_path: override_path,
        rule_baselines,
        planned_files,
        planned_vacuums,
        planned_dirs,
        flush_dns_targets,
        baseline_issue_items: issue_items,
    };

    Ok((report, plan))
}

fn execute_planned_clean_inner(
    mut index: Option<&mut VolumeIndex>,
    plan: PendingCleanPlan,
    verify_overrides: bool,
    mut on_delete: impl FnMut(TargetIdentity),
) -> Result<CleanReport, String> {
    let start_time = Instant::now();
    if verify_overrides {
        let current_overrides = crate::rule_overrides::load_overrides_from(&plan.audit_db_path)?;
        if compute_overrides_digest(&current_overrides) != plan.overrides_digest {
            return Err(String::from(
                "Cleaner rules or overrides changed after the Dry-Run Preview. Run a fresh Dry-Run Preview before executing.",
            ));
        }
    }

    let active_procs = running_process_names();
    let mft_path_lookup = index.as_deref().map(MftPathLookup::new);

    let mut rule_summaries: Vec<RuleCleanSummary> = plan
        .rule_baselines
        .iter()
        .map(|baseline| RuleCleanSummary {
            rule_id: baseline.rule_id.clone(),
            rule_name: baseline.rule_name.clone(),
            category: baseline.category.clone(),
            matched_files: 0,
            bytes_targeted: 0,
            bytes_freed: 0,
            skipped_locked: 0,
            failed: 0,
            blocked_safelist: baseline.blocked_safelist,
            identity_verified: 0,
            identity_mismatches: baseline.identity_mismatches,
            skipped_filtered: baseline.skipped_filtered,
        })
        .collect();

    let mut sample_items = Vec::new();
    let mut issue_items = plan.baseline_issue_items;

    for (rule_idx, expanded) in &plan.flush_dns_targets {
        let summary = &mut rule_summaries[*rule_idx];
        if let Err(error) = flush_dns_resolver_cache() {
            summary.failed += 1;
            if issue_items.len() < MAX_RECORDED_IDENTITY_ISSUES {
                issue_items.push(CleanCandidateItem {
                    rule_id: summary.rule_id.clone(),
                    rule_name: summary.rule_name.clone(),
                    path: expanded.clone(),
                    size_bytes: 0,
                    action: String::from("flush_dns"),
                    status: format!("ERROR: {error}"),
                });
            }
        }
    }

    for vacuum in &plan.planned_vacuums {
        let summary = &mut rule_summaries[vacuum.rule_idx];
        execute_planned_vacuum(
            vacuum,
            &active_procs,
            summary,
            &mut sample_items,
            &mut issue_items,
        );
    }

    for file in &plan.planned_files {
        let summary = &mut rule_summaries[file.rule_idx];
        let file_str = file.path.to_string_lossy().into_owned();
        if is_safelisted_path(&file_str) {
            summary.blocked_safelist += 1;
            continue;
        }

        let handle = match VerifiedDeletion::open(&file.path, &file.entry, is_safelisted_path) {
            Ok(handle) => {
                summary.identity_verified += 1;
                handle
            }
            Err(error) => {
                let status = verification_failure(error, summary);
                push_deletion_issue(
                    summary,
                    &mut issue_items,
                    file_str,
                    file.size_bytes,
                    "delete",
                    status,
                );
                continue;
            }
        };

        if let (Some(idx_mut), Some(path_lookup)) = (index.as_deref_mut(), mft_path_lookup.as_ref())
        {
            let canon = canonicalize_win_path(&file_str);
            if let Some(node_idx) = path_lookup.find_node(idx_mut, &canon) {
                if let Some(node) = idx_mut.nodes.get_mut(node_idx) {
                    node.flags |= NODE_FLAG_JUNK;
                }
            }
        }

        summary.matched_files += 1;
        summary.bytes_targeted = summary.bytes_targeted.saturating_add(file.size_bytes);
        let status = match handle.delete() {
            Ok(()) => {
                summary.bytes_freed = summary.bytes_freed.saturating_add(file.size_bytes);
                on_delete(file.entry.identity);
                String::from("DELETED")
            }
            Err(error) => deletion_failure(error, summary),
        };
        let item = CleanCandidateItem {
            rule_id: summary.rule_id.clone(),
            rule_name: summary.rule_name.clone(),
            path: file_str,
            size_bytes: file.size_bytes,
            action: String::from("delete"),
            status,
        };
        if item.status != "DELETED" && issue_items.len() < MAX_RECORDED_IDENTITY_ISSUES {
            issue_items.push(item.clone());
        }
        if sample_items.len() < 120 {
            sample_items.push(item);
        }
    }

    for dir in &plan.planned_dirs {
        let summary = &mut rule_summaries[dir.rule_idx];
        let dir_str = dir.path.to_string_lossy().into_owned();
        if is_safelisted_path(&dir_str) {
            summary.blocked_safelist += 1;
            continue;
        }
        let handle = match VerifiedDeletion::open(&dir.path, &dir.entry, is_safelisted_path) {
            Ok(handle) => {
                summary.identity_verified += 1;
                handle
            }
            Err(error) => {
                let status = verification_failure(error, summary);
                push_deletion_issue(summary, &mut issue_items, dir_str, 0, "rmdir", status);
                continue;
            }
        };

        match handle.delete() {
            Ok(()) => on_delete(dir.entry.identity),
            Err(error) => {
                let status = deletion_failure(error, summary);
                push_deletion_issue(summary, &mut issue_items, dir_str, 0, "rmdir", status);
            }
        }
    }

    let mut total_matched_files: u64 = 0;
    let mut total_bytes_targeted: u64 = 0;
    let mut total_bytes_freed: u64 = 0;
    let mut total_skipped_locked: u64 = 0;
    let mut total_failed: u64 = 0;
    let mut total_blocked_safelist: u64 = 0;
    let mut total_identity_verified: u64 = 0;
    let mut total_identity_mismatches: u64 = 0;
    let mut total_skipped_filtered: u64 = 0;

    for summary in &rule_summaries {
        total_matched_files += summary.matched_files;
        total_bytes_targeted += summary.bytes_targeted;
        total_bytes_freed += summary.bytes_freed;
        total_skipped_locked += summary.skipped_locked;
        total_failed += summary.failed;
        total_blocked_safelist += summary.blocked_safelist;
        total_identity_verified += summary.identity_verified;
        total_identity_mismatches += summary.identity_mismatches;
        total_skipped_filtered += summary.skipped_filtered;
    }

    let elapsed_ms = u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut report = CleanReport {
        dry_run: false,
        plan_token: None,
        total_matched_files,
        total_bytes_targeted,
        total_bytes_freed,
        total_skipped_locked,
        total_failed,
        total_blocked_safelist,
        total_identity_verified,
        total_identity_mismatches,
        total_skipped_filtered,
        elapsed_ms,
        audit_log_path: plan.audit_db_path.to_string_lossy().into_owned(),
        rules: rule_summaries,
        sample_items,
        issue_items,
    };

    if let Err(err) = record_audit_log(&plan.audit_db_path, &report) {
        report.audit_log_path = format!("audit_log_skipped ({err})");
    }

    Ok(report)
}

/// Records one identity-rejected target as an explicit skip entry and bumps the rule counter.
fn record_identity_rejection(
    rule: &CleanerRule,
    path: &str,
    size_bytes: u64,
    action: &str,
    status: String,
    summary: &mut RuleCleanSummary,
    issue_items: &mut Vec<CleanCandidateItem>,
) {
    summary.identity_mismatches += 1;
    if issue_items.len() >= MAX_RECORDED_IDENTITY_ISSUES {
        return;
    }
    issue_items.push(CleanCandidateItem {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        path: path.to_string(),
        size_bytes,
        action: action.to_string(),
        status,
    });
}

/// Scan-time identity snapshot used by the pre-operation target guards.
#[derive(Clone, Copy, Debug, Default)]
struct IdentitySnapshot {
    expected: Option<TargetIdentity>,
    scanned: bool,
}

/// Mutable per-rule accounting shared by the delete and vacuum paths.
struct RuleAccounting<'a> {
    summary: &'a mut RuleCleanSummary,
    sample_items: &'a mut Vec<CleanCandidateItem>,
    issue_items: &'a mut Vec<CleanCandidateItem>,
}

fn preview_vacuum_target(
    rule: &CleanerRule,
    rule_idx: usize,
    target: &CleanerTarget,
    db_path: &Path,
    active_procs: &HashSet<String>,
    identity: IdentitySnapshot,
    accounting: &mut RuleAccounting<'_>,
) -> Option<PlannedVacuumTarget> {
    let path_str = db_path.to_string_lossy().into_owned();
    if is_safelisted_path(&path_str) || !plain_metadata(db_path).is_some_and(|entry| entry.is_file()) {
        return None;
    }

    if let Some(ref proc_name) = target.process_guard {
        if proc_name.split('|').any(|name| active_procs.contains(&name.to_ascii_lowercase())) {
            accounting.summary.skipped_locked += 1;
            let item = CleanCandidateItem {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                path: path_str,
                size_bytes: 0,
                action: String::from("vacuum"),
                status: format!("SKIPPED_ACTIVE_PROCESS ({proc_name})"),
            };
            if accounting.issue_items.len() < MAX_RECORDED_IDENTITY_ISSUES {
                accounting.issue_items.push(item.clone());
            }
            if accounting.sample_items.len() < 120 {
                accounting.sample_items.push(item);
            }
            return None;
        }
    }

    let entry = match snapshot_deletion(db_path, DeletionKind::File, identity.expected, identity.scanned)
    {
        Ok(id) => {
            accounting.summary.identity_verified += 1;
            id
        }
        Err(status) => {
            accounting.summary.identity_mismatches += 1;
            let item = CleanCandidateItem {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                path: path_str,
                size_bytes: std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0),
                action: String::from("vacuum"),
                status,
            };
            if accounting.issue_items.len() < MAX_RECORDED_IDENTITY_ISSUES {
                accounting.issue_items.push(item.clone());
            }
            if accounting.sample_items.len() < 120 {
                accounting.sample_items.push(item);
            }
            return None;
        }
    };

    let before_size = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    accounting.summary.matched_files += 1;
    let item = CleanCandidateItem {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        path: path_str,
        size_bytes: before_size,
        action: String::from("vacuum"),
        status: String::from("DRY_RUN_VACUUM_READY"),
    };
    if accounting.sample_items.len() < 120 {
        accounting.sample_items.push(item);
    }

    Some(PlannedVacuumTarget {
        rule_idx,
        path: db_path.to_path_buf(),
        process_guard: target.process_guard.clone(),
        entry,
    })
}

fn execute_planned_vacuum(
    vacuum: &PlannedVacuumTarget,
    active_procs: &HashSet<String>,
    summary: &mut RuleCleanSummary,
    sample_items: &mut Vec<CleanCandidateItem>,
    issue_items: &mut Vec<CleanCandidateItem>,
) {
    let path_str = vacuum.path.to_string_lossy().into_owned();
    if is_safelisted_path(&path_str) {
        summary.blocked_safelist += 1;
        return;
    }

    if let Some(ref proc_name) = vacuum.process_guard {
        if proc_name.split('|').any(|name| active_procs.contains(&name.to_ascii_lowercase())) {
            summary.skipped_locked += 1;
            let item = CleanCandidateItem {
                rule_id: summary.rule_id.clone(),
                rule_name: summary.rule_name.clone(),
                path: path_str,
                size_bytes: 0,
                action: String::from("vacuum"),
                status: format!("SKIPPED_ACTIVE_PROCESS ({proc_name})"),
            };
            if issue_items.len() < MAX_RECORDED_IDENTITY_ISSUES {
                issue_items.push(item.clone());
            }
            if sample_items.len() < 120 {
                sample_items.push(item);
            }
            return;
        }
    }

    let _pinned_file = match pin_verified_file(&vacuum.path, &vacuum.entry, is_safelisted_path) {
        Ok(handle) => {
            summary.identity_verified += 1;
            handle
        }
        Err(reason) => {
            let status = verification_failure(reason, summary);
            if issue_items.len() < MAX_RECORDED_IDENTITY_ISSUES {
                issue_items.push(CleanCandidateItem {
                    rule_id: summary.rule_id.clone(),
                    rule_name: summary.rule_name.clone(),
                    path: path_str,
                    size_bytes: 0,
                    action: String::from("vacuum"),
                    status,
                });
            }
            return;
        }
    };

    let before_size = std::fs::metadata(&vacuum.path).map(|m| m.len()).unwrap_or(0);
    summary.matched_files += 1;
    let status = match Connection::open_with_flags(&vacuum.path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .and_then(|conn| {
            conn.busy_timeout(std::time::Duration::from_millis(250))?;
            conn.execute_batch("VACUUM;")
        }) {
        Ok(()) => {
            let after_size = std::fs::metadata(&vacuum.path)
                .map(|m| m.len())
                .unwrap_or(before_size);
            let saved = before_size.saturating_sub(after_size);
            summary.bytes_targeted = summary.bytes_targeted.saturating_add(saved);
            summary.bytes_freed = summary.bytes_freed.saturating_add(saved);
            String::from("VACUUMED")
        }
        Err(err) => {
            summary.skipped_locked += 1;
            format!("SKIPPED_SQLITE_LOCKED (database or application is in use: {err})")
        }
    };

    let item = CleanCandidateItem {
        rule_id: summary.rule_id.clone(),
        rule_name: summary.rule_name.clone(),
        path: path_str,
        size_bytes: before_size,
        action: String::from("vacuum"),
        status,
    };
    if item.status.starts_with("SKIPPED_SQLITE_LOCKED")
        && issue_items.len() < MAX_RECORDED_IDENTITY_ISSUES
    {
        issue_items.push(item.clone());
    }
    if sample_items.len() < 120 {
        sample_items.push(item);
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_target_entries(
    root: &Path,
    target: &CleanerTarget,
    files_out: &mut Vec<PathBuf>,
    dirs_out: &mut Vec<PathBuf>,
    summary: &mut RuleCleanSummary,
    issue_items: &mut Vec<CleanCandidateItem>,
    rule: &CleanerRule,
) {
    let Some(metadata) = plain_metadata(root) else { return; };
    if metadata.is_file() {
        let name = root.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if target.matches_entry(root, name) {
            files_out.push(root.to_path_buf());
        }
        return;
    }
    if target.file_only || !metadata.is_dir() || preview_deletion_entry(root).is_err() {
        return;
    }
    if target.remove_root && target.delete_empty_dirs {
        let name = root.file_name().and_then(|name| name.to_str()).unwrap_or("");
        if target.matches_entry(root, name) {
            dirs_out.push(root.to_path_buf());
        }
    }

    // Iterative stack traversal (never recursive) for bounded targeted cleanup folders.
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let dir_str = dir.to_string_lossy();
        if is_safelisted_path(&dir_str) {
            summary.blocked_safelist += 1;
            continue;
        }

        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    summary.skipped_locked += 1;
                } else {
                    summary.failed += 1;
                }
                if issue_items.len() < MAX_RECORDED_IDENTITY_ISSUES {
                    issue_items.push(CleanCandidateItem {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        path: dir_str.into_owned(),
                        size_bytes: 0,
                        action: String::from("scan_dir"),
                        status: format!("ERROR: {err}"),
                    });
                }
                continue;
            }
        };

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let child_path = entry.path();
            let Some(metadata) = plain_metadata(&child_path) else { continue; };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if metadata.is_dir() {
                if target.recursive {
                    stack.push((child_path.clone(), depth + 1));
                    if target.delete_empty_dirs && target.matches_entry(&child_path, &name) {
                        dirs_out.push(child_path);
                    }
                }
            } else if metadata.is_file() {
                if target.matches_entry(&child_path, &name) {
                    files_out.push(child_path);
                }
            }
        }
    }
}

fn deletion_is_locked(error: &windows::core::Error) -> bool {
    error.code() == ERROR_SHARING_VIOLATION.to_hresult()
        || error.code() == ERROR_LOCK_VIOLATION.to_hresult()
}

fn verification_failure(error: DeletionError, summary: &mut RuleCleanSummary) -> String {
    if matches!(&error, DeletionError::Windows(source) if deletion_is_locked(source)) {
        summary.skipped_locked += 1;
        format!("SKIPPED_LOCKED ({error})")
    } else {
        summary.identity_mismatches += 1;
        identity_skip(error)
    }
}

fn deletion_failure(error: windows::core::Error, summary: &mut RuleCleanSummary) -> String {
    if deletion_is_locked(&error) {
        summary.skipped_locked += 1;
        format!("SKIPPED_LOCKED ({error})")
    } else if error.code() == ERROR_DIR_NOT_EMPTY.to_hresult() {
        summary.skipped_filtered += 1;
        String::from("SKIPPED_NOT_EMPTY")
    } else {
        summary.failed += 1;
        format!("SKIPPED_DELETE_FAILED ({error})")
    }
}

fn push_deletion_issue(
    summary: &RuleCleanSummary,
    issues: &mut Vec<CleanCandidateItem>,
    path: String,
    size_bytes: u64,
    action: &str,
    status: String,
) {
    if issues.len() < MAX_RECORDED_IDENTITY_ISSUES {
        issues.push(CleanCandidateItem {
            rule_id: summary.rule_id.clone(),
            rule_name: summary.rule_name.clone(),
            path,
            size_bytes,
            action: String::from(action),
            status,
        });
    }
}

pub(crate) fn resolve_audit_db_path(custom: Option<&str>) -> PathBuf {
    if let Some(p) = custom {
        return PathBuf::from(p);
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local_app).join(APP_NAME);
        let _ = std::fs::create_dir_all(&dir);
    }
    default_audit_db_path()
}

pub(crate) fn default_audit_db_path() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(|local| PathBuf::from(local).join(APP_NAME).join("audit_history.sqlite"))
        .unwrap_or_else(|_| std::env::temp_dir().join("coreclean_audit_history.sqlite"))
}

/// Adds a missing audit-log column to databases created by earlier builds.
fn ensure_audit_column(conn: &Connection, column: &str, definition: &str) -> Result<(), String> {
    let columns = {
        let mut statement = conn
            .prepare("PRAGMA table_info(clean_audit_log)")
            .map_err(|err| format!("Failed to inspect SQLite audit schema: {err}"))?;
        let names = statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|err| format!("Failed to inspect SQLite audit columns: {err}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("Failed to read SQLite audit columns: {err}"))?;
        names
    };
    if columns.iter().any(|existing| existing == column) {
        return Ok(());
    }
    conn.execute_batch(&format!(
        "ALTER TABLE clean_audit_log ADD COLUMN {column} {definition};"
    ))
    .map_err(|err| format!("Failed to upgrade SQLite audit schema with '{column}': {err}"))
}

const AUDIT_RETENTION_SECONDS: i64 = 90 * 24 * 60 * 60;
const AUDIT_RETAIN_RUNS: i64 = 500;
const AUDIT_PARENT_BATCH: i64 = 50;
const AUDIT_CHILD_BATCH: i64 = 512;
const AUDIT_HISTORY_SQL: &str = "SELECT id, timestamp_unix, dry_run, matched_files, bytes_targeted,
            bytes_freed, skipped_locked, failed_items, blocked_safelist,
            identity_verified, identity_mismatches, skipped_filtered, elapsed_ms,
            (SELECT COUNT(*) FROM clean_audit_items INDEXED BY idx_clean_audit_items_audit_id
             WHERE audit_id = clean_audit_log.id)
     FROM clean_audit_log ORDER BY id DESC LIMIT 50";
const AUDIT_DETAILS_SQL: &str =
    "SELECT rule_id, path, action, status, size_bytes
     FROM clean_audit_items INDEXED BY idx_clean_audit_items_audit_id WHERE audit_id = ?1 ORDER BY id";

fn open_audit_db(db_path: &Path) -> Result<Connection, String> {
    let mut conn = Connection::open(db_path)
        .map_err(|err| format!("Failed to open SQLite audit database: {err}"))?;
    let migrated: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'index'
                        AND name = 'idx_clean_audit_items_audit_id'
                        AND tbl_name = 'clean_audit_items')",
            [],
            |row| row.get(0),
        )
        .map_err(|err| format!("Failed to check SQLite audit migration: {err}"))?;
    if !migrated {
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| format!("Failed to begin SQLite audit migration: {err}"))?;
        initialize_audit_schema(&transaction)?;
        transaction
            .commit()
            .map_err(|err| format!("Failed to commit SQLite audit migration: {err}"))?;
    }
    Ok(conn)
}

fn initialize_audit_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS clean_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_unix INTEGER NOT NULL,
            app_version TEXT NOT NULL,
            dry_run INTEGER NOT NULL,
            matched_files INTEGER NOT NULL,
            bytes_targeted INTEGER NOT NULL,
            bytes_freed INTEGER NOT NULL,
            skipped_locked INTEGER NOT NULL,
            failed_items INTEGER NOT NULL DEFAULT 0,
            blocked_safelist INTEGER NOT NULL,
            elapsed_ms INTEGER NOT NULL
        );",
    )
    .map_err(|err| format!("Failed to initialize audit schema: {err}"))?;

    for (column, definition) in [
        ("failed_items", "INTEGER NOT NULL DEFAULT 0"),
        ("identity_verified", "INTEGER NOT NULL DEFAULT 0"),
        ("identity_mismatches", "INTEGER NOT NULL DEFAULT 0"),
        ("skipped_filtered", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        ensure_audit_column(conn, column, definition)?;
    }

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS clean_audit_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            audit_id INTEGER NOT NULL REFERENCES clean_audit_log(id),
            rule_id TEXT NOT NULL,
            path TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL,
            size_bytes INTEGER NOT NULL
        );",
    )
    .map_err(|err| format!("Failed to initialize SQLite audit item schema: {err}"))?;

    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_clean_audit_items_audit_id ON clean_audit_items(audit_id);",
    )
    .map_err(|err| format!("Failed to create the SQLite audit item index: {err}"))?;
    Ok(())
}

fn prune_audit_entries(transaction: &Transaction<'_>, now_unix: i64) -> rusqlite::Result<()> {
    let cutoff = now_unix.saturating_sub(AUDIT_RETENTION_SECONDS);
    let oldest_retained_id: i64 = transaction.query_row(
        "SELECT COALESCE((SELECT id FROM clean_audit_log WHERE timestamp_unix > ?1
                         ORDER BY id DESC LIMIT 1 OFFSET ?2), 0)",
        params![cutoff, AUDIT_RETAIN_RUNS - 1],
        |row| row.get(0),
    )?;
    let mut select_runs = transaction.prepare(
        "SELECT id FROM clean_audit_log WHERE id < ?1 OR timestamp_unix <= ?2 ORDER BY id LIMIT ?3",
    )?;
    let mut delete_items = transaction.prepare(
        "DELETE FROM clean_audit_items WHERE id IN
         (SELECT id FROM clean_audit_items WHERE audit_id = ?1 ORDER BY id LIMIT ?2)",
    )?;
    let mut delete_run = transaction.prepare("DELETE FROM clean_audit_log WHERE id = ?1")?;
    loop {
        let ids = select_runs
            .query_map(
                params![oldest_retained_id, cutoff, AUDIT_PARENT_BATCH],
                |row| row.get::<_, i64>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if ids.is_empty() {
            return Ok(());
        }
        for id in ids {
            while delete_items.execute(params![id, AUDIT_CHILD_BATCH])? as i64 == AUDIT_CHILD_BATCH
            {
            }
            delete_run.execute([id])?;
        }
    }
}

/// Applies retention to the current user's audit database without opening the UI.
pub fn maintain_audit_history() -> Result<(), String> {
    let path = resolve_audit_db_path(None);
    if !path.exists() {
        return Ok(());
    }
    let mut conn = open_audit_db(&path)?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| format!("Failed to begin audit retention: {err}"))?;
    prune_audit_entries(&transaction, crate::health::unix_now())
        .map_err(|err| format!("Failed to prune SQLite audit history: {err}"))?;
    transaction
        .commit()
        .map_err(|err| format!("Failed to commit audit retention: {err}"))
}

fn record_audit_log(db_path: &Path, report: &CleanReport) -> Result<(), String> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("Failed to create SQLite audit directory: {err}"))?;
    }
    let mut conn = open_audit_db(db_path)?;
    let now_unix = crate::health::unix_now();
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| format!("Failed to begin SQLite audit transaction: {err}"))?;
    transaction
        .execute(
            "INSERT INTO clean_audit_log (
            timestamp_unix, app_version, dry_run, matched_files,
            bytes_targeted, bytes_freed, skipped_locked, failed_items,
            blocked_safelist, identity_verified, identity_mismatches,
            skipped_filtered, elapsed_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                now_unix,
                APP_VERSION,
                i64::from(report.dry_run),
                i64::try_from(report.total_matched_files).unwrap_or(i64::MAX),
                i64::try_from(report.total_bytes_targeted).unwrap_or(i64::MAX),
                i64::try_from(report.total_bytes_freed).unwrap_or(i64::MAX),
                i64::try_from(report.total_skipped_locked).unwrap_or(i64::MAX),
                i64::try_from(report.total_failed).unwrap_or(i64::MAX),
                i64::try_from(report.total_blocked_safelist).unwrap_or(i64::MAX),
                i64::try_from(report.total_identity_verified).unwrap_or(i64::MAX),
                i64::try_from(report.total_identity_mismatches).unwrap_or(i64::MAX),
                i64::try_from(report.total_skipped_filtered).unwrap_or(i64::MAX),
                i64::try_from(report.elapsed_ms).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|err| format!("Failed to insert audit entry: {err}"))?;
    let audit_id = transaction.last_insert_rowid();
    {
        let mut statement = transaction
            .prepare(
                "INSERT INTO clean_audit_items (
                    audit_id, rule_id, path, action, status, size_bytes
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .map_err(|err| format!("Failed to prepare SQLite audit item insert: {err}"))?;
        for item in &report.issue_items {
            statement
                .execute(params![
                    audit_id,
                    item.rule_id,
                    item.path,
                    item.action,
                    item.status,
                    i64::try_from(item.size_bytes).unwrap_or(i64::MAX),
                ])
                .map_err(|err| format!("Failed to record skipped cleaner item: {err}"))?;
        }
    }
    prune_audit_entries(&transaction, now_unix)
        .map_err(|err| format!("Failed to prune SQLite audit history: {err}"))?;
    transaction
        .commit()
        .map_err(|err| format!("Failed to commit SQLite audit entry: {err}"))?;

    Ok(())
}

/// Reads the 50 newest SQLite cleaning audit summaries for the current user.
pub fn read_audit_history() -> Result<Vec<AuditHistoryEntry>, String> {
    read_audit_history_from(&resolve_audit_db_path(None))
}

fn read_audit_history_from(db_path: &Path) -> Result<Vec<AuditHistoryEntry>, String> {
    if !db_path.exists() {
        return Ok(Vec::new());
    }
    let conn = open_audit_db(db_path)?;
    let mut statement = conn
        .prepare(AUDIT_HISTORY_SQL)
        .map_err(|err| format!("Failed to prepare SQLite audit history query: {err}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok(AuditHistoryEntry {
                id: row.get(0)?,
                timestamp_unix: row.get(1)?,
                dry_run: row.get::<_, i64>(2)? != 0,
                matched_files: row.get::<_, i64>(3)?.max(0) as u64,
                bytes_targeted: row.get::<_, i64>(4)?.max(0) as u64,
                bytes_freed: row.get::<_, i64>(5)?.max(0) as u64,
                skipped_locked: row.get::<_, i64>(6)?.max(0) as u64,
                failed: row.get::<_, i64>(7)?.max(0) as u64,
                blocked_safelist: row.get::<_, i64>(8)?.max(0) as u64,
                identity_verified: row.get::<_, i64>(9)?.max(0) as u64,
                identity_mismatches: row.get::<_, i64>(10)?.max(0) as u64,
                skipped_filtered: row.get::<_, i64>(11)?.max(0) as u64,
                elapsed_ms: row.get::<_, i64>(12)?.max(0) as u64,
                issue_count: row.get::<_, i64>(13)?.max(0) as u64,
            })
        })
        .map_err(|err| format!("Failed to query SQLite audit history: {err}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("Failed to read SQLite audit history: {err}"))
}

/// Reads the individual locked, process-guarded, and failed items for one audit entry.
pub fn read_audit_issue_items(audit_id: i64) -> Result<Vec<AuditIssueEntry>, String> {
    read_audit_issue_items_from(&resolve_audit_db_path(None), audit_id)
}

fn read_audit_issue_items_from(
    db_path: &Path,
    audit_id: i64,
) -> Result<Vec<AuditIssueEntry>, String> {
    if audit_id <= 0 {
        return Err(String::from("Audit entry ID must be positive."));
    }
    if !db_path.exists() {
        return Ok(Vec::new());
    }
    let conn = open_audit_db(db_path)?;
    let mut statement = conn
        .prepare(AUDIT_DETAILS_SQL)
        .map_err(|err| format!("Failed to prepare SQLite audit item query: {err}"))?;
    let rows = statement
        .query_map([audit_id], |row| {
            Ok(AuditIssueEntry {
                rule_id: row.get(0)?,
                path: row.get(1)?,
                action: row.get(2)?,
                status: row.get(3)?,
                size_bytes: row.get::<_, i64>(4)?.max(0) as u64,
            })
        })
        .map_err(|err| format!("Failed to query SQLite audit items: {err}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("Failed to read SQLite audit items: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mft::{FileNode, NODE_FLAG_DIR, NODE_FLAG_IN_USE};

    struct VerificationSandbox(PathBuf);

    impl VerificationSandbox {
        fn new(tag: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let base = std::env::temp_dir();
            assert!(base.is_absolute());
            let path = base.join(format!(
                "coreclean_verify_{stamp}_{}_{tag}",
                std::process::id()
            ));
            assert_eq!(path.parent(), Some(base.as_path()));
            std::fs::create_dir(&path).expect("create isolated verification sandbox");
            Self(path)
        }
    }

    impl Drop for VerificationSandbox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn handle_deletion_skips_a_file_whose_parent_was_renamed_after_preview() {
        let sandbox = VerificationSandbox::new("renamed_parent");
        let original = sandbox.0.join("original");
        let moved = sandbox.0.join("moved");
        std::fs::create_dir(&original).unwrap();
        let file = original.join("target.bin");
        std::fs::write(&file, b"keep").unwrap();
        let preview = snapshot_deletion(&file, DeletionKind::File, None, false).unwrap();
        std::fs::rename(&original, &moved).unwrap();
        assert!(VerifiedDeletion::open(&file, &preview, is_safelisted_path).is_err());
        assert!(
            VerifiedDeletion::open(&moved.join("target.bin"), &preview, is_safelisted_path)
                .is_err()
        );
        assert_eq!(std::fs::read(moved.join("target.bin")).unwrap(), b"keep");
    }

    #[test]
    fn handle_deletion_rejects_a_reparse_entry_and_an_intermediate_junction() {
        use std::os::windows::process::CommandExt;
        let sandbox = VerificationSandbox::new("reparse");
        let real = sandbox.0.join("real");
        let link = sandbox.0.join("junction");
        std::fs::create_dir(&real).unwrap();
        let target = real.join("target.bin");
        std::fs::write(&target, b"keep").unwrap();
        let preview = snapshot_deletion(&target, DeletionKind::File, None, false).unwrap();
        let junction = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&real)
            .creation_flags(0x08000000)
            .output()
            .unwrap();
        assert!(
            junction.status.success(),
            "{}",
            String::from_utf8_lossy(&junction.stderr)
        );
        assert!(preview_deletion_entry(&link).is_err());
        assert!(preview_deletion_entry(&link.join("target.bin")).is_err());
        assert!(
            VerifiedDeletion::open(&link.join("target.bin"), &preview, is_safelisted_path).is_err()
        );
        assert_eq!(std::fs::read(target).unwrap(), b"keep");
    }

    #[test]
    fn handle_deletion_leaves_a_directory_that_became_nonempty_after_preview() {
        let sandbox = VerificationSandbox::new("nonempty");
        let directory = sandbox.0.join("empty-at-preview");
        std::fs::create_dir(&directory).unwrap();
        let preview = snapshot_deletion(&directory, DeletionKind::Directory, None, false).unwrap();
        let late_file = directory.join("new.bin");
        std::fs::write(&late_file, b"new").unwrap();
        let handle = VerifiedDeletion::open(&directory, &preview, is_safelisted_path).unwrap();
        assert_eq!(
            handle.delete().unwrap_err().code(),
            ERROR_DIR_NOT_EMPTY.to_hresult()
        );
        assert_eq!(std::fs::read(&late_file).unwrap(), b"new");
        std::fs::remove_file(late_file).unwrap();
        VerifiedDeletion::open(&directory, &preview, is_safelisted_path)
            .unwrap()
            .delete()
            .unwrap();
        assert!(!directory.exists());
    }

    #[test]
    fn retrying_a_locked_target_rechecks_its_identity() {
        use std::os::windows::fs::OpenOptionsExt;
        let sandbox = VerificationSandbox::new("locked");
        let target = sandbox.0.join("target.bin");
        std::fs::write(&target, b"old").unwrap();
        let preview = snapshot_deletion(&target, DeletionKind::File, None, false).unwrap();
        let locked = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&target)
            .unwrap();
        assert!(matches!(
            VerifiedDeletion::open(&target, &preview, is_safelisted_path),
            Err(DeletionError::Windows(ref error)) if deletion_is_locked(error)
        ));
        drop(locked);
        std::fs::rename(&target, sandbox.0.join("original.bin")).unwrap();
        std::fs::write(&target, b"replacement").unwrap();
        assert!(matches!(
            VerifiedDeletion::open(&target, &preview, is_safelisted_path),
            Err(DeletionError::Changed(_))
        ));
        assert_eq!(std::fs::read(&target).unwrap(), b"replacement");
    }

    fn seed_audit_history(conn: &Connection, count: i64, now: i64) {
        conn.execute(
            "WITH RECURSIVE runs(id) AS (SELECT 1 UNION ALL SELECT id+1 FROM runs WHERE id < ?1)
             INSERT INTO clean_audit_log
             (id, timestamp_unix, app_version, dry_run, matched_files, bytes_targeted, bytes_freed,
              skipped_locked, blocked_safelist, elapsed_ms)
             SELECT id, ?2, '1.0.0', 0, 1, 16, 0, 1, 0, 1 FROM runs",
            params![count, now],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO clean_audit_items (audit_id, rule_id, path, action, status, size_bytes)
             SELECT id, 'fixture', 'fixture.bin', 'delete', 'SKIPPED_LOCKED', 16 FROM clean_audit_log",
            [],
        ).unwrap();
    }

    #[test]
    fn history_and_details_migrate_legacy_reads_and_use_the_audit_item_index() {
        let sandbox = VerificationSandbox::new("audit_read");
        let db = sandbox.0.join("legacy.sqlite");
        let conn = Connection::open(&db).unwrap();
        initialize_audit_schema(&conn).unwrap();
        seed_audit_history(&conn, 3, 1_700_000_000);
        conn.execute_batch(
            "DROP INDEX idx_clean_audit_items_audit_id;
                            ALTER TABLE clean_audit_log DROP COLUMN identity_verified;",
        )
        .unwrap();
        assert_eq!(read_audit_history_from(&db).unwrap()[0].issue_count, 1);
        conn.execute_batch("DROP INDEX idx_clean_audit_items_audit_id;")
            .unwrap();
        assert_eq!(read_audit_issue_items_from(&db, 1).unwrap().len(), 1);
        assert_eq!(read_audit_history_from(&db).unwrap().len(), 3);

        let conn = Connection::open(&db).unwrap();
        for (sql, bindings) in [
            (AUDIT_HISTORY_SQL, &[][..]),
            (AUDIT_DETAILS_SQL, &[1_i64][..]),
        ] {
            let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let plan = statement
                .query_map(rusqlite::params_from_iter(bindings), |row| {
                    row.get::<_, String>(3)
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                plan.iter()
                    .any(|line| line.contains("SEARCH clean_audit_items")
                        && line.contains("idx_clean_audit_items_audit_id")),
                "{plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|line| line.contains("SCAN clean_audit_items")),
                "{plan:?}"
            );
        }
    }

    #[test]
    fn retention_prunes_old_and_excess_runs_atomically_without_orphaning_items() {
        let mut conn = Connection::open_in_memory().unwrap();
        initialize_audit_schema(&conn).unwrap();
        let now = 1_800_000_000;
        seed_audit_history(&conn, 610, now);
        conn.execute(
            "UPDATE clean_audit_log SET timestamp_unix = ?1 WHERE id IN (2, 610)",
            [now - AUDIT_RETENTION_SECONDS],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO clean_audit_items (audit_id, rule_id, path, action, status, size_bytes)
             SELECT 1, rule_id, path, action, status, size_bytes FROM clean_audit_items;
             CREATE TABLE volume_usage_snapshots (marker INTEGER);
             INSERT INTO volume_usage_snapshots VALUES (7);
             CREATE TRIGGER abort_second_batch BEFORE DELETE ON clean_audit_log
             WHEN OLD.id = 51 BEGIN SELECT RAISE(ABORT, 'verify rollback'); END;",
        )
        .unwrap();
        {
            let transaction = conn.transaction().unwrap();
            assert!(prune_audit_entries(&transaction, now).is_err());
        }
        let count =
            |db: &Connection, sql| db.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
        assert_eq!(count(&conn, "SELECT count(*) FROM clean_audit_log"), 610);
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM clean_audit_items WHERE audit_id = 1"
            ),
            611
        );
        conn.execute_batch("DROP TRIGGER abort_second_batch;")
            .unwrap();
        let transaction = conn.transaction().unwrap();
        prune_audit_entries(&transaction, now).unwrap();
        transaction.commit().unwrap();
        assert_eq!(count(&conn, "SELECT count(*) FROM clean_audit_log"), 500);
        assert_eq!(count(&conn, "SELECT max(id) FROM clean_audit_log"), 609);
        assert_eq!(count(&conn, "SELECT min(id) FROM clean_audit_log"), 110);
        assert_eq!(
            count(
                &conn,
                "SELECT count(*) FROM clean_audit_items
                                  WHERE audit_id NOT IN (SELECT id FROM clean_audit_log)"
            ),
            0
        );
        assert_eq!(count(&conn, "SELECT marker FROM volume_usage_snapshots"), 7);
    }

    #[test]
    fn mft_path_lookup_matches_segments_without_a_per_node_path_cache() {
        let mut nodes = vec![FileNode::default(); 8];
        nodes[5] = FileNode {
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            ..FileNode::default()
        };
        nodes[6] = FileNode {
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            name_offset: 0,
            name_len: 5,
            ..FileNode::default()
        };
        nodes[7] = FileNode {
            parent_frn: 6,
            flags: NODE_FLAG_IN_USE,
            name_offset: 5,
            name_len: 10,
            ..FileNode::default()
        };
        let index = VolumeIndex {
            volume_root: String::from("C:\\"),
            volume_serial: 0x1A2B_3C4D,
            nodes,
            name_arena: b"Gamesreport.txt".to_vec(),
            total_files: 1,
            total_dirs: 1,
            total_bytes: 0,
            elapsed_ms: 0,
            journal_id: 0,
            journal_next_usn: 0,
        };
        let lookup = MftPathLookup::new(&index);

        assert_eq!(lookup.find_node(&index, r"c:\GAMES\REPORT.TXT"), Some(7));
        assert_eq!(lookup.find_node(&index, r"C:\Games\missing.txt"), None);
    }

    #[test]
    fn hardcoded_safelist_blocks_critical_paths_and_extended_prefixes() {
        assert!(is_safelisted_path(r"C:\Windows\System32"));
        assert!(is_safelisted_path(r"c:\windows\system32\kernel32.dll"));
        assert!(is_safelisted_path(r"\\?\C:\Windows\WinSxS\Manifests"));
        assert!(is_safelisted_path(r"C:\Windows\SysWOW64\ntdll.dll"));
        assert!(is_safelisted_path(r"C:\Windows\Boot\EFI"));
        assert!(is_safelisted_path(r"C:\Program Files\Common Files"));
        assert!(is_safelisted_path(r"C:\Program Files (x86)\Steam"));
        assert!(is_safelisted_path(r"C:\$MFT"));
        assert!(is_safelisted_path(r"C:\pagefile.sys"));
        assert!(is_safelisted_path(r"C:\"));

        assert!(!is_safelisted_path(r"C:\Windows\Temp\test.tmp"));
        assert!(!is_safelisted_path(
            r"C:\Users\Emre\AppData\Local\Temp\a.log"
        ));
    }

    #[test]
    fn rule_scope_excludes_paths_and_size_limits_before_deleting_anything() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let sandbox = std::env::temp_dir().join(format!("coreclean_unit_scope_{ts}"));
        let keep_dir = sandbox.join("keep");
        std::fs::create_dir_all(&keep_dir).expect("create scope sandbox");
        std::fs::write(sandbox.join("big.tmp"), vec![7u8; 2048]).expect("write big candidate");
        std::fs::write(sandbox.join("tiny.tmp"), vec![7u8; 16]).expect("write small candidate");
        std::fs::write(keep_dir.join("kept.tmp"), vec![7u8; 2048]).expect("write excluded file");

        let sandbox_toml = sandbox.to_string_lossy().replace('\\', "/");
        let rules_toml = format!(
            "[[cleaner]]\nid = \"sandbox_temp\"\nname = \"Sandbox Temporary Files\"\ncategory = \"System\"\ndescription = \"Scope test rule\"\ndefault_enabled = true\ntargets = [{{ path = \"{sandbox_toml}\", recursive = true, delete_empty_dirs = false }}]\n"
        );
        // Keep the SQLite database outside the scanned sandbox so it is not a candidate itself.
        let audit_db = std::env::temp_dir().join(format!("coreclean_unit_scope_db_{ts}.sqlite"));
        crate::rule_overrides::save_override_to(
            &audit_db,
            &RuleOverride {
                rule_id: String::from("sandbox_temp"),
                enabled: Some(true),
                include: Vec::new(),
                exclude: vec![keep_dir.to_string_lossy().into_owned()],
                min_size_bytes: Some(1024),
                max_size_bytes: None,
                min_age_days: None,
            },
        )
        .expect("scope override is stored");

        let options = CleanOptions {
            execute: false,
            rule_ids: vec![String::from("sandbox_temp")],
            schedule_locked_on_reboot: false,
            custom_rules_toml: Some(rules_toml),
            audit_db_path: Some(audit_db.to_string_lossy().into_owned()),
        };
        let report = run_cleaner(None, &options).expect("scoped dry run succeeds");
        assert_eq!(report.rules.len(), 1);
        assert_eq!(
            report.rules[0].matched_files, 1,
            "only big.tmp passes the scope"
        );
        assert_eq!(report.rules[0].skipped_filtered, 2);
        assert_eq!(report.total_skipped_filtered, 2);
        assert!(
            report.dry_run,
            "scope filtering never deletes without execute"
        );
        assert!(sandbox.join("big.tmp").exists());
        assert!(keep_dir.join("kept.tmp").exists());

        let _ = std::fs::remove_dir_all(&sandbox);
        let _ = std::fs::remove_file(&audit_db);
    }

    #[test]
    fn catalog_requires_cautions_for_opt_in_rules_and_unique_legacy_ids() {
        let ruleset = load_cleaner_ruleset(None).unwrap();
        let mut ids: HashSet<&str> = ruleset.cleaner.iter().map(|rule| rule.id.as_str()).collect();
        assert_eq!(ids.len(), ruleset.cleaner.len());
        let retired_groups = [
            "Warzone2100", "Hippo OpenSim Viewer", "Second Life Viewer", "aMule",
            "HexChat", "Miro", "Pidgin", "RealPlayer", "Flash Player", "Google Toolbar",
            "Safari", "Silverlight", "Yahoo! Messenger",
        ];
        for rule in &ruleset.cleaner {
            assert!(!retired_groups.contains(&rule.group.as_deref().unwrap_or_default()));
            if !rule.default_enabled || rule.caution_note.is_some() {
                let level = if rule.default_enabled { CleanerCautionLevel::Info } else { CleanerCautionLevel::Warning };
                assert_eq!(rule.caution_level, Some(level), "{}", rule.id);
                assert!(
                    rule.caution_note.as_deref().is_some_and(|note| !note.trim().is_empty()),
                    "{} has no caution note",
                    rule.id,
                );
            }
            for id in &rule.legacy_ids {
                assert!(ids.insert(id), "duplicate legacy ID: {id}");
            }
        }
    }

    #[test]
    fn legacy_rules_preserve_exclusions_without_implicitly_enabling_expanded_opt_ins() {
        let ruleset = load_cleaner_ruleset(None).unwrap();
        let cache = ruleset.cleaner.iter().find(|rule| rule.id == "browser_chrome_cache").unwrap();
        let history = ruleset.cleaner.iter().find(|rule| rule.id == "browser_firefox_history").unwrap();
        let old_cache = cache.legacy_ids[0].clone();
        let old_history = history.legacy_ids[0].clone();
        let saved = BTreeMap::from([
            (old_cache.clone(), RuleOverride { rule_id: old_cache, enabled: Some(false), ..Default::default() }),
            (old_history.clone(), RuleOverride { rule_id: old_history, enabled: Some(true), ..Default::default() }),
        ]);

        assert_eq!(effective_override(cache, &saved).unwrap().enabled, Some(false));
        assert!(effective_override(history, &saved).is_none());
    }

    #[test]
    fn parses_embedded_cleaners_toml_cleanly() {
        let ruleset = load_cleaner_ruleset(None).expect("embedded cleaners.toml must parse");
        assert!(ruleset.cleaner.len() >= 6);
        assert!(ruleset.cleaner.iter().any(|r| r.id == "windows_user_temp"));
        for category in [
            "Windows System",
            "Windows Metro Cache",
            "Web Browser Cache",
            "Other Applications",
            "Drivers",
        ] {
            assert!(
                ruleset.cleaner.iter().any(|rule| rule.category == category),
                "missing cleaner category '{category}'"
            );
        }
        for category in ["Web Browser Cache", "Other Applications", "Drivers"] {
            for rule in ruleset.cleaner.iter().filter(|rule| rule.category == category) {
                assert!(
                    rule.group.is_some(),
                    "rule '{}' in '{category}' must declare a group",
                    rule.id
                );
            }
        }
        for group in [
            "Google Chrome",
            "Microsoft Edge",
            "Opera",
            "Mozilla Firefox",
            "Brave",
            "Spotify",
            "Discord",
            "Adobe",
            "NVIDIA",
            "AMD",
            "Intel",
        ] {
            assert!(
                ruleset
                    .cleaner
                    .iter()
                    .any(|rule| rule.group.as_deref() == Some(group)),
                "missing cleaner group '{group}'"
            );
        }
    }

    #[test]
    fn imported_options_are_visible_and_keep_their_sqlite_selection() {
        let (sandbox, _) = identity_sandbox("catalog");
        let db = sandbox.join("audit.sqlite");
        let db_arg = db.to_str().unwrap();
        let catalog = load_cleaner_ruleset(None).unwrap();
        let ids: HashSet<_> = catalog.cleaner.iter().map(|rule| rule.id.as_str()).collect();
        assert_eq!(ids.len(), catalog.cleaner.len());
        assert!(is_safelisted_path(&expand_env_vars(r"%USERPROFILE%\.ssh\config")));
        assert!(is_safelisted_path(&expand_env_vars(r"%WINDIR%\System32\notepad.exe")));
        assert!(!is_safelisted_path(&expand_env_vars(r"%WINDIR%\Temp\old.log")));
        let views = list_rule_views(None, Some(db_arg)).unwrap();
        assert_eq!(views.len(), catalog.cleaner.len());
        for rule in &views {
            assert_eq!(rule.primary_target_path.as_ref(), rule.targets.first());
            assert_eq!(rule.additional_target_count, rule.targets.len().saturating_sub(1));
        }
        let prefetch = views.iter().find(|rule| rule.rule_id == "old_prefetch").unwrap();
        assert!(prefetch.primary_target_path.as_deref().unwrap().ends_with(r"Prefetch\*.pf"));
        let optional = "bleachbit_slack_cookies";
        let optional_view = views.iter().find(|rule| rule.rule_id == optional).unwrap();
        assert_eq!(optional_view.caution_level, Some(CleanerCautionLevel::Warning));
        assert!(!optional_view.enabled);
        crate::rule_overrides::save_override_to(&db, &RuleOverride {
            rule_id: optional.into(), enabled: Some(true), ..Default::default()
        }).unwrap();
        assert!(list_rule_views(None, Some(db_arg)).unwrap().iter()
            .find(|rule| rule.rule_id == optional).unwrap().enabled);
        crate::rule_overrides::clear_overrides_in(&db, None).unwrap();
        assert!(!list_rule_views(None, Some(db_arg)).unwrap().iter()
            .find(|rule| rule.rule_id == optional).unwrap().enabled);
        let _ = std::fs::remove_dir_all(sandbox);
    }

    #[test]
    fn warning_severity_disables_even_a_conflicting_catalog_default() {
        let rules = load_cleaner_ruleset(Some(r#"
            [[cleaner]]
            id = "test_warning"
            name = "Warning"
            category = "Test"
            description = "Warning rule"
            caution_level = "warning"
            default_enabled = true
        "#)).unwrap();
        assert!(!rules.cleaner[0].enabled_by_default());
    }

    #[test]
    fn imported_path_filters_are_applied_before_building_the_plan() {
        let (sandbox, cache) = identity_sandbox("filters");
        let files = ["run1.LOG", "run2.log", "run3.log", "run4.tmp"];
        for file in files { std::fs::write(cache.join(file), b"test").unwrap(); }
        let rules = format!(r#"
[[cleaner]]
id = "test_filters"
name = "Filters"
category = "Test"
description = "Positive and negative path filters."
targets = [{{ path = '{}\run[0-9].*', file_only = true, regex = '\.log$', nregex = '^run2', nwholeregex = 'run3' }}]
"#, cache.display());
        let options = CleanOptions {
            custom_rules_toml: Some(rules),
            audit_db_path: Some(sandbox.join("audit.sqlite").to_string_lossy().into_owned()),
            ..Default::default()
        };
        let (report, plan) = build_preview_and_plan(None, &options, false).unwrap();
        assert_eq!(report.total_matched_files, 1);
        assert_eq!(plan.planned_files[0].path, cache.join(files[0]));
        assert!(files.iter().all(|name| cache.join(name).exists()));
        let _ = std::fs::remove_dir_all(sandbox);
    }

    #[test]
    fn planned_sqlite_compaction_retains_data() {
        let (sandbox, cache) = identity_sandbox("vacuum");
        let db = cache.join("browser.sqlite");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE entries (value BLOB);
            INSERT INTO entries VALUES ('keep'), (zeroblob(65536));
            DELETE FROM entries WHERE length(value) > 4;").unwrap();
        drop(conn);
        let before = std::fs::metadata(&db).unwrap().len();
        let options = CleanOptions {
            custom_rules_toml: Some(format!(r#"
[[cleaner]]
id = "test_vacuum"
name = "Compaction"
category = "Test"
description = "Compact a sandbox database."
targets = [{{ path = '{}', action = "vacuum", file_only = true }}]
"#, db.display())),
            audit_db_path: Some(sandbox.join("audit.sqlite").to_string_lossy().into_owned()),
            ..Default::default()
        };
        let (report, plan) = build_preview_and_plan(None, &options, false).unwrap();
        assert_eq!(report.total_matched_files, 1);
        assert_eq!(std::fs::metadata(&db).unwrap().len(), before);
        let report = execute_planned_clean_inner(None, plan, false, |_| {}).unwrap();
        assert!(report.total_bytes_freed > 0, "{:?}", report.issue_items);
        let conn = Connection::open(&db).unwrap();
        let value: String = conn.query_row("SELECT value FROM entries", [], |row| row.get(0)).unwrap();
        assert_eq!(value, "keep");
        drop(conn);
        let _ = std::fs::remove_dir_all(sandbox);
    }

    #[test]
    fn wildcard_targets_expand_to_existing_profile_directories() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let sandbox = std::env::temp_dir().join(format!("coreclean_wildcard_{ts}"));
        std::fs::create_dir_all(sandbox.join("Profiles").join("abc.default").join("cache2"))
            .expect("create first profile cache");
        std::fs::create_dir_all(sandbox.join("Profiles").join("xyz.work").join("cache2"))
            .expect("create second profile cache");

        let pattern = format!(r"{}\Profiles\*\cache2", sandbox.display());
        let expanded = expand_target_paths(&pattern);
        assert_eq!(expanded.len(), 2);
        assert!(expanded.iter().all(|path| path.ends_with("cache2")));

        let plain = sandbox.join("Profiles").join("abc.default");
        let direct = expand_target_paths(&plain.to_string_lossy());
        assert_eq!(direct, vec![plain]);

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn audit_log_migrates_existing_schema_and_records_each_issue_item() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let sandbox = std::env::temp_dir().join(format!("coreclean_unit_audit_{ts}"));
        std::fs::create_dir_all(&sandbox).expect("create audit test directory");
        let audit_db = sandbox.join("audit.sqlite");
        let conn = Connection::open(&audit_db).expect("open legacy audit database");
        conn.execute_batch(
            "CREATE TABLE clean_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_unix INTEGER NOT NULL,
                app_version TEXT NOT NULL,
                dry_run INTEGER NOT NULL,
                matched_files INTEGER NOT NULL,
                bytes_targeted INTEGER NOT NULL,
                bytes_freed INTEGER NOT NULL,
                skipped_locked INTEGER NOT NULL,
                blocked_safelist INTEGER NOT NULL,
                elapsed_ms INTEGER NOT NULL
            );",
        )
        .expect("create legacy audit schema");
        drop(conn);

        let report = CleanReport {
            dry_run: false,
            plan_token: None,
            total_matched_files: 1,
            total_bytes_targeted: 1024,
            total_bytes_freed: 0,
            total_skipped_locked: 1,
            total_failed: 0,
            total_blocked_safelist: 0,
            total_identity_verified: 2,
            total_identity_mismatches: 3,
            total_skipped_filtered: 5,
            elapsed_ms: 4,
            audit_log_path: audit_db.to_string_lossy().into_owned(),
            rules: Vec::new(),
            sample_items: Vec::new(),
            issue_items: vec![CleanCandidateItem {
                rule_id: String::from("cache"),
                rule_name: String::from("Cache"),
                path: String::from(r"C:\Users\Public\cache.bin"),
                size_bytes: 1024,
                action: String::from("delete"),
                status: String::from("SKIPPED_LOCKED"),
            }],
        };
        record_audit_log(&audit_db, &report).expect("write migrated audit entry");

        let history = read_audit_history_from(&audit_db).expect("read audit history");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].skipped_locked, 1);
        assert_eq!(history[0].failed, 0);
        assert_eq!(history[0].issue_count, 1);
        assert_eq!(history[0].identity_verified, 2);
        assert_eq!(history[0].identity_mismatches, 3);
        assert_eq!(history[0].skipped_filtered, 5);
        let conn = Connection::open(&audit_db).expect("reopen audit database");
        let recorded_issue: (String, String) = conn
            .query_row(
                "SELECT path, status FROM clean_audit_items WHERE audit_id = ?1",
                [history[0].id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("read skipped item detail");
        assert_eq!(recorded_issue.0, r"C:\Users\Public\cache.bin");
        assert_eq!(recorded_issue.1, "SKIPPED_LOCKED");

        drop(conn);
        std::fs::remove_dir_all(&sandbox).expect("remove audit test directory");
    }

    #[test]
    fn dry_run_and_execute_respect_safelist_and_audit_log() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let sandbox = std::env::temp_dir().join(format!("coreclean_unit_cleaner_{ts}"));
        let junk_dir = sandbox.join("cache");
        std::fs::create_dir_all(&junk_dir).expect("create sandbox dir");

        let f1 = junk_dir.join("shader_01.bin");
        let f2 = junk_dir.join("keep_me.txt");
        std::fs::write(&f1, vec![0xABu8; 2048]).expect("write f1");
        std::fs::write(&f2, vec![0xCDu8; 512]).expect("write f2");

        let audit_db = sandbox.join("audit.sqlite");
        let custom_toml = format!(
            r#"
[[cleaner]]
id = "sandbox_cache"
name = "Sandbox Binary Cache"
category = "System"
description = "Test rule"
default_enabled = true
targets = [
  {{ path = "{}", glob = "*.bin", recursive = true, delete_empty_dirs = false }},
  {{ path = "C:\\Windows\\System32", recursive = true }}
]
"#,
            junk_dir.to_string_lossy().replace('\\', "\\\\")
        );

        // 1. Default Dry-Run mode must NOT delete f1
        let dry_opts = CleanOptions {
            execute: false,
            custom_rules_toml: Some(custom_toml.clone()),
            audit_db_path: Some(audit_db.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let dry_rep = run_cleaner(None, &dry_opts).expect("dry-run succeeds");
        assert!(dry_rep.dry_run);
        assert_eq!(dry_rep.total_matched_files, 1);
        assert_eq!(dry_rep.total_bytes_targeted, 2048);
        assert_eq!(dry_rep.total_bytes_freed, 0);
        assert_eq!(dry_rep.total_blocked_safelist, 1);
        assert!(f1.exists());
        assert!(f2.exists());

        // 2. Explicit execute: true deletes f1 (*.bin), preserves f2 (*.txt), and records SQLite audit row
        let exec_opts = CleanOptions {
            execute: true,
            custom_rules_toml: Some(custom_toml.replace(
                r#"{ path = "C:\\Windows\\System32", recursive = true }"#,
                "",
            )),
            audit_db_path: Some(audit_db.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let exec_rep = run_cleaner(None, &exec_opts).expect("execute succeeds");
        assert!(!exec_rep.dry_run);
        assert_eq!(exec_rep.total_bytes_freed, 2048);
        assert!(!f1.exists());
        assert!(f2.exists());
        assert!(audit_db.exists());
        assert_eq!(exec_rep.total_identity_verified, 1);
        assert_eq!(exec_rep.total_identity_mismatches, 0);

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    fn identity_sandbox(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(1);
        let sandbox = std::env::temp_dir().join(format!("coreclean_identity_{tag}_{stamp}"));
        let cache_dir = sandbox.join("cache");
        std::fs::create_dir_all(&cache_dir).expect("create identity sandbox cache dir");
        (sandbox, cache_dir)
    }

    fn identity_rules_toml(target: &Path) -> String {
        format!(
            r#"
[[cleaner]]
id = "sandbox_identity"
name = "Sandbox Identity Target"
category = "System"
description = "Identity verification test rule"
default_enabled = true
targets = [
  {{ path = "{}", glob = "*.bin", recursive = true, delete_empty_dirs = false }}
]
"#,
            target.to_string_lossy().replace('\\', "\\\\")
        )
    }

    fn single_file_index(volume_root: &Path, file_name: &str, sequence: u16) -> VolumeIndex {
        let mut nodes = vec![FileNode::default(); 7];
        nodes[5] = FileNode {
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE | NODE_FLAG_DIR,
            ..FileNode::default()
        };
        nodes[6] = FileNode {
            parent_frn: 5,
            flags: NODE_FLAG_IN_USE,
            name_offset: 0,
            name_len: file_name.len() as u16,
            sequence,
            ..FileNode::default()
        };
        let root = format!("{}\\", volume_root.display());
        VolumeIndex {
            volume_root: root,
            volume_serial: crate::identity::volume_serial_for_root(r"C:\")
                .expect("read system volume serial"),
            nodes,
            name_arena: file_name.as_bytes().to_vec(),
            total_files: 1,
            total_dirs: 1,
            total_bytes: 1024,
            elapsed_ms: 0,
            journal_id: 0,
            journal_next_usn: 0,
        }
    }

    #[test]
    fn identity_guard_refuses_targets_whose_file_identity_changed_after_the_scan() {
        let (sandbox, cache_dir) = identity_sandbox("changed");
        let target = cache_dir.join("stale.bin");
        std::fs::write(&target, vec![0x5Au8; 1024]).expect("write identity target");
        let audit_db = sandbox.join("audit.sqlite");

        // The scan snapshot claims a different NTFS sequence counter for this path.
        let mut index = single_file_index(&cache_dir, "stale.bin", 0x00FF);
        index.volume_serial = crate::identity::capture_path_identity(&target)
            .expect("capture live identity")
            .volume_serial;

        let report = run_cleaner(
            Some(&mut index),
            &CleanOptions {
                execute: true,
                custom_rules_toml: Some(identity_rules_toml(&cache_dir)),
                audit_db_path: Some(audit_db.to_string_lossy().into_owned()),
                ..Default::default()
            },
        )
        .expect("identity-guarded cleanup succeeds");

        assert!(
            target.exists(),
            "identity mismatch must never delete the file"
        );
        assert_eq!(report.total_bytes_freed, 0);
        assert_eq!(report.total_matched_files, 0);
        assert_eq!(report.total_identity_verified, 0);
        assert_eq!(report.total_identity_mismatches, 1);
        assert_eq!(report.rules.len(), 1);
        assert_eq!(report.rules[0].identity_mismatches, 1);
        assert!(report
            .issue_items
            .iter()
            .any(|item| item.status.starts_with("SKIPPED_IDENTITY_CHANGED")));
        assert!(report.issue_items[0].status.contains("scan volume"));

        let history = read_audit_history_from(&audit_db).expect("read identity audit history");
        assert_eq!(history[0].identity_mismatches, 1);
        let stored = read_audit_issue_items_from(&audit_db, history[0].id)
            .expect("read identity audit items");
        assert!(stored[0].status.starts_with("SKIPPED_IDENTITY_CHANGED"));

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn identity_guard_refuses_paths_that_were_never_part_of_the_mft_scan() {
        let (sandbox, cache_dir) = identity_sandbox("unscanned");
        let target = cache_dir.join("stale.bin");
        std::fs::write(&target, vec![0x11u8; 512]).expect("write unscanned target");

        // The index knows a different file only, so this path was created after the scan.
        let mut index = single_file_index(&cache_dir, "other.bin", 1);
        index.volume_serial = crate::identity::capture_path_identity(&target)
            .expect("capture live identity")
            .volume_serial;

        let report = run_cleaner(
            Some(&mut index),
            &CleanOptions {
                execute: true,
                custom_rules_toml: Some(identity_rules_toml(&cache_dir)),
                audit_db_path: Some(sandbox.join("audit.sqlite").to_string_lossy().into_owned()),
                ..Default::default()
            },
        )
        .expect("unscanned-target cleanup succeeds");

        assert!(target.exists(), "unscanned targets must never be deleted");
        assert_eq!(report.total_bytes_freed, 0);
        assert_eq!(report.total_identity_mismatches, 1);
        assert!(report
            .issue_items
            .iter()
            .any(|item| item.status.starts_with("SKIPPED_UNSCANNED_TARGET")));

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn planned_execute_ignores_new_files_and_rejects_swapped_identity_even_without_mft_index() {
        let (sandbox, cache_dir) = identity_sandbox("toctou_no_index");
        let original = cache_dir.join("original.bin");
        let swapped = cache_dir.join("swapped.bin");
        std::fs::write(&original, vec![0xAAu8; 512]).expect("write original");
        std::fs::write(&swapped, vec![0xBBu8; 512]).expect("write swapped");
        let audit_db = sandbox.join("audit.sqlite");

        let preview_opts = CleanOptions {
            execute: false,
            custom_rules_toml: Some(identity_rules_toml(&cache_dir)),
            audit_db_path: Some(audit_db.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let (preview_report, plan) =
            build_preview_and_plan(None, &preview_opts, true).expect("preview succeeds");
        let token = preview_report
            .plan_token
            .clone()
            .expect("preview emits plan token");
        assert_eq!(preview_report.total_matched_files, 2);

        // Between Dry-Run and Execute:
        // 1) A brand-new file appears in the same target folder.
        let late_comer = cache_dir.join("late_comer.bin");
        std::fs::write(&late_comer, vec![0xCCu8; 512]).expect("write late comer");
        // 2) `swapped.bin` is deleted and recreated with a different NTFS file identity.
        std::fs::remove_file(&swapped).expect("remove swapped");
        std::fs::write(&swapped, vec![0xDDu8; 512]).expect("recreate swapped");

        let mut deleted = Vec::new();
        let exec_report = execute_planned_clean(
            None,
            plan,
            &ExecuteCleanOptions {
                plan_token: token,
                schedule_locked_on_reboot: false,
            },
            |identity| deleted.push(identity),
        )
        .expect("planned execute finishes");

        assert!(!original.exists(), "unchanged planned target is deleted");
        assert_eq!(deleted.len(), 1);
        assert!(
            late_comer.exists(),
            "new file created after dry-run must never be touched"
        );
        assert!(
            swapped.exists(),
            "swapped file with changed NTFS identity must not be deleted even without MFT index"
        );
        assert_eq!(exec_report.total_bytes_freed, 512);
        assert_eq!(exec_report.total_identity_verified, 1);
        assert_eq!(exec_report.total_identity_mismatches, 1);

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn planned_execute_rejects_wrong_token_and_modified_overrides() {
        let (sandbox, cache_dir) = identity_sandbox("plan_binding");
        let target = cache_dir.join("keep_safe.bin");
        std::fs::write(&target, vec![0x22u8; 256]).expect("write target");
        let audit_db = sandbox.join("audit.sqlite");

        let preview_opts = CleanOptions {
            execute: false,
            custom_rules_toml: Some(identity_rules_toml(&cache_dir)),
            audit_db_path: Some(audit_db.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let (_, plan) = build_preview_and_plan(None, &preview_opts, true).expect("preview succeeds");

        // Wrong token must fail before touching disk.
        let wrong_token_err = execute_planned_clean(
            None,
            plan.clone(),
            &ExecuteCleanOptions {
                plan_token: String::from("forged-token"),
                schedule_locked_on_reboot: false,
            },
            |_| panic!("a rejected plan must not report deletions"),
        )
        .expect_err("wrong plan token must fail");
        assert!(wrong_token_err.contains("token"));
        assert!(target.exists());

        // Changing rule overrides after Dry-Run must invalidate the plan.
        crate::rule_overrides::save_override_to(
            &audit_db,
            &RuleOverride {
                rule_id: String::from("sandbox_identity"),
                enabled: Some(false),
                include: Vec::new(),
                exclude: Vec::new(),
                min_size_bytes: None,
                max_size_bytes: None,
                min_age_days: None,
            },
        )
        .expect("save override");
        let stale_override_err = execute_planned_clean(
            None,
            plan.clone(),
            &ExecuteCleanOptions {
                plan_token: plan.plan_token,
                schedule_locked_on_reboot: false,
            },
            |_| panic!("a rejected plan must not report deletions"),
        )
        .expect_err("modified overrides must invalidate plan");
        assert!(stale_override_err.contains("overrides changed"));
        assert!(target.exists());

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn corrupted_override_db_fails_closed_instead_of_ignoring_exclusions() {
        let (sandbox, cache_dir) = identity_sandbox("corrupt_db");
        let target = cache_dir.join("sample.bin");
        std::fs::write(&target, vec![0x33u8; 128]).expect("write target");
        let corrupt_db = sandbox.join("corrupt.sqlite");
        std::fs::write(&corrupt_db, b"not a valid sqlite database").expect("write corrupt db");

        let err = run_cleaner(
            None,
            &CleanOptions {
                execute: true,
                custom_rules_toml: Some(identity_rules_toml(&cache_dir)),
                audit_db_path: Some(corrupt_db.to_string_lossy().into_owned()),
                ..Default::default()
            },
        )
        .expect_err("corrupted override DB must fail closed");
        assert!(
            !err.is_empty(),
            "error must propagate instead of silently dropping overrides"
        );
        assert!(target.exists());

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
