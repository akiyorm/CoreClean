//! Deterministic BleachBit-grade TOML rule engine, compile-time Hardcoded Safelist,
//! process-guarded SQLite VACUUM, and SQLite audit logger.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_SHARING_VIOLATION, HANDLE};
use windows::Win32::Storage::FileSystem::{
    DeleteFileW, MoveFileExW, RemoveDirectoryW, MOVEFILE_DELAY_UNTIL_REBOOT,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

use crate::ipc_types::{APP_NAME, APP_VERSION};
use crate::mft::{VolumeIndex, NODE_FLAG_JUNK, NTFS_ROOT_FRN};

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
    pub name: String,
    pub category: String,
    pub description: String,
    #[serde(default = "default_true")]
    pub default_enabled: bool,
    #[serde(default)]
    pub targets: Vec<CleanerTarget>,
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
    #[serde(default = "default_action_delete")]
    pub action: String,
    #[serde(default)]
    pub process_guard: Option<String>,
}

const fn default_true() -> bool {
    true
}

fn default_action_delete() -> String {
    String::from("delete")
}

/// Options controlling clean evaluation and execution.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CleanOptions {
    /// Must be explicitly `true` to modify or delete files; defaults to `false` (Dry-Run).
    #[serde(default)]
    pub execute: bool,
    /// Optional subset of rule IDs to evaluate. Empty means all `default_enabled` rules.
    #[serde(default)]
    pub rule_ids: Vec<String>,
    /// Queue locked files (`ERROR_SHARING_VIOLATION`) via `MoveFileExW` on reboot.
    #[serde(default)]
    pub schedule_locked_on_reboot: bool,
    /// Optional override directory for rules/audit DB (used for isolated testing).
    #[serde(default)]
    pub custom_rules_toml: Option<String>,
    /// Optional custom SQLite audit database path.
    #[serde(default)]
    pub audit_db_path: Option<String>,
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
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CleanReport {
    pub dry_run: bool,
    pub total_matched_files: u64,
    pub total_bytes_targeted: u64,
    pub total_bytes_freed: u64,
    pub total_skipped_locked: u64,
    pub total_failed: u64,
    pub total_blocked_safelist: u64,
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

    for &prefix in HARDCODED_SAFELIST_PREFIXES {
        if canon == prefix {
            return true;
        }
        if canon.starts_with(prefix) && canon.as_bytes().get(prefix.len()) == Some(&b'\\') {
            return true;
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
                if let Ok(val) = std::env::var(var_name) {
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

/// Simple case-insensitive glob matcher supporting `*` and `?` wildcards.
#[must_use]
pub fn glob_matches_ci(pattern: &str, candidate: &str) -> bool {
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

/// Evaluates rules against an optional [`VolumeIndex`] (marking `NODE_FLAG_JUNK` on matched nodes)
/// or directly against resolved filesystem targets when running standalone CLI sandbox cleanups.
pub fn run_cleaner(
    mut index: Option<&mut VolumeIndex>,
    options: &CleanOptions,
) -> Result<CleanReport, String> {
    let start_time = Instant::now();
    let ruleset = load_cleaner_ruleset(options.custom_rules_toml.as_deref())?;
    let active_procs = running_process_names();

    let selected_ids: HashSet<String> = options
        .rule_ids
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mft_path_lookup = index.as_deref().map(MftPathLookup::new);

    let mut rule_summaries = Vec::new();
    let mut sample_items = Vec::new();
    let mut issue_items = Vec::new();
    let mut total_matched_files: u64 = 0;
    let mut total_bytes_targeted: u64 = 0;
    let mut total_bytes_freed: u64 = 0;
    let mut total_skipped_locked: u64 = 0;
    let mut total_failed: u64 = 0;
    let mut total_blocked_safelist: u64 = 0;

    for rule in &ruleset.cleaner {
        let enabled = if selected_ids.is_empty() {
            rule.default_enabled
        } else {
            selected_ids.contains(&rule.id.to_ascii_lowercase())
        };
        if !enabled {
            continue;
        }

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
        };

        for target in &rule.targets {
            let expanded = expand_env_vars(&target.path);
            if expanded.contains('%') {
                // Unresolved environment variable on this host; skip safely.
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

            let target_path = PathBuf::from(&expanded);
            if !target_path.exists() {
                continue;
            }

            if target.action.eq_ignore_ascii_case("vacuum") {
                evaluate_vacuum_target(
                    rule,
                    target,
                    &target_path,
                    &active_procs,
                    options.execute,
                    &mut summary,
                    &mut CleanItemLists {
                        sample_items: &mut sample_items,
                        issue_items: &mut issue_items,
                    },
                );
                continue;
            }

            let mut candidate_files: Vec<PathBuf> = Vec::new();
            let mut candidate_dirs: Vec<PathBuf> = Vec::new();
            collect_target_entries(
                &target_path,
                target.glob.as_deref(),
                target.recursive,
                target.delete_empty_dirs,
                &mut candidate_files,
                &mut candidate_dirs,
                &mut summary,
            );

            for file_path in candidate_files {
                let file_str = file_path.to_string_lossy().into_owned();
                if is_safelisted_path(&file_str) {
                    summary.blocked_safelist += 1;
                    continue;
                }

                let canon = canonicalize_win_path(&file_str);
                if let (Some(idx_mut), Some(path_lookup)) =
                    (index.as_deref_mut(), mft_path_lookup.as_ref())
                {
                    if let Some(node_idx) = path_lookup.find_node(idx_mut, &canon) {
                        if let Some(node) = idx_mut.nodes.get_mut(node_idx) {
                            node.flags |= NODE_FLAG_JUNK;
                        }
                    }
                }

                let file_size = std::fs::metadata(&file_path).map(|m| m.len()).unwrap_or(0);
                summary.matched_files += 1;
                summary.bytes_targeted = summary.bytes_targeted.saturating_add(file_size);

                let status = if !options.execute {
                    String::from("DRY_RUN_READY")
                } else {
                    match delete_file_win32(&file_path, options.schedule_locked_on_reboot) {
                        DeleteOutcome::Deleted => {
                            summary.bytes_freed = summary.bytes_freed.saturating_add(file_size);
                            String::from("DELETED")
                        }
                        DeleteOutcome::ScheduledReboot => {
                            summary.skipped_locked += 1;
                            String::from("SCHEDULED_REBOOT")
                        }
                        DeleteOutcome::SkippedLocked => {
                            summary.skipped_locked += 1;
                            String::from("SKIPPED_LOCKED")
                        }
                        DeleteOutcome::Failed(msg) => {
                            summary.failed += 1;
                            format!("ERROR: {msg}")
                        }
                    }
                };

                let item = CleanCandidateItem {
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    path: file_str,
                    size_bytes: file_size,
                    action: String::from("delete"),
                    status,
                };
                if item.status == "SKIPPED_LOCKED"
                    || item.status == "SCHEDULED_REBOOT"
                    || item.status.starts_with("ERROR:")
                {
                    issue_items.push(item.clone());
                }
                if sample_items.len() < 120 {
                    sample_items.push(item);
                }
            }

            if options.execute && target.delete_empty_dirs {
                // Remove deepest empty subdirectories first.
                candidate_dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
                for dir in candidate_dirs {
                    let dir_str = dir.to_string_lossy();
                    if !is_safelisted_path(&dir_str) {
                        let _ = remove_empty_dir_win32(&dir);
                    }
                }
            }
        }

        total_matched_files += summary.matched_files;
        total_bytes_targeted += summary.bytes_targeted;
        total_bytes_freed += summary.bytes_freed;
        total_skipped_locked += summary.skipped_locked;
        total_failed += summary.failed;
        total_blocked_safelist += summary.blocked_safelist;
        rule_summaries.push(summary);
    }

    let elapsed_ms = u64::try_from(start_time.elapsed().as_millis()).unwrap_or(u64::MAX);
    let audit_path = resolve_audit_db_path(options.audit_db_path.as_deref());

    let mut report = CleanReport {
        dry_run: !options.execute,
        total_matched_files,
        total_bytes_targeted,
        total_bytes_freed,
        total_skipped_locked,
        total_failed,
        total_blocked_safelist,
        elapsed_ms,
        audit_log_path: audit_path.to_string_lossy().into_owned(),
        rules: rule_summaries,
        sample_items,
        issue_items,
    };

    if let Err(err) = record_audit_log(&audit_path, &report) {
        report.audit_log_path = format!("audit_log_skipped ({err})");
    }

    Ok(report)
}

fn evaluate_vacuum_target(
    rule: &CleanerRule,
    target: &CleanerTarget,
    db_path: &Path,
    active_procs: &HashSet<String>,
    execute: bool,
    summary: &mut RuleCleanSummary,
    items: &mut CleanItemLists<'_>,
) {
    let path_str = db_path.to_string_lossy().into_owned();
    if is_safelisted_path(&path_str) || !db_path.is_file() {
        return;
    }

    if let Some(ref proc_name) = target.process_guard {
        if active_procs.contains(&proc_name.to_ascii_lowercase()) {
            summary.skipped_locked += 1;
            let item = CleanCandidateItem {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                path: path_str,
                size_bytes: 0,
                action: String::from("vacuum"),
                status: format!("SKIPPED_ACTIVE_PROCESS ({proc_name})"),
            };
            items.issue_items.push(item.clone());
            if items.sample_items.len() < 120 {
                items.sample_items.push(item);
            }
            return;
        }
    }

    let before_size = std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0);
    summary.matched_files += 1;

    let status = if !execute {
        String::from("DRY_RUN_VACUUM_READY")
    } else {
        match Connection::open(db_path).and_then(|conn| conn.execute_batch("VACUUM;")) {
            Ok(()) => {
                let after_size = std::fs::metadata(db_path)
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
        }
    };

    let item = CleanCandidateItem {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        path: path_str,
        size_bytes: before_size,
        action: String::from("vacuum"),
        status,
    };
    if item.status.starts_with("SKIPPED_SQLITE_LOCKED") {
        items.issue_items.push(item.clone());
    }
    if items.sample_items.len() < 120 {
        items.sample_items.push(item);
    }
}

fn collect_target_entries(
    root: &Path,
    glob: Option<&str>,
    recursive: bool,
    collect_dirs: bool,
    files_out: &mut Vec<PathBuf>,
    dirs_out: &mut Vec<PathBuf>,
    summary: &mut RuleCleanSummary,
) {
    if root.is_file() {
        let name = root.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if glob.is_none_or(|g| glob_matches_ci(g, name)) {
            files_out.push(root.to_path_buf());
        }
        return;
    }

    // Iterative stack traversal (never recursive) for bounded targeted cleanup folders.
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let dir_str = dir.to_string_lossy();
        if is_safelisted_path(&dir_str) {
            summary.blocked_safelist += 1;
            continue;
        }

        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let child_path = entry.path();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if recursive {
                    stack.push((child_path.clone(), depth + 1));
                    if collect_dirs {
                        dirs_out.push(child_path);
                    }
                }
            } else if ft.is_file() {
                let fname = entry.file_name();
                let fname_str = fname.to_string_lossy();
                if glob.is_none_or(|g| glob_matches_ci(g, &fname_str)) {
                    files_out.push(child_path);
                }
            }
        }
    }
}

enum DeleteOutcome {
    Deleted,
    ScheduledReboot,
    SkippedLocked,
    Failed(String),
}

struct CleanItemLists<'a> {
    sample_items: &'a mut Vec<CleanCandidateItem>,
    issue_items: &'a mut Vec<CleanCandidateItem>,
}

fn delete_file_win32(path: &Path, schedule_on_reboot: bool) -> DeleteOutcome {
    let wide: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    match unsafe { DeleteFileW(PCWSTR::from_raw(wide.as_ptr())) } {
        Ok(()) => DeleteOutcome::Deleted,
        Err(err) => {
            let code = err.code().0 as u32;
            let sharing_hresult = ERROR_SHARING_VIOLATION.to_hresult().0 as u32;
            if code == sharing_hresult || code == ERROR_SHARING_VIOLATION.0 {
                if schedule_on_reboot
                    && unsafe {
                        MoveFileExW(
                            PCWSTR::from_raw(wide.as_ptr()),
                            PCWSTR::null(),
                            MOVEFILE_DELAY_UNTIL_REBOOT,
                        )
                    }
                    .is_ok()
                {
                    return DeleteOutcome::ScheduledReboot;
                }
                DeleteOutcome::SkippedLocked
            } else {
                DeleteOutcome::Failed(err.to_string())
            }
        }
    }
}

fn remove_empty_dir_win32(path: &Path) -> bool {
    let wide: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe { RemoveDirectoryW(PCWSTR::from_raw(wide.as_ptr())) }.is_ok()
}

fn resolve_audit_db_path(custom: Option<&str>) -> PathBuf {
    if let Some(p) = custom {
        return PathBuf::from(p);
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(local_app).join(APP_NAME);
        let _ = std::fs::create_dir_all(&dir);
        return dir.join("audit_history.sqlite");
    }
    std::env::temp_dir().join("coreclean_audit_history.sqlite")
}

fn record_audit_log(db_path: &Path, report: &CleanReport) -> Result<(), String> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("Failed to create SQLite audit directory: {err}"))?;
    }
    let mut conn = Connection::open(db_path)
        .map_err(|err| format!("Failed to open SQLite audit database: {err}"))?;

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

    let has_failed_column = {
        let mut statement = conn
            .prepare("PRAGMA table_info(clean_audit_log)")
            .map_err(|err| format!("Failed to inspect SQLite audit schema: {err}"))?;
        let columns = statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|err| format!("Failed to inspect SQLite audit columns: {err}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("Failed to read SQLite audit columns: {err}"))?;
        columns.iter().any(|column| column == "failed_items")
    };
    if !has_failed_column {
        conn.execute_batch(
            "ALTER TABLE clean_audit_log
             ADD COLUMN failed_items INTEGER NOT NULL DEFAULT 0;",
        )
        .map_err(|err| format!("Failed to upgrade SQLite audit schema: {err}"))?;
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

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);

    let transaction = conn
        .transaction()
        .map_err(|err| format!("Failed to begin SQLite audit transaction: {err}"))?;
    transaction
        .execute(
            "INSERT INTO clean_audit_log (
            timestamp_unix, app_version, dry_run, matched_files,
            bytes_targeted, bytes_freed, skipped_locked, failed_items,
            blocked_safelist, elapsed_ms
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
    let conn = Connection::open(db_path)
        .map_err(|err| format!("Failed to open SQLite audit database: {err}"))?;
    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'clean_audit_log'
            )",
            [],
            |row| row.get(0),
        )
        .map_err(|err| format!("Failed to check SQLite audit history: {err}"))?;
    if !has_table {
        return Ok(Vec::new());
    }
    let has_failed_column: bool = conn
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM pragma_table_info('clean_audit_log')
                WHERE name = 'failed_items'
            )",
            [],
            |row| row.get(0),
        )
        .map_err(|err| format!("Failed to inspect SQLite audit history schema: {err}"))?;
    let has_items_table: bool = conn
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'clean_audit_items'
            )",
            [],
            |row| row.get(0),
        )
        .map_err(|err| format!("Failed to inspect SQLite audit item history: {err}"))?;
    let failed_column = if has_failed_column {
        "failed_items"
    } else {
        "0"
    };
    let issue_count_column = if has_items_table {
        "(SELECT COUNT(*) FROM clean_audit_items WHERE audit_id = clean_audit_log.id)"
    } else {
        "0"
    };
    let query = format!(
        "SELECT id, timestamp_unix, dry_run, matched_files, bytes_targeted,
                bytes_freed, skipped_locked, {failed_column}, blocked_safelist, elapsed_ms,
                {issue_count_column}
         FROM clean_audit_log ORDER BY id DESC LIMIT 50"
    );
    let mut statement = conn
        .prepare(&query)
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
                elapsed_ms: row.get::<_, i64>(9)?.max(0) as u64,
                issue_count: row.get::<_, i64>(10)?.max(0) as u64,
            })
        })
        .map_err(|err| format!("Failed to query SQLite audit history: {err}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("Failed to read SQLite audit history: {err}"))
}

/// Reads the individual locked, process-guarded, and failed items for one audit entry.
pub fn read_audit_issue_items(audit_id: i64) -> Result<Vec<AuditIssueEntry>, String> {
    if audit_id <= 0 {
        return Err(String::from("Audit entry ID must be positive."));
    }
    let db_path = resolve_audit_db_path(None);
    if !db_path.exists() {
        return Ok(Vec::new());
    }
    let conn = Connection::open(db_path)
        .map_err(|err| format!("Failed to open SQLite audit database: {err}"))?;
    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'clean_audit_items'
            )",
            [],
            |row| row.get(0),
        )
        .map_err(|err| format!("Failed to inspect SQLite audit items: {err}"))?;
    if !has_table {
        return Ok(Vec::new());
    }
    let mut statement = conn
        .prepare(
            "SELECT rule_id, path, action, status, size_bytes
             FROM clean_audit_items WHERE audit_id = ?1 ORDER BY id",
        )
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
            nodes,
            name_arena: b"Gamesreport.txt".to_vec(),
            total_files: 1,
            total_dirs: 1,
            total_bytes: 0,
            elapsed_ms: 0,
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
    fn parses_embedded_cleaners_toml_cleanly() {
        let ruleset = load_cleaner_ruleset(None).expect("embedded cleaners.toml must parse");
        assert!(ruleset.cleaner.len() >= 6);
        assert!(ruleset.cleaner.iter().any(|r| r.id == "windows_user_temp"));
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
            total_matched_files: 1,
            total_bytes_targeted: 1024,
            total_bytes_freed: 0,
            total_skipped_locked: 1,
            total_failed: 0,
            total_blocked_safelist: 0,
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
            custom_rules_toml: Some(custom_toml),
            audit_db_path: Some(audit_db.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let exec_rep = run_cleaner(None, &exec_opts).expect("execute succeeds");
        assert!(!exec_rep.dry_run);
        assert_eq!(exec_rep.total_bytes_freed, 2048);
        assert!(!f1.exists());
        assert!(f2.exists());
        assert!(audit_db.exists());

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
