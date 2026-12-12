//! Per-rule scope and exception overrides for the deterministic cleaner.
//!
//! Operators can restrict a rule to explicit include paths, carve out exclude paths, and bound the
//! file size or age the rule is allowed to touch. Overrides live in the same SQLite database as the
//! audit history, are validated before they are stored, and can never widen access past the
//! compile-time hardcoded safelist.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::cleaner::canonicalize_win_path;

/// SQLite table holding the per-rule overrides.
pub const RULE_OVERRIDES_TABLE: &str = "rule_overrides";
/// Maximum include/exclude path entries per rule.
pub const MAX_SCOPE_PATHS: usize = 32;
/// Maximum characters in one include/exclude path.
pub const MAX_SCOPE_PATH_CHARS: usize = 260;
/// Maximum size bound accepted for any rule (1 TiB).
pub const MAX_RULE_SIZE_BYTES: u64 = 1 << 40;
/// Maximum age bound accepted for any rule (100 years).
pub const MAX_RULE_AGE_DAYS: u32 = 36_500;

/// Persisted override for one cleaner rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuleOverride {
    pub rule_id: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub min_size_bytes: Option<u64>,
    #[serde(default)]
    pub max_size_bytes: Option<u64>,
    #[serde(default)]
    pub min_age_days: Option<u32>,
}

impl RuleOverride {
    /// Trims, expands separators, canonicalizes, de-duplicates, and sorts every scope path.
    pub fn normalize(&mut self) {
        self.rule_id = self.rule_id.trim().to_ascii_lowercase();
        self.include = normalize_paths(&self.include);
        self.exclude = normalize_paths(&self.exclude);
    }

    /// Rejects malformed rule ids, relative paths, and inverted size bounds.
    pub fn validate(&self) -> Result<(), String> {
        if self.rule_id.is_empty() {
            return Err(String::from("A rule override needs a rule id."));
        }
        if self.rule_id.len() > 64
            || !self
                .rule_id
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        {
            return Err(format!(
                "Rule id '{}' must contain only ASCII letters, digits, and underscores.",
                self.rule_id
            ));
        }
        for (label, paths) in [("include", &self.include), ("exclude", &self.exclude)] {
            if paths.len() > MAX_SCOPE_PATHS {
                return Err(format!(
                    "Rule '{}' accepts at most {MAX_SCOPE_PATHS} {label} paths.",
                    self.rule_id
                ));
            }
            for path in paths {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    return Err(format!(
                        "Rule '{}' has an empty {label} path.",
                        self.rule_id
                    ));
                }
                if trimmed.chars().count() > MAX_SCOPE_PATH_CHARS {
                    return Err(format!(
                        "Rule '{}' has a {label} path longer than {MAX_SCOPE_PATH_CHARS} characters.",
                        self.rule_id
                    ));
                }
                if !is_absolute_win_path(trimmed) {
                    return Err(format!(
                        "Rule '{}' {label} path '{trimmed}' must be an absolute Windows path.",
                        self.rule_id
                    ));
                }
            }
        }
        for (label, value) in [
            ("minimum size", self.min_size_bytes),
            ("maximum size", self.max_size_bytes),
        ] {
            if value.is_some_and(|bytes| bytes > MAX_RULE_SIZE_BYTES) {
                return Err(format!(
                    "Rule '{}' {label} must not exceed {MAX_RULE_SIZE_BYTES} bytes.",
                    self.rule_id
                ));
            }
        }
        if let (Some(min), Some(max)) = (self.min_size_bytes, self.max_size_bytes) {
            if min > max {
                return Err(format!(
                    "Rule '{}' minimum size must not exceed its maximum size.",
                    self.rule_id
                ));
            }
        }
        if self
            .min_age_days
            .is_some_and(|days| days > MAX_RULE_AGE_DAYS)
        {
            return Err(format!(
                "Rule '{}' minimum age must not exceed {MAX_RULE_AGE_DAYS} days.",
                self.rule_id
            ));
        }
        Ok(())
    }
}

/// Effective include/exclude scope and size/age bounds applied to one rule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeFilter {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub min_size_bytes: Option<u64>,
    pub max_size_bytes: Option<u64>,
    pub min_age_days: Option<u32>,
}

impl ScopeFilter {
    /// `true` when no include/exclude path and no size/age bound restricts the rule.
    #[must_use]
    pub fn is_unrestricted(&self) -> bool {
        self.include.is_empty()
            && self.exclude.is_empty()
            && self.min_size_bytes.is_none()
            && self.max_size_bytes.is_none()
            && self.min_age_days.is_none()
    }

    /// `true` when the canonical path sits under at least one include prefix.
    #[must_use]
    pub fn is_included(&self, canonical_path: &str) -> bool {
        self.include.is_empty()
            || self
                .include
                .iter()
                .any(|prefix| path_matches_prefix(canonical_path, prefix))
    }

    /// `true` when the canonical path sits under any exclude prefix.
    #[must_use]
    pub fn is_excluded(&self, canonical_path: &str) -> bool {
        self.exclude
            .iter()
            .any(|prefix| path_matches_prefix(canonical_path, prefix))
    }

    /// `true` when the file size satisfies both bounds.
    #[must_use]
    pub fn size_allowed(&self, size_bytes: u64) -> bool {
        self.min_size_bytes.is_none_or(|min| size_bytes >= min)
            && self.max_size_bytes.is_none_or(|max| size_bytes <= max)
    }

    /// `true` when the file is at least `min_age_days` old; unknown timestamps are rejected.
    #[must_use]
    pub fn age_allowed(&self, modified: Option<SystemTime>) -> bool {
        let Some(days) = self.min_age_days else {
            return true;
        };
        let Some(modified) = modified else {
            return false;
        };
        let minimum = Duration::from_secs(u64::from(days).saturating_mul(86_400));
        match SystemTime::now().duration_since(modified) {
            Ok(age) => age >= minimum,
            Err(_) => false,
        }
    }
}

fn normalize_paths(paths: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = paths
        .iter()
        .map(|path| canonicalize_win_path(path))
        .filter(|path| !path.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();
    normalized
}

fn is_absolute_win_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/'))
        || path.starts_with("\\\\")
        || path.starts_with("//")
}

fn path_matches_prefix(canonical_path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    canonical_path == prefix
        || canonical_path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Creates the override table when the database predates this feature.
pub fn ensure_override_table(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS {RULE_OVERRIDES_TABLE} (
            rule_id TEXT PRIMARY KEY,
            enabled INTEGER,
            include_paths TEXT NOT NULL DEFAULT '',
            exclude_paths TEXT NOT NULL DEFAULT '',
            min_size_bytes INTEGER,
            max_size_bytes INTEGER,
            min_age_days INTEGER,
            updated_unix INTEGER NOT NULL
        );"
    ))
    .map_err(|err| format!("Failed to initialize the cleaner rule override schema: {err}"))
}

fn open_override_db(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("Failed to create the rule override directory: {err}"))?;
    }
    let conn = Connection::open(db_path)
        .map_err(|err| format!("Failed to open the rule override database: {err}"))?;
    ensure_override_table(&conn)?;
    Ok(conn)
}

fn join_paths(paths: &[String]) -> String {
    paths.join("\n")
}

fn split_paths(raw: &str) -> Vec<String> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn opt_i64(value: Option<u64>) -> Option<i64> {
    value.map(|inner| i64::try_from(inner).unwrap_or(i64::MAX))
}

/// Loads every stored override keyed by its lowercase rule id.
pub fn load_overrides_from(db_path: &Path) -> Result<BTreeMap<String, RuleOverride>, String> {
    if !db_path.exists() {
        return Ok(BTreeMap::new());
    }
    let conn = open_override_db(db_path)?;
    let mut statement = conn
        .prepare(&format!(
            "SELECT rule_id, enabled, include_paths, exclude_paths,
                    min_size_bytes, max_size_bytes, min_age_days
             FROM {RULE_OVERRIDES_TABLE}"
        ))
        .map_err(|err| format!("Failed to prepare the rule override query: {err}"))?;
    let rows = statement
        .query_map([], |row| {
            let enabled: Option<i64> = row.get(1)?;
            let min_size: Option<i64> = row.get(4)?;
            let max_size: Option<i64> = row.get(5)?;
            let min_age: Option<i64> = row.get(6)?;
            Ok(RuleOverride {
                rule_id: row.get::<_, String>(0)?.to_ascii_lowercase(),
                enabled: enabled.map(|value| value != 0),
                include: split_paths(&row.get::<_, String>(2)?),
                exclude: split_paths(&row.get::<_, String>(3)?),
                min_size_bytes: min_size.map(|value| value.max(0) as u64),
                max_size_bytes: max_size.map(|value| value.max(0) as u64),
                min_age_days: min_age.map(|value| value.max(0) as u32),
            })
        })
        .map_err(|err| format!("Failed to read the rule overrides: {err}"))?;
    let mut overrides = BTreeMap::new();
    for row in rows {
        let entry = row.map_err(|err| format!("Failed to load a rule override: {err}"))?;
        overrides.insert(entry.rule_id.clone(), entry);
    }
    Ok(overrides)
}

/// Validates and upserts one override.
pub fn save_override_to(db_path: &Path, entry: &RuleOverride) -> Result<RuleOverride, String> {
    let mut normalized = entry.clone();
    normalized.normalize();
    normalized.validate()?;
    let conn = open_override_db(db_path)?;
    let now_unix = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|value| i64::try_from(value.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    conn.execute(
        &format!(
            "INSERT INTO {RULE_OVERRIDES_TABLE} (
                rule_id, enabled, include_paths, exclude_paths,
                min_size_bytes, max_size_bytes, min_age_days, updated_unix
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(rule_id) DO UPDATE SET
                enabled = excluded.enabled,
                include_paths = excluded.include_paths,
                exclude_paths = excluded.exclude_paths,
                min_size_bytes = excluded.min_size_bytes,
                max_size_bytes = excluded.max_size_bytes,
                min_age_days = excluded.min_age_days,
                updated_unix = excluded.updated_unix"
        ),
        params![
            normalized.rule_id,
            normalized.enabled.map(i64::from),
            join_paths(&normalized.include),
            join_paths(&normalized.exclude),
            opt_i64(normalized.min_size_bytes),
            opt_i64(normalized.max_size_bytes),
            normalized.min_age_days.map(i64::from),
            now_unix,
        ],
    )
    .map_err(|err| format!("Failed to store the rule override: {err}"))?;
    Ok(normalized)
}

/// Removes one override, or every override when `rule_id` is `None`.
pub fn clear_overrides_in(db_path: &Path, rule_id: Option<&str>) -> Result<usize, String> {
    if !db_path.exists() {
        return Ok(0);
    }
    let conn = open_override_db(db_path)?;
    match rule_id {
        Some(id) => {
            let normalized = id.trim().to_ascii_lowercase();
            if normalized.is_empty() {
                return Err(String::from("A rule id is required to reset one override."));
            }
            conn.execute(
                &format!("DELETE FROM {RULE_OVERRIDES_TABLE} WHERE rule_id = ?1"),
                params![normalized],
            )
            .map_err(|err| format!("Failed to reset the rule override: {err}"))
        }
        None => conn
            .execute(&format!("DELETE FROM {RULE_OVERRIDES_TABLE}"), [])
            .map_err(|err| format!("Failed to reset the rule overrides: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db_path(tag: &str) -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("coreclean_rules_{tag}_{stamp}.sqlite"))
    }

    #[test]
    fn overrides_round_trip_through_sqlite_with_normalized_paths() {
        let db = temp_db_path("roundtrip");
        let entry = RuleOverride {
            rule_id: String::from("  WINDOWS_USER_TEMP "),
            enabled: Some(false),
            include: vec![
                String::from(r"C:\Users\Example\AppData\Local\Temp\"),
                String::from(r"c:\users\example\appdata\local\temp"),
            ],
            exclude: vec![String::from(r"C:\Users\Example\AppData\Local\Temp\keep")],
            min_size_bytes: Some(4096),
            max_size_bytes: Some(1 << 20),
            min_age_days: Some(7),
        };

        let saved = save_override_to(&db, &entry).expect("override is stored");
        assert_eq!(saved.rule_id, "windows_user_temp");
        assert_eq!(saved.include.len(), 1, "duplicate paths collapse");
        assert_eq!(saved.include[0], r"c:\users\example\appdata\local\temp");

        let loaded = load_overrides_from(&db).expect("overrides reload");
        assert_eq!(loaded.get("windows_user_temp"), Some(&saved));

        let removed = clear_overrides_in(&db, Some("windows_user_temp")).expect("reset works");
        assert_eq!(removed, 1);
        assert!(load_overrides_from(&db)
            .expect("empty overrides")
            .is_empty());
        let _ = std::fs::remove_file(&db);
    }

    #[test]
    fn validation_rejects_relative_paths_and_inverted_size_bounds() {
        let mut relative = RuleOverride {
            rule_id: String::from("windows_user_temp"),
            include: vec![String::from(r"Temp\Sub")],
            ..RuleOverride::default()
        };
        relative.normalize();
        assert!(relative.validate().is_err());

        let inverted = RuleOverride {
            rule_id: String::from("windows_user_temp"),
            min_size_bytes: Some(2048),
            max_size_bytes: Some(1024),
            ..RuleOverride::default()
        };
        assert!(inverted.validate().is_err());

        let mut too_many = RuleOverride {
            rule_id: String::from("windows_user_temp"),
            include: (0..MAX_SCOPE_PATHS + 1)
                .map(|index| format!(r"C:\scope\{index}"))
                .collect(),
            ..RuleOverride::default()
        };
        too_many.normalize();
        assert!(too_many.validate().is_err());

        assert!(RuleOverride {
            rule_id: String::from("bad id!"),
            ..RuleOverride::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn scope_prefixes_match_only_on_directory_boundaries() {
        let filter = ScopeFilter {
            include: vec![String::from(r"c:\temp")],
            exclude: vec![String::from(r"c:\temp\keep")],
            ..ScopeFilter::default()
        };

        assert!(filter.is_included(r"c:\temp\a\b.tmp"));
        assert!(filter.is_included(r"c:\temp"));
        assert!(!filter.is_included(r"c:\temporary\a.tmp"));
        assert!(filter.is_excluded(r"c:\temp\keep\a.tmp"));
        assert!(!filter.is_excluded(r"c:\temp\keeper\a.tmp"));
        assert!(ScopeFilter::default().is_unrestricted());
        assert!(!filter.is_unrestricted());
    }

    #[test]
    fn size_and_age_bounds_filter_candidates_deterministically() {
        let filter = ScopeFilter {
            min_size_bytes: Some(1024),
            max_size_bytes: Some(4096),
            min_age_days: Some(2),
            ..ScopeFilter::default()
        };
        assert!(!filter.size_allowed(1023));
        assert!(filter.size_allowed(1024));
        assert!(filter.size_allowed(4096));
        assert!(!filter.size_allowed(4097));

        let now = SystemTime::now();
        assert!(filter.age_allowed(Some(now - Duration::from_secs(3 * 86_400))));
        assert!(!filter.age_allowed(Some(now - Duration::from_secs(86_400 / 2))));
        assert!(!filter.age_allowed(None), "unknown timestamps are rejected");
        assert!(ScopeFilter::default().age_allowed(None));
    }
}
