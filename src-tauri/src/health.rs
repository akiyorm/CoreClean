//! Volume health panel data and disk fill-rate projection.
//!
//! Historical used-space samples live in the embedded SQLite database. The projection
//! fits a least-squares line over the stored samples and reports the estimated time
//! range until the volume is full, or an explicit "Stable / Decreasing" /
//! "Insufficient history" status when a growth estimate cannot be trusted.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::Serialize;

use crate::incremental::UsnJournalData;

/// SQLite table holding historical used-space samples.
pub const VOLUME_USAGE_TABLE: &str = "volume_usage_snapshots";

/// Minimum wall-clock spacing between two recorded samples for one volume.
pub const MIN_SAMPLE_SPACING_SECONDS: i64 = 3_600;

/// Number of most recent samples kept per volume.
pub const MAX_SAMPLES_PER_VOLUME: usize = 240;
const USAGE_BUSY_TIMEOUT: Duration = Duration::from_secs(2);

/// One recorded volume usage sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageSample {
    pub captured_unix: i64,
    pub used_bytes: u64,
    pub total_bytes: u64,
}

/// Least-squares growth estimate derived from historical usage samples.
#[derive(Debug, Clone, PartialEq)]
pub struct FillProjection {
    pub status: &'static str,
    pub summary: String,
    pub bytes_per_day: i64,
    pub estimated_min_days: Option<f64>,
    pub estimated_max_days: Option<f64>,
    pub basis_samples: usize,
    pub basis_days: f64,
}

/// Scan/index facts needed to describe the MFT and USN journal health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexHealthInput {
    pub indexed_bytes: u64,
    pub total_files: u64,
    pub total_dirs: u64,
    pub scan_elapsed_ms: u64,
    pub journal_id: u64,
    pub journal_next_usn: i64,
    pub last_scan_unix: i64,
}

/// Serializable payload rendered by the Volume Health HUD panel.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeHealth {
    pub volume: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub indexed_bytes: u64,
    pub overhead_bytes: u64,
    pub mft_status: String,
    pub journal_status: String,
    pub journal_health: String,
    pub index_age_seconds: i64,
    pub last_scan_unix: i64,
    pub fill_rate_bytes_per_day: i64,
    pub fill_projection: String,
    pub fill_projection_status: String,
    pub snapshot_basis: usize,
}

/// Returns the current Unix timestamp in seconds.
#[must_use]
pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

/// Formats a byte count for the English HUD strings.
#[must_use]
pub fn format_bytes_human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Projects how long the remaining free space lasts at the observed net growth rate.
#[must_use]
pub fn project_fill(samples: &[UsageSample], capacity_bytes: u64) -> FillProjection {
    if samples.len() < 2 {
        return FillProjection {
            status: "Insufficient history",
            summary: String::from("Insufficient history (fewer than two volume snapshots)."),
            bytes_per_day: 0,
            estimated_min_days: None,
            estimated_max_days: None,
            basis_samples: samples.len(),
            basis_days: 0.0,
        };
    }
    let first_time = samples[0].captured_unix;
    let points: Vec<(f64, f64)> = samples
        .iter()
        .map(|sample| {
            (
                (sample.captured_unix - first_time) as f64 / 86_400.0,
                sample.used_bytes as f64,
            )
        })
        .collect();
    let count = points.len() as f64;
    let mean_x = points.iter().map(|(x, _)| x).sum::<f64>() / count;
    let mean_y = points.iter().map(|(_, y)| y).sum::<f64>() / count;
    let mut numerator = 0.0;
    let mut denominator = 0.0;
    for (x, y) in &points {
        numerator += (x - mean_x) * (y - mean_y);
        denominator += (x - mean_x) * (x - mean_x);
    }
    let basis_days = points.last().map(|(x, _)| *x).unwrap_or(0.0).max(0.0);
    if denominator <= f64::EPSILON || basis_days <= 0.0 {
        return FillProjection {
            status: "Insufficient history",
            summary: format!(
                "Insufficient history ({} snapshots span less than a day).",
                samples.len()
            ),
            bytes_per_day: 0,
            estimated_min_days: None,
            estimated_max_days: None,
            basis_samples: samples.len(),
            basis_days,
        };
    }
    let slope = numerator / denominator;
    let bytes_per_day = slope.round() as i64;
    if slope <= 0.0 {
        return FillProjection {
            status: "Stable / Decreasing",
            summary: format!(
                "Stable / Decreasing (based on {} snapshots over {:.1} days).",
                samples.len(),
                basis_days
            ),
            bytes_per_day,
            estimated_min_days: None,
            estimated_max_days: None,
            basis_samples: samples.len(),
            basis_days,
        };
    }
    let latest_used = samples
        .last()
        .map_or(0.0, |sample| sample.used_bytes as f64);
    let remaining = (capacity_bytes as f64 - latest_used).max(0.0);
    let days = remaining / slope;
    let min_days = days * 0.8;
    let max_days = days * 1.2;
    FillProjection {
        status: "Projected",
        summary: format!(
            "About {:.0}–{:.0} days until full · {}/day · basis: {} snapshots over {:.1} days.",
            min_days,
            max_days,
            format_bytes_human(bytes_per_day.unsigned_abs()),
            samples.len(),
            basis_days
        ),
        bytes_per_day,
        estimated_min_days: Some(min_days),
        estimated_max_days: Some(max_days),
        basis_samples: samples.len(),
        basis_days,
    }
}

fn journal_health(
    index: Option<&IndexHealthInput>,
    journal: Option<&UsnJournalData>,
) -> &'static str {
    let Some(journal) = journal else {
        return "unavailable";
    };
    let Some(index) = index else {
        return "full-scan-required";
    };
    if journal.journal_id == 0 || index.journal_id == 0 {
        return "no-journal";
    }
    if journal.journal_id != index.journal_id {
        return "wrapped";
    }
    if index.journal_next_usn < journal.first_usn {
        return "wrapped";
    }
    if index.journal_next_usn > journal.next_usn {
        return "full-scan-required";
    }
    "active"
}

fn journal_status_text(health: &str, journal: Option<&UsnJournalData>) -> String {
    match (health, journal) {
        ("active", Some(journal)) => format!(
            "USN Journal active · cursor {}/{}",
            journal.first_usn.max(0),
            journal.next_usn.max(0)
        ),
        ("wrapped", _) => {
            String::from("USN Journal wrapped past the saved cursor · full rescan required.")
        }
        ("full-scan-required", Some(_)) => String::from(
            "USN Journal cursor is unavailable or ahead of the volume · full rescan required.",
        ),
        ("full-scan-required", None) => {
            String::from("USN Journal is not indexed yet · run a scan to capture its cursor.")
        }
        ("no-journal", _) => String::from(
            "No NTFS USN Journal is configured for this volume · incremental sync unavailable.",
        ),
        _ => String::from("USN Journal unavailable · Administrator privileges required."),
    }
}

/// Builds the complete Volume Health payload for the HUD.
#[must_use]
pub fn build_volume_health(
    volume: &str,
    total_bytes: u64,
    free_bytes: u64,
    index: Option<&IndexHealthInput>,
    journal: Option<&UsnJournalData>,
    samples: &[UsageSample],
    now_unix: i64,
) -> VolumeHealth {
    let free_bytes = free_bytes.min(total_bytes);
    let used_bytes = total_bytes.saturating_sub(free_bytes);
    let indexed_bytes = index.map_or(0, |input| input.indexed_bytes);
    let projection = project_fill(samples, total_bytes);
    let health = journal_health(index, journal);
    let last_scan_unix = index.map_or(0, |input| input.last_scan_unix);
    let index_age_seconds = if last_scan_unix > 0 {
        (now_unix - last_scan_unix).max(0)
    } else {
        -1
    };
    let mft_status = match index {
        Some(input) => format!(
            "MFT accessible · {} files, {} folders indexed in {} ms",
            input.total_files, input.total_dirs, input.scan_elapsed_ms
        ),
        None => String::from("MFT not indexed yet · run a scan to read the raw $MFT."),
    };
    VolumeHealth {
        volume: volume.to_string(),
        total_bytes,
        used_bytes,
        free_bytes,
        indexed_bytes,
        overhead_bytes: used_bytes.saturating_sub(indexed_bytes),
        mft_status,
        journal_status: journal_status_text(health, journal),
        journal_health: health.to_string(),
        index_age_seconds,
        last_scan_unix,
        fill_rate_bytes_per_day: projection.bytes_per_day,
        fill_projection: projection.summary,
        fill_projection_status: projection.status.to_string(),
        snapshot_basis: projection.basis_samples,
    }
}

fn default_db_path() -> PathBuf {
    crate::cleaner::default_audit_db_path()
}

fn open_db(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("Failed to create the volume health folder: {error}"))?;
    }
    let connection = Connection::open(db_path)
        .map_err(|error| format!("Failed to open the volume health database: {error}"))?;
    connection.busy_timeout(USAGE_BUSY_TIMEOUT)
        .map_err(|error| format!("Failed to set the volume health database timeout: {error}"))?;
    let journal_mode: String = connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .map_err(|error| format!("Failed to enable WAL for volume usage samples: {error}"))?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(String::from("The volume usage database could not enter WAL mode."));
    }
    connection
        .execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {VOLUME_USAGE_TABLE} (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                volume_root TEXT NOT NULL,
                captured_unix INTEGER NOT NULL,
                used_bytes INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_volume_usage_volume
                ON {VOLUME_USAGE_TABLE} (volume_root, captured_unix);"
        ))
        .map_err(|error| format!("Failed to initialize the volume health schema: {error}"))?;
    Ok(connection)
}

/// Records one usage sample unless the previous sample for this volume is too recent.
pub fn record_usage_sample_in(
    db_path: &Path,
    volume: &str,
    total_bytes: u64,
    free_bytes: u64,
    now_unix: i64,
) -> Result<bool, String> {
    let (volume, _) = crate::mft::normalize_volume_spec(volume)?;
    let mut connection = open_db(db_path)?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| format!("Failed to start a volume usage transaction: {error}"))?;
    let last: Option<i64> = transaction
        .query_row(
            &format!("SELECT captured_unix FROM {VOLUME_USAGE_TABLE}
                      WHERE volume_root = ?1 ORDER BY captured_unix DESC, id DESC LIMIT 1"),
            params![volume],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| format!("Failed to read the latest volume usage sample: {error}"))?;
    if last.is_some_and(|captured| now_unix.saturating_sub(captured) < MIN_SAMPLE_SPACING_SECONDS) {
        return Ok(false);
    }
    let used_bytes =
        i64::try_from(total_bytes.saturating_sub(free_bytes.min(total_bytes))).unwrap_or(i64::MAX);
    transaction
        .execute(
            &format!(
                "INSERT INTO {VOLUME_USAGE_TABLE} (volume_root, captured_unix, used_bytes, total_bytes)
                 VALUES (?1, ?2, ?3, ?4)"
            ),
            params![
                volume,
                now_unix,
                used_bytes,
                i64::try_from(total_bytes).unwrap_or(i64::MAX)
            ],
        )
        .map_err(|error| format!("Failed to record the volume usage sample: {error}"))?;
    transaction
        .execute(
            &format!(
                "DELETE FROM {VOLUME_USAGE_TABLE} WHERE volume_root = ?1 AND id NOT IN (
                    SELECT id FROM {VOLUME_USAGE_TABLE} WHERE volume_root = ?1
                    ORDER BY captured_unix DESC, id DESC LIMIT {MAX_SAMPLES_PER_VOLUME}
                )"
            ),
            params![volume],
        )
        .map_err(|error| format!("Failed to prune old volume usage samples: {error}"))?;
    transaction.commit()
        .map_err(|error| format!("Failed to commit the volume usage sample: {error}"))?;
    Ok(true)
}

/// Loads the historical usage samples of one volume, oldest first.
pub fn load_usage_samples_in(db_path: &Path, volume: &str) -> Result<Vec<UsageSample>, String> {
    let (volume, _) = crate::mft::normalize_volume_spec(volume)?;
    if !db_path.exists() {
        return Ok(Vec::new());
    }
    let connection = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| format!("Failed to open volume usage history: {error}"))?;
    connection.busy_timeout(USAGE_BUSY_TIMEOUT)
        .map_err(|error| format!("Failed to set the volume health database timeout: {error}"))?;
    let has_samples: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        [VOLUME_USAGE_TABLE],
        |row| row.get(0),
    ).map_err(|error| format!("Failed to check volume usage history: {error}"))?;
    if !has_samples {
        return Ok(Vec::new());
    }
    let mut statement = connection
        .prepare(&format!(
            "SELECT captured_unix, used_bytes, total_bytes FROM {VOLUME_USAGE_TABLE}
             WHERE volume_root = ?1 ORDER BY captured_unix DESC, id DESC LIMIT {MAX_SAMPLES_PER_VOLUME}"
        ))
        .map_err(|error| format!("Failed to read volume usage samples: {error}"))?;
    let rows = statement
        .query_map(params![volume], |row| {
            Ok(UsageSample {
                captured_unix: row.get(0)?,
                used_bytes: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                total_bytes: u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
            })
        })
        .map_err(|error| format!("Failed to query volume usage samples: {error}"))?;
    let mut samples = rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Failed to decode volume usage samples: {error}"))?;
    samples.reverse();
    Ok(samples)
}

/// Records one usage sample in the default CoreClean database.
pub fn record_usage_sample(
    volume: &str,
    total_bytes: u64,
    free_bytes: u64,
) -> Result<bool, String> {
    record_usage_sample_in(
        &default_db_path(),
        volume,
        total_bytes,
        free_bytes,
        unix_now(),
    )
}

/// Loads the usage samples of one volume from the default CoreClean database.
pub fn load_usage_samples(volume: &str) -> Result<Vec<UsageSample>, String> {
    load_usage_samples_in(&default_db_path(), volume)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const GIB: u64 = 1024 * 1024 * 1024;

    fn sample(days: i64, used: u64) -> UsageSample {
        UsageSample {
            captured_unix: 1_700_000_000 + days * 86_400,
            used_bytes: used,
            total_bytes: 100 * GIB,
        }
    }

    fn sandbox_db(tag: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("coreclean_health_{tag}_{stamp}"));
        std::fs::create_dir_all(&dir).expect("create health sandbox");
        dir.join("audit_history.sqlite")
    }

    #[test]
    fn projection_reports_insufficient_history_for_missing_or_single_samples() {
        let empty = project_fill(&[], 100 * GIB);
        assert_eq!(empty.status, "Insufficient history");
        assert_eq!(empty.basis_samples, 0);

        let single = project_fill(&[sample(0, 40 * GIB)], 100 * GIB);
        assert_eq!(single.status, "Insufficient history");
        assert_eq!(single.estimated_min_days, None);

        let same_day = project_fill(&[sample(0, 40 * GIB), sample(0, 41 * GIB)], 100 * GIB);
        assert_eq!(same_day.status, "Insufficient history");
    }

    #[test]
    fn projection_reports_stable_and_decreasing_volumes() {
        let flat = project_fill(
            &[
                sample(0, 40 * GIB),
                sample(1, 40 * GIB),
                sample(2, 40 * GIB),
            ],
            100 * GIB,
        );
        assert_eq!(flat.status, "Stable / Decreasing");
        assert_eq!(flat.bytes_per_day, 0);

        let shrinking = project_fill(
            &[
                sample(0, 50 * GIB),
                sample(2, 46 * GIB),
                sample(4, 42 * GIB),
            ],
            100 * GIB,
        );
        assert_eq!(shrinking.status, "Stable / Decreasing");
        assert!(shrinking.bytes_per_day < 0);
        assert!(shrinking.summary.contains("Stable / Decreasing"));
    }

    #[test]
    fn projection_estimates_a_time_range_for_growing_volumes() {
        let projection = project_fill(
            &[
                sample(0, 40 * GIB),
                sample(5, 45 * GIB),
                sample(10, 50 * GIB),
            ],
            100 * GIB,
        );
        assert_eq!(projection.status, "Projected");
        assert_eq!(projection.bytes_per_day, GIB as i64);
        let min = projection.estimated_min_days.expect("minimum range");
        let max = projection.estimated_max_days.expect("maximum range");
        assert!((min - 40.0).abs() < 1.0, "expected ~40 days, got {min}");
        assert!((max - 60.0).abs() < 1.0, "expected ~60 days, got {max}");
        assert!(projection.summary.contains("basis: 3 snapshots"));
    }

    #[test]
    fn volume_health_reports_journal_health_and_unindexed_overhead() {
        let samples = [sample(0, 40 * GIB), sample(10, 50 * GIB)];
        let index = IndexHealthInput {
            indexed_bytes: 45 * GIB,
            total_files: 1_000,
            total_dirs: 100,
            scan_elapsed_ms: 320,
            journal_id: 7,
            journal_next_usn: 1_024,
            last_scan_unix: 1_700_000_500,
        };
        let journal = UsnJournalData {
            journal_id: 7,
            first_usn: 512,
            next_usn: 2_048,
            ..UsnJournalData::default()
        };
        let health = build_volume_health(
            "C:\\",
            100 * GIB,
            30 * GIB,
            Some(&index),
            Some(&journal),
            &samples,
            1_700_000_900,
        );
        assert_eq!(health.used_bytes, 70 * GIB);
        assert_eq!(health.free_bytes, 30 * GIB);
        assert_eq!(health.overhead_bytes, 25 * GIB);
        assert_eq!(health.journal_health, "active");
        assert_eq!(health.index_age_seconds, 400);
        assert!(health.mft_status.contains("MFT accessible"));
        assert_eq!(health.fill_projection_status, "Projected");
        assert_eq!(health.snapshot_basis, 2);

        let wrapped = build_volume_health(
            "C:\\",
            100 * GIB,
            30 * GIB,
            Some(&index),
            Some(&UsnJournalData {
                journal_id: 7,
                first_usn: 4_096,
                next_usn: 8_192,
                ..UsnJournalData::default()
            }),
            &samples,
            1_700_000_900,
        );
        assert_eq!(wrapped.journal_health, "wrapped");
        assert!(wrapped.journal_status.contains("wrapped"));

        let unindexed =
            build_volume_health("C:\\", 100 * GIB, 30 * GIB, None, None, &[], 1_700_000_900);
        assert_eq!(unindexed.journal_health, "unavailable");
        assert_eq!(unindexed.index_age_seconds, -1);
        assert_eq!(
            unindexed.overhead_bytes,
            70 * GIB,
            "without an index the full used space is unindexed overhead"
        );
        assert_eq!(unindexed.fill_projection_status, "Insufficient history");
    }

    #[test]
    fn forecast_spacing_is_hourly_even_when_usage_changes() {
        let db = sandbox_db("samples");
        let start = 1_700_000_000;
        assert!(record_usage_sample_in(&db, "C:\\", 100 * GIB, 60 * GIB, start).expect("record"));
        assert!(
            !record_usage_sample_in(&db, "c:", 100 * GIB, 58 * GIB, start + 3_599)
                .expect("enforce hourly spacing"),
            "a change in usage must not bypass the hourly spacing"
        );
        assert!(
            record_usage_sample_in(&db, "C:\\", 100 * GIB, 60 * GIB, start + 3_600)
                .expect("record an unchanged hourly value for the forecast")
        );

        let samples = load_usage_samples_in(&db, "C:\\").expect("load");
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].used_bytes, 40 * GIB);
        assert_eq!(samples[1].used_bytes, 40 * GIB);
        assert_eq!(samples[1].captured_unix - samples[0].captured_unix, 3_600);
        assert!(load_usage_samples_in(&db, "D:\\")
            .expect("load empty")
            .is_empty());

        let _ = std::fs::remove_dir_all(db.parent().expect("sandbox parent"));
    }

    #[test]
    fn hourly_insert_and_retention_roll_back_together() {
        let db = sandbox_db("rollback");
        let conn = open_db(&db).unwrap();
        let start = 1_700_000_000;
        let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0)).unwrap();
        let timeout_ms: i64 = conn.query_row("PRAGMA busy_timeout", [], |row| row.get(0)).unwrap();
        assert_eq!(journal_mode, "wal");
        assert_eq!(timeout_ms, USAGE_BUSY_TIMEOUT.as_millis() as i64);
        for hour in 0..MAX_SAMPLES_PER_VOLUME as i64 {
            conn.execute(
                "INSERT INTO volume_usage_snapshots (volume_root, captured_unix, used_bytes, total_bytes)
                 VALUES (?1, ?2, 40, 100)",
                params!["C:\\", start + hour * MIN_SAMPLE_SPACING_SECONDS],
            ).unwrap();
        }
        assert!(record_usage_sample_in(&db, "D:\\", 100, 50, start).unwrap());
        conn.execute_batch(
            "CREATE TRIGGER fail_prune BEFORE DELETE ON volume_usage_snapshots
             BEGIN SELECT RAISE(ABORT, 'verify sample rollback'); END;",
        ).unwrap();
        let next = start + MAX_SAMPLES_PER_VOLUME as i64 * MIN_SAMPLE_SPACING_SECONDS;
        assert!(record_usage_sample_in(&db, "C:\\", 100, 58, next).is_err());
        let kept = load_usage_samples_in(&db, "C:\\").unwrap();
        assert_eq!(kept.len(), MAX_SAMPLES_PER_VOLUME);
        assert_eq!(kept[0].captured_unix, start);
        assert_eq!(kept.last().unwrap().captured_unix, next - MIN_SAMPLE_SPACING_SECONDS);
        conn.execute_batch("DROP TRIGGER fail_prune").unwrap();
        assert!(record_usage_sample_in(&db, "C:\\", 100, 58, next).unwrap());
        let kept = load_usage_samples_in(&db, "C:\\").unwrap();
        assert_eq!(kept.len(), MAX_SAMPLES_PER_VOLUME);
        assert_eq!(kept[0].captured_unix, start + MIN_SAMPLE_SPACING_SECONDS);
        assert_eq!(kept.last().unwrap().captured_unix, next);
        assert_eq!(load_usage_samples_in(&db, "D:\\").unwrap().len(), 1);
        drop(conn);
        std::fs::remove_dir_all(db.parent().unwrap()).unwrap();
    }
}
