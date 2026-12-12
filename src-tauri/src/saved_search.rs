//! User-named saved searches persisted in the embedded SQLite database.
//!
//! Queries are validated and trimmed before they are stored. A label is unique: saving
//! the same label again replaces its query instead of creating a duplicate entry.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

/// SQLite table holding the saved searches.
pub const SAVED_SEARCHES_TABLE: &str = "saved_searches";

/// Maximum accepted label length in characters.
pub const MAX_SAVED_SEARCH_LABEL_CHARS: usize = 60;

/// Maximum accepted query length in characters.
pub const MAX_SAVED_SEARCH_QUERY_CHARS: usize = 256;

/// One persisted saved search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedSearch {
    pub id: i64,
    pub label: String,
    pub query: String,
    pub created_unix: i64,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(0))
        .unwrap_or(0)
}

fn default_db_path() -> PathBuf {
    crate::cleaner::resolve_audit_db_path(None)
}

fn open_db(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("Failed to create the saved search folder: {error}"))?;
    }
    let connection = Connection::open(db_path)
        .map_err(|error| format!("Failed to open the saved search database: {error}"))?;
    connection
        .execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {SAVED_SEARCHES_TABLE} (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL UNIQUE,
                query TEXT NOT NULL,
                created_unix INTEGER NOT NULL
            );"
        ))
        .map_err(|error| format!("Failed to initialize the saved search schema: {error}"))?;
    Ok(connection)
}

/// Trims and validates a label/query pair for storage.
pub fn validate_saved_search(label: &str, query: &str) -> Result<(String, String), String> {
    let label = label.trim();
    let query = query.trim();
    if label.is_empty() {
        return Err(String::from("A saved search needs a label."));
    }
    if label.chars().count() > MAX_SAVED_SEARCH_LABEL_CHARS {
        return Err(format!(
            "Saved search labels are limited to {MAX_SAVED_SEARCH_LABEL_CHARS} characters."
        ));
    }
    if query.is_empty() {
        return Err(String::from("Run a search before saving it."));
    }
    if query.chars().count() > MAX_SAVED_SEARCH_QUERY_CHARS {
        return Err(format!(
            "Saved search queries are limited to {MAX_SAVED_SEARCH_QUERY_CHARS} characters."
        ));
    }
    Ok((label.to_string(), query.to_string()))
}

/// Lists every saved search, newest first.
pub fn list_saved_searches_in(db_path: &Path) -> Result<Vec<SavedSearch>, String> {
    let connection = open_db(db_path)?;
    let mut statement = connection
        .prepare(&format!(
            "SELECT id, label, query, created_unix FROM {SAVED_SEARCHES_TABLE} ORDER BY id DESC"
        ))
        .map_err(|error| format!("Failed to read saved searches: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok(SavedSearch {
                id: row.get(0)?,
                label: row.get(1)?,
                query: row.get(2)?,
                created_unix: row.get(3)?,
            })
        })
        .map_err(|error| format!("Failed to query saved searches: {error}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("Failed to decode saved searches: {error}"))
}

/// Inserts a saved search, or replaces the query of an existing label.
pub fn save_search_in(db_path: &Path, label: &str, query: &str) -> Result<SavedSearch, String> {
    let (label, query) = validate_saved_search(label, query)?;
    let connection = open_db(db_path)?;
    let created_unix = unix_now();
    connection
        .execute(
            &format!(
                "INSERT INTO {SAVED_SEARCHES_TABLE} (label, query, created_unix)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(label) DO UPDATE SET query = excluded.query, created_unix = excluded.created_unix"
            ),
            params![label, query, created_unix],
        )
        .map_err(|error| format!("Failed to store the saved search: {error}"))?;
    let (id, label, query, created_unix) = connection
        .query_row(
            &format!(
                "SELECT id, label, query, created_unix FROM {SAVED_SEARCHES_TABLE} WHERE label = ?1"
            ),
            params![label],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .map_err(|error| format!("Failed to read back the saved search: {error}"))?;
    Ok(SavedSearch {
        id,
        label,
        query,
        created_unix,
    })
}

/// Deletes one saved search by id and returns how many rows were removed.
pub fn delete_saved_search_in(db_path: &Path, id: i64) -> Result<usize, String> {
    if id <= 0 {
        return Err(String::from("Select a saved search before deleting it."));
    }
    let connection = open_db(db_path)?;
    connection
        .execute(
            &format!("DELETE FROM {SAVED_SEARCHES_TABLE} WHERE id = ?1"),
            params![id],
        )
        .map_err(|error| format!("Failed to delete the saved search: {error}"))
}

/// Lists every saved search from the default CoreClean database.
pub fn list_saved_searches() -> Result<Vec<SavedSearch>, String> {
    list_saved_searches_in(&default_db_path())
}

/// Stores a saved search in the default CoreClean database.
pub fn save_search(label: &str, query: &str) -> Result<SavedSearch, String> {
    save_search_in(&default_db_path(), label, query)
}

/// Deletes a saved search from the default CoreClean database.
pub fn delete_saved_search(id: i64) -> Result<usize, String> {
    delete_saved_search_in(&default_db_path(), id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sandbox_db(tag: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("coreclean_saved_{tag}_{stamp}"));
        std::fs::create_dir_all(&dir).expect("create saved search sandbox");
        dir.join("audit_history.sqlite")
    }

    #[test]
    fn saved_searches_round_trip_and_replace_by_label() {
        let db = sandbox_db("roundtrip");
        assert!(list_saved_searches_in(&db).expect("list").is_empty());

        let first =
            save_search_in(&db, "Large videos", "size:>1GB type:mkv,mp4").expect("save first");
        assert_eq!(first.label, "Large videos");
        assert_eq!(first.query, "size:>1GB type:mkv,mp4");
        assert!(first.id > 0);

        let second = save_search_in(&db, "Large videos", "size:>2GB").expect("replace");
        assert_eq!(second.id, first.id, "the label keeps its identity");
        assert_eq!(second.query, "size:>2GB");

        let all = list_saved_searches_in(&db).expect("list");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].query, "size:>2GB");

        let removed = delete_saved_search_in(&db, first.id).expect("delete");
        assert_eq!(removed, 1);
        assert!(list_saved_searches_in(&db).expect("list").is_empty());

        let _ = std::fs::remove_dir_all(db.parent().expect("sandbox parent"));
    }

    #[test]
    fn saved_search_validation_rejects_empty_and_oversized_values() {
        assert!(validate_saved_search("  ", "size:>1GB").is_err());
        assert!(validate_saved_search("Videos", "   ").is_err());
        assert!(validate_saved_search(&"x".repeat(MAX_SAVED_SEARCH_LABEL_CHARS + 1), "a").is_err());
        assert!(
            validate_saved_search("Videos", &"a".repeat(MAX_SAVED_SEARCH_QUERY_CHARS + 1)).is_err()
        );
        assert_eq!(
            validate_saved_search("  Videos  ", "  type:mkv  ").expect("valid"),
            (String::from("Videos"), String::from("type:mkv"))
        );
        assert!(delete_saved_search_in(&sandbox_db("invalid"), 0).is_err());
    }
}
