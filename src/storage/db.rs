use std::path::Path;

use rusqlite::Connection;

use crate::error::Result;

/// Wraps a SQLite connection and provides initialization and migrations.
pub struct Database {
    conn: Connection,
}

impl Database {
    /// Opens or creates a SQLite database at the given path.
    /// Enables WAL mode and runs migrations.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;

        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        let db = Self { conn };
        db.run_migrations()?;

        tracing::info!("Database initialized at: {}", path.display());
        Ok(db)
    }

    /// Runs all database migrations, creating tables if they don't exist.
    fn run_migrations(&self) -> Result<()> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );"
        )?;

        let current_version: i64 = self.conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |row| row.get(0),
            )?;

        if current_version < 1 {
            self.migrate_v1()?;
        }

        Ok(())
    }

    /// Migration v1 — creates all base tables.
    fn migrate_v1(&self) -> Result<()> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS trusted_panels (
                id           TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                token_hash   TEXT NOT NULL,
                added_at     TEXT NOT NULL,
                last_seen_at TEXT,
                allowed_ip   TEXT
            );

            CREATE TABLE IF NOT EXISTS services (
                id           INTEGER PRIMARY KEY,
                uuid         TEXT NOT NULL UNIQUE,
                name         TEXT NOT NULL UNIQUE,
                service_type TEXT NOT NULL,
                config_path  TEXT NOT NULL,
                state        TEXT NOT NULL,
                pid          INTEGER,
                created_at   TEXT NOT NULL,
                updated_at   TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    TEXT NOT NULL,
                event_type   TEXT NOT NULL,
                actor        TEXT,
                target       TEXT,
                details      TEXT,
                config_diff  TEXT,
                prev_hash    TEXT NOT NULL,
                entry_hash   TEXT NOT NULL,
                signature    TEXT
            );

            CREATE TABLE IF NOT EXISTS metrics (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                service_id   INTEGER,
                timestamp    TEXT NOT NULL,
                metric_type  TEXT NOT NULL,
                value        REAL NOT NULL,
                labels       TEXT
            );

            CREATE TABLE IF NOT EXISTS one_time_codes (
                code         TEXT PRIMARY KEY,
                created_at   TEXT NOT NULL,
                expires_at   TEXT NOT NULL,
                used         INTEGER NOT NULL DEFAULT 0
            );

            INSERT INTO schema_version (version, applied_at)
            VALUES (1, datetime('now'));
            "
        )?;

        tracing::info!("Applied database migration v1");
        Ok(())
    }

    /// Returns a reference to the underlying SQLite connection.
    // Exercised by the tests below; production callers arrive once the gRPC
    // service holds the database.
    #[allow(dead_code)]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn open_test_db() -> Database {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", "ON").unwrap();
        let db = Database { conn };
        db.run_migrations().unwrap();
        db
    }

    #[test]
    fn test_migrations_run_without_error() {
        let _ = open_test_db();
    }

    #[test]
    fn test_schema_version_after_migration() {
        let db = open_test_db();
        let version: i64 = db.connection()
            .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 1);
    }

    #[test]
    fn test_tables_exist() {
        let db = open_test_db();
        db.connection()
            .execute_batch("INSERT INTO services (uuid, name, service_type, config_path, state, created_at, updated_at) VALUES ('test-uuid', 'svc', 'docker', '/tmp', 'stopped', 'now', 'now');")
            .unwrap();
    }
}
