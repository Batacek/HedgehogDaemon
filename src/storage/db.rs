use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::{DaemonError, Result};

/// Wraps a SQLite connection and provides initialization and migrations.
///
/// Cloning is cheap and shares the same connection: `rusqlite::Connection` is
/// `Send` but not `Sync`, so the mutex is what lets the gRPC service hold this
/// across tasks. Keep the critical sections short; anything long-running should
/// be moved onto `tokio::task::spawn_blocking` by the caller.
#[derive(Clone, Debug)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    /// Opens or creates a SQLite database at the given path.
    /// Enables WAL mode and runs migrations.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;

        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.run_migrations()?;

        tracing::info!("Database initialized at: {}", path.display());
        Ok(db)
    }

    /// Runs `f` against the connection while holding the lock.
    ///
    /// A poisoned mutex means another thread panicked mid-statement, so the
    /// connection state is not trustworthy; that surfaces as a storage error
    /// rather than a second panic.
    pub fn with_connection<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| DaemonError::Storage("database lock was poisoned".to_string()))?;
        Ok(f(&conn)?)
    }

    /// Returns the daemon's stable identity, generating it on first run.
    ///
    /// This lives in the database rather than in `daemon.toml` so that the
    /// config file stays something the operator owns and the daemon only reads.
    pub fn load_or_create_daemon_uuid(&self) -> Result<String> {
        let existing = self.with_connection(|conn| {
            conn.query_row("SELECT uuid FROM daemon_identity WHERE id = 1", [], |row| {
                row.get::<_, String>(0)
            })
            .optional()
        })?;

        if let Some(uuid) = existing {
            return Ok(uuid);
        }

        let uuid = Uuid::new_v4().to_string();
        self.with_connection(|conn| {
            conn.execute(
                "INSERT INTO daemon_identity (id, uuid, created_at)
                 VALUES (1, ?1, datetime('now'))",
                [&uuid],
            )
        })?;

        tracing::info!("Generated new daemon UUID: {}", uuid);
        Ok(uuid)
    }

    /// Whether any panel has completed pairing with this daemon.
    pub fn has_trusted_panels(&self) -> Result<bool> {
        self.with_connection(|conn| {
            conn.query_row("SELECT EXISTS(SELECT 1 FROM trusted_panels)", [], |row| {
                row.get(0)
            })
        })
    }

    /// Stores the hash of a new pairing code and discards any unused one, so at
    /// most one code works at a time. Returns when the new code expires, in UTC.
    pub fn replace_pairing_code(&self, code_hash: &str, ttl_minutes: i64) -> Result<String> {
        self.with_connection(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute("DELETE FROM one_time_codes WHERE used = 0", [])?;
            let expires_at: String = tx.query_row(
                "INSERT INTO one_time_codes (code_hash, created_at, expires_at)
                 VALUES (?1, datetime('now'), datetime('now', ?2))
                 RETURNING expires_at",
                rusqlite::params![code_hash, format!("+{ttl_minutes} minutes")],
                |row| row.get(0),
            )?;
            tx.commit()?;
            Ok(expires_at)
        })
    }

    /// Runs all database migrations, creating tables if they don't exist.
    fn run_migrations(&self) -> Result<()> {
        self.with_connection(|conn| {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_version (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );",
            )
        })?;

        let current_version: i64 = self.with_connection(|conn| {
            conn.query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |row| row.get(0),
            )
        })?;

        if current_version < 1 {
            self.migrate_v1()?;
        }

        if current_version < 2 {
            self.migrate_v2()?;
        }

        if current_version < 3 {
            self.migrate_v3()?;
        }

        Ok(())
    }

    /// Migration v1 — creates all base tables.
    fn migrate_v1(&self) -> Result<()> {
        self.with_connection(|conn| {
            conn.execute_batch(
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
            ",
            )
        })?;

        tracing::info!("Applied database migration v1");
        Ok(())
    }

    /// Migration v2 — moves the daemon's identity out of `daemon.toml`.
    ///
    /// The `CHECK (id = 1)` makes "there is at most one daemon identity" an
    /// invariant the database enforces, rather than something callers remember.
    fn migrate_v2(&self) -> Result<()> {
        self.with_connection(|conn| {
            conn.execute_batch(
                "
            CREATE TABLE IF NOT EXISTS daemon_identity (
                id           INTEGER PRIMARY KEY CHECK (id = 1),
                uuid         TEXT NOT NULL,
                created_at   TEXT NOT NULL
            );

            INSERT INTO schema_version (version, applied_at)
            VALUES (2, datetime('now'));
            ",
            )
        })?;

        tracing::info!("Applied database migration v2");
        Ok(())
    }

    /// Migration v3 — pairing codes are stored as hashes, never in plaintext.
    ///
    /// Nothing has ever written to `one_time_codes`, so it is recreated rather
    /// than altered. The partial unique index lets at most one unused code exist.
    fn migrate_v3(&self) -> Result<()> {
        self.with_connection(|conn| {
            conn.execute_batch(
                "
            DROP TABLE IF EXISTS one_time_codes;

            CREATE TABLE one_time_codes (
                code_hash    TEXT PRIMARY KEY,
                created_at   TEXT NOT NULL,
                expires_at   TEXT NOT NULL,
                used         INTEGER NOT NULL DEFAULT 0
            );

            CREATE UNIQUE INDEX one_time_codes_single_unused
                ON one_time_codes (used) WHERE used = 0;

            INSERT INTO schema_version (version, applied_at)
            VALUES (3, datetime('now'));
            ",
            )
        })?;

        tracing::info!("Applied database migration v3");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_test_db() -> Database {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", "ON").unwrap();
        let db = Database {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.run_migrations().unwrap();
        db
    }

    fn count(db: &Database, sql: &str) -> i64 {
        db.with_connection(|c| c.query_row(sql, [], |r| r.get(0)))
            .unwrap()
    }

    #[test]
    fn test_migrations_run_without_error() {
        let _ = open_test_db();
    }

    #[test]
    fn test_schema_version_after_migration() {
        let db = open_test_db();
        assert_eq!(count(&db, "SELECT MAX(version) FROM schema_version"), 3);
    }

    #[test]
    fn test_tables_exist() {
        let db = open_test_db();
        db.with_connection(|c| {
            c.execute_batch("INSERT INTO services (uuid, name, service_type, config_path, state, created_at, updated_at) VALUES ('test-uuid', 'svc', 'docker', '/tmp', 'stopped', 'now', 'now');")
        })
        .unwrap();
    }

    #[test]
    fn test_daemon_uuid_is_generated_once() {
        let db = open_test_db();
        let first = db.load_or_create_daemon_uuid().unwrap();
        let second = db.load_or_create_daemon_uuid().unwrap();
        assert_eq!(first, second);
        assert!(Uuid::parse_str(&first).is_ok());
    }

    #[test]
    fn test_daemon_identity_allows_only_one_row() {
        let db = open_test_db();
        db.load_or_create_daemon_uuid().unwrap();
        let result = db.with_connection(|c| {
            c.execute(
                "INSERT INTO daemon_identity (id, uuid, created_at) VALUES (2, 'other', 'now')",
                [],
            )
        });
        assert!(result.is_err());
    }

    #[test]
    fn test_clone_shares_the_same_connection() {
        let db = open_test_db();
        let uuid = db.load_or_create_daemon_uuid().unwrap();
        let clone = db.clone();
        assert_eq!(clone.load_or_create_daemon_uuid().unwrap(), uuid);
    }

    #[test]
    fn test_has_trusted_panels_follows_the_table() {
        let db = open_test_db();
        assert!(!db.has_trusted_panels().unwrap());

        db.with_connection(|c| {
            c.execute(
                "INSERT INTO trusted_panels (id, display_name, token_hash, added_at)
                 VALUES ('panel', 'Panel', 'hash', datetime('now'))",
                [],
            )
        })
        .unwrap();

        assert!(db.has_trusted_panels().unwrap());
    }

    #[test]
    fn test_replace_pairing_code_keeps_a_single_unused_code() {
        let db = open_test_db();
        db.replace_pairing_code("first", 15).unwrap();
        db.replace_pairing_code("second", 15).unwrap();

        assert_eq!(count(&db, "SELECT COUNT(*) FROM one_time_codes WHERE used = 0"), 1);
        assert_eq!(
            count(&db, "SELECT COUNT(*) FROM one_time_codes WHERE code_hash = 'second'"),
            1
        );
    }

    #[test]
    fn test_replace_pairing_code_keeps_used_codes() {
        let db = open_test_db();
        db.replace_pairing_code("spent", 15).unwrap();
        db.with_connection(|c| c.execute("UPDATE one_time_codes SET used = 1", []))
            .unwrap();

        db.replace_pairing_code("fresh", 15).unwrap();

        assert_eq!(count(&db, "SELECT COUNT(*) FROM one_time_codes"), 2);
    }

    #[test]
    fn test_database_refuses_a_second_unused_code() {
        let db = open_test_db();
        db.replace_pairing_code("first", 15).unwrap();

        let result = db.with_connection(|c| {
            c.execute(
                "INSERT INTO one_time_codes (code_hash, created_at, expires_at)
                 VALUES ('sneaky', datetime('now'), datetime('now'))",
                [],
            )
        });

        assert!(result.is_err());
    }
}
