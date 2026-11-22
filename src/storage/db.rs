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

    /// An empty database that lives in memory and disappears with its last handle,
    /// migrated like a real one. For tests that need a whole daemon, not a file.
    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.run_migrations()?;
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

    /// The panel a token was issued to, looked up by the token's hash.
    pub fn find_trusted_panel_by_token_hash(&self, token_hash: &str) -> Result<Option<String>> {
        self.with_connection(|conn| {
            conn.query_row(
                "SELECT id FROM trusted_panels WHERE token_hash = ?1",
                [token_hash],
                |row| row.get(0),
            )
            .optional()
        })
    }

    /// Records that a trusted panel was just heard from.
    pub fn touch_trusted_panel(&self, panel_id: &str) -> Result<()> {
        self.with_connection(|conn| {
            conn.execute(
                "UPDATE trusted_panels SET last_seen_at = datetime('now') WHERE id = ?1",
                [panel_id],
            )
        })?;
        Ok(())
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

    /// Spends the pairing code with this hash, if it is unused and unexpired, and
    /// trusts the panel with the given token hash. A panel that was already trusted
    /// keeps its entry and gets the new token in place of the old one.
    ///
    /// A code that does not match counts as a failed attempt against the current
    /// code; after `max_failed_attempts` of them the current code is discarded, so
    /// it cannot be guessed by trying.
    pub fn redeem_pairing_code(
        &self,
        code_hash: &str,
        panel: &NewTrustedPanel,
        max_failed_attempts: i64,
    ) -> Result<Redemption> {
        self.with_connection(|conn| {
            let tx = conn.unchecked_transaction()?;

            let spent = tx.execute(
                "UPDATE one_time_codes SET used = 1
                 WHERE code_hash = ?1 AND used = 0 AND expires_at > datetime('now')",
                [code_hash],
            )?;

            if spent == 0 {
                let failed: Option<i64> = tx
                    .query_row(
                        "UPDATE one_time_codes SET failed_attempts = failed_attempts + 1
                         WHERE used = 0 AND expires_at > datetime('now')
                         RETURNING failed_attempts",
                        [],
                        |row| row.get(0),
                    )
                    .optional()?;

                let discarded = matches!(failed, Some(n) if n >= max_failed_attempts);
                if discarded {
                    tx.execute("DELETE FROM one_time_codes WHERE used = 0", [])?;
                }

                tx.commit()?;
                return Ok(Redemption::Rejected { discarded });
            }

            let replaced: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM trusted_panels WHERE id = ?1)",
                [&panel.id],
                |row| row.get(0),
            )?;

            tx.execute(
                "INSERT INTO trusted_panels (id, display_name, token_hash, added_at)
                 VALUES (?1, ?2, ?3, datetime('now'))
                 ON CONFLICT (id) DO UPDATE SET
                     display_name = excluded.display_name,
                     token_hash   = excluded.token_hash",
                rusqlite::params![panel.id, panel.display_name, panel.token_hash],
            )?;

            tx.commit()?;
            Ok(Redemption::Trusted { replaced })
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

        if current_version < 4 {
            self.migrate_v4()?;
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

    /// Migration v4 — counts wrong guesses against the current pairing code.
    fn migrate_v4(&self) -> Result<()> {
        self.with_connection(|conn| {
            conn.execute_batch(
                "
            ALTER TABLE one_time_codes
                ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0;

            INSERT INTO schema_version (version, applied_at)
            VALUES (4, datetime('now'));
            ",
            )
        })?;

        tracing::info!("Applied database migration v4");
        Ok(())
    }
}

/// A panel to trust once its pairing code checks out.
#[derive(Debug)]
pub struct NewTrustedPanel {
    pub id: String,
    pub display_name: String,
    pub token_hash: String,
}

/// What became of a pairing attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Redemption {
    /// The code was spent and the panel is trusted. `replaced` is true when the
    /// panel was already trusted and its old token stopped working.
    Trusted { replaced: bool },
    /// The code was wrong, expired or already used. `discarded` is true when this
    /// attempt used up the current code's allowance and the code was thrown away.
    Rejected { discarded: bool },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_test_db() -> Database {
        Database::open_in_memory().unwrap()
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
        assert_eq!(count(&db, "SELECT MAX(version) FROM schema_version"), 4);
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

        assert_eq!(
            count(&db, "SELECT COUNT(*) FROM one_time_codes WHERE used = 0"),
            1
        );
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM one_time_codes WHERE code_hash = 'second'"
            ),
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

    fn panel(id: &str, token_hash: &str) -> NewTrustedPanel {
        NewTrustedPanel {
            id: id.to_string(),
            display_name: format!("Panel {id}"),
            token_hash: token_hash.to_string(),
        }
    }

    fn token_hash_of(db: &Database, id: &str) -> String {
        db.with_connection(|c| {
            c.query_row(
                "SELECT token_hash FROM trusted_panels WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
        })
        .unwrap()
    }

    #[test]
    fn test_redeeming_the_current_code_trusts_the_panel() {
        let db = open_test_db();
        db.replace_pairing_code("code", 15).unwrap();

        let result = db
            .redeem_pairing_code("code", &panel("p1", "t1"), 5)
            .unwrap();

        assert_eq!(result, Redemption::Trusted { replaced: false });
        assert_eq!(token_hash_of(&db, "p1"), "t1");
        assert_eq!(
            count(&db, "SELECT COUNT(*) FROM one_time_codes WHERE used = 1"),
            1
        );
    }

    #[test]
    fn test_a_code_works_only_once() {
        let db = open_test_db();
        db.replace_pairing_code("code", 15).unwrap();
        db.redeem_pairing_code("code", &panel("p1", "t1"), 5)
            .unwrap();

        let result = db
            .redeem_pairing_code("code", &panel("p2", "t2"), 5)
            .unwrap();

        assert_eq!(result, Redemption::Rejected { discarded: false });
        assert_eq!(count(&db, "SELECT COUNT(*) FROM trusted_panels"), 1);
    }

    #[test]
    fn test_an_expired_code_is_rejected() {
        let db = open_test_db();
        db.replace_pairing_code("code", 15).unwrap();
        db.with_connection(|c| {
            c.execute(
                "UPDATE one_time_codes SET expires_at = datetime('now', '-1 minute')",
                [],
            )
        })
        .unwrap();

        let result = db
            .redeem_pairing_code("code", &panel("p1", "t1"), 5)
            .unwrap();

        assert_eq!(result, Redemption::Rejected { discarded: false });
        assert!(!db.has_trusted_panels().unwrap());
    }

    #[test]
    fn test_wrong_codes_discard_the_current_code_at_the_limit() {
        let db = open_test_db();
        db.replace_pairing_code("code", 15).unwrap();

        for _ in 0..4 {
            let result = db
                .redeem_pairing_code("wrong", &panel("p1", "t1"), 5)
                .unwrap();
            assert_eq!(result, Redemption::Rejected { discarded: false });
        }
        let fifth = db
            .redeem_pairing_code("wrong", &panel("p1", "t1"), 5)
            .unwrap();

        assert_eq!(fifth, Redemption::Rejected { discarded: true });
        // Even the right code no longer works once it was thrown away.
        let late = db
            .redeem_pairing_code("code", &panel("p1", "t1"), 5)
            .unwrap();
        assert_eq!(late, Redemption::Rejected { discarded: false });
        assert!(!db.has_trusted_panels().unwrap());
    }

    #[test]
    fn test_a_new_code_starts_with_no_failed_attempts() {
        let db = open_test_db();
        db.replace_pairing_code("old", 15).unwrap();
        for _ in 0..4 {
            db.redeem_pairing_code("wrong", &panel("p1", "t1"), 5)
                .unwrap();
        }

        db.replace_pairing_code("new", 15).unwrap();
        let result = db
            .redeem_pairing_code("wrong", &panel("p1", "t1"), 5)
            .unwrap();

        assert_eq!(result, Redemption::Rejected { discarded: false });
        assert_eq!(
            count(
                &db,
                "SELECT failed_attempts FROM one_time_codes WHERE used = 0"
            ),
            1
        );
    }

    #[test]
    fn test_pairing_a_trusted_panel_again_replaces_its_token() {
        let db = open_test_db();
        db.replace_pairing_code("first", 15).unwrap();
        db.redeem_pairing_code("first", &panel("p1", "old"), 5)
            .unwrap();
        db.with_connection(|c| {
            c.execute(
                "UPDATE trusted_panels SET added_at = '2026-01-01 00:00:00'",
                [],
            )
        })
        .unwrap();

        db.replace_pairing_code("second", 15).unwrap();
        let result = db
            .redeem_pairing_code("second", &panel("p1", "new"), 5)
            .unwrap();

        assert_eq!(result, Redemption::Trusted { replaced: true });
        assert_eq!(token_hash_of(&db, "p1"), "new");
        assert_eq!(count(&db, "SELECT COUNT(*) FROM trusted_panels"), 1);
        let added_at: String = db
            .with_connection(|c| {
                c.query_row("SELECT added_at FROM trusted_panels", [], |r| r.get(0))
            })
            .unwrap();
        assert_eq!(added_at, "2026-01-01 00:00:00");
    }

    #[test]
    fn test_several_panels_can_be_trusted() {
        let db = open_test_db();
        db.replace_pairing_code("first", 15).unwrap();
        db.redeem_pairing_code("first", &panel("p1", "t1"), 5)
            .unwrap();
        db.replace_pairing_code("second", 15).unwrap();

        let result = db
            .redeem_pairing_code("second", &panel("p2", "t2"), 5)
            .unwrap();

        assert_eq!(result, Redemption::Trusted { replaced: false });
        assert_eq!(token_hash_of(&db, "p1"), "t1");
        assert_eq!(token_hash_of(&db, "p2"), "t2");
    }

    #[test]
    fn test_find_trusted_panel_by_token_hash() {
        let db = open_test_db();
        db.replace_pairing_code("code", 15).unwrap();
        db.redeem_pairing_code("code", &panel("p1", "t1"), 5)
            .unwrap();

        assert_eq!(
            db.find_trusted_panel_by_token_hash("t1").unwrap(),
            Some("p1".to_string())
        );
        assert_eq!(db.find_trusted_panel_by_token_hash("t2").unwrap(), None);
    }

    #[test]
    fn test_touch_trusted_panel_records_last_seen() {
        let db = open_test_db();
        db.replace_pairing_code("code", 15).unwrap();
        db.redeem_pairing_code("code", &panel("p1", "t1"), 5)
            .unwrap();
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM trusted_panels WHERE last_seen_at IS NULL"
            ),
            1
        );

        db.touch_trusted_panel("p1").unwrap();

        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM trusted_panels WHERE last_seen_at IS NOT NULL"
            ),
            1
        );
    }
}
