//! One-time pairing codes.
//!
//! A panel proves it may pair with this daemon by presenting a code the operator
//! read off this machine. The code is short enough to type, valid for a few
//! minutes, usable once, and only its hash is ever stored.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use rand::Rng;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::storage::db::Database;

/// How long an issued code stays valid.
pub const CODE_TTL_MINUTES: i64 = 15;

/// Letters and digits without the ones that are easy to misread: 0/O and 1/I/L.
const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

const CODE_LENGTH: usize = 8;

/// The current code is written to this file, next to the database.
const CODE_FILE_NAME: &str = "pairing-code";

/// A freshly issued code. The plaintext exists only here and in the code file.
#[derive(Debug)]
pub struct IssuedCode {
    pub code: String,
    /// UTC, in SQLite's `YYYY-MM-DD HH:MM:SS` form.
    pub expires_at: String,
    pub file: PathBuf,
}

/// Generates a code such as `K7QM-3XRA` from the operating system's CSPRNG.
pub fn generate_code() -> String {
    let mut rng = OsRng;
    let chars: String = (0..CODE_LENGTH)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect();
    format!("{}-{}", &chars[..CODE_LENGTH / 2], &chars[CODE_LENGTH / 2..])
}

/// Reduces a code as typed to its canonical form: upper case, separators dropped.
pub fn normalize(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// SHA-256 of the normalized code, hex encoded. This is what the database holds.
pub fn hash_code(code: &str) -> String {
    Sha256::digest(normalize(code).as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Where the code file lives: beside the SQLite database.
pub fn code_file_path(sqlite_path: &str) -> PathBuf {
    Path::new(sqlite_path)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default()
        .join(CODE_FILE_NAME)
}

/// Issues a new code, replacing any unused one, and writes it to `file`.
pub fn issue(db: &Database, file: &Path) -> Result<IssuedCode> {
    let code = generate_code();
    let expires_at = db.replace_pairing_code(&hash_code(&code), CODE_TTL_MINUTES)?;
    write_code_file(file, &code, &expires_at)?;
    Ok(IssuedCode {
        code,
        expires_at,
        file: file.to_path_buf(),
    })
}

/// Writes the code for the operator; on Unix only the daemon's own account can read it.
fn write_code_file(path: &Path, code: &str, expires_at: &str) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;

    // `mode` only applies when the file is created, so tighten an existing one
    // as well, before the new code goes into it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }

    write!(file, "{code}\nvalid until {expires_at} UTC, single use\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory_db() -> Database {
        Database::open(Path::new(":memory:")).unwrap()
    }

    fn temp_file() -> PathBuf {
        std::env::temp_dir().join(format!("hedgehog-pairing-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn generated_code_has_the_expected_shape() {
        let code = generate_code();
        assert_eq!(code.len(), CODE_LENGTH + 1);
        assert_eq!(&code[4..5], "-");
        assert!(normalize(&code).bytes().all(|b| ALPHABET.contains(&b)));
    }

    #[test]
    fn generated_codes_differ() {
        assert_ne!(generate_code(), generate_code());
    }

    #[test]
    fn normalize_ignores_case_whitespace_and_separators() {
        assert_eq!(normalize(" k7qm-3xra "), "K7QM3XRA");
    }

    #[test]
    fn hash_does_not_depend_on_how_the_code_is_typed() {
        assert_eq!(hash_code("K7QM-3XRA"), hash_code("k7qm3xra"));
        assert_eq!(hash_code("K7QM-3XRA").len(), 64);
        assert_ne!(hash_code("K7QM-3XRA"), hash_code("K7QM-3XRB"));
    }

    #[test]
    fn code_file_sits_next_to_the_database() {
        assert_eq!(
            code_file_path("./data/daemon.db"),
            Path::new("./data").join("pairing-code")
        );
    }

    #[test]
    fn issue_stores_only_the_hash() {
        let db = memory_db();
        let file = temp_file();

        let issued = issue(&db, &file).unwrap();

        let stored: String = db
            .with_connection(|c| {
                c.query_row("SELECT code_hash FROM one_time_codes", [], |r| r.get(0))
            })
            .unwrap();
        assert_eq!(stored, hash_code(&issued.code));
        assert!(!stored.contains(&normalize(&issued.code)));
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn issued_code_expires_after_the_ttl() {
        let db = memory_db();
        let file = temp_file();

        issue(&db, &file).unwrap();

        let minutes: i64 = db
            .with_connection(|c| {
                c.query_row(
                    "SELECT CAST(ROUND((julianday(expires_at) - julianday(created_at)) * 1440) AS INTEGER)
                     FROM one_time_codes",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(minutes, CODE_TTL_MINUTES);
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn issuing_again_replaces_the_unused_code() {
        let db = memory_db();
        let file = temp_file();

        issue(&db, &file).unwrap();
        let second = issue(&db, &file).unwrap();

        let unused: Vec<String> = db
            .with_connection(|c| {
                let mut stmt = c.prepare("SELECT code_hash FROM one_time_codes WHERE used = 0")?;
                stmt.query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()
            })
            .unwrap();
        assert_eq!(unused, vec![hash_code(&second.code)]);
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn writes_the_code_file_for_the_operator() {
        let db = memory_db();
        let file = temp_file();

        let issued = issue(&db, &file).unwrap();

        let contents = std::fs::read_to_string(&file).unwrap();
        assert!(contents.starts_with(&issued.code));
        assert!(contents.contains(&issued.expires_at));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_file(&file);
    }
}
