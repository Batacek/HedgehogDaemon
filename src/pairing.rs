//! One-time pairing codes and the tokens they are exchanged for.
//!
//! A panel proves it may pair with this daemon by presenting a code the operator
//! read off this machine. The code is short enough to type, valid for a few
//! minutes, usable once, and only its hash is ever stored. In return the panel
//! gets a token it presents on every later call; of that too only the hash is kept.
//!
//! With TLS on, the code shown to the operator has a third part, such as `K7QM-3XRA-5FQ2`,
//! that binds the first two parts to the daemon's key (see [`crate::tls::key_check`]). The
//! panel checks it against the key it sees before sending the code, and sends only the first
//! two parts. The daemon accepts the full code as well and then checks the third part itself.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::Result;
use crate::storage::db::{Database, NewTrustedPanel, Redemption};

/// How long an issued code stays valid.
pub const CODE_TTL_MINUTES: i64 = 15;

/// Letters and digits without the ones that are easy to misread: 0/O and 1/I/L.
pub(crate) const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

const CODE_LENGTH: usize = 8;

/// The current code is written to this file, next to the database.
const CODE_FILE_NAME: &str = "pairing-code";

/// Wrong codes tolerated against one code before it is thrown away. With eight
/// characters from 31 that leaves a guesser practically no chance.
pub const MAX_FAILED_ATTEMPTS: i64 = 5;

/// Longest code accepted as typed, separators and spaces included. Anything longer
/// is not a mistyped code but a malformed request.
const MAX_CODE_INPUT_LENGTH: usize = 64;

/// Longest display name a panel may register under, in characters.
const MAX_DISPLAY_NAME_LENGTH: usize = 100;

/// Random bytes in a panel token, before encoding.
const TOKEN_BYTES: usize = 32;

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
    format!(
        "{}-{}",
        &chars[..CODE_LENGTH / 2],
        &chars[CODE_LENGTH / 2..]
    )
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
    sha256_hex(normalize(code).as_bytes())
}

/// A new panel token: 32 bytes from the operating system's CSPRNG, base64url
/// encoded without padding, so it fits in a header as it is.
pub fn generate_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 of a token, hex encoded. This is what the database holds.
pub fn hash_token(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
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

/// Issues a new code, replacing any unused one, and writes it to `file`. With the TLS key's
/// SHA-256 in `tls_key`, the code shown and written carries the key check as a third part;
/// only the first two parts are stored.
pub fn issue(db: &Database, file: &Path, tls_key: Option<&[u8; 32]>) -> Result<IssuedCode> {
    let secret = generate_code();
    let expires_at = db.replace_pairing_code(&hash_code(&secret), CODE_TTL_MINUTES)?;
    let code = match tls_key {
        Some(key) => format!("{secret}-{}", crate::tls::key_check(&secret, key)),
        None => secret,
    };
    write_code_file(file, &code, &expires_at)?;
    Ok(IssuedCode {
        code,
        expires_at,
        file: file.to_path_buf(),
    })
}

/// A registration request that is well formed. Whether its code is right is
/// only known once it is checked against the database.
#[derive(Debug)]
pub struct PanelRegistration {
    code: String,
    /// Canonical lower-case hyphenated form, whatever the panel sent.
    pub panel_uuid: String,
    pub display_name: String,
}

/// Checks the shape of a registration request. The error is meant for the panel.
///
/// `tls_key` is the SHA-256 of this daemon's TLS key when TLS is on. A code sent with its
/// third part must carry the check for that key; a panel normally sends the code without it.
pub fn validate_registration(
    code: &str,
    panel_uuid: &str,
    display_name: &str,
    tls_key: Option<&[u8; 32]>,
) -> std::result::Result<PanelRegistration, String> {
    if code.trim().is_empty() {
        return Err("one_time_code is required".to_string());
    }
    if code.len() > MAX_CODE_INPUT_LENGTH {
        return Err("one_time_code is too long".to_string());
    }

    let normalized = normalize(code);
    let code = if normalized.len() == CODE_LENGTH + crate::tls::KEY_CHECK_LENGTH {
        let (secret, check) = normalized.split_at(CODE_LENGTH);
        match tls_key {
            Some(key) if check == crate::tls::key_check(secret, key) => secret.to_string(),
            Some(_) => {
                return Err(
                    "the third part of one_time_code does not match this daemon's key".to_string(),
                );
            }
            None => {
                return Err("one_time_code has a key check, but this daemon has no TLS".to_string());
            }
        }
    } else {
        normalized
    };

    let panel_uuid = match Uuid::parse_str(panel_uuid.trim()) {
        Ok(uuid) if !uuid.is_nil() => uuid.to_string(),
        _ => return Err("panel_uuid must be a UUID".to_string()),
    };

    let display_name = display_name.trim();
    if display_name.is_empty() {
        return Err("panel_display_name is required".to_string());
    }
    if display_name.chars().count() > MAX_DISPLAY_NAME_LENGTH {
        return Err(format!(
            "panel_display_name must not exceed {MAX_DISPLAY_NAME_LENGTH} characters"
        ));
    }
    // It ends up in logs, where control characters could forge lines.
    if display_name.chars().any(char::is_control) {
        return Err("panel_display_name must not contain control characters".to_string());
    }

    Ok(PanelRegistration {
        code,
        panel_uuid,
        display_name: display_name.to_string(),
    })
}

/// What came of a registration.
#[derive(Debug)]
pub enum Registration {
    /// The panel is trusted and must present `token` from now on. `replaced` is
    /// true when it was trusted before and its old token no longer works.
    Paired { token: String, replaced: bool },
    /// The code was wrong, expired or already used. `discarded` is true when the
    /// current code was thrown away after too many wrong guesses.
    Rejected { discarded: bool },
}

/// Exchanges the request's code for a token. Once the code is spent or thrown
/// away, the code file no longer shows a working code and is removed.
pub fn register(
    db: &Database,
    code_file: &Path,
    request: &PanelRegistration,
) -> Result<Registration> {
    let token = generate_token();
    let panel = NewTrustedPanel {
        id: request.panel_uuid.clone(),
        display_name: request.display_name.clone(),
        token_hash: hash_token(&token),
    };

    let code_hash = hash_code(&request.code);
    let redemption = db.redeem_pairing_code(&code_hash, &panel, MAX_FAILED_ATTEMPTS)?;
    let registration = match redemption {
        Redemption::Trusted { replaced } => Registration::Paired { token, replaced },
        Redemption::Rejected { discarded } => Registration::Rejected { discarded },
    };

    if matches!(
        registration,
        Registration::Paired { .. } | Registration::Rejected { discarded: true }
    ) {
        remove_code_file(code_file);
    }

    Ok(registration)
}

/// The code is already unusable at this point, so failing to remove the file
/// is worth a warning but not a failed registration.
fn remove_code_file(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!("Failed to remove {}: {}", path.display(), e),
    }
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

        let issued = issue(&db, &file, None).unwrap();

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

        issue(&db, &file, None).unwrap();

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

        issue(&db, &file, None).unwrap();
        let second = issue(&db, &file, None).unwrap();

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

        let issued = issue(&db, &file, None).unwrap();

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

    const PANEL_UUID: &str = "6F9619FF-8B86-D011-B42D-00C04FC964FF";

    fn registration(code: &str) -> PanelRegistration {
        validate_registration(code, PANEL_UUID, "Hedgehog Panel (test)", None).unwrap()
    }

    /// A stand-in for the SHA-256 of a TLS key; `ABCD-EFGH` has the check `MB55` for it.
    const TLS_KEY: [u8; 32] = [0xAB; 32];

    #[test]
    fn a_code_with_a_key_check_shows_three_parts_but_stores_two() {
        let db = memory_db();
        let file = temp_file();

        let issued = issue(&db, &file, Some(&TLS_KEY)).unwrap();

        let parts: Vec<&str> = issued.code.split('-').collect();
        assert_eq!(parts.len(), 3);
        let secret = format!("{}-{}", parts[0], parts[1]);
        assert_eq!(parts[2], crate::tls::key_check(&secret, &TLS_KEY));
        assert!(
            std::fs::read_to_string(&file)
                .unwrap()
                .starts_with(&issued.code)
        );
        let request = validate_registration(&secret, PANEL_UUID, "Panel", Some(&TLS_KEY)).unwrap();
        assert!(matches!(
            register(&db, &file, &request).unwrap(),
            Registration::Paired { .. }
        ));
    }

    #[test]
    fn a_full_code_with_the_right_check_is_reduced_to_its_secret() {
        let request =
            validate_registration("abcd efgh-mb55", PANEL_UUID, "Panel", Some(&TLS_KEY)).unwrap();
        assert_eq!(request.code, "ABCDEFGH");
    }

    #[test]
    fn a_full_code_with_another_check_is_refused() {
        assert!(
            validate_registration("ABCD-EFGH-WXYZ", PANEL_UUID, "Panel", Some(&TLS_KEY)).is_err()
        );
    }

    #[test]
    fn the_check_of_another_secret_is_refused() {
        // Right for this key, but with another secret: the check is bound to both.
        let check = crate::tls::key_check("WXYZ-WXYZ", &TLS_KEY);
        let code = format!("ABCD-EFGH-{check}");
        assert_ne!(check, "MB55");
        assert!(validate_registration(&code, PANEL_UUID, "Panel", Some(&TLS_KEY)).is_err());
    }

    #[test]
    fn a_full_code_is_refused_without_tls() {
        assert!(validate_registration("ABCD-EFGH-MB55", PANEL_UUID, "Panel", None).is_err());
    }

    #[test]
    fn tokens_are_long_random_and_header_safe() {
        let token = generate_token();
        assert_eq!(token.len(), 43);
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_ne!(token, generate_token());
    }

    #[test]
    fn token_hash_is_sha256_hex() {
        assert_eq!(hash_token("token").len(), 64);
        assert_ne!(hash_token("token"), hash_token("Token"));
    }

    #[test]
    fn validation_canonicalizes_the_panel_uuid_and_trims_the_name() {
        let request = validate_registration("ABCD-EFGH", PANEL_UUID, "  Panel  ", None).unwrap();
        assert_eq!(request.panel_uuid, PANEL_UUID.to_lowercase());
        assert_eq!(request.display_name, "Panel");
    }

    #[test]
    fn validation_rejects_malformed_requests() {
        let long_code = "A".repeat(65);
        let long_name = "n".repeat(101);
        let cases = [
            ("", PANEL_UUID, "Panel"),
            ("   ", PANEL_UUID, "Panel"),
            (long_code.as_str(), PANEL_UUID, "Panel"),
            ("ABCD-EFGH", "not-a-uuid", "Panel"),
            ("ABCD-EFGH", "00000000-0000-0000-0000-000000000000", "Panel"),
            ("ABCD-EFGH", PANEL_UUID, "   "),
            ("ABCD-EFGH", PANEL_UUID, long_name.as_str()),
            (
                "ABCD-EFGH",
                PANEL_UUID,
                "Panel
forged log line",
            ),
        ];
        for (code, uuid, name) in cases {
            assert!(
                validate_registration(code, uuid, name, None).is_err(),
                "accepted code {code:?}, uuid {uuid:?}, name {name:?}"
            );
        }
    }

    #[test]
    fn a_name_at_the_limit_is_accepted() {
        let name = "ř".repeat(MAX_DISPLAY_NAME_LENGTH);
        assert!(validate_registration("ABCD-EFGH", PANEL_UUID, &name, None).is_ok());
    }

    #[test]
    fn registering_with_the_code_stores_only_the_token_hash_and_removes_the_file() {
        let db = memory_db();
        let file = temp_file();
        let issued = issue(&db, &file, None).unwrap();

        // Typed in lower case without the dash; still the same code.
        let result = register(
            &db,
            &file,
            &registration(&normalize(&issued.code).to_lowercase()),
        )
        .unwrap();

        let Registration::Paired { token, replaced } = result else {
            panic!("expected the panel to be paired, got {result:?}");
        };
        assert!(!replaced);
        let stored: String = db
            .with_connection(|c| {
                c.query_row("SELECT token_hash FROM trusted_panels", [], |r| r.get(0))
            })
            .unwrap();
        assert_eq!(stored, hash_token(&token));
        assert!(!file.exists());
    }

    #[test]
    fn a_wrong_code_keeps_the_file_until_the_code_is_discarded() {
        let db = memory_db();
        let file = temp_file();
        issue(&db, &file, None).unwrap();

        for _ in 1..MAX_FAILED_ATTEMPTS {
            let result = register(&db, &file, &registration("WRNG-CODE")).unwrap();
            assert!(matches!(
                result,
                Registration::Rejected { discarded: false }
            ));
            assert!(file.exists());
        }
        let last = register(&db, &file, &registration("WRNG-CODE")).unwrap();

        assert!(matches!(last, Registration::Rejected { discarded: true }));
        assert!(!file.exists());
        assert!(!db.has_trusted_panels().unwrap());
    }
}
