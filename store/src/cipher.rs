//! Encryption at rest: the store is a SQLCipher database (AES-256, with an
//! HMAC on every page) under a raw 256-bit key. The key comes from outside
//! the store (the desktop keyring, see `mailrs_sync::db_key`) and is set
//! once with [`set_key`] before [`crate::Db::open`]. Every connection the
//! store opens applies it first, so its write-ahead log and the copies it
//! takes before a migration are encrypted too.
//!
//! A raw key (`x'…'`) skips SQLCipher's password stretching, which a random
//! key does not need and which would otherwise cost each of the pooled
//! connections a fraction of a second when it opens.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rusqlite::{Connection, params};

use crate::{Result, StoreError};

/// The key as 64 lowercase hex digits.
static KEY: OnceLock<String> = OnceLock::new();

/// The first bytes of every unencrypted SQLite file. An encrypted one
/// starts with its random salt instead.
const PLAIN_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// Sets the key that every connection opened from now on uses. `hex_key`
/// is 32 bytes as 64 hex digits. It can be set once.
pub fn set_key(hex_key: &str) -> std::result::Result<(), &'static str> {
    if hex_key.len() != 64 || !hex_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the database key must be 64 hex digits");
    }
    KEY.set(hex_key.to_ascii_lowercase())
        .map_err(|_| "the database key is already set")
}

/// Whether a key has been set, so stores open encrypted.
pub fn is_set() -> bool {
    KEY.get().is_some()
}

/// Whether `path` is an unencrypted SQLite database. A missing or empty
/// file is not.
pub fn is_plaintext(path: &Path) -> bool {
    let mut head = [0u8; 16];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok_and(|()| &head == PLAIN_HEADER)
}

/// Opens `path` and applies the key, if one is set. A wrong key fails here
/// rather than on the first query.
pub fn open(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    apply_key(&conn)?;
    Ok(conn)
}

fn apply_key(conn: &Connection) -> rusqlite::Result<()> {
    if let Some(key) = KEY.get() {
        conn.execute_batch(&format!("PRAGMA key = \"x'{key}'\";"))?;
        // SQLCipher only reads the first page, and so checks the key, on
        // the first statement that touches the file.
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
    }
    Ok(())
}

fn side_file(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn remove_if_present(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

/// Rewrites an unencrypted store at `path` as an encrypted one under the
/// key, keeping its schema version. The encrypted copy is written beside
/// it and checked before it replaces the original, so a failure leaves the
/// original as it was.
pub fn encrypt_in_place(path: &Path) -> Result<()> {
    let key = KEY
        .get()
        .ok_or_else(|| StoreError::Encryption("no database key is set".into()))?;
    let staged = side_file(path, ".encrypting");
    let fail = |what: &str, err: &dyn std::fmt::Display| {
        StoreError::Encryption(format!("{what} {}: {err}", path.display()))
    };
    remove_if_present(&staged).map_err(|e| fail("could not clear the staging file for", &e))?;
    let staged_str = staged
        .to_str()
        .ok_or_else(|| StoreError::Encryption(format!("{} is not UTF-8", staged.display())))?;
    {
        let plain = Connection::open(path)?;
        // Fold the write-ahead log in, so the export sees every commit.
        plain.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        let version: i64 = plain.pragma_query_value(None, "user_version", |row| row.get(0))?;
        plain.execute(
            "ATTACH DATABASE ?1 AS encrypted KEY ?2",
            params![staged_str, format!("x'{key}'")],
        )?;
        plain.query_row("SELECT sqlcipher_export('encrypted')", [], |_| Ok(()))?;
        // sqlcipher_export copies the schema and rows but not the version.
        plain.execute_batch(&format!(
            "PRAGMA encrypted.user_version = {version}; DETACH DATABASE encrypted;"
        ))?;
    }
    {
        let check = open(&staged)?;
        let ok: String = check.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if ok != "ok" {
            let _ = std::fs::remove_file(&staged);
            return Err(fail("the encrypted copy failed its check for", &ok));
        }
    }
    for suffix in ["-wal", "-shm"] {
        remove_if_present(&side_file(path, suffix))
            .map_err(|e| fail("could not remove the old log of", &e))?;
    }
    std::fs::rename(&staged, path).map_err(|e| fail("could not replace", &e))?;
    tracing::info!("encrypted the mail store at {}", path.display());
    Ok(())
}
