//! The mail store's encryption key (see
//! `mailrs_store::cipher`), kept in the desktop keyring beside the account
//! secrets. The first run makes a random 256-bit key and saves it; later
//! runs read it back. Without the keyring the store can't be read, so a key
//! that is lost while an encrypted store remains sets that store aside and
//! starts an empty one, which sync fills again from the servers.

use std::path::{Path, PathBuf};

use mailrs_store::cipher;

/// Keyring service and user name of the key.
pub const SERVICE: &str = "penguin-mail-store";
const USER: &str = "mailrs.db";

#[derive(Debug, thiserror::Error)]
pub enum DbKeyError {
    #[error("the keyring refused the mail store key: {0}")]
    Keyring(String),
    #[error("{0}")]
    Store(String),
}

/// What [`unlock`] did, for the caller to tell the person.
#[derive(Debug, PartialEq, Eq)]
pub enum Unlocked {
    /// The key was in the keyring.
    Existing,
    /// A new key was made (first run, or a store from before encryption,
    /// which `Db::open` now encrypts).
    Created,
    /// The keyring had no key for an encrypted store; that store was moved
    /// to the path given and a new one starts.
    SetAside(PathBuf),
}

/// Reads the store key from the keyring, or makes and saves one, and hands
/// it to the store. Call before `Db::open(db_path)`. Blocks while the
/// keyring asks the person to unlock it.
pub fn unlock(db_path: &Path) -> Result<Unlocked, DbKeyError> {
    let entry = keyring::Entry::new(SERVICE, USER).map_err(|e| DbKeyError::Keyring(e.to_string()))?;
    let (key, outcome) = match entry.get_password() {
        Ok(key) => (key, Unlocked::Existing),
        Err(keyring::Error::NoEntry) => {
            let outcome = if db_path.exists() && !cipher::is_plaintext(db_path) {
                let aside = set_aside(db_path).map_err(DbKeyError::Store)?;
                tracing::warn!(
                    "no key for the encrypted mail store; moved it to {} and starting over",
                    aside.display()
                );
                Unlocked::SetAside(aside)
            } else {
                Unlocked::Created
            };
            let key = new_key();
            entry.set_password(&key).map_err(|e| DbKeyError::Keyring(e.to_string()))?;
            // Read it back: a keyring that drops writes would leave the
            // store unreadable on the next run.
            match entry.get_password() {
                Ok(saved) if saved == key => {}
                Ok(_) => return Err(DbKeyError::Keyring("it returned a different key than it saved".into())),
                Err(e) => return Err(DbKeyError::Keyring(format!("it saved the key but cannot read it: {e}"))),
            }
            (key, outcome)
        }
        Err(e) => return Err(DbKeyError::Keyring(e.to_string())),
    };
    cipher::set_key(&key).map_err(|e| DbKeyError::Store(e.to_string()))?;
    Ok(outcome)
}

fn new_key() -> String {
    let bytes: [u8; 32] = rand::random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Moves the store and its log files to `<name>.unreadable-<unix time>`.
fn set_aside(db_path: &Path) -> Result<PathBuf, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let with = |suffix: &str| {
        let mut name = db_path.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    };
    let aside = with(&format!(".unreadable-{stamp}"));
    std::fs::rename(db_path, &aside).map_err(|e| format!("could not move {} aside: {e}", db_path.display()))?;
    for log in ["-wal", "-shm"] {
        let from = with(log);
        if from.exists() {
            let mut to = aside.as_os_str().to_os_string();
            to.push(log);
            let _ = std::fs::rename(&from, PathBuf::from(to));
        }
    }
    Ok(aside)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_64_hex_digits_and_differ() {
        let (a, b) = (new_key(), new_key());
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn set_aside_moves_store_and_logs() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("mailrs.db");
        std::fs::write(&db, b"x").unwrap();
        std::fs::write(dir.path().join("mailrs.db-wal"), b"w").unwrap();
        let aside = set_aside(&db).unwrap();
        assert!(!db.exists());
        assert!(aside.exists());
        let mut wal = aside.as_os_str().to_os_string();
        wal.push("-wal");
        assert!(PathBuf::from(wal).exists());
    }
}
