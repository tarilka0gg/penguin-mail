//! SQLCipher encryption at rest. Its own test binary, because the key is
//! process-wide and would otherwise reach every other store test.

use mailrs_store::Db;
use mailrs_store::cipher::{encrypt_in_place, is_plaintext, is_set, open, set_key};
use rusqlite::Connection;


// One key for the whole test binary, as in the app.
const TEST_KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn keyed() {
    let _ = set_key(TEST_KEY);
    assert!(is_set());
}

#[test]
fn rejects_malformed_keys() {
    assert!(set_key("abc").is_err());
    assert!(set_key(&"g".repeat(64)).is_err());
}

#[test]
fn new_store_is_encrypted_and_reopens() {
    keyed();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailrs.db");
    let db = Db::open(&path).unwrap();
    drop(db);
    // give the writer thread a moment to close its connection
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!is_plaintext(&path), "store was written unencrypted");
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(6).any(|w| w == b"CREATE"), "schema text visible on disk");
    // A plain connection cannot read it.
    let plain = Connection::open(&path).unwrap();
    assert!(plain.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(())).is_err());
    // A keyed one can.
    let conn = open(&path).unwrap();
    let v: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
    assert!(v > 0);
}

#[test]
fn plaintext_store_is_encrypted_in_place() {
    keyed();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    {
        let c = Connection::open(&path).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA user_version = 7;
             CREATE TABLE t(x TEXT); INSERT INTO t VALUES ('secret-subject-line');",
        )
        .unwrap();
    }
    assert!(is_plaintext(&path));
    encrypt_in_place(&path).unwrap();
    assert!(!is_plaintext(&path));
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(19).any(|w| w == b"secret-subject-line"));
    let c = open(&path).unwrap();
    let x: String = c.query_row("SELECT x FROM t", [], |r| r.get(0)).unwrap();
    assert_eq!(x, "secret-subject-line");
    let v: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
    assert_eq!(v, 7);
}

#[test]
fn vacuum_into_copy_stays_encrypted() {
    // The store's pre-migration safety copy uses VACUUM INTO.
    keyed();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.db");
    let copy = dir.path().join("a.db.before-9");
    let c = open(&path).unwrap();
    c.execute_batch("CREATE TABLE t(x TEXT); INSERT INTO t VALUES ('secret-in-copy');").unwrap();
    c.execute("VACUUM INTO ?1", [copy.to_str().unwrap()]).unwrap();
    let raw = std::fs::read(&copy).unwrap();
    assert!(!raw.windows(14).any(|w| w == b"secret-in-copy"), "VACUUM INTO wrote plaintext");
    let c2 = open(&copy).unwrap();
    let x: String = c2.query_row("SELECT x FROM t", [], |r| r.get(0)).unwrap();
    assert_eq!(x, "secret-in-copy");
}
