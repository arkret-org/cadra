//! Transactional, service-local commitments. A closed window does not permit
//! another binding for the same tuple. Do not expire the conflict index.
use super::*;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use std::{fs, io::Read};

const DEFAULT_LIMIT: i64 = 1 << 30;

fn database(dir: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open_with_flags(
        dir.join("handoffs.sqlite3"),
        OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(std::time::Duration::from_secs(2))?;
    db.execute_batch(
        "PRAGMA synchronous=EXTRA; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;",
    )?;
    let limit = match std::env::var_os("CADRA_DEDUP_MAX_BYTES") {
        None => DEFAULT_LIMIT,
        Some(raw) => raw
            .to_str()
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or(rusqlite::Error::InvalidQuery)?,
    };
    let size: i64 = db.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let pages = limit / size;
    if !(3..=u32::MAX as i64 - 1).contains(&pages) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let actual: i64 = db.query_row(&format!("PRAGMA max_page_count={pages}"), [], |row| {
        row.get(0)
    })?;
    if actual > pages {
        return Err(rusqlite::Error::InvalidQuery);
    }
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS handoffs (
        slot TEXT PRIMARY KEY CHECK(length(slot)=64),
        commitment BLOB NOT NULL CHECK(length(commitment)=32)
    ) STRICT, WITHOUT ROWID;",
    )?;
    Ok(db)
}

fn read_legacy(path: &Path) -> std::io::Result<Option<[u8; 32]>> {
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.is_file() || meta.len() != 32 {
        return Err(std::io::Error::other("invalid legacy commitment"));
    }
    let mut value = [0; 32];
    fs::File::open(path)?.read_exact(&mut value)?;
    Ok(Some(value))
}

fn insert(db: &mut Connection, slot: &str, commitment: &[u8; 32]) -> rusqlite::Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO handoffs VALUES (?1,?2) ON CONFLICT(slot) DO NOTHING",
        params![slot, commitment],
    )?;
    let matches: bool = tx.query_row(
        "SELECT commitment=?2 FROM handoffs WHERE slot=?1",
        params![slot, commitment],
        |row| row.get(0),
    )?;
    if !matches {
        return Err(rusqlite::Error::InvalidQuery);
    }
    tx.commit()
}

pub(super) fn persist(dir: &Path, slot: &str, commitment: &[u8; 32]) -> Result<()> {
    let failure = || Error::Protocol("conflicting or unavailable capture handoff ledger".into());
    let old = dir.join(format!("{slot}.dedup"));
    if read_legacy(&old)
        .map_err(|_| failure())?
        .is_some_and(|v| v != *commitment)
    {
        return Err(failure());
    }
    let mut db = database(dir).map_err(|_| failure())?;
    insert(&mut db, slot, commitment).map_err(|_| failure())
}

/// Offline only, with all old workers stopped. Never unlink a legacy record
/// until its exact commitment is durably committed. Reruns are idempotent.
pub(crate) fn compact(dir: &Path) -> std::result::Result<u64, Box<dyn std::error::Error>> {
    let mut db = database(dir)?;
    let mut count = 0;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(slot) = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_suffix(".dedup"))
        else {
            continue;
        };
        if slot.len() != 64
            || !slot
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("invalid legacy name".into());
        }
        let value = read_legacy(&path)?.ok_or("missing commitment")?;
        insert(&mut db, slot, &value)?;
        if read_legacy(&path)? != Some(value) {
            return Err("changed commitment".into());
        }
        fs::remove_file(&path)?;
        count += 1;
    }
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compact_preserves_conflicts_even_after_interruption() {
        let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let dir = temp.path();
        let slot = "e".repeat(64);
        let old = dir.join(format!("{slot}.dedup"));
        fs::write(&old, [5; 32]).unwrap();
        assert!(persist(dir, &slot, &[6; 32]).is_err());
        persist(dir, &slot, &[5; 32]).unwrap();
        assert_eq!(compact(dir).unwrap(), 1);
        assert_eq!(compact(dir).unwrap(), 0);
        assert!(!old.exists());
        assert!(persist(dir, &slot, &[6; 32]).is_err());
        persist(dir, &slot, &[5; 32]).unwrap();
        fs::write(&old, [6; 32]).unwrap();
        assert!(compact(dir).is_err());
        assert!(old.exists());
        fs::write(&old, [0; 3]).unwrap();
        assert!(compact(dir).is_err());
        assert!(old.exists());
    }

    #[test]
    fn concurrent_conflicting_writers_cannot_both_win() {
        let dir = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let slot = "4".repeat(64);
        let winners = std::thread::scope(|s| {
            let a = s.spawn(|| persist(dir.path(), &slot, &[1; 32]).is_ok());
            let b = s.spawn(|| persist(dir.path(), &slot, &[2; 32]).is_ok());
            [a.join().unwrap(), b.join().unwrap()]
        });
        assert_ne!(winners[0], winners[1]);
        for (i, success) in winners.into_iter().enumerate() {
            assert_eq!(
                success,
                persist(dir.path(), &slot, &[i as u8 + 1; 32]).is_ok()
            );
        }
    }
}
