//! 主机取证批次库 forensics.db（导入优化与其余模块同款）

use rusqlite::Connection;
use std::path::Path;

use super::ForensicEvent;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS forensics_event (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    time      INTEGER NOT NULL,
    desc_kind TEXT,
    source    TEXT,
    parser    TEXT,
    message   TEXT,
    hostname  TEXT,
    username  TEXT,
    extra     TEXT
)";

pub fn create_for_import(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("forensics.db"))?;
    conn.execute_batch(
        "PRAGMA journal_mode=OFF;
         PRAGMA synchronous=OFF;
         PRAGMA cache_size=-2621440;
         PRAGMA temp_store=MEMORY;",
    )?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

pub fn insert_events(conn: &mut Connection, events: &[ForensicEvent]) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO forensics_event (time, desc_kind, source, parser, message, hostname, username, extra)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        )?;
        for e in events {
            stmt.execute(rusqlite::params![
                e.time, e.desc_kind, e.source, e.parser, e.message, e.hostname, e.username, e.extra,
            ])?;
        }
    }
    tx.commit()
}

pub fn finalize(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_fe_time     ON forensics_event(time);
         CREATE INDEX IF NOT EXISTS idx_fe_desc     ON forensics_event(desc_kind);
         CREATE INDEX IF NOT EXISTS idx_fe_parser   ON forensics_event(parser);
         CREATE INDEX IF NOT EXISTS idx_fe_hostname ON forensics_event(hostname);
         ANALYZE;
         PRAGMA journal_mode=DELETE;
         PRAGMA synchronous=NORMAL;",
    )
}

pub fn open_readonly(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("forensics.db"))?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=10000;")?;
    Ok(conn)
}
