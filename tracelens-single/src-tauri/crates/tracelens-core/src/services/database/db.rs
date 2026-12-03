//! 数据库批次库 db.db（导入优化与其余模块同款）

use rusqlite::Connection;
use std::path::Path;

use super::parsers::DatabaseEvent;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS database_event (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    source    TEXT    NOT NULL,
    kind      TEXT,
    time      INTEGER NOT NULL,
    ip        TEXT,
    hostname  TEXT,
    user      TEXT,
    program   TEXT,
    service   TEXT,
    content   TEXT,
    summary   TEXT
)";

pub fn create_for_import(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("db.db"))?;
    conn.execute_batch(
        "PRAGMA journal_mode=OFF;
         PRAGMA synchronous=OFF;
         PRAGMA cache_size=-2621440;
         PRAGMA temp_store=MEMORY;
         PRAGMA page_size=4096;",
    )?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

pub fn insert_events(conn: &mut Connection, events: &[DatabaseEvent]) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO database_event (source, kind, time, ip, hostname, user, program, service, content, summary)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        )?;
        for e in events {
            stmt.execute(rusqlite::params![
                e.source, e.kind, e.time, e.ip, e.hostname, e.user, e.program, e.service, e.content, e.summary,
            ])?;
        }
    }
    tx.commit()
}

pub fn finalize(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_de_time   ON database_event(time);
         CREATE INDEX IF NOT EXISTS idx_de_source ON database_event(source);
         CREATE INDEX IF NOT EXISTS idx_de_kind   ON database_event(kind);
         CREATE INDEX IF NOT EXISTS idx_de_ip     ON database_event(ip);
         ANALYZE;
         PRAGMA journal_mode=DELETE;
         PRAGMA synchronous=NORMAL;",
    )
}

pub fn open_readonly(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("db.db"))?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=10000;")?;
    Ok(conn)
}
