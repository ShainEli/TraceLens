//! Linux 批次库 linux.db（导入优化与中间件/Windows 模块同款）

use rusqlite::Connection;
use std::path::Path;

use super::collector::LinuxEvent;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS linux_event (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    source    TEXT    NOT NULL,
    kind      TEXT,
    time      INTEGER NOT NULL,
    hostname  TEXT,
    user      TEXT,
    ip        TEXT,
    path      TEXT,
    content   TEXT,
    summary   TEXT
)";

pub fn create_for_import(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("linux.db"))?;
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

pub fn insert_events(conn: &mut Connection, events: &[LinuxEvent]) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO linux_event (source, kind, time, hostname, user, ip, path, content, summary)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        )?;
        for e in events {
            stmt.execute(rusqlite::params![
                e.source, e.kind, e.time, e.hostname, e.user, e.ip, e.path, e.content, e.summary,
            ])?;
        }
    }
    tx.commit()
}

pub fn finalize(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_le_time   ON linux_event(time);
         CREATE INDEX IF NOT EXISTS idx_le_source ON linux_event(source);
         CREATE INDEX IF NOT EXISTS idx_le_kind   ON linux_event(kind);
         CREATE INDEX IF NOT EXISTS idx_le_ip     ON linux_event(ip);
         CREATE VIRTUAL TABLE IF NOT EXISTS linux_fts USING fts5(body, tokenize='trigram');
         INSERT INTO linux_fts(rowid, body)
           SELECT rowid, COALESCE(summary,'') || ' ' || COALESCE(content,'') || ' ' || COALESCE(path,'')
                  || ' ' || COALESCE(ip,'') || ' ' || COALESCE(user,'') || ' ' || COALESCE(source,'')
           FROM linux_event WHERE rowid NOT IN (SELECT rowid FROM linux_fts);
         ANALYZE;
         PRAGMA journal_mode=DELETE;
         PRAGMA synchronous=NORMAL;",
    )
}

pub fn open_readonly(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("linux.db"))?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=10000;")?;
    Ok(conn)
}
