//! Windows 批次库 win.db：导入期 PRAGMA 优化与中间件模块同款

use rusqlite::Connection;
use std::path::Path;

use super::evtx_service::WinEvent;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS windows_event (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    source_file  TEXT    NOT NULL,
    record_id    INTEGER,
    time         INTEGER NOT NULL,
    event_id     INTEGER,
    provider     TEXT,
    channel      TEXT,
    level        INTEGER,
    login_type   INTEGER,
    user         TEXT,
    ip           TEXT,
    data_json    TEXT,
    summary      TEXT
)";

pub fn create_for_import(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("win.db"))?;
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

pub fn insert_events(conn: &mut Connection, events: &[WinEvent]) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO windows_event
             (source_file, record_id, time, event_id, provider, channel, level, login_type, user, ip, data_json, summary)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        )?;
        for e in events {
            stmt.execute(rusqlite::params![
                e.source_file,
                e.record_id,
                e.time,
                e.event_id,
                e.provider,
                e.channel,
                e.level,
                e.login_type,
                e.user,
                e.ip,
                e.data_json,
                e.summary,
            ])?;
        }
    }
    tx.commit()
}

pub fn finalize(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_we_time  ON windows_event(time);
         CREATE INDEX IF NOT EXISTS idx_we_event ON windows_event(event_id);
         CREATE INDEX IF NOT EXISTS idx_we_ip    ON windows_event(ip);
         CREATE INDEX IF NOT EXISTS idx_we_file  ON windows_event(source_file);
         CREATE VIRTUAL TABLE IF NOT EXISTS win_fts USING fts5(body, tokenize='trigram');
         INSERT INTO win_fts(rowid, body)
           SELECT rowid, COALESCE(summary,'') || ' ' || COALESCE(ip,'') || ' ' || COALESCE(user,'')
                  || ' ' || COALESCE(provider,'') || ' ' || CAST(event_id AS TEXT) || ' ' || COALESCE(data_json,'')
           FROM windows_event WHERE rowid NOT IN (SELECT rowid FROM win_fts);
         ANALYZE;
         PRAGMA journal_mode=DELETE;
         PRAGMA synchronous=NORMAL;",
    )
}

pub fn open_readonly(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("win.db"))?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=10000;")?;
    Ok(conn)
}
