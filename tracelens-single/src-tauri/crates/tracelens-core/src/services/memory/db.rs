//! 内存批次库 mem.db（导入优化与其余模块同款）

use rusqlite::Connection;
use std::path::Path;

use super::MemoryEvent;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS memory_event (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT    NOT NULL,
    time         INTEGER NOT NULL,
    pid          INTEGER,
    ppid         INTEGER,
    process      TEXT,
    proto        TEXT,
    local_addr   TEXT,
    local_port   INTEGER,
    foreign_addr TEXT,
    foreign_port INTEGER,
    state        TEXT,
    protection   TEXT,
    notes        TEXT,
    content      TEXT,
    summary      TEXT
)";

pub fn create_for_import(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("mem.db"))?;
    conn.execute_batch(
        "PRAGMA journal_mode=OFF;
         PRAGMA synchronous=OFF;
         PRAGMA cache_size=-2621440;
         PRAGMA temp_store=MEMORY;",
    )?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

pub fn insert_events(conn: &mut Connection, events: &[MemoryEvent]) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO memory_event (kind, time, pid, ppid, process, proto, local_addr, local_port,
                                       foreign_addr, foreign_port, state, protection, notes, content, summary)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        )?;
        for e in events {
            stmt.execute(rusqlite::params![
                e.kind, e.time, e.pid, e.ppid, e.process, e.proto, e.local_addr, e.local_port,
                e.foreign_addr, e.foreign_port, e.state, e.protection, e.notes, e.content, e.summary,
            ])?;
        }
    }
    tx.commit()
}

pub fn finalize(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_me_time   ON memory_event(time);
         CREATE INDEX IF NOT EXISTS idx_me_kind   ON memory_event(kind);
         CREATE INDEX IF NOT EXISTS idx_me_pid    ON memory_event(pid);
         CREATE INDEX IF NOT EXISTS idx_me_faddr  ON memory_event(foreign_addr);
         ANALYZE;
         PRAGMA journal_mode=DELETE;
         PRAGMA synchronous=NORMAL;",
    )
}

pub fn open_readonly(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("mem.db"))?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=10000;")?;
    Ok(conn)
}
