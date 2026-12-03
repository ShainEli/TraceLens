//! MiddlewareAccessLog 批次库：每个上传批次一个 log.db
//! 导入期启用原版同款优化（synchronous=OFF / 大页缓存 / temp_store=MEMORY），收尾时建索引并恢复常规设置

use rusqlite::Connection;
use std::path::Path;

use super::parser::AccessLog;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS MiddlewareAccessLog (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    时间          INTEGER NOT NULL,
    源IP          TEXT,
    源端口        INTEGER,
    方法          TEXT,
    URI           BLOB,
    状态码        INTEGER,
    请求大小      INTEGER,
    响应大小      INTEGER,
    响应耗时      INTEGER,
    Refer         BLOB,
    UserAgent     BLOB,
    中间件类型    TEXT,
    XFF           BLOB
); CREATE TABLE IF NOT EXISTS MiddlewareErrorEvent (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    file      TEXT NOT NULL,
    line_no   INTEGER,
    kind      TEXT,
    ip        TEXT,
    content   TEXT
)";

/// 新建批次库（导入模式）
pub fn create_for_import(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("log.db"))?;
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

/// 分块批量插入（单事务，避免整库一个超长事务）
pub fn insert_logs(conn: &mut Connection, logs: &[AccessLog]) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO MiddlewareAccessLog
             (时间, 源IP, 源端口, 方法, URI, 状态码, 请求大小, 响应大小, 响应耗时, Refer, UserAgent, 中间件类型, XFF)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        )?;
        for l in logs {
            stmt.execute(rusqlite::params![
                l.time,
                l.source_ip,
                l.source_port,
                l.method,
                l.uri,
                l.status,
                l.request_size,
                l.response_size,
                l.response_time,
                l.refer,
                l.user_agent,
                l.middleware_type,
                l.xff,
            ])?;
        }
    }
    tx.commit()
}

/// 错误事件批量插入（M18：error_scan 抽取行）
pub fn insert_errors(conn: &mut Connection, rows: &[super::error_scan::ErrorRow]) -> rusqlite::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO MiddlewareErrorEvent (file, line_no, kind, ip, content) VALUES (?1,?2,?3,?4,?5)",
        )?;
        for r in rows {
            stmt.execute(rusqlite::params![r.file, r.line_no, r.kind, r.ip, r.content])?;
        }
    }
    tx.commit()
}

/// 错误事件分页查询（kind/ip/关键字过滤）
pub fn query_errors(
    conn: &Connection,
    page: i64,
    per_page: i64,
    kind: Option<&str>,
    ip: Option<&str>,
    q: Option<&str>,
) -> rusqlite::Result<serde_json::Value> {
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    if let Some(k) = kind.filter(|s| !s.is_empty()) {
        clauses.push(format!("kind = ?{}", params.len() + 1));
        params.push(Box::new(k.to_string()));
    }
    if let Some(v) = ip.filter(|s| !s.is_empty()) {
        clauses.push(format!("ip LIKE ?{} ESCAPE '\\'", params.len() + 1));
        params.push(Box::new(crate::services::fts::like_pattern(v)));
    }
    if let Some(v) = q.filter(|s| !s.is_empty()) {
        clauses.push(format!("content LIKE ?{} ESCAPE '\\'", params.len() + 1));
        params.push(Box::new(crate::services::fts::like_pattern(v)));
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM MiddlewareErrorEvent {where_sql}"),
        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT id, file, line_no, kind, ip, content FROM MiddlewareErrorEvent {where_sql}
         ORDER BY id ASC LIMIT {} OFFSET {}",
        per_page,
        (page - 1) * per_page
    ))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())), |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?, "file": r.get::<_, String>(1)?,
                "lineNo": r.get::<_, Option<i64>>(2)?, "kind": r.get::<_, Option<String>>(3)?,
                "ip": r.get::<_, Option<String>>(4)?, "content": r.get::<_, Option<String>>(5)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(serde_json::json!({ "total": total, "data": rows }))
}

/// 收尾：建索引 + ANALYZE + 恢复常规持久化设置
pub fn finalize(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_mal_time ON MiddlewareAccessLog(时间);
         CREATE INDEX IF NOT EXISTS idx_mal_sip  ON MiddlewareAccessLog(源IP);
         CREATE INDEX IF NOT EXISTS idx_mee_kind ON MiddlewareErrorEvent(kind);
         CREATE INDEX IF NOT EXISTS idx_mee_ip   ON MiddlewareErrorEvent(ip);
         CREATE VIRTUAL TABLE IF NOT EXISTS log_fts USING fts5(body, tokenize='trigram');
         INSERT INTO log_fts(rowid, body)
           SELECT rowid, COALESCE(CAST(URI AS TEXT),'') || ' ' || COALESCE(源IP,'') || ' ' || COALESCE(方法,'')
                  || ' ' || COALESCE(CAST(UserAgent AS TEXT),'') || ' ' || COALESCE(CAST(Refer AS TEXT),'')
           FROM MiddlewareAccessLog WHERE rowid NOT IN (SELECT rowid FROM log_fts);
         ANALYZE;
         PRAGMA journal_mode=DELETE;
         PRAGMA synchronous=NORMAL;",
    )
}

/// 只读打开（查询用）
pub fn open_readonly(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("log.db"))?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=10000;")?;
    Ok(conn)
}

/// BLOB 列转可展示文本
pub fn blob_to_string(v: Option<Vec<u8>>) -> Option<String> {
    v.map(|b| String::from_utf8_lossy(&b).into_owned())
}
