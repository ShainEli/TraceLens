//! 目标管理（客户）服务层 —— note.db 增 customer / batch_ref 两表。
//! 批次归属用映射表实现：不动各模块批次目录与 meta.json；
//! 批次被删除后遗留的引用在查询时按"批次仍存在"自然过滤。

use anyhow::{anyhow, Result};
use rusqlite::Connection;
use serde_json::{json, Value};

pub const MODULES: &[&str] = &["windows", "linux", "middleware", "edr", "memshell", "database"];

fn open() -> rusqlite::Result<Connection> {
    let p = crate::db_dir().join("note.db");
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let conn = Connection::open(&p)?;
    conn.execute_batch(
        "PRAGMA encoding = 'UTF-8'; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=10000;",
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS customer (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT    NOT NULL UNIQUE,
            remark      TEXT,
            created_at  TEXT    NOT NULL DEFAULT (datetime('now', 'localtime'))
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS batch_ref (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            module       TEXT    NOT NULL,
            batch_id     TEXT    NOT NULL,
            customer_id  INTEGER NOT NULL,
            created_at   TEXT    NOT NULL DEFAULT (datetime('now', 'localtime')),
            UNIQUE(module, batch_id)
        )",
        [],
    )?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_br_customer ON batch_ref(customer_id)",
        [],
    )?;
    Ok(conn)
}

pub fn ensure_db() -> rusqlite::Result<()> {
    open().map(|_| ())
}

// ---------- 客户 CRUD ----------

pub fn list(q: &str) -> Result<Vec<Value>> {
    let conn = open()?;
    let to_row = |r: &rusqlite::Row| -> rusqlite::Result<Value> {
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "name": r.get::<_, String>(1)?,
            "remark": r.get::<_, Option<String>>(2)?,
            "createdAt": r.get::<_, String>(3)?,
        }))
    };
    let rows = if q.is_empty() {
        // 新建客户排最前；无占位符分支不能传参（曾因此报 Wrong number of parameters 致默认列表恒空）
        let mut stmt = conn.prepare("SELECT id, name, remark, created_at FROM customer ORDER BY id DESC")?;
        let v = stmt.query_map([], to_row)?.collect::<Result<Vec<_>, _>>()?;
        v
    } else {
        let mut stmt = conn
            .prepare("SELECT id, name, remark, created_at FROM customer WHERE name LIKE ?1 ESCAPE '\\' OR remark LIKE ?1 ESCAPE '\\' ORDER BY id DESC")?;
        let v = stmt.query_map([crate::services::fts::like_pattern(q)], to_row)?.collect::<Result<Vec<_>, _>>()?;
        v
    };
    Ok(rows)
}

pub fn create(name: &str, remark: &str) -> Result<i64> {
    let name = name.trim();
    if name.is_empty() {
        return Err(anyhow!("客户名不能为空"));
    }
    let conn = open()?;
    conn.execute(
        "INSERT INTO customer (name, remark) VALUES (?1, ?2)",
        rusqlite::params![name, remark],
    )
    .map_err(|e| anyhow!("新增客户失败（客户名可能已存在）：{e}"))?;
    Ok(conn.last_insert_rowid())
}

pub fn update(id: i64, name: &str, remark: &str) -> Result<()> {
    let name = name.trim();
    if name.is_empty() {
        return Err(anyhow!("客户名不能为空"));
    }
    let conn = open()?;
    let n = conn
        .execute(
            "UPDATE customer SET name=?2, remark=?3 WHERE id=?1",
            rusqlite::params![id, name, remark],
        )
        .map_err(|e| anyhow!("更新客户失败（客户名可能重复）：{e}"))?;
    if n == 0 {
        return Err(anyhow!("客户不存在：{id}"));
    }
    Ok(())
}

pub fn delete(id: i64) -> Result<()> {
    let conn = open()?;
    conn.execute("DELETE FROM batch_ref WHERE customer_id=?1", [id])?;
    let n = conn.execute("DELETE FROM customer WHERE id=?1", [id])?;
    if n == 0 {
        return Err(anyhow!("客户不存在：{id}"));
    }
    Ok(())
}

pub fn get(id: i64) -> Result<Value> {
    let conn = open()?;
    conn.query_row(
        "SELECT id, name, remark, created_at FROM customer WHERE id=?1",
        [id],
        |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "remark": r.get::<_, Option<String>>(2)?,
                "createdAt": r.get::<_, String>(3)?,
            }))
        },
    )
    .map_err(|_| anyhow!("客户不存在：{id}"))
}

// ---------- 批次归属 ----------

/// 各模块批次列表（meta 原文，含 id/name/hostname/uploadedAt）
pub fn module_batches(module: &str) -> Result<Vec<Value>> {
    let v = match module {
        "windows" => crate::services::batch_list::windows_list(),
        "linux" => crate::services::batch_list::linux_list(),
        "middleware" => crate::services::batch_list::middleware_list(),
        "edr" => crate::services::batch_list::edr_list(),
        "memshell" => crate::services::memshell::list(),
        "database" => crate::services::batch_list::database_list(),
        _ => return Err(anyhow!("未知模块：{module}")),
    };
    Ok(v)
}

/// 分配/解除批次归属（customer_id=None 解除）；校验批次存在
pub fn assign(module: &str, batch_id: &str, customer_id: Option<i64>) -> Result<()> {
    if !MODULES.contains(&module) {
        return Err(anyhow!("未知模块：{module}"));
    }
    let exists = module_batches(module)?
        .iter()
        .any(|b| b["id"].as_str() == Some(batch_id));
    if !exists {
        return Err(anyhow!("批次不存在：{module}/{batch_id}"));
    }
    let conn = open()?;
    match customer_id {
        Some(cid) => {
            conn.execute(
                "INSERT INTO batch_ref (module, batch_id, customer_id) VALUES (?1, ?2, ?3)
                 ON CONFLICT(module, batch_id) DO UPDATE SET customer_id=excluded.customer_id",
                rusqlite::params![module, batch_id, cid],
            )?;
        }
        None => {
            conn.execute(
                "DELETE FROM batch_ref WHERE module=?1 AND batch_id=?2",
                rusqlite::params![module, batch_id],
            )?;
        }
    }
    Ok(())
}

/// 客户名下全部批次（join 各模块 meta；批次已删除的引用自动过滤）
pub fn batches_of(customer_id: i64) -> Result<Vec<Value>> {
    let conn = open()?;
    let mut refs: Vec<(String, String)> = Vec::new();
    {
        let mut stmt =
            conn.prepare("SELECT module, batch_id FROM batch_ref WHERE customer_id=?1 ORDER BY module, created_at")?;
        let rows = stmt.query_map([customer_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for r in rows {
            refs.push(r?);
        }
    }
    // 各模块列表只取一次
    let mut cache: std::collections::HashMap<String, Vec<Value>> = std::collections::HashMap::new();
    let mut out = Vec::new();
    for (module, batch_id) in refs {
        if !cache.contains_key(&module) {
            cache.insert(module.clone(), module_batches(&module).unwrap_or_default());
        }
        let list = &cache[&module];
        let Some(meta) = list.iter().find(|b| b["id"].as_str() == Some(batch_id.as_str())) else {
            continue; // 批次已被删除
        };
        out.push(json!({
            "module": module,
            "batchId": batch_id,
            "name": meta.get("name").cloned().unwrap_or(json!(batch_id)),
            "hostname": meta.get("hostname").cloned().unwrap_or(Value::Null),
            "uploadedAt": meta.get("uploadedAt").cloned().unwrap_or(Value::Null),
            "totalEvents": meta.get("totalEvents").cloned().unwrap_or(
                meta.get("totalLogs").cloned().unwrap_or(
                    meta.get("totalRows").cloned().unwrap_or(Value::Null),
                ),
            ),
        }));
    }
    Ok(out)
}

/// 清理还原批次可能留下的历史归属。由管理员按当前业务重新分配。
pub fn clear_batch_refs(module: &str, ids: &[&str]) -> Result<bool> {
    let mut conn = open()?;
    let tx = conn.transaction()?;
    for id in ids {
        let cross_module: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM batch_ref WHERE module<>?1 AND batch_id=?2)",
            rusqlite::params![module, id],
            |row| row.get(0),
        )?;
        if cross_module {
            return Ok(false);
        }
        tx.execute("DELETE FROM batch_ref WHERE module=?1 AND batch_id=?2", rusqlite::params![module, id])?;
    }
    tx.commit()?;
    Ok(true)
}

/// 模块批次 → 客户名映射（模块视图批次表显示标签用）
pub fn map(module: &str) -> Result<Value> {
    map_scoped(module, None)
}

pub fn map_scoped(module: &str, customers: Option<&[i64]>) -> Result<Value> {
    let conn = open()?;
    let mut stmt = conn.prepare(
        "SELECT b.batch_id, c.name, c.id FROM batch_ref b JOIN customer c ON c.id = b.customer_id WHERE b.module=?1",
    )?;
    let rows = stmt.query_map([module], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
    })?;
    let mut out = serde_json::Map::new();
    for r in rows {
        let (bid, name, customer) = r?;
        if customers.is_none_or(|ids| ids.contains(&customer)) {
            out.insert(bid, json!(name));
        }
    }
    Ok(Value::Object(out))
}

/// 模块内某客户已归属的批次 ID 集合（报告按客户过滤用）
pub fn ref_ids(module: &str, customer_id: i64) -> Result<Vec<String>> {
    let conn = open()?;
    read_ref_ids(&conn, module, customer_id)
}

/// Query existing customer mappings without creating or migrating the notes database.
pub fn ref_ids_readonly(module: &str, customer_id: i64) -> Result<Vec<String>> {
    let conn = Connection::open_with_flags(
        crate::db_dir().join("note.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(1))?;
    read_ref_ids(&conn, module, customer_id)
}

fn read_ref_ids(conn: &Connection, module: &str, customer_id: i64) -> Result<Vec<String>> {
    let mut stmt =
        conn.prepare(
            "SELECT r.batch_id FROM batch_ref r JOIN customer c ON c.id=r.customer_id
             WHERE r.module=?1 AND r.customer_id=?2",
        )?;
    let rows = stmt.query_map(rusqlite::params![module, customer_id], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}
