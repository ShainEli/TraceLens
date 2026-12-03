//! 主机注册表（H0）：note.db 增 host / host_batch 两表。
//! 与 batch_ref 同构的映射表设计：不动各模块批次目录与 meta.json；
//! 上传收尾按 meta.hostname 幂等登记（windows/linux 有主机名，中间件/数据库通常无则跳过），
//! 批次删除命令顺手清引用。按 hostname 字符串聚合（重名主机用 remark 人工消歧，不做 IP 自动消歧）。

use anyhow::{anyhow, Result};
use rusqlite::Connection;
use serde_json::{json, Value};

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
        "CREATE TABLE IF NOT EXISTS host (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT    NOT NULL UNIQUE,
            remark      TEXT,
            first_seen  INTEGER NOT NULL DEFAULT 0,
            last_seen   INTEGER NOT NULL DEFAULT 0,
            created_at  TEXT    NOT NULL DEFAULT (datetime('now', 'localtime'))
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS host_batch (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id     INTEGER NOT NULL,
            module      TEXT    NOT NULL,
            batch_id    TEXT    NOT NULL,
            UNIQUE(module, batch_id)
        )",
        [],
    )?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_hb_host ON host_batch(host_id)",
        [],
    )?;
    // overview 需 JOIN 同库的客户表 batch_ref：确保其存在（幂等）
    let _ = crate::services::customer::ensure_db();
    Ok(conn)
}

pub fn ensure_db() -> rusqlite::Result<()> {
    open().map(|_| ())
}

/// 模块名 → 批次根子目录（与 batch_meta 同口径）
fn module_sub(module: &str) -> Option<&'static str> {
    match module {
        "middleware" => Some("web"),
        "windows" => Some("windows"),
        "linux" => Some("linux"),
        "database" => Some("db"),
        "edr" => Some("edr"),
        _ => None,
    }
}

fn read_meta(module: &str, batch_id: &str) -> Option<Value> {
    let sub = module_sub(module)?;
    let meta = crate::data_dir().join(sub).join(batch_id).join("meta.json");
    serde_json::from_slice(&std::fs::read(meta).ok()?).ok()
}

/// 上传收尾登记：hostname 为空（中间件/数据库批次）则不登记
pub fn register(module: &str, batch_id: &str, hostname: Option<&str>) {
    let Some(name) = hostname.map(str::trim).filter(|h| !h.is_empty()) else {
        return;
    };
    let Some(meta) = read_meta(module, batch_id) else {
        return;
    };
    let (t0, t1) = match meta.get("timeRange").and_then(Value::as_array) {
        Some(a) => (
            a.first().and_then(Value::as_i64).unwrap_or(0),
            a.get(1).and_then(Value::as_i64).unwrap_or(0),
        ),
        None => (0, 0),
    };
    if let Err(e) = try_register(module, batch_id, name, t0, t1) {
        log::warn!("主机登记失败 {module}/{batch_id}：{e}");
    }
}

fn try_register(module: &str, batch_id: &str, hostname: &str, t0: i64, t1: i64) -> Result<()> {
    let conn = open()?;
    conn.execute(
        "INSERT INTO host (name, first_seen, last_seen) VALUES (?1, ?2, ?3)
         ON CONFLICT(name) DO UPDATE SET
            first_seen = MIN(host.first_seen, excluded.first_seen),
            last_seen  = MAX(host.last_seen,  excluded.last_seen)",
        rusqlite::params![hostname, t0, t1],
    )?;
    let host_id: i64 = conn.query_row("SELECT id FROM host WHERE name=?1", [hostname], |r| r.get(0))?;
    conn.execute(
        "INSERT INTO host_batch (host_id, module, batch_id) VALUES (?1, ?2, ?3)
         ON CONFLICT(module, batch_id) DO UPDATE SET host_id=excluded.host_id",
        rusqlite::params![host_id, module, batch_id],
    )?;
    Ok(())
}

/// GA-C3：批次删除的统一清引用入口——host_batch 与客户归属 batch_ref 同事务清理
/// （此前各删除命令只清 host_batch，batch_ref 永久残留——已删批次仍出现在客户批次清单/按客户报告里）
pub fn forget(module: &str, batch_id: &str) {
    let Ok(conn) = open() else {
        return;
    };
    let Ok(tx) = conn.unchecked_transaction() else {
        return;
    };
    let _ = tx.execute(
        "DELETE FROM host_batch WHERE module=?1 AND batch_id=?2",
        rusqlite::params![module, batch_id],
    );
    let _ = tx.execute(
        "DELETE FROM batch_ref WHERE module=?1 AND batch_id=?2",
        rusqlite::params![module, batch_id],
    );
    if let Err(e) = prune(&tx) {
        log::warn!("主机注册表清理失败：{e}");
    }
    if let Err(e) = tx.commit() {
        log::warn!("批次引用清理提交失败：{e}");
    }
}

/// 删除无批次引用的主机；其余主机按剩余批次 meta 重算 first/last_seen
fn prune(conn: &Connection) -> Result<()> {
    conn.execute(
        "DELETE FROM host WHERE id NOT IN (SELECT DISTINCT host_id FROM host_batch)",
        [],
    )?;
    let ids: Vec<i64> = {
        let mut stmt = conn.prepare("SELECT id FROM host")?;
        let v = stmt.query_map([], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
        v
    };
    for id in ids {
        let (mut min_t, mut max_t) = (i64::MAX, 0i64);
        let mut stmt = conn.prepare(
            "SELECT b.module, b.batch_id FROM host_batch b WHERE b.host_id=?1",
        )?;
        let refs: Vec<(String, String)> = stmt
            .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        for (module, batch) in refs {
            if let Some(meta) = read_meta(&module, &batch) {
                if let Some(a) = meta.get("timeRange").and_then(Value::as_array) {
                    min_t = min_t.min(a.first().and_then(Value::as_i64).unwrap_or(i64::MAX));
                    max_t = max_t.max(a.get(1).and_then(Value::as_i64).unwrap_or(0));
                }
            }
        }
        conn.execute(
            "UPDATE host SET first_seen=?2, last_seen=?3 WHERE id=?1",
            rusqlite::params![id, if min_t == i64::MAX { 0 } else { min_t }, max_t],
        )?;
    }
    Ok(())
}

/// 每主机聚合：模块批次清单（含 meta risk/客户）、时间范围、风险徽章（取批次最高级）
pub fn overview(q: &str) -> Result<Vec<Value>> {
    overview_scoped(q, None)
}

pub fn overview_scoped(q: &str, scope: Option<&[i64]>) -> Result<Vec<Value>> {
    let conn = open()?;
    let like = crate::services::fts::like_pattern(q);
    let hosts: Vec<(i64, String, Option<String>, i64, i64)> = {
        let mut stmt = if q.is_empty() {
            conn.prepare("SELECT id, name, remark, first_seen, last_seen FROM host ORDER BY last_seen DESC")?
        } else if scope.is_some() {
            conn.prepare(
                "SELECT id, name, remark, first_seen, last_seen FROM host
                 WHERE name LIKE ?1 ESCAPE '\\' ORDER BY last_seen DESC",
            )?
        } else {
            conn.prepare(
                "SELECT id, name, remark, first_seen, last_seen FROM host
                 WHERE name LIKE ?1 ESCAPE '\\' OR remark LIKE ?1 ESCAPE '\\' ORDER BY last_seen DESC",
            )?
        };
        let map = |r: &rusqlite::Row| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        };
        if q.is_empty() {
            stmt.query_map([], map)?.collect::<Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([like], map)?.collect::<Result<Vec<_>, _>>()?
        }
    };
    let rank = |v: &str| match v {
        "high" => 3,
        "mid" => 2,
        "low" => 1,
        _ => 0,
    };
    let mut out = Vec::new();
    for (id, name, remark, first, last) in hosts {
        let mut batches = Vec::new();
        let mut host_risk: Option<String> = None;
        let mut customers = std::collections::BTreeSet::new();
        let mut scoped_first = None::<i64>;
        let mut scoped_last = 0;
        {
            let mut stmt = conn.prepare(
                "SELECT b.module, b.batch_id, IFNULL(c.name, ''), c.id FROM host_batch b
                 LEFT JOIN batch_ref r ON r.module = b.module AND r.batch_id = b.batch_id
                 LEFT JOIN customer c ON c.id = r.customer_id
                 WHERE b.host_id=?1",
            )?;
            let refs: Vec<(String, String, String, Option<i64>)> = stmt
                .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            for (module, batch, customer, customer_id) in refs {
                if scope.is_some_and(|ids| customer_id.is_none_or(|cid| !ids.contains(&cid))) {
                    continue;
                }
                let Some(meta) = read_meta(&module, &batch) else {
                    continue; // 批次已删除的残留引用自然过滤
                };
                let risk = meta.get("risk").cloned().unwrap_or(Value::Null);
                let level = risk.get("level").and_then(Value::as_str).map(str::to_string);
                if level.as_deref().map(rank).unwrap_or(0) > host_risk.as_deref().map(rank).unwrap_or(0) {
                    host_risk = level;
                }
                if !customer.is_empty() {
                    customers.insert(customer);
                }
                if scope.is_some() {
                    let range = &meta["timeRange"];
                    if let Some(t) = range[0].as_i64().filter(|t| *t > 0) {
                        scoped_first = Some(scoped_first.map_or(t, |old| old.min(t)));
                    }
                    if let Some(t) = range[1].as_i64().filter(|t| *t > 0) {
                        scoped_last = scoped_last.max(t);
                    }
                }
                batches.push(json!({
                    "module": module,
                    "batchId": batch,
                    "name": meta.get("name").cloned().unwrap_or(json!(batch)),
                    "timeRange": meta.get("timeRange").cloned().unwrap_or(Value::Null),
                    "totalEvents": meta.get("totalEvents").cloned().unwrap_or(
                        meta.get("totalLogs").cloned().unwrap_or(Value::Null)),
                    "risk": risk,
                }));
            }
        }
        if scope.is_some() && batches.is_empty() {
            continue;
        }
        let (remark, first, last) = if scope.is_some() {
            (None, scoped_first.unwrap_or_default(), scoped_last)
        } else {
            (remark, first, last)
        };
        out.push(json!({
            "id": id,
            "name": name,
            "remark": remark,
            "firstSeen": first,
            "lastSeen": last,
            "risk": host_risk.as_deref().unwrap_or("none"),
            "customers": customers.into_iter().collect::<Vec<_>>(),
            "batches": batches,
        }));
    }
    if scope.is_some() {
        out.sort_by_key(|h| std::cmp::Reverse(h["lastSeen"].as_i64().unwrap_or_default()));
    }
    Ok(out)
}

/// 重命名（同名冲突时报错，由人工决定是否 merge）
pub fn rename(old: &str, new: &str) -> Result<()> {
    let new = new.trim();
    if new.is_empty() {
        return Err(anyhow!("主机名不能为空"));
    }
    let conn = open()?;
    let n = conn
        .execute("UPDATE host SET name=?2 WHERE name=?1", rusqlite::params![old, new])
        .map_err(|e| anyhow!("重命名失败（新名称可能已存在）：{e}"))?;
    if n == 0 {
        return Err(anyhow!("主机不存在：{old}"));
    }
    Ok(())
}

/// 合并两台主机（id2 的批次引用并入 id1，id2 删除）——重名/改名消歧场景
/// GA-C6：三步写包进单事务（中途失败不再留下「引用已改挂、源主机仍在」的半合并态）
pub fn merge(id1: i64, id2: i64) -> Result<()> {
    if id1 == id2 {
        return Err(anyhow!("不能合并同一台主机"));
    }
    let conn = open()?;
    let name: String = conn
        .query_row("SELECT name FROM host WHERE id=?1", [id1], |r| r.get(0))
        .map_err(|_| anyhow!("主机不存在：{id1}"))?;
    let tx = conn.unchecked_transaction()?;
    // 先删 id2 与 id1 重复的引用（同批次只留一处），再整体改挂
    tx.execute(
        "DELETE FROM host_batch WHERE host_id=?2
         AND (module, batch_id) IN (SELECT module, batch_id FROM host_batch WHERE host_id=?1)",
        rusqlite::params![id1, id2],
    )?;
    tx.execute(
        "UPDATE host_batch SET host_id=?1 WHERE host_id=?2",
        rusqlite::params![id1, id2],
    )?;
    tx.execute("DELETE FROM host WHERE id=?1", [id2])?;
    prune(&tx)?;
    tx.commit()?;
    log::info!("主机合并：#{id2} → #{id1}（{name}）");
    Ok(())
}

/// 启动时回填：既有批次（升级前上传的）登记入册
pub fn backfill() {
    let Ok(conn) = open() else {
        return;
    };
    let existing: std::collections::HashSet<(String, String)> = conn
        .prepare("SELECT module, batch_id FROM host_batch")
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.filter_map(Result::ok).collect())
                .ok()
        })
        .unwrap_or_default();
    for module in ["windows", "linux"] {
        let sub = module_sub(module).unwrap_or(module);
        let root = crate::data_dir().join(sub);
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for e in entries.filter_map(|e| e.ok()) {
            let id = e.file_name().to_string_lossy().into_owned();
            if !e.path().is_dir() || existing.contains(&(module.to_string(), id.clone())) {
                continue;
            }
            if let Some(meta) = read_meta(module, &id) {
                register(module, &id, meta.get("hostname").and_then(Value::as_str));
            }
        }
    }
    let _ = prune(&conn);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 纯函数级：注册/清引用走临时根不可行（crate::db_dir 全局），覆盖 prune 的空库路径即可
    #[test]
    fn prune_on_empty_db() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE host (id INTEGER PRIMARY KEY, name TEXT, first_seen INTEGER DEFAULT 0, last_seen INTEGER DEFAULT 0);
             CREATE TABLE host_batch (id INTEGER PRIMARY KEY, host_id INTEGER, module TEXT, batch_id TEXT);",
        )
        .unwrap();
        assert!(prune(&conn).is_ok());
    }
}
