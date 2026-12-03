//! note 服务层 —— note.db（note + ioc_history 表）

use rusqlite::{Connection, OptionalExtension};

#[path = "note_analysis_scope.rs"]
mod analysis_scope_impl;
pub use analysis_scope_impl::{
    analysis_clear_scoped, analysis_list_scoped, analysis_save_for_customer, analysis_scope,
    analysis_scopes,
};

#[path = "note_records_scope.rs"]
mod records_scope;
pub use records_scope::*;

/// 应急记录（W0 自命令层下沉：core 服务与命令层共用同一 serde 结构）
#[derive(Debug, serde::Serialize, serde::Deserialize, Clone)]
pub struct Note {
    pub id: i64,
    #[serde(rename = "victimHost")]
    pub victim_host: String,
    #[serde(rename = "attackMachine")]
    pub attack_machine: String,
    #[serde(rename = "attackMethod")]
    pub attack_method: String,
    #[serde(rename = "attackTime")]
    pub attack_time: String,
    #[serde(rename = "aiConclusion", default)]
    pub ai_conclusion: Option<String>,
    #[serde(rename = "manualConclusion", default)]
    pub manual_conclusion: Option<String>,
}

/// 批次目录 meta.json → 展示名（name[（hostname）]）；读取失败回退目录名
pub fn batch_label(dir: &std::path::Path) -> String {
    let fallback = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Ok(text) = std::fs::read_to_string(dir.join("meta.json")) else {
        return fallback;
    };
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(v) => {
            let name = v["name"].as_str().unwrap_or(&fallback).to_string();
            match v["hostname"].as_str() {
                Some(h) if !h.is_empty() => format!("{name}（{h}）"),
                _ => name,
            }
        }
        Err(_) => fallback,
    }
}


fn open() -> rusqlite::Result<Connection> {
    let p = crate::db_dir().join("note.db");
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut conn = Connection::open(&p)?;
    conn.execute_batch(
        "PRAGMA encoding = 'UTF-8'; PRAGMA journal_mode=WAL; PRAGMA busy_timeout=10000;",
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS note (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            victimHost        TEXT    NOT NULL,
            attackMachine     TEXT    NOT NULL,
            attackMethod      TEXT    NOT NULL,
            attackTime        TEXT    NOT NULL,
            aiConclusion      TEXT,
            manualConclusion  TEXT,
            owner             TEXT,
            customer_id       INTEGER
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS ioc_history (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            ioc             TEXT    NOT NULL,
            model_type      TEXT,
            api_key         TEXT,
            content         TEXT    NOT NULL,
            created_at      TEXT    NOT NULL DEFAULT (datetime('now', 'localtime')),
            owner           TEXT
        )",
        [],
    )?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS analysis_history (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            module      TEXT    NOT NULL,
            batch_id    TEXT    NOT NULL,
            batch_name  TEXT    NOT NULL,
            model_type  TEXT    NOT NULL,
            conclusion  TEXT    NOT NULL,
            created_at  TEXT    NOT NULL DEFAULT (datetime('now', 'localtime')),
            customer_id INTEGER,
            source_batches TEXT
        )",
        [],
    )?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_ah_module ON analysis_history(module)",
        [],
    )?;
    ensure_scope_columns(&mut conn)?;
    log::info!("数据库已就绪：{p:?}");
    Ok(conn)
}

fn ensure_scope_columns(conn: &mut Connection) -> rusqlite::Result<()> {
    const COLUMNS: [(&str, &str, &str); 5] = [
        ("note", "owner", "ALTER TABLE note ADD COLUMN owner TEXT"),
        ("note", "customer_id", "ALTER TABLE note ADD COLUMN customer_id INTEGER"),
        ("ioc_history", "owner", "ALTER TABLE ioc_history ADD COLUMN owner TEXT"),
        ("analysis_history", "customer_id", "ALTER TABLE analysis_history ADD COLUMN customer_id INTEGER"),
        ("analysis_history", "source_batches", "ALTER TABLE analysis_history ADD COLUMN source_batches TEXT"),
    ];
    let has_column = |db: &Connection, table: &str, column: &str| -> rusqlite::Result<bool> {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
            [table, column],
            |row| row.get(0),
        )
    };
    for (table, column, _) in COLUMNS {
        if has_column(conn, table, column)? {
            continue;
        }
        // Recheck under the write lock so concurrent opens can migrate the same old database.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for (table, column, sql) in COLUMNS {
            if !has_column(&tx, table, column)? {
                tx.execute(sql, [])?;
            }
        }
        return tx.commit();
    }
    Ok(())
}

pub fn ensure_db() -> rusqlite::Result<()> {
    open().map(|_| ())
}

fn row_to_note(r: &rusqlite::Row) -> rusqlite::Result<Note> {
    Ok(Note {
        id: r.get(0)?,
        victim_host: r.get(1)?,
        attack_machine: r.get(2)?,
        attack_method: r.get(3)?,
        attack_time: r.get(4)?,
        ai_conclusion: r.get(5)?,
        manual_conclusion: r.get(6)?,
    })
}

const COLS: &str = "id, victimHost, attackMachine, attackMethod, attackTime, aiConclusion, manualConclusion";

pub fn insert(n: &Note) -> rusqlite::Result<i64> {
    let conn = open()?;
    conn.execute(
        "INSERT INTO note (victimHost, attackMachine, attackMethod, attackTime, aiConclusion, manualConclusion)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![n.victim_host, n.attack_machine, n.attack_method, n.attack_time, n.ai_conclusion, n.manual_conclusion],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn update(id: i64, n: &Note) -> anyhow::Result<()> {
    let conn = open()?;
    let changed = conn.execute(
        "UPDATE note SET victimHost=?2, attackMachine=?3, attackMethod=?4, attackTime=?5, aiConclusion=?6, manualConclusion=?7 WHERE id=?1",
        rusqlite::params![id, n.victim_host, n.attack_machine, n.attack_method, n.attack_time, n.ai_conclusion, n.manual_conclusion],
    )?;
    if changed == 0 {
        return Err(anyhow::anyhow!("笔记不存在（可能已被删除）"));
    }
    Ok(())
}

pub fn delete(id: i64) -> anyhow::Result<()> {
    let conn = open()?;
    let changed = conn.execute("DELETE FROM note WHERE id=?1", [id])?;
    if changed == 0 {
        return Err(anyhow::anyhow!("笔记不存在（可能已被删除）"));
    }
    Ok(())
}

pub fn list() -> rusqlite::Result<Vec<Note>> {
    let conn = open()?;
    let mut stmt = conn.prepare(&format!("SELECT {COLS} FROM note"))?;
    let rows = stmt.query_map([], row_to_note)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn list_by_time() -> rusqlite::Result<Vec<Note>> {
    let conn = open()?;
    let mut stmt = conn.prepare(&format!("SELECT {COLS} FROM note ORDER BY attackTime DESC"))?;
    let rows = stmt.query_map([], row_to_note)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// 某（模块, 批次）最新研判结论（按客户导出报告置顶关联结论用）
pub fn latest_conclusion(module: &str, batch_id: &str) -> Option<String> {
    let conn = open().ok()?;
    conn.query_row(
        "SELECT conclusion FROM analysis_history WHERE module=?1 AND batch_id=?2 ORDER BY id DESC LIMIT 1",
        [module, batch_id],
        |r| r.get(0),
    )
    .ok()
}

/// 某模块最近 n 条研判（应急报告「攻击溯源/分级研判」章节用）。
/// P2-4：batch_ids=Some 时仅取 batch_id 落在该集合内的结论（按客户报告过滤，不再全局最近串入他案）；
/// None 时全局最近（无客户过滤的全局报告）。
pub fn recent_conclusions(module: &str, n: i64) -> Vec<serde_json::Value> {
    recent_conclusions_scoped(module, n, None)
}

pub fn recent_conclusions_scoped(module: &str, n: i64, batch_ids: Option<&[String]>) -> Vec<serde_json::Value> {
    let Ok(conn) = open() else {
        return Vec::new();
    };
    let map_row = |r: &rusqlite::Row| -> rusqlite::Result<serde_json::Value> {
        Ok(serde_json::json!({
            "batchName": r.get::<_, String>(0)?,
            "modelType": r.get::<_, Option<String>>(1)?,
            "conclusion": r.get::<_, String>(2)?,
            "createdAt": r.get::<_, String>(3)?,
        }))
    };
    match batch_ids {
        None => conn
            .prepare(
                "SELECT batch_name, model_type, conclusion, created_at FROM analysis_history
                 WHERE module=?1 ORDER BY id DESC LIMIT ?2",
            )
            .and_then(|mut stmt| {
                stmt.query_map(rusqlite::params![module, n], |r| map_row(r))
                    .and_then(|it| it.collect::<Result<Vec<_>, _>>())
            })
            .unwrap_or_default(),
        Some(ids) => {
            if ids.is_empty() {
                return Vec::new();
            }
            // batch_id IN (...) 动态占位；ids 来自 batch_ref（受控），数量有限
            let placeholders = std::iter::repeat_n("?", ids.len()).collect::<Vec<_>>().join(",");
            let sql = format!(
                "SELECT batch_name, model_type, conclusion, created_at FROM analysis_history
                 WHERE module=?1 AND batch_id IN ({placeholders}) ORDER BY id DESC LIMIT ?2"
            );
            let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(ids.len() + 2);
            params.push(&module);
            for id in ids {
                params.push(id);
            }
            params.push(&n);
            conn.prepare(&sql)
                .and_then(|mut stmt| {
                    stmt.query_map(params.as_slice(), |r| map_row(r))
                        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
                })
                .unwrap_or_default()
        }
    }
}

pub fn count() -> rusqlite::Result<i64> {
    let conn = open()?;
    conn.query_row("SELECT COUNT(*) FROM note", [], |r| r.get(0))
}

// ---------- ioc_history（威胁情报研判历史） ----------

pub fn ioc_save(ioc: &str, model_type: &str, content: &str) -> rusqlite::Result<i64> {
    ioc_save_for_owner(ioc, model_type, content, None)
}

pub fn ioc_save_for_owner(ioc: &str, model_type: &str, content: &str, owner: Option<&str>) -> rusqlite::Result<i64> {
    let conn = open()?;
    // GA-B5：写入侧截断（TI 原文超长不再无上限落库）
    let content: String = content.chars().take(200_000).collect();
    conn.execute(
        "INSERT INTO ioc_history (ioc, model_type, content, owner) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![ioc, model_type, content, owner],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn ioc_list(page: i64, per_page: i64) -> rusqlite::Result<serde_json::Value> {
    ioc_list_for_owner(page, per_page, None)
}

pub fn ioc_list_for_owner(page: i64, per_page: i64, owner: Option<&str>) -> rusqlite::Result<serde_json::Value> {
    let mut conn = open()?;
    let tx = conn.transaction()?;
    let total: i64 = tx.query_row(
        "SELECT COUNT(*) FROM ioc_history WHERE (?1 IS NULL OR owner=?1)",
        [owner],
        |r| r.get(0),
    )?;
    let mut stmt = tx.prepare(
        "SELECT id, ioc, model_type, created_at FROM ioc_history WHERE (?1 IS NULL OR owner=?1) ORDER BY id DESC LIMIT ?2 OFFSET ?3",
    )?;
    let rows = stmt
        .query_map(rusqlite::params![owner, per_page, (page - 1) * per_page], |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?, "ioc": r.get::<_, String>(1)?,
                "modelType": r.get::<_, Option<String>>(2)?, "createdAt": r.get::<_, String>(3)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(serde_json::json!({ "total": total, "data": rows }))
}

pub fn ioc_detail(id: i64) -> rusqlite::Result<serde_json::Value> {
    ioc_detail_for_owner(id, None)?.ok_or(rusqlite::Error::QueryReturnedNoRows)
}

pub fn ioc_detail_for_owner(id: i64, owner: Option<&str>) -> rusqlite::Result<Option<serde_json::Value>> {
    let conn = open()?;
    conn.query_row(
        "SELECT id, ioc, model_type, content, created_at FROM ioc_history WHERE id=?1 AND (?2 IS NULL OR owner=?2)",
        rusqlite::params![id, owner],
        |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?, "ioc": r.get::<_, String>(1)?,
                "modelType": r.get::<_, Option<String>>(2)?, "content": r.get::<_, String>(3)?,
                "createdAt": r.get::<_, String>(4)?,
            }))
        },
    ).optional()
}

pub fn ioc_delete(id: i64) -> rusqlite::Result<()> {
    ioc_delete_for_owner(id, None).map(|_| ())
}

pub fn ioc_delete_for_owner(id: i64, owner: Option<&str>) -> rusqlite::Result<bool> {
    let conn = open()?;
    let deleted = conn.execute(
        "DELETE FROM ioc_history WHERE id=?1 AND (?2 IS NULL OR owner=?2)",
        rusqlite::params![id, owner],
    )?;
    Ok(deleted != 0)
}

pub fn ioc_clear() -> rusqlite::Result<()> {
    ioc_clear_for_owner(None)
}

pub fn ioc_clear_for_owner(owner: Option<&str>) -> rusqlite::Result<()> {
    let conn = open()?;
    conn.execute("DELETE FROM ioc_history WHERE (?1 IS NULL OR owner=?1)", [owner])?;
    Ok(())
}

// ---------- analysis_history（AI 自动研判历史） ----------

pub fn analysis_save(module: &str, batch_id: &str, batch_name: &str, model_type: &str, conclusion: &str) -> rusqlite::Result<i64> {
    let conn = open()?;
    // GA-B5：写入侧截断（LLM 失控超长结论不再无上限落库）
    let conclusion: String = conclusion.chars().take(200_000).collect();
    conn.execute(
        "INSERT INTO analysis_history (module, batch_id, batch_name, model_type, conclusion) VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![module, batch_id, batch_name, model_type, conclusion],
    )?;
    Ok(conn.last_insert_rowid())
}

/// module=None 查全部；列表不含 conclusion 正文
pub fn analysis_list(module: Option<&str>, page: i64, per_page: i64) -> rusqlite::Result<serde_json::Value> {
    let conn = open()?;
    let total: i64 = match module {
        Some(m) => conn.query_row("SELECT COUNT(*) FROM analysis_history WHERE module=?1", [m], |r| r.get(0))?,
        None => conn.query_row("SELECT COUNT(*) FROM analysis_history", [], |r| r.get(0))?,
    };
    let map_row = |r: &rusqlite::Row| {
        Ok(serde_json::json!({
            "id": r.get::<_, i64>(0)?, "module": r.get::<_, String>(1)?,
            "batchId": r.get::<_, String>(2)?, "batchName": r.get::<_, String>(3)?,
            "modelType": r.get::<_, String>(4)?, "createdAt": r.get::<_, String>(5)?,
        }))
    };
    let rows = match module {
        Some(m) => conn
            .prepare("SELECT id, module, batch_id, batch_name, model_type, created_at FROM analysis_history WHERE module=?1 ORDER BY id DESC LIMIT ?2 OFFSET ?3")?
            .query_map(rusqlite::params![m, per_page, (page - 1) * per_page], map_row)?
            .collect::<Result<Vec<_>, _>>()?,
        None => conn
            .prepare("SELECT id, module, batch_id, batch_name, model_type, created_at FROM analysis_history ORDER BY id DESC LIMIT ?1 OFFSET ?2")?
            .query_map(rusqlite::params![per_page, (page - 1) * per_page], map_row)?
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(serde_json::json!({ "total": total, "data": rows }))
}

pub fn analysis_detail(id: i64) -> rusqlite::Result<serde_json::Value> {
    let conn = open()?;
    conn.query_row(
        "SELECT id, module, batch_id, batch_name, model_type, conclusion, created_at FROM analysis_history WHERE id=?1",
        [id],
        |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?, "module": r.get::<_, String>(1)?,
                "batchId": r.get::<_, String>(2)?, "batchName": r.get::<_, String>(3)?,
                "modelType": r.get::<_, String>(4)?, "conclusion": r.get::<_, String>(5)?,
                "createdAt": r.get::<_, String>(6)?,
            }))
        },
    )
}

pub fn analysis_delete(id: i64) -> rusqlite::Result<()> {
    let conn = open()?;
    conn.execute("DELETE FROM analysis_history WHERE id=?1", [id])?;
    Ok(())
}

/// module=None 清空全部
pub fn analysis_clear(module: Option<&str>) -> rusqlite::Result<()> {
    let conn = open()?;
    match module {
        Some(m) => conn.execute("DELETE FROM analysis_history WHERE module=?1", [m])?,
        None => conn.execute("DELETE FROM analysis_history", [])?,
    };
    Ok(())
}

/// F5 全局检索扩源：研判历史结论 LIKE 搜索（量小，直接扫全表）
pub fn analysis_search(q: &str, limit: i64) -> Vec<serde_json::Value> {
    let Ok(conn) = open() else {
        return Vec::new();
    };
    conn.prepare(
        "SELECT id, module, batch_id, batch_name, conclusion, created_at
         FROM analysis_history WHERE conclusion LIKE ?1 ESCAPE '\\' OR batch_name LIKE ?1 ESCAPE '\\'
         ORDER BY id DESC LIMIT ?2",
    )
    .and_then(|mut stmt| {
        stmt.query_map(rusqlite::params![crate::services::fts::like_pattern(q), limit], |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?, "module": r.get::<_, String>(1)?,
                "batchId": r.get::<_, String>(2)?, "batchName": r.get::<_, String>(3)?,
                "conclusion": r.get::<_, String>(4)?, "createdAt": r.get::<_, String>(5)?,
            }))
        })
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
    })
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_migration_preserves_legacy_rows_without_assigning_owners() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE note (id INTEGER PRIMARY KEY, manualConclusion TEXT);
             CREATE TABLE ioc_history (id INTEGER PRIMARY KEY, ioc TEXT);
             CREATE TABLE analysis_history (id INTEGER PRIMARY KEY, conclusion TEXT);
             INSERT INTO note VALUES (1, 'legacy note');
             INSERT INTO ioc_history VALUES (1, 'test.invalid');
             INSERT INTO analysis_history VALUES (1, 'legacy analysis');",
        ).unwrap();
        ensure_scope_columns(&mut conn).unwrap();
        ensure_scope_columns(&mut conn).unwrap();
        let legacy_note: (String, Option<String>, Option<i64>) = conn.query_row(
            "SELECT manualConclusion,owner,customer_id FROM note WHERE id=1", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        let legacy_ioc: (String, Option<String>) = conn.query_row(
            "SELECT ioc,owner FROM ioc_history WHERE id=1", [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap();
        let legacy_analysis: (String, Option<i64>, Option<String>) = conn.query_row(
            "SELECT conclusion,customer_id,source_batches FROM analysis_history WHERE id=1", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(legacy_note, ("legacy note".into(), None, None));
        assert_eq!(legacy_ioc, ("test.invalid".into(), None));
        assert_eq!(legacy_analysis, ("legacy analysis".into(), None, None));
    }

    /// 纯函数级：批次目录 meta.json → 展示名（name[（hostname）]）
    #[test]
    fn batch_label_variants() {
        let dir = std::env::temp_dir().join(format!("tl_ah_{}", std::process::id()));
        let _guard_dir = crate::testutil::TempRoot::adopt(dir.clone());
        std::fs::create_dir_all(&dir).unwrap();
        let label = |text: &str| {
            std::fs::write(dir.join("meta.json"), text).unwrap();
            batch_label(&dir)
        };
        assert_eq!(label(r#"{"name":"SHAIN.zip","hostname":"SHAIN-PC"}"#), "SHAIN.zip（SHAIN-PC）");
        assert_eq!(label(r#"{"name":"k8s.zip"}"#), "k8s.zip");
        assert_eq!(label("broken"), dir.file_name().unwrap().to_string_lossy().into_owned());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
