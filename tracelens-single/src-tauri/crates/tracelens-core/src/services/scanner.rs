//! fscan 报告过滤器：scanfilter.db（filter_rule / scan_task / scan_result）
//! 流程：粘贴/导入 fscan 文本 → 启用规则逐行过滤 → 任务与命中行入库 → 分页查询
//! 全局路径抽取：{\s*path\s*(?:[:=]|\s)\s*([^}\]\s]+)\s*}（poc 结果里的 JSON path）

use anyhow::{anyhow, Result};
use regex::Regex;
use rusqlite::Connection;
use serde_json::{json, Value};

fn open() -> rusqlite::Result<Connection> {
    let p = crate::db_dir().join("scanfilter.db");
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let conn = Connection::open(&p)?;
    // GA-C4：写并发与外键级联（删除任务靠 ON DELETE CASCADE，不开 foreign_keys 时静默不删明细）
    conn.execute_batch(
        "PRAGMA busy_timeout=10000;
         PRAGMA journal_mode=WAL;
         PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS filter_rule (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            scanner    TEXT    NOT NULL DEFAULT 'fscan',
            rule_name  TEXT    NOT NULL,
            rule_type  TEXT    NOT NULL DEFAULT 'regex',
            pattern    TEXT    NOT NULL,
            enabled    INTEGER NOT NULL DEFAULT 1,
            created_at TEXT    NOT NULL DEFAULT (datetime('now','localtime'))
        );
        CREATE TABLE IF NOT EXISTS scan_task (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            task_name  TEXT NOT NULL,
            scanner    TEXT NOT NULL DEFAULT 'fscan',
            total      INTEGER NOT NULL,
            matched    INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
        );
        CREATE TABLE IF NOT EXISTS scan_result (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id  INTEGER NOT NULL,
            line_no  INTEGER NOT NULL,
            rule_id  INTEGER,
            rule_name TEXT,
            content  TEXT NOT NULL,
            path     TEXT,
            FOREIGN KEY(task_id) REFERENCES scan_task(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS meta_kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )?;
    Ok(conn)
}

pub fn ensure_db() -> rusqlite::Result<()> {
    let conn = open()?;
    // GA-C4：种子标记入 KV——原「COUNT(*)==0 才种」在用户删光内置规则后会自动复活 4 条
    let seeded: Option<String> = conn
        .query_row("SELECT value FROM meta_kv WHERE key='seeded'", [], |r| r.get(0))
        .ok();
    if seeded.is_none() {
        seed_rules(&conn)?;
        conn.execute("INSERT OR REPLACE INTO meta_kv (key, value) VALUES ('seeded','1')", [])?;
    }
    Ok(())
}

/// 内置关注规则（fscan 输出要点，可自由增删改）
fn seed_rules(conn: &Connection) -> rusqlite::Result<()> {
    const RULES: &[(&str, &str, &str)] = &[
        ("漏洞利用", "regex", r"(?i)\[\+\].*(poc-|cve-|cnvd-|vuln|exploit|漏洞)"),
        ("弱口令/爆破成功", "regex", r"(?i)(弱口令|爆破成功|密码.*正确|login.*success)"),
        ("未授权访问", "regex", r"(?i)(未授权|unauthorized|anonymous.?login|空密码)"),
        ("Web 指纹与标题", "regex", r"(?i)^\[\*\]\s*WebTitle|InfoScan"),
    ];
    for (name, ty, pat) in RULES {
        conn.execute(
            "INSERT INTO filter_rule (rule_name, rule_type, pattern) VALUES (?1,?2,?3)",
            rusqlite::params![name, ty, pat],
        )?;
    }
    Ok(())
}

struct CompiledRule {
    id: i64,
    name: String,
    keyword: Option<String>,
    re: Option<Regex>,
}

fn load_rules(conn: &Connection) -> Result<Vec<CompiledRule>> {
    let mut stmt = conn.prepare("SELECT id, rule_name, rule_type, pattern FROM filter_rule WHERE enabled=1")?;
    let rows = stmt
        .query_map([], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut out = Vec::new();
    for (id, name, ty, pattern) in rows {
        let (keyword, re) = if ty == "keyword" {
            (Some(pattern), None)
        } else {
            match Regex::new(&pattern) {
                Ok(re) => (None, Some(re)),
                Err(_) => continue, // 无效正则跳过（规则校验在编辑时把关）
            }
        };
        out.push(CompiledRule { id, name, keyword, re });
    }
    Ok(out)
}

/// 导入 fscan 文本：逐行匹配启用规则；命中行入库（附规则名与抽取的 path）
pub fn submit(task_name: &str, text: &str) -> Result<Value> {
    if task_name.trim().is_empty() {
        return Err(anyhow!("任务名不能为空"));
    }
    ensure_db()?; // 幂等：首次使用时种子默认规则
    let mut conn = open()?;
    let rules = load_rules(&conn)?;
    // path 抽取：JSON 风格 "path": "/x" 优先，回退花括号风格 {path /x}
    let path_json = Regex::new(r#""?path"?\s*[:=]\s*"([^"]+)"#).unwrap();
    let path_brace = Regex::new(r"\{\s*path\s*(?:[:=]|\s)\s*([^}\]\s]+)\s*\}").unwrap();

    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len() as i64;

    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO scan_task (task_name, total, matched) VALUES (?1,?2,0)",
        rusqlite::params![task_name.trim(), total],
    )?;
    let task_id = tx.last_insert_rowid();

    let mut matched = 0i64;
    {
        let mut ins = tx.prepare(
            "INSERT INTO scan_result (task_id, line_no, rule_id, rule_name, content, path)
             VALUES (?1,?2,?3,?4,?5,?6)",
        )?;
        for (i, line) in lines.iter().enumerate() {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            let hit = rules.iter().find(|r| match (&r.keyword, &r.re) {
                (Some(kw), _) => line.to_lowercase().contains(&kw.to_lowercase()),
                (_, Some(re)) => re.is_match(line),
                _ => false,
            });
            if let Some(r) = hit {
                matched += 1;
                let path = path_json
                    .captures(line)
                    .or_else(|| path_brace.captures(line))
                    .map(|c| c[1].to_string());
                ins.execute(rusqlite::params![task_id, (i + 1) as i64, r.id, r.name, line, path])?;
            }
        }
    }
    tx.execute("UPDATE scan_task SET matched=?2 WHERE id=?1", rusqlite::params![task_id, matched])?;
    tx.commit()?;

    Ok(json!({ "taskId": task_id, "total": total, "matched": matched }))
}

pub fn list_tasks(page: i64, per_page: i64, q: &str) -> rusqlite::Result<Value> {
    let conn = open()?;
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM scan_task WHERE task_name LIKE ?1 ESCAPE '\\'",
        rusqlite::params![crate::services::fts::like_pattern(q)],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT id, task_name, total, matched, created_at FROM scan_task
         WHERE task_name LIKE ?1 ESCAPE '\\' ORDER BY id DESC LIMIT ?2 OFFSET ?3",
    )?;
    let rows = stmt
        .query_map(
            rusqlite::params![crate::services::fts::like_pattern(q), per_page, (page - 1) * per_page],
            |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?, "taskName": r.get::<_, String>(1)?,
                    "total": r.get::<_, i64>(2)?, "matched": r.get::<_, i64>(3)?,
                    "createdAt": r.get::<_, String>(4)?,
                }))
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "total": total, "data": rows }))
}

pub fn task_detail(task_id: i64, page: i64, per_page: i64, q: &str) -> rusqlite::Result<Value> {
    let conn = open()?;
    let task = conn.query_row(
        "SELECT id, task_name, total, matched, created_at FROM scan_task WHERE id=?1",
        [task_id],
        |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?, "taskName": r.get::<_, String>(1)?,
                "total": r.get::<_, i64>(2)?, "matched": r.get::<_, i64>(3)?,
                "createdAt": r.get::<_, String>(4)?,
            }))
        },
    );
    let like = crate::services::fts::like_pattern(q);
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM scan_result WHERE task_id=?1 AND (content LIKE ?2 ESCAPE '\\' OR path LIKE ?2 ESCAPE '\\')",
        rusqlite::params![task_id, like],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT line_no, rule_name, content, path FROM scan_result
         WHERE task_id=?1 AND (content LIKE ?2 ESCAPE '\\' OR path LIKE ?2 ESCAPE '\\')
         ORDER BY line_no ASC LIMIT ?3 OFFSET ?4",
    )?;
    let rows = stmt
        .query_map(rusqlite::params![task_id, like, per_page, (page - 1) * per_page], |r| {
            Ok(json!({
                "lineNo": r.get::<_, i64>(0)?, "ruleName": r.get::<_, Option<String>>(1)?,
                "content": r.get::<_, String>(2)?, "path": r.get::<_, Option<String>>(3)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "task": task?, "total": total, "data": rows }))
}

// ---------- 规则 CRUD ----------

pub fn list_rules(q: &str) -> rusqlite::Result<Vec<Value>> {
    let conn = open()?;
    let mut stmt = conn.prepare(
        "SELECT id, rule_name, rule_type, pattern, enabled FROM filter_rule
         WHERE rule_name LIKE ?1 ESCAPE '\\' OR pattern LIKE ?1 ESCAPE '\\' ORDER BY id",
    )?;
    let rows = stmt
        .query_map(rusqlite::params![crate::services::fts::like_pattern(q)], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?, "ruleName": r.get::<_, String>(1)?,
                "ruleType": r.get::<_, String>(2)?, "pattern": r.get::<_, String>(3)?,
                "enabled": r.get::<_, i64>(4)? != 0,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn create_rule(rule: &Value) -> Result<i64> {
    let pattern = rule["pattern"].as_str().unwrap_or("");
    let ty = rule["ruleType"].as_str().unwrap_or("regex");
    validate(ty, pattern)?;
    let conn = open()?;
    conn.execute(
        "INSERT INTO filter_rule (rule_name, rule_type, pattern, enabled) VALUES (?1,?2,?3,?4)",
        rusqlite::params![
            rule["ruleName"].as_str().unwrap_or(""),
            ty,
            pattern,
            rule["enabled"].as_bool().unwrap_or(true) as i64
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn edit_rule(id: i64, rule: &Value) -> Result<()> {
    let pattern = rule["pattern"].as_str().unwrap_or("");
    let ty = rule["ruleType"].as_str().unwrap_or("regex");
    validate(ty, pattern)?;
    let conn = open()?;
    let n = conn.execute(
        "UPDATE filter_rule SET rule_name=?2, rule_type=?3, pattern=?4, enabled=?5 WHERE id=?1",
        rusqlite::params![
            id,
            rule["ruleName"].as_str().unwrap_or(""),
            ty,
            pattern,
            rule["enabled"].as_bool().unwrap_or(true) as i64
        ],
    )?;
    if n == 0 {
        return Err(anyhow!("规则不存在（可能已被删除）"));
    }
    Ok(())
}

fn validate(ty: &str, pattern: &str) -> Result<()> {
    if pattern.is_empty() {
        return Err(anyhow!("规则内容不能为空"));
    }
    if ty == "regex" && Regex::new(pattern).is_err() {
        return Err(anyhow!("无效正则：{pattern}"));
    }
    Ok(())
}

pub fn delete_rule(id: i64) -> rusqlite::Result<()> {
    let conn = open()?;
    conn.execute("DELETE FROM filter_rule WHERE id=?1", [id])?;
    Ok(())
}

pub fn toggle_rule(id: i64, enabled: bool) -> Result<()> {
    let conn = open()?;
    let n = conn.execute("UPDATE filter_rule SET enabled=?2 WHERE id=?1", rusqlite::params![id, enabled as i64])?;
    if n == 0 {
        return Err(anyhow!("规则不存在（可能已被删除）"));
    }
    Ok(())
}

/// E6①：从任务命中明细提取 IOC 候选（IPv4 按出现次数降序，≤limit）——批量研判入口
pub fn extract_iocs(task_id: i64, limit: i64) -> rusqlite::Result<Value> {
    let conn = open()?;
    let mut stmt = conn.prepare("SELECT content FROM scan_result WHERE task_id = ?1")?;
    let rows = stmt
        .query_map([task_id], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let re = regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap();
    let mut counts: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for row in &rows {
        for m in re.find_iter(row) {
            *counts.entry(m.as_str().to_string()).or_insert(0) += 1;
        }
    }
    let mut list: Vec<(String, u64)> = counts.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let total = list.len();
    let data: Vec<Value> = list
        .into_iter()
        .take(limit.clamp(1, 200) as usize)
        .map(|(ip, hits)| json!({ "ioc": ip, "hits": hits }))
        .collect();
    Ok(json!({ "taskId": task_id, "total": total, "data": data }))
}
