//! 全局检索（A1）：一个关键字/IP/域名/hash 扫全部批次——中间件/Windows/Linux/数据库/EDR。
//! 复用各模块 fuzzy（C1 FTS 加速自动生效）；重 IO 由命令层 spawn_blocking，
//! 进度经 `global-search-progress` 事件（模块粒度）推送。

use anyhow::{anyhow, Result};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const WORKBENCH_MODULES: &[&str] = &["middleware", "windows", "linux", "database", "edr"];

#[derive(Default)]
pub struct SearchScope {
    pub visible: Option<HashSet<String>>,
    pub pg_ready: HashMap<String, HashSet<String>>,
    pub workbenches_only: bool,
}

impl SearchScope {
    pub fn allows(&self, id: &str) -> bool {
        self.visible.as_ref().is_none_or(|allowed| allowed.contains(id))
    }

    fn uses_pg(&self, module: &str, id: &str) -> bool {
        self.pg_ready.get(module).is_some_and(|ids| {
            ids.contains(id) || uuid::Uuid::parse_str(id).is_ok_and(|id| ids.contains(&id.to_string()))
        })
    }
}

fn batches_of(sub: &str, include: impl Fn(&str, &Path) -> bool) -> Vec<(String, String, PathBuf)> {
    let root = crate::data_dir().join(sub);
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&root) else {
        return out;
    };
    for e in entries.filter_map(|e| e.ok()) {
        let dir = e.path();
        if !dir.is_dir() {
            continue;
        }
        let id = e.file_name().to_string_lossy().into_owned();
        if !include(&id, &dir) {
            continue;
        }
        let name = std::fs::read(dir.join("meta.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|m| m["name"].as_str().map(String::from))
            .unwrap_or_else(|| id.clone());
        out.push((id, name, dir));
    }
    out
}

fn sqlite_batches(scope: &SearchScope, module: &str, sub: &str, db: &str) -> Vec<(String, String, PathBuf)> {
    batches_of(sub, |id, dir| scope.allows(id) && !scope.uses_pg(module, id) && dir.join(db).is_file())
}

fn open_search_db(dir: &Path, name: &str) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(dir.join(name), OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    conn.execute_batch("PRAGMA query_only=ON; PRAGMA busy_timeout=10000;")?;
    Ok(conn)
}

#[cfg(test)]
mod storage_tests {
    use super::*;

    #[test]
    fn scope_uses_pg_by_module_and_uuid() {
        let id = uuid::Uuid::new_v4().to_string();
        let scope = SearchScope {
            visible: Some(HashSet::from([id.clone()])),
            pg_ready: HashMap::from([("windows".into(), HashSet::from([id.clone()]))]),
            workbenches_only: true,
        };
        assert!(scope.allows(&id));
        assert!(!scope.allows("not-visible"));
        assert!(scope.uses_pg("windows", &id.to_ascii_uppercase()));
        assert!(!scope.uses_pg("linux", &id));
    }

    #[test]
    fn missing_search_database_is_not_created() {
        let dir = std::env::temp_dir().join(format!("tl-search-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let _guard = crate::services::BatchDirGuard::new(dir.clone());
        assert!(open_search_db(&dir, "win.db").is_err());
        assert!(!dir.join("win.db").exists());
    }
}

fn sample_time(v: &Value, keys: &[&str]) -> i64 {
    for k in keys {
        if let Some(t) = v[*k].as_i64() {
            return t;
        }
    }
    0
}

/// 主入口：返回按模块分组的命中批次（total + 样例行）；emit(stage, percent, message) 用于进度
pub fn search<F: FnMut(&str, u32, &str)>(q: &str, sample_per_batch: i64, emit: F) -> Result<Value> {
    search_scoped(q, sample_per_batch, &SearchScope::default(), emit)
}

pub fn search_scoped<F: FnMut(&str, u32, &str)>(
    q: &str, sample_per_batch: i64, scope: &SearchScope, mut emit: F,
) -> Result<Value> {
    let q = q.trim();
    if q.is_empty() {
        return Err(anyhow!("检索关键字为空"));
    }
    let like = crate::services::fts::like_pattern(&q);
    let sample_n = sample_per_batch.clamp(1, 20);
    let mut modules: Vec<Value> = Vec::new();
    let mut scanned = std::collections::BTreeMap::new();

    // ---- 中间件 ----
    emit("middleware", 10, "正在扫描中间件批次");
    let mut hits = Vec::new();
    let list = sqlite_batches(scope, "middleware", "web", "log.db");
    *scanned.entry("middleware").or_insert(0u64) += list.len() as u64;
    for (id, name, dir) in &list {
        let Ok(conn) = open_search_db(dir, "log.db") else { continue };
        let Ok(r) = crate::services::middleware::query::fuzzy_search(&conn, q, 1, sample_n) else { continue };
        let total = r["total"].as_i64().unwrap_or(0);
        if total > 0 {
            let samples: Vec<Value> = r["data"].as_array().cloned().unwrap_or_default().iter().map(|l| json!({
                "time": sample_time(l, &["time"]),
                "text": format!("{} {} {} {} [{}]", l["sourceIp"].as_str().unwrap_or("-"), l["method"].as_str().unwrap_or("-"),
                    l["uri"].as_str().unwrap_or(""), l["status"], l["userAgent"].as_str().unwrap_or("")),
            })).collect();
            hits.push(json!({ "id": id, "name": name, "total": total, "samples": samples }));
        }
    }
    if !hits.is_empty() { modules.push(json!({ "module": "middleware", "batches": hits })); }

    // ---- Windows ----
    emit("windows", 35, "正在扫描 Windows 批次");
    let mut hits = Vec::new();
    let list = sqlite_batches(scope, "windows", "windows", "win.db");
    *scanned.entry("windows").or_insert(0u64) += list.len() as u64;
    for (id, name, dir) in &list {
        let Ok(conn) = open_search_db(dir, "win.db") else { continue };
        let Ok(r) = crate::services::windows::query::fuzzy_search(&conn, q, 1, sample_n) else { continue };
        let total = r["total"].as_i64().unwrap_or(0);
        if total > 0 {
            let samples: Vec<Value> = r["data"].as_array().cloned().unwrap_or_default().iter().map(|l| json!({
                "time": sample_time(l, &["time"]),
                "text": format!("[{}] {} {} | {}", l["eventId"], l["ip"].as_str().unwrap_or("-"), l["user"].as_str().unwrap_or("-"), l["summary"].as_str().unwrap_or("")),
            })).collect();
            hits.push(json!({ "id": id, "name": name, "total": total, "samples": samples }));
        }
    }
    if !hits.is_empty() { modules.push(json!({ "module": "windows", "batches": hits })); }

    // ---- Linux ----
    emit("linux", 60, "正在扫描 Linux 批次");
    let mut hits = Vec::new();
    let list = sqlite_batches(scope, "linux", "linux", "linux.db");
    *scanned.entry("linux").or_insert(0u64) += list.len() as u64;
    for (id, name, dir) in &list {
        let Ok(conn) = open_search_db(dir, "linux.db") else { continue };
        let Ok(r) = crate::services::linux::query::fuzzy_search(&conn, q, 1, sample_n) else { continue };
        let total = r["total"].as_i64().unwrap_or(0);
        if total > 0 {
            let samples: Vec<Value> = r["data"].as_array().cloned().unwrap_or_default().iter().map(|l| json!({
                "time": sample_time(l, &["time"]),
                "text": format!("[{}] {} | {}", l["source"].as_str().unwrap_or("-"), l["ip"].as_str().unwrap_or("-"), l["summary"].as_str().unwrap_or("")),
            })).collect();
            hits.push(json!({ "id": id, "name": name, "total": total, "samples": samples }));
        }
    }
    if !hits.is_empty() { modules.push(json!({ "module": "linux", "batches": hits })); }

    // ---- 数据库（M16）----
    emit("database", 80, "正在扫描数据库批次");
    let mut hits = Vec::new();
    let list = sqlite_batches(scope, "database", "db", "db.db");
    *scanned.entry("database").or_insert(0u64) += list.len() as u64;
    for (id, name, dir) in &list {
        let Ok(conn) = open_search_db(dir, "db.db") else { continue };
        let Ok(r) = crate::services::database::query::fuzzy_search(&conn, q, 1, sample_n) else { continue };
        let total = r["total"].as_i64().unwrap_or(0);
        if total > 0 {
            let samples: Vec<Value> = r["data"].as_array().cloned().unwrap_or_default().iter().map(|l| json!({
                "time": sample_time(l, &["time"]),
                "text": format!("[{}] {} {} | {}", l["source"].as_str().unwrap_or("-"), l["ip"].as_str().unwrap_or("-"),
                    l["program"].as_str().unwrap_or("-"), l["summary"].as_str().unwrap_or("")),
            })).collect();
            hits.push(json!({ "id": id, "name": name, "total": total, "samples": samples }));
        }
    }
    if !hits.is_empty() { modules.push(json!({ "module": "database", "batches": hits })); }

    // ---- EDR（E3 扩源：cmds 命令行 / net_connect 外联 IP / dns_operator 域名与解析 / files 进程路径）----
    emit("edr", 92, "正在扫描 EDR 批次");
    let mut hits = Vec::new();
    let list = sqlite_batches(scope, "edr", "edr", "edr.db");
    *scanned.entry("edr").or_insert(0u64) += list.len() as u64;
    for (id, name, dir) in &list {
        let Ok(conn) = open_search_db(dir, "edr.db") else { continue };
        let has_table = |t: &str| {
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                [t],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .unwrap_or(false)
        };
        let mut total = 0i64;
        let mut samples: Vec<Value> = Vec::new();
        // ① cmds 命令行
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM cmds WHERE cmd_line LIKE ?1 ESCAPE '\\'", [&like], |r| r.get(0))
            .unwrap_or(0);
        if n > 0 {
            total += n;
            if let Ok(mut stmt) = conn.prepare(
                "SELECT cmd_line FROM cmds WHERE cmd_line LIKE ?1 ESCAPE '\\' LIMIT ?2",
            ) {
                if let Ok(rows) = stmt.query_map(rusqlite::params![like, sample_n], |r| {
                    Ok(r.get::<_, String>(0).unwrap_or_default())
                }) {
                    for line in rows.flatten() {
                        samples.push(json!({ "time": 0, "text": format!("[cmd] {line}") }));
                    }
                }
            }
        }
        // ② 网络连接（dst_ip/src_ip，样例带进程路径归因——本次现场「搜 IP 找不到」的直接补面）
        if has_table("net_connect_operator") {
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM net_connect_operator n WHERE n.dst_ip LIKE ?1 ESCAPE '\\' OR n.src_ip LIKE ?1 ESCAPE '\\'",
                    [&like],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if n > 0 {
                total += n;
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT n.c_time, IFNULL(n.src_ip,''), IFNULL(n.dst_ip,''), IFNULL(n.dst_port,''), IFNULL(f.file,'')
                     FROM net_connect_operator n
                     LEFT JOIN processes p ON p.hash = n.src_hash
                     LEFT JOIN files f ON f.hash = p.p_path_hash
                     WHERE n.dst_ip LIKE ?1 ESCAPE '\\' OR n.src_ip LIKE ?1 ESCAPE '\\' LIMIT ?2",
                ) {
                    if let Ok(rows) = stmt.query_map(rusqlite::params![like, sample_n], |r| {
                        Ok(json!({
                            "time": r.get::<_, String>(0).ok().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0) / 1000, // EDR c_time 毫秒且按 TEXT 存储
                            "text": format!("[net] {} → {}:{} 进程 {}", r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?),
                        }))
                    }) {
                        samples.extend(rows.flatten().collect::<Vec<_>>());
                    }
                }
            }
        }
        // ③ DNS 请求（域名/解析结果）
        if has_table("dns_operator") {
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM dns_operator WHERE name LIKE ?1 ESCAPE '\\' OR results LIKE ?1 ESCAPE '\\'",
                    [&like],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if n > 0 {
                total += n;
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT d.c_time, IFNULL(d.name,''), IFNULL(d.results,''), IFNULL(f.file,'')
                     FROM dns_operator d
                     LEFT JOIN processes p ON p.hash = d.src_hash
                     LEFT JOIN files f ON f.hash = p.p_path_hash
                     WHERE d.name LIKE ?1 ESCAPE '\\' OR d.results LIKE ?1 ESCAPE '\\' LIMIT ?2",
                ) {
                    if let Ok(rows) = stmt.query_map(rusqlite::params![like, sample_n], |r| {
                        Ok(json!({
                            "time": r.get::<_, String>(0).ok().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0) / 1000,
                            "text": format!("[dns] {} → {} 进程 {}", r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?),
                        }))
                    }) {
                        samples.extend(rows.flatten().collect::<Vec<_>>());
                    }
                }
            }
        }
        // ④ 文件路径（进程/落地面）
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM files WHERE file LIKE ?1 ESCAPE '\\'", [&like], |r| r.get(0))
            .unwrap_or(0);
        if n > 0 {
            total += n;
            if let Ok(mut stmt) = conn.prepare("SELECT file FROM files WHERE file LIKE ?1 ESCAPE '\\' LIMIT ?2") {
                if let Ok(rows) = stmt.query_map(rusqlite::params![like, sample_n], |r| {
                    Ok(r.get::<_, String>(0).unwrap_or_default())
                }) {
                    for p in rows.flatten() {
                        samples.push(json!({ "time": 0, "text": format!("[file] {p}") }));
                    }
                }
            }
        }
        if total > 0 {
            samples.truncate(sample_n as usize);
            hits.push(json!({ "id": id, "name": name, "total": total, "samples": samples }));
        }
    }
    if !hits.is_empty() { modules.push(json!({ "module": "edr", "batches": hits })); }

    if !scope.workbenches_only {
        // ---- 主机取证（Q6）----
        emit("forensics", 93, "正在扫描主机取证批次");
        let mut hits = Vec::new();
        let list = batches_of("forensics", |id, dir| scope.allows(id) && dir.join("forensics.db").is_file());
        *scanned.entry("forensics").or_insert(0u64) += list.len() as u64;
        for (id, name, dir) in &list {
            let Ok(conn) = open_search_db(dir, "forensics.db") else { continue };
            let Ok(r) = crate::services::forensics::query::fuzzy_search(&conn, q, 1, sample_n) else { continue };
            let total = r["total"].as_i64().unwrap_or(0);
            if total > 0 {
                let samples: Vec<Value> = r["data"].as_array().cloned().unwrap_or_default().iter().map(|l| json!({
                    "time": sample_time(l, &["time"]),
                    "text": format!("[{}|{}] {}", l["descKind"].as_str().unwrap_or("-"), l["parser"].as_str().unwrap_or("-"), l["message"].as_str().unwrap_or("")),
                })).collect();
                hits.push(json!({ "id": id, "name": name, "total": total, "samples": samples }));
            }
        }
        if !hits.is_empty() { modules.push(json!({ "module": "forensics", "batches": hits })); }

        // ---- F5 扩源：研判历史结论（含内存马等全部 module；LIKE，量小）----
        if scope.visible.is_none() {
            emit("analysis", 94, "正在扫描研判历史");
            let rows = crate::services::note::analysis_search(q, sample_n);
            if !rows.is_empty() {
                let total = rows.len();
                let samples: Vec<Value> = rows
                    .iter()
                    .map(|r| {
                        // CRS-01：中文结论字节切片会 panic（非字符边界），按字符截断
                        let snippet: String = r["conclusion"].as_str().unwrap_or_default().chars().take(200).collect();
                        json!({
                            "time": 0,
                            "text": format!("[{}] {}（{}） {}", r["module"], r["batchName"], r["createdAt"], snippet),
                        })
                    })
                    .collect();
                modules.push(json!({
                    "module": "analysis",
                    "batches": [json!({ "id": "", "name": "研判历史", "total": total, "samples": samples })],
                }));
            }
            *scanned.entry("analysis").or_insert(0u64) += 1;
        }

        // ---- F5 扩源：主机工件（Windows 勒索信 / 浏览器历史；Linux 勒索信事件）----
        emit("artifact", 96, "正在扫描主机工件");
        {
            let mut hits: Vec<Value> = Vec::new();
            let artifact_sample = |row: &Value| -> String {
                ["Time", "time", "Path", "path", "URL", "url", "Name", "name", "Title", "title", "AccessBrowserName", "sha256"]
                    .iter()
                    .filter_map(|k| row[*k].as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            for (id, name, dir) in batches_of("windows", |id, _| scope.allows(id)) {
                for kind in ["ransom", "browser"] {
                    if let Ok(r) = crate::services::windows::artifacts::list(&dir, kind, 1, sample_n, q) {
                        let total = r["total"].as_i64().unwrap_or(0);
                        if total > 0 {
                            let samples: Vec<Value> = r["data"]
                                .as_array()
                                .cloned()
                                .unwrap_or_default()
                                .iter()
                                .map(|row| json!({ "time": 0, "text": artifact_sample(row) }))
                                .collect();
                            hits.push(json!({ "id": id, "name": format!("{name}·{kind}"), "total": total, "samples": samples }));
                        }
                    }
                }
            }
            for (id, name, dir) in batches_of("linux", |id, dir| scope.allows(id) && dir.join("linux.db").is_file()) {
                let entry = open_search_db(&dir, "linux.db").ok().and_then(|conn| {
                    let n: i64 = conn
                        .prepare("SELECT COUNT(*) FROM linux_event WHERE source='RansomNote' AND (content LIKE ?1 ESCAPE '\\' OR summary LIKE ?1 ESCAPE '\\' OR path LIKE ?1 ESCAPE '\\')")
                        .ok()
                        .and_then(|mut stmt| stmt.query_row([&like], |r| r.get(0)).ok())
                        .unwrap_or(0);
                    if n == 0 {
                        return None;
                    }
                    let samples: Vec<Value> = conn
                        .prepare(
                            "SELECT time, path, substr(content,1,200) FROM linux_event
                             WHERE source='RansomNote' AND (content LIKE ?1 ESCAPE '\\' OR summary LIKE ?1 ESCAPE '\\' OR path LIKE ?1 ESCAPE '\\') LIMIT ?2",
                        )
                        .ok()
                        .and_then(|mut s2| {
                            s2.query_map(rusqlite::params![like, sample_n], |r| {
                                Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?))
                            })
                            .map(|rows| {
                                rows.flatten()
                                    .map(|(t, p, c)| json!({ "time": t, "text": format!("{} {}", p.unwrap_or_default(), c.unwrap_or_default()) }))
                                    .collect()
                            })
                            .ok()
                        })
                        .unwrap_or_default();
                    Some(json!({ "id": id, "name": format!("{name}·ransom"), "total": n, "samples": samples }))
                });
                if let Some(h) = entry {
                    hits.push(h);
                }
            }
            *scanned.entry("artifact").or_insert(0u64) += hits.len() as u64;
            if !hits.is_empty() {
                modules.push(json!({ "module": "artifact", "batches": hits }));
            }
        }

    }

    emit("done", 100, "检索完成");
    Ok(json!({
        "q": q,
        "scanned": scanned,
        "modules": modules,
        "generatedAt": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }))
}
