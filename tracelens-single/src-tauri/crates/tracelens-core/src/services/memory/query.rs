//! 内存批次查询/统计：分页过滤、模糊、按 kind 计数、malfind 清单（Protection 高亮排序）、
//! 进程/外联清单、两类跨批次差集分析（Q4 核心）：
//! ① pslist × Windows sys_process 快照差集——「快照有、内存无」= rootkit 隐藏进程嫌疑（复用 A2 采集器）；
//! ② netscan × sys_netstat 快照差集——内存里可见但快照没有的连接 = 采集时刻前已断开的历史连接（攻击窗口锚点）。

use rusqlite::Connection;
use serde_json::{json, Value};

#[derive(Default)]
pub struct EventFilter {
    pub kind: Option<String>,
    pub pid: Option<i64>,
    pub process: Option<String>,
    pub addr: Option<String>,
    pub keyword: Option<String>,
    pub time_start: Option<i64>,
    pub time_end: Option<i64>,
}

pub fn get_log(conn: &Connection, page: i64, per_page: i64, f: &EventFilter) -> rusqlite::Result<Value> {
    let mut wheres: Vec<String> = Vec::new();
    let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    if let Some(v) = &f.kind {
        wheres.push(format!("kind = ?{}", params.len() + 1));
        params.push(Box::new(v.clone()));
    }
    if let Some(v) = f.pid {
        wheres.push(format!("pid = ?{}", params.len() + 1));
        params.push(Box::new(v));
    }
    if let Some(v) = &f.process {
        wheres.push(format!("process LIKE ?{} ESCAPE '\\'", params.len() + 1));
        params.push(Box::new(crate::services::fts::like_pattern(v)));
    }
    if let Some(v) = &f.addr {
        wheres.push(format!("(foreign_addr LIKE ? ESCAPE '\\'{n} OR local_addr LIKE ? ESCAPE '\\'{n})", n = params.len() + 1));
        params.push(Box::new(crate::services::fts::like_pattern(v)));
    }
    if let Some(v) = f.time_start {
        wheres.push(format!("time >= ?{}", params.len() + 1));
        params.push(Box::new(v));
    }
    if let Some(v) = f.time_end {
        wheres.push(format!("time <= ?{}", params.len() + 1));
        params.push(Box::new(v));
    }
    if let Some(v) = &f.keyword {
        wheres.push(format!(
            "(summary LIKE ? ESCAPE '\\'{n} OR content LIKE ? ESCAPE '\\'{n} OR notes LIKE ? ESCAPE '\\'{n} OR process LIKE ? ESCAPE '\\'{n})",
            n = params.len() + 1
        ));
        params.push(Box::new(crate::services::fts::like_pattern(v)));
    }
    let where_sql = if wheres.is_empty() { String::new() } else { format!("WHERE {}", wheres.join(" AND ")) };
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM memory_event {where_sql}"),
        rusqlite::params_from_iter(params.iter().map(|b| b.as_ref())),
        |r| r.get(0),
    )?;
    let sql = format!(
        "SELECT id, kind, time, pid, ppid, process, proto, local_addr, local_port,
                foreign_addr, foreign_port, state, protection, notes, summary, content
         FROM memory_event {where_sql} ORDER BY time ASC, id ASC LIMIT {per_page} OFFSET {}",
        (page - 1) * per_page
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params.iter().map(|b| b.as_ref())), row_json)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "total": total, "data": rows }))
}

pub fn fuzzy_search(conn: &Connection, q: &str, page: i64, per_page: i64) -> rusqlite::Result<Value> {
    let kw = crate::services::fts::like_pattern(q);
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM memory_event WHERE content LIKE ?1 ESCAPE '\\' OR summary LIKE ?1 ESCAPE '\\' OR process LIKE ?1 ESCAPE '\\' OR foreign_addr LIKE ?1 ESCAPE '\\'",
        [&kw],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT id, kind, time, pid, ppid, process, proto, local_addr, local_port,
                foreign_addr, foreign_port, state, protection, notes, summary, content
         FROM memory_event WHERE content LIKE ?1 ESCAPE '\\' OR summary LIKE ?1 ESCAPE '\\' OR process LIKE ?1 ESCAPE '\\' OR foreign_addr LIKE ?1 ESCAPE '\\'
         ORDER BY time ASC, id ASC LIMIT ?2 OFFSET ?3",
    )?;
    let rows = stmt
        .query_map(rusqlite::params![kw, per_page, (page - 1) * per_page], row_json)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "total": total, "data": rows }))
}

fn row_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "time": r.get::<_, i64>(2)?,
        "pid": r.get::<_, Option<i64>>(3)?, "ppid": r.get::<_, Option<i64>>(4)?,
        "process": r.get::<_, Option<String>>(5)?, "proto": r.get::<_, Option<String>>(6)?,
        "localAddr": r.get::<_, Option<String>>(7)?, "localPort": r.get::<_, Option<i64>>(8)?,
        "foreignAddr": r.get::<_, Option<String>>(9)?, "foreignPort": r.get::<_, Option<i64>>(10)?,
        "state": r.get::<_, Option<String>>(11)?, "protection": r.get::<_, Option<String>>(12)?,
        "notes": r.get::<_, Option<String>>(13)?, "summary": r.get::<_, Option<String>>(14)?,
        "content": r.get::<_, Option<String>>(15)?,
    }))
}

/// 外网判定（复用溯源引擎口径）
fn is_external(ip: &str) -> bool {
    crate::services::trace::engine::is_external_ip(ip)
}

pub fn stats(conn: &Connection) -> rusqlite::Result<Value> {
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM memory_event", [], |r| r.get(0))?;
    let group = |sql: &str| -> rusqlite::Result<Vec<Value>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map([], |r| Ok(json!({ "value": r.get::<_, String>(0)?, "count": r.get::<_, i64>(1)? })))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    };
    let by_kind = group("SELECT kind, COUNT(*) FROM memory_event GROUP BY kind ORDER BY COUNT(*) DESC")?;
    let (min_t, max_t): (i64, i64) = conn.query_row(
        "SELECT MIN(time), MAX(time) FROM memory_event WHERE time > 0",
        [],
        |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
    )?;

    // malfind 清单：RWX 优先（注入直接证据），其余按 protection 排序（≤100）
    let malfind = {
        let mut stmt = conn.prepare(
            "SELECT time, pid, process, protection, notes, summary FROM memory_event
             WHERE kind='malfind'
             ORDER BY CASE WHEN protection LIKE '%READWRITE%' THEN 0 ELSE 1 END, time ASC LIMIT 100",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "time": r.get::<_, i64>(0)?, "pid": r.get::<_, Option<i64>>(1)?,
                    "process": r.get::<_, Option<String>>(2)?, "protection": r.get::<_, Option<String>>(3)?,
                    "notes": r.get::<_, Option<String>>(4)?, "summary": r.get::<_, Option<String>>(5)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    // 进程清单（pslist 去重，含 cmdline 关联缺失提示）
    let processes = {
        let mut stmt = conn.prepare(
            "SELECT pid, ppid, process FROM memory_event WHERE kind='pslist' ORDER BY pid ASC LIMIT 300",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({ "pid": r.get::<_, Option<i64>>(0)?, "ppid": r.get::<_, Option<i64>>(1)?, "process": r.get::<_, Option<String>>(2)? }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    // 外联清单（netscan 按 foreign_addr 聚合，外网标 ⚠）
    let connections = {
        let mut stmt = conn.prepare(
            "SELECT foreign_addr, COUNT(*) c, COUNT(DISTINCT foreign_port) ports, MAX(state) FROM memory_event
             WHERE kind='netscan' AND foreign_addr IS NOT NULL AND foreign_addr != ''
             GROUP BY foreign_addr ORDER BY c DESC LIMIT 50",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let addr: String = r.get(0)?;
                Ok(json!({ "addr": addr, "count": r.get::<_, i64>(1)?, "ports": r.get::<_, i64>(2)?,
                           "state": r.get::<_, Option<String>>(3)?, "external": is_external(&addr) }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    Ok(json!({
        "total": total, "timeRange": [min_t, max_t],
        "byKind": by_kind, "malfind": malfind, "processes": processes, "connections": connections,
    }))
}

/// ① pslist × Windows sys_process 快照差集：快照里有、内存 pslist 没有 → 隐藏进程嫌疑
/// （DKOM/rootkit 从进程链摘除后 pslist 不可见而快照遍历仍可见；复用 A2 win_processes 采集器）。
/// only_batch=Some 时仅比对指定 Windows 批次（同主机快照），None 比对全部。
pub fn hidden_suspects(conn: &Connection, only_batch: Option<&str>) -> Value {
    // 内存侧进程名集合（小写）
    let mut mem_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Ok(mut stmt) = conn.prepare("SELECT DISTINCT IFNULL(process,'') FROM memory_event WHERE kind IN ('pslist','cmdline','malfind')") {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
            for n in rows.flatten() {
                let base = n.rsplit(['\\', '/']).next().unwrap_or(&n).to_ascii_lowercase();
                if !base.is_empty() {
                    mem_names.insert(base);
                }
            }
        }
    }
    // Windows 各批次快照进程集合（key=路径/名称 → basename）
    let mut suspects: Vec<Value> = Vec::new();
    let mut batches_scanned = 0u32;
    let Ok(entries) = std::fs::read_dir(crate::services::windows::upload::windows_dir()) else {
        return json!({ "batchesScanned": 0, "suspects": [], "note": "无 Windows 快照批次可比对" });
    };
    for e in entries.filter_map(|e| e.ok()) {
        let dir = e.path();
        if !dir.is_dir() || !dir.join("meta.json").is_file() {
            continue;
        }
        let id = e.file_name().to_string_lossy().into_owned();
        if let Some(want) = only_batch {
            if id != want {
                continue;
            }
        }
        batches_scanned += 1;
        for (key, detail) in crate::services::diff::win_processes(&dir) {
            let base = key.rsplit(['\\', '/']).next().unwrap_or(&key).to_ascii_lowercase();
            let base = base.trim_end_matches(".exe").to_string();
            if base.is_empty() || mem_names.contains(&base) {
                continue;
            }
            // 已命中的嫌疑去重（多批次同名只记一次）
            if suspects.iter().any(|s| s["process"].as_str().map(|p| p.eq_ignore_ascii_case(&base)).unwrap_or(false)) {
                continue;
            }
            let display = base.trim_end_matches(".exe").to_string();
            let display = if display.is_empty() { base.clone() } else { display };
            suspects.push(json!({ "process": display, "detail": detail, "batch": e.file_name().to_string_lossy() }));
            if suspects.len() >= 50 {
                break;
            }
        }
        if suspects.len() >= 50 {
            break;
        }
    }
    json!({ "batchesScanned": batches_scanned, "suspects": suspects })
}

/// ② netscan × sys_netstat 快照差集：内存可见、快照没有的连接 = 采集前已断开（历史连接锚点）。
/// only_batch 语义同 hidden_suspects。
pub fn dead_connections(conn: &Connection, only_batch: Option<&str>) -> Value {
    // 内存侧外联端点集合 (addr, port)
    let mut mem_eps: std::collections::BTreeSet<(String, i64)> = std::collections::BTreeSet::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT DISTINCT foreign_addr, foreign_port FROM memory_event WHERE kind='netscan' AND foreign_addr IS NOT NULL AND foreign_addr != ''",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0)))) {
            for (a, p) in rows.flatten() {
                mem_eps.insert((a, p));
            }
        }
    }
    // Windows 快照连接端点集合（TLSC sys_netstat.jsonl data 字段 + legacy network_connections.json）
    let mut snap_eps: std::collections::BTreeSet<(String, i64)> = std::collections::BTreeSet::new();
    let mut batches_scanned = 0u32;
    if let Ok(entries) = std::fs::read_dir(crate::services::windows::upload::windows_dir()) {
        for e in entries.filter_map(|e| e.ok()) {
            let dir = e.path();
            if !dir.is_dir() || !dir.join("meta.json").is_file() {
                continue;
            }
            if let Some(want) = only_batch {
                if e.file_name().to_string_lossy() != want {
                    continue;
                }
            }
            batches_scanned += 1;
            let tlsc = dir.join("snapshots").join("sys_netstat.jsonl");
            if let Ok(text) = std::fs::read_to_string(&tlsc) {
                for line in text.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(row) = serde_json::from_str::<Value>(line) {
                        let d = &row["data"];
                        let addr = d["remote_addr"].as_str().unwrap_or_default().to_string();
                        let port = d["remote_port"].as_i64().unwrap_or(0);
                        if !addr.is_empty() {
                            snap_eps.insert((addr, port));
                        }
                    }
                }
            }
            // legacy network_connections.json（键：RemoteAddress/RemotePort）
            if let Ok(text) = std::fs::read_to_string(dir.join("network_connections.json")) {
                if let Ok(arr) = serde_json::from_str::<Value>(&text) {
                    if let Some(items) = arr.as_array() {
                        for it in items {
                            let addr = it["RemoteAddress"].as_str().unwrap_or_default().to_string();
                            let port = it["RemotePort"].as_i64().unwrap_or(0);
                            if !addr.is_empty() {
                                snap_eps.insert((addr, port));
                            }
                        }
                    }
                }
            }
        }
    }
    // 差集：内存有、快照无（按地址粒度，端口抖动不敏感）→ 已断开历史连接
    let mut seen = std::collections::BTreeSet::new();
    let dead: Vec<Value> = mem_eps
        .iter()
        .filter(|(a, _)| !snap_eps.iter().any(|(sa, _)| *sa == *a) && seen.insert((*a).clone()))
        .map(|(a, p)| json!({ "addr": a, "port": p, "external": is_external(a) }))
        .take(50)
        .collect();
    json!({ "batchesScanned": batches_scanned, "deadEndpoints": dead })
}
