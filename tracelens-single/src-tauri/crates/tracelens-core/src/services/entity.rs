//! IP / 账号 / 主机实体档案（E3 Entity Pivot）：一个值（攻击 IP/账号/主机名）的
//! 全批次聚合画像——首见/末见、触达主机（经 H0）、模块分布、关联账号/UA 指纹、
//! 事件类型 Top、按小时活动直方图。遍历骨架复用 global_search 的批次扫描方式；
//! 本地为纯聚合（无 LLM），TI 由命令层按需叠加。

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn batches_of(sub: &str) -> Vec<(String, String, PathBuf)> {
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
        let name = std::fs::read(dir.join("meta.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|m| m["name"].as_str().map(String::from))
            .unwrap_or_else(|| id.clone());
        out.push((id, name, dir));
    }
    out
}

#[derive(Default, Clone)]
struct Agg {
    count: i64,
    first: i64,
    last: i64,
    undated: i64,
}

/// kind: ip | user | host；value 为待查值。
/// 返回：{kind, value, firstSeen, lastSeen, undatedCount, modules:[{module,batchId,batchName,count,first,last}],
///        hosts:[主机名], users:[关联账号], uas:[{ua,count}], eventTypes:[{key,count}],
///        histogram:[{hour,count}], total}
pub fn profile(kind: &str, value: &str) -> Result<Value> {
    let value = value.trim();
    if value.is_empty() {
        return Err(anyhow!("实体值不能为空"));
    }
    // host：直接走 H0 注册表，同时在顶层补齐 total/firstSeen/lastSeen/hosts/modules 与 Web 端对齐
    if kind == "host" {
        let hosts = crate::services::host::overview(value)?;
        let Some(h) = hosts.into_iter().next() else {
            return Ok(json!({ "kind": "host", "value": value, "found": false }));
        };
        let mut total = 0i64;
        let mut mods = Vec::new();
        if let Some(bs) = h["batches"].as_array() {
            for b in bs {
                let c = b["totalEvents"].as_i64().unwrap_or(0).max(0);
                total = total.saturating_add(c);
                mods.push(json!({
                    "module": b["module"],
                    "batchId": b["batchId"],
                    "batchName": b["name"],
                    "count": c,
                    "first": b["timeRange"][0].as_i64().unwrap_or(0),
                    "last": b["timeRange"][1].as_i64().unwrap_or(0),
                }));
            }
        }
        let host_name = h["name"].as_str().unwrap_or(value).to_string();
        return Ok(json!({
            "kind": "host", "value": value, "found": true,
            "total": total,
            "firstSeen": h["firstSeen"].as_i64().unwrap_or(0),
            "lastSeen": h["lastSeen"].as_i64().unwrap_or(0),
            "undatedCount": 0,
            "hosts": [host_name],
            "modules": mods,
            "users": [],
            "uas": [],
            "eventTypes": [],
            "histogram": [],
            "host": h,
        }));
    }
    if kind != "ip" && kind != "user" {
        return Err(anyhow!("kind 须为 ip / user / host"));
    }

    let mut modules: Vec<Value> = Vec::new();
    let mut total = 0i64;
    let mut undated_total = 0i64;
    let (mut first_all, mut last_all) = (0i64, 0i64);
    let mut users: BTreeMap<String, i64> = BTreeMap::new();
    let mut uas: BTreeMap<String, i64> = BTreeMap::new();
    let mut event_types: BTreeMap<String, i64> = BTreeMap::new();
    let mut hours: BTreeMap<i64, i64> = BTreeMap::new();
    let mut touched_batches: Vec<(String, String)> = Vec::new(); // (module, batch_id)

    let mut fold = |agg: &Agg, module: &str, batch_id: &str, batch_name: &str| {
        if agg.count == 0 {
            return;
        }
        total += agg.count;
        undated_total += agg.undated;
        if agg.first > 0 && (first_all == 0 || agg.first < first_all) {
            first_all = agg.first;
        }
        if agg.last > last_all {
            last_all = agg.last;
        }
        touched_batches.push((module.to_string(), batch_id.to_string()));
        modules.push(json!({
            "module": module, "batchId": batch_id, "batchName": batch_name,
            "count": agg.count, "first": agg.first, "last": agg.last,
        }));
    };

    // GA-E1：聚合全部下推 SQLite（COUNT/MIN/MAX 单行 + 小时/分组 GROUP BY）——
    // 原实现把命中行整表物化到 Rust 侧折叠，扫描 IP 在百万行中间件批次上直接打爆内存；
    // TLSC-04：time_col 参数化（中间件表列名为「时间」而非 time），并统计无时间条数 undated
    fn agg_pushdown(conn: &rusqlite::Connection, table: &str, time_col: &str, w: &str, value: &str) -> Agg {
        let sql = format!(
            "SELECT COUNT(*), MIN(NULLIF({time_col},0)), MAX(NULLIF({time_col},0)),
                    COALESCE(SUM(CASE WHEN {time_col} <= 0 THEN 1 ELSE 0 END), 0)
             FROM {table} WHERE {w}"
        );
        match conn.query_row(&sql, [value], |r| {
            Ok(Agg {
                count: r.get(0)?,
                first: r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                last: r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                undated: r.get::<_, Option<i64>>(3)?.unwrap_or(0),
            })
        }) {
            Ok(a) => a,
            Err(e) => {
                log::warn!("entity 聚合下推失败（批次按空计）：{e}");
                Agg::default()
            }
        }
    }

    // TLSC-04：小时直方图只统计有效时间（{time_col} > 0），杜绝无时间行落入 hour=0 桶
    fn hours_pushdown(conn: &rusqlite::Connection, table: &str, time_col: &str, w: &str, value: &str) -> Vec<(i64, i64)> {
        let sql = format!("SELECT ({time_col}/3600)*3600, COUNT(*) FROM {table} WHERE {w} AND {time_col} > 0 GROUP BY 1");
        query_pairs(conn, &sql, value)
    }

    /// 分组计数（第一列经调用方 SQL 表达式文本化/COALESCE，第二列计数；from_where 含 FROM 起头）
    fn group_count(conn: &rusqlite::Connection, select_group: &str, from_where: &str, value: &str) -> Vec<(String, i64)> {
        let sql = format!("SELECT {select_group}, COUNT(*) {from_where} GROUP BY 1");
        query_pairs(conn, &sql, value)
    }

    /// 两列查询统一入口：SQL 失败告警后按空集（批次损坏不静默、不中断整体档案）
    fn query_pairs<T: rusqlite::types::FromSql>(conn: &rusqlite::Connection, sql: &str, value: &str) -> Vec<(T, i64)> {
        match conn.prepare(sql) {
            Ok(mut s) => s
                .query_map([value], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default(),
            Err(e) => {
                log::warn!("entity 聚合下推失败：{e}");
                Vec::new()
            }
        }
    }

    let mut merge_hours = |rows: Vec<(i64, i64)>| {
        for (h, c) in rows {
            hours.entry(h).and_modify(|x| *x += c).or_insert(c);
        }
    };

    // ---- Windows ----
    for (id, name, dir) in batches_of("windows") {
        let Ok(conn) = crate::services::windows::db::open_readonly(&dir) else { continue };
        let (col, other) = if kind == "ip" { ("ip", "user") } else { ("user", "ip") };
        let w = format!("{col} = ?1 AND {col} IS NOT NULL AND {col} != '' AND time IS NOT NULL");
        let agg = agg_pushdown(&conn, "windows_event", "time", &w, value);
        merge_hours(hours_pushdown(&conn, "windows_event", "time", &w, value));
        for (u, c) in group_count(&conn, other, &format!("FROM windows_event WHERE {w} AND {other} IS NOT NULL AND {other} != ''"), value) {
            *users.entry(u).or_insert(0) += c;
        }
        // 事件类型 Top（kind=ip 时按事件 ID）
        if kind == "ip" {
            for (eid, c) in group_count(&conn, "CAST(event_id AS TEXT)", &format!("FROM windows_event WHERE {w}"), value) {
                *event_types.entry(format!("Windows 事件 {eid}")).or_insert(0) += c;
            }
        }
        fold(&agg, "windows", &id, &name);
    }

    // ---- Linux ----
    for (id, name, dir) in batches_of("linux") {
        let Ok(conn) = crate::services::linux::db::open_readonly(&dir) else { continue };
        let (col, other) = if kind == "ip" { ("ip", "user") } else { ("user", "ip") };
        let w = format!("{col} = ?1 AND {col} IS NOT NULL AND {col} != '' AND time IS NOT NULL");
        let agg = agg_pushdown(&conn, "linux_event", "time", &w, value);
        merge_hours(hours_pushdown(&conn, "linux_event", "time", &w, value));
        for (src, c) in group_count(&conn, "source", &format!("FROM linux_event WHERE {w}"), value) {
            *event_types.entry(format!("Linux/{src}")).or_insert(0) += c;
        }
        for (u, c) in group_count(&conn, other, &format!("FROM linux_event WHERE {w} AND {other} IS NOT NULL AND {other} != ''"), value) {
            *users.entry(u).or_insert(0) += c;
        }
        fold(&agg, "linux", &id, &name);
    }

    // ---- 中间件（仅 ip）----
    if kind == "ip" {
        for (id, name, dir) in batches_of("web") {
            let Ok(conn) = crate::services::middleware::db::open_readonly(&dir) else { continue };
            let w = "源IP = ?1 AND 时间 IS NOT NULL".to_string();
            let agg = agg_pushdown(&conn, "MiddlewareAccessLog", "时间", &w, value);
            merge_hours(hours_pushdown(&conn, "MiddlewareAccessLog", "时间", &w, value));
            for (s, c) in group_count(&conn, "CAST(COALESCE(状态码,0)/100 AS TEXT)", &format!("FROM MiddlewareAccessLog WHERE {w}"), value) {
                *event_types.entry(format!("HTTP {s}xx")).or_insert(0) += c;
            }
            // UA 指纹
            if let Ok(mut stmt) = conn.prepare(
                "SELECT UserAgent, COUNT(*) FROM MiddlewareAccessLog WHERE 源IP = ?1 AND UserAgent IS NOT NULL GROUP BY UserAgent ORDER BY 2 DESC LIMIT 5",
            ) {
                let rows: Vec<(Vec<u8>, i64)> = stmt
                    .query_map([value], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map(|it| it.filter_map(Result::ok).collect())
                    .unwrap_or_default();
                for (ua, c) in rows {
                    let ua = String::from_utf8_lossy(&ua).into_owned();
                    if !ua.is_empty() {
                        *uas.entry(ua).or_insert(0) += c;
                    }
                }
            }
            fold(&agg, "middleware", &id, &name);
        }
        // ---- 数据库（M16）----
        for (id, name, dir) in batches_of("db") {
            let Ok(conn) = crate::services::database::db::open_readonly(&dir) else { continue };
            let w = "ip = ?1 AND time IS NOT NULL".to_string();
            let agg = agg_pushdown(&conn, "database_event", "time", &w, value);
            merge_hours(hours_pushdown(&conn, "database_event", "time", &w, value));
            // kind 可空：COALESCE 对齐原 unwrap_or_default 的空串分组
            for (k, c) in group_count(&conn, "COALESCE(kind,'')", &format!("FROM database_event WHERE {w}"), value) {
                *event_types.entry(format!("DB/{k}")).or_insert(0) += c;
            }
            fold(&agg, "database", &id, &name);
        }
        // ---- EDR（cmd_line 含该 IP 的命令）----
        for (id, name, dir) in batches_of("edr") {
            let Ok(conn) = crate::services::edr::query::open_readonly(&dir) else { continue };
            let like = crate::services::fts::like_pattern(value);
            let n: i64 = conn
                .query_row("SELECT COUNT(*) FROM cmds WHERE cmd_line LIKE ?1 ESCAPE '\\'", [&like], |r| r.get(0))
                .unwrap_or(0);
            if n > 0 {
                let agg = Agg { count: n, first: 0, last: 0, undated: n };
                fold(&agg, "edr", &id, &name);
            }
        }
    }

    // 触达主机（经 H0：命中批次 → 归属主机名）
    let mut hosts: Vec<String> = Vec::new();
    if let Ok(all) = crate::services::host::overview("") {
        for h in all {
            let hit = h["batches"]
                .as_array()
                .map(|bs| {
                    bs.iter().any(|b| {
                        touched_batches.iter().any(|(m, id)| {
                            b["module"].as_str() == Some(m.as_str()) && b["batchId"].as_str() == Some(id.as_str())
                        })
                    })
                })
                .unwrap_or(false);
            if hit {
                if let Some(name) = h["name"].as_str() {
                    hosts.push(name.to_string());
                }
            }
        }
    }

    let top = |m: &BTreeMap<String, i64>, n: usize| -> Vec<Value> {
        let mut v: Vec<(String, i64)> = m.iter().map(|(k, c)| (k.clone(), *c)).collect();
        v.sort_by_key(|a| (std::cmp::Reverse(a.1), a.0.clone()));
        v.into_iter().take(n).map(|(k, c)| json!({ "key": k, "count": c })).collect()
    };
    let hist: Vec<Value> = hours
        .iter()
        .map(|(h, c)| json!({ "hour": h, "count": c }))
        .collect();

    let ua_list: Vec<Value> = {
        let mut v: Vec<(String, i64)> = uas.iter().map(|(k, c)| (k.clone(), *c)).collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.1));
        v.into_iter().take(5).map(|(k, c)| json!({ "ua": k, "count": c })).collect()
    };

    Ok(json!({
        "kind": kind, "value": value, "found": total > 0 || !hosts.is_empty(),
        "firstSeen": first_all, "lastSeen": last_all, "total": total, "undatedCount": undated_total,
        "modules": modules,
        "hosts": hosts,
        "users": top(&users, 10),
        "uas": ua_list,
        "eventTypes": top(&event_types, 10),
        "histogram": hist,
        "generatedAt": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }))
}
