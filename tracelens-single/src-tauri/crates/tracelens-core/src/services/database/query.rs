//! 数据库批次查询/统计：分页过滤、模糊、来源排行/失败码/异常客户端程序/每 IP 首连/按日曲线/规则命中

use rusqlite::Connection;
use serde_json::{json, Value};

#[derive(Default)]
pub struct EventFilter {
    pub source: Option<String>,
    pub kind: Option<String>,
    pub ip: Option<String>,
    pub user: Option<String>,
    pub time_start: Option<i64>,
    pub time_end: Option<i64>,
    /// TLSC-03 时间筛选模式：None/"all" | "include_undated" | "undated"
    pub time_mode: Option<String>,
    pub keyword: Option<String>,
}

fn non_time_where(f: &EventFilter) -> (Vec<String>, Vec<Box<dyn rusqlite::types::ToSql>>) {
    let mut where_clauses: Vec<String> = Vec::new();
    let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    if let Some(v) = &f.source {
        if !v.is_empty() {
            where_clauses.push(format!("source = ?{}", params.len() + 1));
            params.push(Box::new(v.clone()));
        }
    }
    if let Some(v) = &f.kind {
        if !v.is_empty() {
            where_clauses.push(format!("kind = ?{}", params.len() + 1));
            params.push(Box::new(v.clone()));
        }
    }
    if let Some(v) = &f.ip {
        if !v.is_empty() {
            where_clauses.push(format!("ip LIKE ?{} ESCAPE '\\'", params.len() + 1));
            params.push(Box::new(crate::services::fts::like_pattern(v)));
        }
    }
    if let Some(v) = &f.user {
        if !v.is_empty() {
            where_clauses.push(format!("user LIKE ?{} ESCAPE '\\'", params.len() + 1));
            params.push(Box::new(crate::services::fts::like_pattern(v)));
        }
    }
    if let Some(v) = &f.keyword {
        if !v.is_empty() {
            where_clauses.push(format!(
                "(summary LIKE ?{} ESCAPE '\\' OR content LIKE ?{} ESCAPE '\\' OR program LIKE ?{} ESCAPE '\\')",
                params.len() + 1,
                params.len() + 2,
                params.len() + 3
            ));
            let kw = crate::services::fts::like_pattern(v);
            params.push(Box::new(kw.clone()));
            params.push(Box::new(kw.clone()));
            params.push(Box::new(kw));
        }
    }
    (where_clauses, params)
}

pub fn get_log(conn: &Connection, page: i64, per_page: i64, f: &EventFilter) -> rusqlite::Result<Value> {
    let (mut where_clauses, mut params) = non_time_where(f);
    match f.time_mode.as_deref() {
        Some("undated") => {
            where_clauses.push("time <= 0".to_string());
        }
        Some("include_undated") => {
            let mut range: Vec<String> = Vec::new();
            if let Some(v) = f.time_start {
                range.push(format!("time >= ?{}", params.len() + 1));
                params.push(Box::new(v));
            }
            if let Some(v) = f.time_end {
                range.push(format!("time <= ?{}", params.len() + 1));
                params.push(Box::new(v));
            }
            if !range.is_empty() {
                where_clauses.push(format!("(time <= 0 OR ({}))", range.join(" AND ")));
            }
        }
        _ => {
            if let Some(v) = f.time_start {
                where_clauses.push(format!("time >= ?{}", params.len() + 1));
                params.push(Box::new(v));
            }
            if let Some(v) = f.time_end {
                where_clauses.push(format!("time <= ?{}", params.len() + 1));
                params.push(Box::new(v));
            }
        }
    }
    let where_sql = if where_clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_clauses.join(" AND "))
    };

    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM database_event {where_sql}"),
        rusqlite::params_from_iter(params.iter().map(|b| b.as_ref())),
        |r| r.get(0),
    )?;

    let sql = format!(
        "SELECT id, source, kind, time, ip, hostname, user, program, service, summary, content
         FROM database_event {where_sql} ORDER BY time ASC, id ASC LIMIT {} OFFSET {}",
        per_page,
        (page - 1) * per_page
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params.iter().map(|b| b.as_ref())), row_json)?
        .collect::<Result<Vec<_>, _>>()?;
    let (mut undated_clauses, undated_params) = non_time_where(f);
    undated_clauses.push("time <= 0".to_string());
    let undated: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM database_event WHERE {}", undated_clauses.join(" AND ")),
        rusqlite::params_from_iter(undated_params.iter().map(|b| b.as_ref())),
        |r| r.get(0),
    )?;
    Ok(json!({ "total": total, "undatedCount": undated, "data": rows }))
}

pub fn fuzzy_search(conn: &Connection, q: &str, page: i64, per_page: i64) -> rusqlite::Result<Value> {
    let kw = crate::services::fts::like_pattern(q);
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM database_event WHERE content LIKE ?1 ESCAPE '\\' OR summary LIKE ?1 ESCAPE '\\' OR program LIKE ?1 ESCAPE '\\' OR ip LIKE ?1 ESCAPE '\\'",
        [&kw],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT id, source, kind, time, ip, hostname, user, program, service, summary, content
         FROM database_event WHERE content LIKE ?1 ESCAPE '\\' OR summary LIKE ?1 ESCAPE '\\' OR program LIKE ?1 ESCAPE '\\' OR ip LIKE ?1 ESCAPE '\\'
         ORDER BY time ASC, id ASC LIMIT ?2 OFFSET ?3",
    )?;
    let rows = stmt
        .query_map(rusqlite::params![kw, per_page, (page - 1) * per_page], row_json)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "total": total, "data": rows }))
}

fn row_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "source": r.get::<_, String>(1)?,
        "kind": r.get::<_, Option<String>>(2)?, "time": r.get::<_, i64>(3)?,
        "ip": r.get::<_, Option<String>>(4)?, "hostname": r.get::<_, Option<String>>(5)?,
        "user": r.get::<_, Option<String>>(6)?, "program": r.get::<_, Option<String>>(7)?,
        "service": r.get::<_, Option<String>>(8)?, "summary": r.get::<_, Option<String>>(9)?,
        "content": r.get::<_, Option<String>>(10)?,
    }))
}

/// 客户端程序可疑判定：命中扫描/爆破工具或脚本特征白名单之外的名 ⚠ 由统计层标注
fn suspicious_program(p: &str) -> bool {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?i)fscan|zgrab|masscan|nmap|hydra|medusa|sqlmap|python|perl|/bin/(ba)?sh|cmd\.exe|powershell")
            .expect("可疑程序正则")
    })
    .is_match(p)
}

pub fn stats(conn: &Connection) -> rusqlite::Result<Value> {
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM database_event", [], |r| r.get(0))?;
    let (min_t, max_t): (i64, i64) = conn.query_row(
        "SELECT MIN(time), MAX(time) FROM database_event WHERE time > 0",
        [],
        |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
    )?;
    let group = |sql: &str| -> rusqlite::Result<Vec<Value>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map([], |r| Ok(json!({ "value": r.get::<_, String>(0)?, "count": r.get::<_, i64>(1)? })))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    };

    let top_ips = group("SELECT ip, COUNT(*) c FROM database_event WHERE ip IS NOT NULL AND ip != '' GROUP BY ip ORDER BY c DESC, ip LIMIT 15")?;
    // 每 IP 首连时间（攻击锚点）
    let first_seen = {
        let mut stmt = conn.prepare(
            "SELECT ip, MIN(time) FROM database_event WHERE ip IS NOT NULL AND ip != '' GROUP BY ip ORDER BY MIN(time) ASC, ip LIMIT 20",
        )?;
        let rows = stmt
            .query_map([], |r| Ok(json!({ "ip": r.get::<_, String>(0)?, "firstSeen": r.get::<_, i64>(1)? })))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    // 客户端程序排行 + 可疑标注
    let programs = {
        let mut stmt = conn.prepare(
            "SELECT program, COUNT(*) c FROM database_event WHERE program IS NOT NULL AND program != '' GROUP BY program ORDER BY c DESC, program LIMIT 20",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let p: String = r.get(0)?;
                Ok(json!({ "value": p, "count": r.get::<_, i64>(1)?, "suspicious": suspicious_program(&p) }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    // 失败码分布（listener_error 行 summary 内 retcode=，Rust 侧聚合；EVD-02：ORDER BY id 确定性
    // + LIMIT 5001 探截断——原物理序前 N 行使攻击者把异常写日志尾部即隐身）
    let (fail_codes, fail_truncated) = {
        let mut stmt = conn.prepare(
            "SELECT summary FROM database_event WHERE kind='listener_error' ORDER BY id LIMIT 5001",
        )?;
        let mut map: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut n = 0usize;
        for s in rows.flatten() {
            n += 1;
            if let Some(code) = s.split("retcode=").nth(1).and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next()) {
                if !code.is_empty() {
                    *map.entry(code.to_string()).or_insert(0) += 1;
                }
            }
        }
        let truncated = n > 5000; // 第 5001 行仅用于探测截断，不下结论
        let mut v: Vec<Value> = map.into_iter().map(|(value, count)| json!({ "value": value, "count": count })).collect();
        v.sort_by(|a, b| b["count"].as_i64().unwrap_or(0).cmp(&a["count"].as_i64().unwrap_or(0)));
        v.truncate(15);
        (v, truncated)
    };
    let daily = group("SELECT date(time, 'unixepoch', 'localtime') d, COUNT(*) c FROM database_event WHERE time > 0 GROUP BY d ORDER BY d ASC")?;
    let by_source = group("SELECT source, COUNT(*) c FROM database_event GROUP BY source ORDER BY c DESC, source")?;
    let fail_total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM database_event WHERE kind IN ('listener_error','auth_failed')",
        [],
        |r| r.get(0),
    )?;
    // 失败登录聚合（MySQL general/error + PG FATAL 的 auth_failed → 爆破研判锚点）
    let failed_logins = {
        let mut stmt = conn.prepare(
            "SELECT IFNULL(ip,'-'), IFNULL(user,'-'), COUNT(*) c FROM database_event
             WHERE kind='auth_failed' GROUP BY ip, user ORDER BY c DESC, ip, user LIMIT 20",
        )?;
        let rows = stmt
            .query_map([], |r| Ok(json!({ "ip": r.get::<_, String>(0)?, "user": r.get::<_, String>(1)?, "count": r.get::<_, i64>(2)? })))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    // 规则打标（detect_rules database 族；内存打标上限 10000 行；EVD-02：ORDER BY id 确定性 +
    // LIMIT 10001 探截断，超限时返回 tagTruncated=true 由 UI/报告明示「证据可能不完整」）；
    // 同循环采集每规则 ≤3 条事件样例 → 危险语句清单卡（与打标同源，规则可扩展即生效）；
    // d-sqli-statement 命中按 IP 聚合 → 注入时间线（AI 研判证据节消费）
    let mut rule_hits: std::collections::BTreeMap<String, (String, String, u64)> = std::collections::BTreeMap::new();
    let mut rule_samples: std::collections::BTreeMap<String, Vec<Value>> = std::collections::BTreeMap::new();
    let mut sqli_by_ip: std::collections::BTreeMap<String, (u64, i64, i64)> = std::collections::BTreeMap::new();
    let tag_truncated;
    {
        let mut stmt = conn.prepare(
            "SELECT source, kind, time, ip, program, summary, content FROM database_event ORDER BY id LIMIT 10001",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        tag_truncated = rows.len() > 10000;
        let scan_rows: Vec<_> = rows.into_iter().take(10000).collect();
        for (source, kind, time, ip, program, summary, content) in scan_rows {
            let text = format!(
                "{source} {} {} {} {}",
                kind.as_deref().unwrap_or(""),
                program.as_deref().unwrap_or(""),
                summary.as_deref().unwrap_or(""),
                content.as_deref().unwrap_or("")
            );
            for rule in crate::services::detect_rules::tag_database(&text) {
                rule_hits
                    .entry(rule.id.to_string())
                    .and_modify(|(_, _, c)| *c += 1)
                    .or_insert_with(|| (rule.title.to_string(), ip.clone().unwrap_or_default(), 1));
                let samples = rule_samples.entry(rule.id.to_string()).or_default();
                if samples.len() < 3 {
                    let head_src = content
                        .as_deref()
                        .filter(|c| !c.is_empty())
                        .unwrap_or_else(|| summary.as_deref().unwrap_or(""));
                    let head: String = head_src.chars().take(160).collect();
                    samples.push(json!({ "time": time, "ip": ip.clone().unwrap_or_default(), "head": head }));
                }
                if rule.id == "d-sqli-statement" {
                    let key = ip.clone().unwrap_or_else(|| "-".into());
                    let e = sqli_by_ip.entry(key).or_insert((0, time, time));
                    e.0 += 1;
                    e.1 = e.1.min(time);
                    e.2 = e.2.max(time);
                }
            }
        }
    }
    let rules: Vec<Value> = rule_hits
        .iter()
        .map(|(id, (title, ip, c))| json!({ "id": id, "title": title, "count": c, "sampleIp": ip }))
        .collect();
    // 危险语句清单：打标命中样例按时间升序（时间未知者置前）
    let mut dangerous: Vec<Value> = rule_hits
        .iter()
        .flat_map(|(id, (title, _, _))| {
            rule_samples
                .get(id)
                .map(|v| {
                    v.iter()
                        .map(|s| json!({ "rule": id, "title": title, "time": s["time"], "ip": s["ip"], "head": s["head"] }))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
        .collect();
    dangerous.sort_by_key(|v| v["time"].as_i64().unwrap_or(0));
    dangerous.truncate(30);
    // 注入时间线：按攻击 IP 聚合（count 降序）
    let mut sqli: Vec<Value> = sqli_by_ip
        .into_iter()
        .map(|(ip, (count, first, last))| json!({ "ip": ip, "count": count, "first": first, "last": last }))
        .collect();
    sqli.sort_by_key(|v| -v["count"].as_i64().unwrap_or(0));

    Ok(json!({
        "total": total, "timeRange": [min_t, max_t],
        "bySource": by_source, "topIps": top_ips, "firstSeenByIp": first_seen,
        "programs": programs, "failCodes": fail_codes, "failTotal": fail_total,
        "failTruncated": fail_truncated,
        "daily": daily, "ruleHits": rules, "tagTruncated": tag_truncated,
        "failedLogins": failed_logins, "dangerousStatements": dangerous,
        "sqliByIp": sqli,
    }))
}
