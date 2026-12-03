//! Linux 事件查询：分页、模糊、统计（SSH 来源排行 / Webshell / 监听端口 / 可疑计划任务）

use rusqlite::Connection;
use serde_json::json;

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
    pub fuzzy: Option<String>,
}

fn non_time_where(f: &EventFilter) -> (Vec<String>, Vec<Box<dyn rusqlite::types::ToSql>>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    macro_rules! cond {
        ($clause:expr, $param:expr) => {{
            clauses.push($clause.to_string());
            params.push(Box::new($param) as Box<dyn rusqlite::types::ToSql>);
        }};
    }
    if let Some(v) = &f.source {
        if !v.is_empty() {
            cond!("source = ?", v.clone());
        }
    }
    if let Some(v) = &f.kind {
        if !v.is_empty() {
            cond!("kind = ?", v.clone());
        }
    }
    if let Some(v) = &f.ip {
        if !v.is_empty() {
            cond!("ip LIKE ? ESCAPE '\\'", crate::services::fts::like_pattern(v));
        }
    }
    if let Some(v) = &f.user {
        if !v.is_empty() {
            cond!("user LIKE ? ESCAPE '\\'", crate::services::fts::like_pattern(v));
        }
    }
    if let Some(v) = &f.keyword {
        if !v.is_empty() {
            cond!("summary LIKE ? ESCAPE '\\'", crate::services::fts::like_pattern(v));
        }
    }
    if let Some(v) = &f.fuzzy {
        if !v.is_empty() {
            clauses.push("(summary LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\' OR user LIKE ? ESCAPE '\\')".into());
            let like = crate::services::fts::like_pattern(v);
            for _ in 0..5 {
                params.push(Box::new(like.clone()));
            }
        }
    }
    (clauses, params)
}

fn where_and_params(f: &EventFilter) -> (String, Vec<Box<dyn rusqlite::types::ToSql>>) {
    let (mut clauses, mut params) = non_time_where(f);
    match f.time_mode.as_deref() {
        Some("undated") => {
            clauses.push("time <= 0".to_string());
        }
        Some("include_undated") => {
            let mut range: Vec<&str> = Vec::new();
            if let Some(v) = f.time_start {
                range.push("time >= ?");
                params.push(Box::new(v));
            }
            if let Some(v) = f.time_end {
                range.push("time <= ?");
                params.push(Box::new(v));
            }
            if !range.is_empty() {
                clauses.push(format!("(time <= 0 OR ({}))", range.join(" AND ")));
            }
        }
        _ => {
            if let Some(v) = f.time_start {
                clauses.push("time >= ?".to_string());
                params.push(Box::new(v));
            }
            if let Some(v) = f.time_end {
                clauses.push("time <= ?".to_string());
                params.push(Box::new(v));
            }
        }
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    (where_sql, params)
}

fn undated_count(conn: &Connection, f: &EventFilter) -> rusqlite::Result<i64> {
    let (mut clauses, params) = non_time_where(f);
    clauses.push("time <= 0".to_string());
    let where_sql = format!("WHERE {}", clauses.join(" AND "));
    conn.query_row(
        &format!("SELECT COUNT(*) FROM linux_event {where_sql}"),
        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
        |r| r.get(0),
    )
}

const COLS: &str = "id, source, kind, time, hostname, user, ip, path, summary";

fn row_to_event(r: &rusqlite::Row) -> rusqlite::Result<serde_json::Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "source": r.get::<_, String>(1)?,
        "kind": r.get::<_, Option<String>>(2)?,
        "time": r.get::<_, i64>(3)?,
        "hostname": r.get::<_, Option<String>>(4)?,
        "user": r.get::<_, Option<String>>(5)?,
        "ip": r.get::<_, Option<String>>(6)?,
        "path": r.get::<_, Option<String>>(7)?,
        "summary": r.get::<_, Option<String>>(8)?,
    }))
}

pub fn get_log(conn: &Connection, page: i64, per_page: i64, f: &EventFilter) -> rusqlite::Result<serde_json::Value> {
    let (where_sql, params) = where_and_params(f);
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM linux_event {where_sql}"),
        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLS} FROM linux_event {where_sql} ORDER BY time DESC, id DESC LIMIT ? OFFSET ?"
    ))?;
    let mut all = params;
    all.push(Box::new(per_page));
    all.push(Box::new((page - 1) * per_page));
    let rows = stmt
        .query_map(rusqlite::params_from_iter(all.iter().map(|p| p.as_ref())), row_to_event)?
        .collect::<Result<Vec<_>, _>>()?;
    let undated = undated_count(conn, f)?;
    Ok(json!({ "total": total, "undatedCount": undated, "data": rows }))
}

/// F2 相似事件聚合：按（来源, IP, 摘要前缀）GROUP BY
pub fn group_log(conn: &Connection, page: i64, per_page: i64, f: &EventFilter) -> rusqlite::Result<serde_json::Value> {
    let (where_sql, params) = where_and_params(f);
    let total: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM (SELECT 1 FROM linux_event {where_sql}
             GROUP BY source, IFNULL(ip,''), substr(IFNULL(summary,''),1,60))"
        ),
        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT source, IFNULL(ip,''), substr(IFNULL(summary,''),1,60), COUNT(*), MIN(time), MAX(time)
         FROM linux_event {where_sql}
         GROUP BY source, IFNULL(ip,''), substr(IFNULL(summary,''),1,60)
         ORDER BY 4 DESC LIMIT ? OFFSET ?"
    ))?;
    let mut all = params;
    all.push(Box::new(per_page));
    all.push(Box::new((page - 1) * per_page));
    let rows = stmt
        .query_map(rusqlite::params_from_iter(all.iter().map(|p| p.as_ref())), |r| {
            Ok(json!({
                "source": r.get::<_, String>(0)?, "ip": r.get::<_, Option<String>>(1)?,
                "key": r.get::<_, String>(2)?, "count": r.get::<_, i64>(3)?,
                "t0": r.get::<_, i64>(4)?, "t1": r.get::<_, i64>(5)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let undated = undated_count(conn, f)?;
    Ok(json!({ "total": total, "undatedCount": undated, "data": rows, "grouped": true }))
}

pub fn fuzzy_search(conn: &Connection, q: &str, page: i64, per_page: i64) -> rusqlite::Result<serde_json::Value> {
    // C1：FTS5 trigram 加速（q≥3 字符且批次已建虚表，旧批次/短词回退 LIKE）
    // P3：MATCH 执行失败回退 LIKE 而非整查失败
    if let Some(phrase) = crate::services::fts::phrase(conn, q, "linux_fts") {
        if let Ok(total) = crate::services::fts::count(conn, "linux_fts", "linux_event", &phrase) {
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLS} FROM linux_event
             WHERE rowid IN (SELECT rowid FROM linux_fts WHERE linux_fts MATCH ?1)
             ORDER BY time DESC, id DESC LIMIT ?2 OFFSET ?3"
        ))?;
        let rows = stmt
            .query_map(rusqlite::params![phrase, per_page, (page - 1) * per_page], row_to_event)?
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(json!({ "total": total, "data": rows }));
    }
    }
    let f = EventFilter { fuzzy: Some(q.to_string()), ..Default::default() };
    get_log(conn, page, per_page, &f)
}

/// 可疑计划任务特征（curl/wget 执行、反弹 shell、临时目录脚本）
pub fn cron_suspicious() -> regex::Regex {
    regex::Regex::new(concat!(
        r"(?i)(curl|wget).{0,80}(\|\s*(ba)?sh|;-|&&)",
        r"|/tmp/|/dev/shm|bash\s+-c|nc\s+-e|python\s+-c|perl\s+-e|chmod\s+\+x",
    ))
    .expect("内置可疑 cron 正则")
}

pub fn stats(conn: &Connection) -> rusqlite::Result<serde_json::Value> {
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM linux_event", [], |r| r.get(0))?;
    // TLSC-01：时间范围只计有效时间——time=0 的事件照常入库计数，但不得把起点拉成 0（与 Windows 同口径）
    let (min_t, max_t): (i64, i64) = conn.query_row(
        "SELECT MIN(time), MAX(time) FROM linux_event WHERE time > 0",
        [],
        |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
    )?;
    let group = |sql: &str| -> rusqlite::Result<Vec<serde_json::Value>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({ "value": r.get::<_, String>(0)?, "count": r.get::<_, i64>(1)? }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    };
    let re = cron_suspicious();
    let mut suspicious_cron: Vec<serde_json::Value> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT path, content FROM linux_event WHERE source='CronJobsInfo' AND content != ''",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let path: String = r.get(0)?;
            let content: String = r.get(1)?;
            if re.is_match(&content) {
                let c: String = content.chars().take(200).collect();
                suspicious_cron.push(json!({ "path": path, "content": c }));
            }
        }
    }
    let ssh_by_ip: Vec<serde_json::Value> = {
        let mut stmt = conn.prepare(
            "SELECT ip,
                    SUM(CASE WHEN content LIKE '%Accepted%' THEN 1 ELSE 0 END) AS ok,
                    SUM(CASE WHEN content LIKE '%Failed%' THEN 1 ELSE 0 END) AS fail
             FROM linux_event WHERE source='UserLoginInfo' AND ip IS NOT NULL
             GROUP BY ip ORDER BY fail DESC, ok DESC LIMIT 20",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "ip": r.get::<_, String>(0)?,
                    "ok": r.get::<_, i64>(1)?,
                    "fail": r.get::<_, i64>(2)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    Ok(json!({
        "total": total,
        "timeRange": [min_t, max_t],
        "bySource": group("SELECT source, COUNT(*) FROM linux_event GROUP BY source ORDER BY 2 DESC LIMIT 20")?,
        "sshByIp": ssh_by_ip,
        "webshells": group("SELECT summary, COUNT(*) FROM linux_event WHERE source='LinuxFilesinfo' AND kind='Webshell' GROUP BY summary ORDER BY 2 DESC LIMIT 100")?,
        "fileScanKinds": group("SELECT kind, COUNT(*) FROM linux_event WHERE source='LinuxFilesinfo' GROUP BY kind ORDER BY 2 DESC LIMIT 10")?,
        "listeners": group("SELECT content, COUNT(*) FROM linux_event WHERE source='HostInfo' AND kind='Listen' GROUP BY content LIMIT 50")?,
        "suspiciousCron": suspicious_cron,
        // L1：持久化/对抗痕迹（LnPersist 可疑行，TLSC 新采集器）
        "suspiciousPersist": group("SELECT path AS value, COUNT(*) FROM linux_event WHERE source='LnPersist' AND summary LIKE '⚠%' GROUP BY path ORDER BY 2 DESC LIMIT 30")?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 建一个只含（时间, 摘要）的事件批次库；目录由守卫在测试结束时删除
    fn batch(times: &[i64]) -> (crate::services::BatchDirGuard, Connection) {
        let dir = std::env::temp_dir().join(format!("tracelens-linux-range-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let guard = crate::services::BatchDirGuard::new(dir.clone());
        let conn = crate::services::linux::db::create_for_import(&dir).unwrap();
        for (i, t) in times.iter().enumerate() {
            conn.execute(
                "INSERT INTO linux_event(source, kind, time, content, summary) VALUES ('CronJobsInfo', 'entry', ?1, '', ?2)",
                rusqlite::params![*t, format!("line {i}")],
            ).unwrap();
        }
        (guard, conn)
    }

    /// TLSC-01：批次时间范围只计有效时间——ts=null 的持久化 / 历史行（time=0）不得把起点拉成 0
    #[test]
    fn stats_time_range_ignores_undated_events() {
        let (_guard, conn) = batch(&[0, 1_795_549_290, 1_718_636_752, 0]);
        let s = stats(&conn).unwrap();
        assert_eq!(s["total"], 4, "无时间事件照常计数");
        assert_eq!(s["timeRange"], json!([1_718_636_752, 1_795_549_290]));
    }

    /// 整批都没有有效时间：时间范围保持 [0, 0]
    #[test]
    fn stats_time_range_stays_zero_when_nothing_is_dated() {
        let (_guard, conn) = batch(&[0, 0]);
        let s = stats(&conn).unwrap();
        assert_eq!(s["timeRange"], json!([0, 0]));
    }

    /// TLSC-03：Linux 事件查询时间筛选三态与 undatedCount
    #[test]
    fn get_log_time_modes_and_undated_count() {
        let (_guard, conn) = batch(&[0, 1_700_000_100, 0]);
        let r_all = get_log(&conn, 1, 20, &EventFilter {
            time_start: Some(1_700_000_050), ..Default::default()
        }).unwrap();
        assert_eq!(r_all["total"], 1);
        assert_eq!(r_all["undatedCount"], 2);
        let r_inc = get_log(&conn, 1, 20, &EventFilter {
            time_start: Some(1_700_000_050), time_mode: Some("include_undated".into()), ..Default::default()
        }).unwrap();
        assert_eq!(r_inc["total"], 3);
        let r_only = get_log(&conn, 1, 20, &EventFilter {
            time_mode: Some("undated".into()), ..Default::default()
        }).unwrap();
        assert_eq!(r_only["total"], 2);
        assert!(r_only["data"].as_array().unwrap().iter().all(|row| row["time"] == 0));
    }
}
