//! 中间件日志查询：分页、模糊、时间范围、dashboard 统计

use rusqlite::Connection;
use serde_json::json;

use super::db::blob_to_string;

#[derive(Default)]
pub struct LogFilter {
    pub source_ip: Option<String>,
    pub method: Option<String>,
    pub status: Option<i64>,
    pub time_start: Option<i64>,
    pub time_end: Option<i64>,
    pub keyword: Option<String>,
    /// 全字段模糊词（命中 URI/源IP/UA/Referer 任一）
    pub fuzzy: Option<String>,
}

fn where_and_params(f: &LogFilter) -> (String, Vec<Box<dyn rusqlite::types::ToSql>>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

    macro_rules! cond {
        ($clause:expr, $param:expr) => {{
            clauses.push($clause.to_string());
            params.push(Box::new($param) as Box<dyn rusqlite::types::ToSql>);
        }};
    }

    if let Some(ip) = &f.source_ip {
        if !ip.is_empty() {
            cond!("源IP LIKE ? ESCAPE '\\'", crate::services::fts::like_pattern(ip));
        }
    }
    if let Some(m) = &f.method {
        if !m.is_empty() {
            cond!("方法 = ?", m.clone());
        }
    }
    if let Some(s) = f.status {
        cond!("状态码 = ?", s);
    }
    if let Some(t) = f.time_start {
        cond!("时间 >= ?", t);
    }
    if let Some(t) = f.time_end {
        cond!("时间 <= ?", t);
    }
    if let Some(k) = &f.keyword {
        if !k.is_empty() {
            cond!("CAST(URI AS TEXT) LIKE ? ESCAPE '\\'", crate::services::fts::like_pattern(k));
        }
    }
    if let Some(q) = &f.fuzzy {
        if !q.is_empty() {
            clauses.push(
                "(CAST(URI AS TEXT) LIKE ? ESCAPE '\\' OR 源IP LIKE ? ESCAPE '\\' OR CAST(UserAgent AS TEXT) LIKE ? ESCAPE '\\' OR CAST(Refer AS TEXT) LIKE ? ESCAPE '\\')"
                    .to_string(),
            );
            let like = crate::services::fts::like_pattern(q);
            params.push(Box::new(like.clone()));
            params.push(Box::new(like.clone()));
            params.push(Box::new(like.clone()));
            params.push(Box::new(like));
        }
    }
    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    (where_sql, params)
}

fn row_to_log(r: &rusqlite::Row) -> rusqlite::Result<serde_json::Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "time": r.get::<_, i64>(1)?,
        "sourceIp": r.get::<_, Option<String>>(2)?,
        "sourcePort": r.get::<_, Option<i64>>(3)?,
        "method": r.get::<_, Option<String>>(4)?,
        "uri": blob_to_string(r.get::<_, Option<Vec<u8>>>(5)?),
        "status": r.get::<_, Option<i64>>(6)?,
        "requestSize": r.get::<_, Option<i64>>(7)?,
        "responseSize": r.get::<_, Option<i64>>(8)?,
        "responseTime": r.get::<_, Option<i64>>(9)?,
        "referer": blob_to_string(r.get::<_, Option<Vec<u8>>>(10)?),
        "userAgent": blob_to_string(r.get::<_, Option<Vec<u8>>>(11)?),
        "middlewareType": r.get::<_, Option<String>>(12)?,
    }))
}

const COLS: &str = "id, 时间, 源IP, 源端口, 方法, URI, 状态码, 请求大小, 响应大小, 响应耗时, Refer, UserAgent, 中间件类型";

/// 分页查询（时间倒序）
pub fn get_log(conn: &Connection, page: i64, per_page: i64, f: &LogFilter) -> rusqlite::Result<serde_json::Value> {
    let (where_sql, params) = where_and_params(f);
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM MiddlewareAccessLog {where_sql}"),
        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLS} FROM MiddlewareAccessLog {where_sql} ORDER BY 时间 DESC, id DESC LIMIT ? OFFSET ?"
    ))?;
    let mut all_params = params;
    all_params.push(Box::new(per_page));
    all_params.push(Box::new((page - 1) * per_page));
    let rows = stmt
        .query_map(
            rusqlite::params_from_iter(all_params.iter().map(|p| p.as_ref())),
            row_to_log,
        )?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "total": total, "data": rows }))
}

/// F2 相似事件聚合：按（源IP, 方法, 状态码, URI 前缀）GROUP BY（压扫描/爆破洪水）
pub fn group_log(conn: &Connection, page: i64, per_page: i64, f: &LogFilter) -> rusqlite::Result<serde_json::Value> {
    let (where_sql, params) = where_and_params(f);
    let total: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM (SELECT 1 FROM MiddlewareAccessLog {where_sql}
             GROUP BY IFNULL(源IP,''), IFNULL(方法,''), IFNULL(状态码,-1), substr(CAST(URI AS TEXT),1,60))"
        ),
        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT IFNULL(源IP,''), IFNULL(方法,''), IFNULL(状态码,-1), substr(CAST(URI AS TEXT),1,60),
                COUNT(*), MIN(时间), MAX(时间)
         FROM MiddlewareAccessLog {where_sql}
         GROUP BY IFNULL(源IP,''), IFNULL(方法,''), IFNULL(状态码,-1), substr(CAST(URI AS TEXT),1,60)
         ORDER BY 5 DESC LIMIT ? OFFSET ?"
    ))?;
    let mut all_params = params;
    all_params.push(Box::new(per_page));
    all_params.push(Box::new((page - 1) * per_page));
    let rows = stmt
        .query_map(rusqlite::params_from_iter(all_params.iter().map(|p| p.as_ref())), |r| {
            Ok(json!({
                "ip": r.get::<_, String>(0)?, "method": r.get::<_, String>(1)?,
                "status": r.get::<_, i64>(2)?, "key": r.get::<_, String>(3)?,
                "count": r.get::<_, i64>(4)?, "t0": r.get::<_, i64>(5)?, "t1": r.get::<_, i64>(6)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "total": total, "data": rows, "grouped": true }))
}

/// 全字段模糊搜索（时间倒序）；C1：FTS5 trigram 加速（q≥3 字符且批次已建虚表，旧批次/短词回退 LIKE）
pub fn fuzzy_search(conn: &Connection, q: &str, page: i64, per_page: i64) -> rusqlite::Result<serde_json::Value> {
    // P3：MATCH 执行失败回退 LIKE 而非整查失败
    if let Some(phrase) = crate::services::fts::phrase(conn, q, "log_fts") {
        if let Ok(total) = crate::services::fts::count(conn, "log_fts", "MiddlewareAccessLog", &phrase) {
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLS} FROM MiddlewareAccessLog
             WHERE rowid IN (SELECT rowid FROM log_fts WHERE log_fts MATCH ?1)
             ORDER BY 时间 DESC, id DESC LIMIT ?2 OFFSET ?3"
        ))?;
        let rows = stmt
            .query_map(rusqlite::params![phrase, per_page, (page - 1) * per_page], row_to_log)?
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(json!({ "total": total, "data": rows }));
    }
    }
    let f = LogFilter { fuzzy: Some(q.to_string()), ..Default::default() };
    get_log(conn, page, per_page, &f)
}

/// 时间范围分析：按小时（跨度 ≤ 7 天）或按天聚合请求量
pub fn time_range_analysis(conn: &Connection) -> rusqlite::Result<serde_json::Value> {
    let (min_t, max_t): (i64, i64) = conn.query_row(
        "SELECT MIN(时间), MAX(时间) FROM MiddlewareAccessLog",
        [],
        |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
    )?;
    if min_t == 0 && max_t == 0 {
        return Ok(json!({ "min": 0, "max": 0, "bucketSec": 3600, "series": [] }));
    }
    let span = max_t - min_t;
    let bucket_sec: i64 = if span <= 7 * 86400 { 3600 } else { 86400 };
    let n_buckets = (span / bucket_sec + 1) as usize;
    if n_buckets > 2000 {
        return Ok(json!({ "min": min_t, "max": max_t, "bucketSec": bucket_sec * (n_buckets as i64 / 2000 + 1), "series": [] }));
    }
    let mut stmt = conn.prepare(&format!(
        "SELECT (时间 - {min_t}) / {bucket_sec} AS b, COUNT(*) FROM MiddlewareAccessLog GROUP BY b ORDER BY b"
    ))?;
    let counts: Vec<(i64, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let series: Vec<serde_json::Value> = counts
        .into_iter()
        .map(|(b, c)| json!({ "t": min_t + b * bucket_sec, "count": c }))
        .collect();
    Ok(json!({ "min": min_t, "max": max_t, "bucketSec": bucket_sec, "series": series }))
}

fn top_n(conn: &Connection, col: &str, n: usize) -> rusqlite::Result<Vec<serde_json::Value>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {col}, COUNT(*) AS c FROM MiddlewareAccessLog WHERE {col} IS NOT NULL GROUP BY {col} ORDER BY c DESC, {col} LIMIT {n}"
    ))?;
    let rows = stmt
        .query_map([], |r| {
            Ok(json!({ "value": r.get::<_, String>(0)?, "count": r.get::<_, i64>(1)? }))
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// dashboard 统计：总量/独立 IP/状态码分布/方法分布/Top IP/Top URI/Top UA
pub fn dashboard_stats(conn: &Connection) -> rusqlite::Result<serde_json::Value> {
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM MiddlewareAccessLog", [], |r| r.get(0))?;
    let uniq_ip: i64 = conn.query_row(
        "SELECT COUNT(DISTINCT 源IP) FROM MiddlewareAccessLog WHERE 源IP IS NOT NULL",
        [],
        |r| r.get(0),
    )?;
    let status: Vec<serde_json::Value> = {
        let mut stmt = conn.prepare(
            "SELECT 状态码, COUNT(*) AS c FROM MiddlewareAccessLog WHERE 状态码 IS NOT NULL GROUP BY 状态码 ORDER BY c DESC, 状态码 LIMIT 20",
        )?;
        let rows = stmt
            .query_map([], |r| Ok(json!({ "value": r.get::<_, i64>(0)?, "count": r.get::<_, i64>(1)? })))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    Ok(json!({
        "total": total,
        "uniqueIps": uniq_ip,
        "statusDist": status,
        "methodDist": top_n(conn, "方法", 10)?,
        "topIps": top_n(conn, "源IP", 10)?,
        "topUris": uri_top(conn, 10)?,
        "topUserAgents": top_n(conn, "CAST(UserAgent AS TEXT)", 10)?,
    }))
}

/// Top URI：URI 为 BLOB，CAST 后聚合
fn uri_top(conn: &Connection, n: usize) -> rusqlite::Result<Vec<serde_json::Value>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT CAST(URI AS TEXT) AS u, COUNT(*) AS c FROM MiddlewareAccessLog WHERE URI IS NOT NULL GROUP BY u ORDER BY c DESC, u LIMIT {n}"
    ))?;
    let rows = stmt
        .query_map([], |r| Ok(json!({ "value": r.get::<_, String>(0)?, "count": r.get::<_, i64>(1)? })))?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}
