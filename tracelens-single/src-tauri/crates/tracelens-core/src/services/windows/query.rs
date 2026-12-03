//! Windows 事件查询：分页、模糊、统计

use rusqlite::Connection;
use serde_json::json;

#[derive(Default)]
pub struct EventFilter {
    pub source_file: Option<String>,
    pub event_id: Option<i64>,
    pub ip: Option<String>,
    pub user: Option<String>,
    pub time_start: Option<i64>,
    pub time_end: Option<i64>,
    /// TLSC-03 时间筛选模式：None/"all"=默认（设时间窗时排除 time<=0）；
    /// "include_undated"=设时间窗时同时保留 time<=0；"undated"=仅查 time<=0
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
    if let Some(v) = &f.source_file {
        if !v.is_empty() {
            cond!("source_file = ?", v.clone());
        }
    }
    if let Some(v) = f.event_id {
        cond!("event_id = ?", v);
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
            // P3：列集合与 FTS 虚表对齐（summary/ip/user/provider/data_json/event_id）——
            // 此前缺 provider/event_id，同一关键字 FTS 批次与旧批次命中不同
            clauses.push(
                "(summary LIKE ? ESCAPE '\\' OR data_json LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\' OR user LIKE ? ESCAPE '\\' OR provider LIKE ? ESCAPE '\\' OR CAST(event_id AS TEXT) LIKE ? ESCAPE '\\')".into(),
            );
            let like = crate::services::fts::like_pattern(v);
            for _ in 0..6 {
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
        &format!("SELECT COUNT(*) FROM windows_event {where_sql}"),
        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
        |r| r.get(0),
    )
}

const COLS: &str = "id, source_file, record_id, time, event_id, provider, channel, level, login_type, user, ip, summary";

fn row_to_event(r: &rusqlite::Row) -> rusqlite::Result<serde_json::Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?,
        "sourceFile": r.get::<_, String>(1)?,
        "recordId": r.get::<_, Option<i64>>(2)?,
        "time": r.get::<_, i64>(3)?,
        "eventId": r.get::<_, Option<i64>>(4)?,
        "provider": r.get::<_, Option<String>>(5)?,
        "channel": r.get::<_, Option<String>>(6)?,
        "level": r.get::<_, Option<i64>>(7)?,
        "loginType": r.get::<_, Option<i64>>(8)?,
        "user": r.get::<_, Option<String>>(9)?,
        "ip": r.get::<_, Option<String>>(10)?,
        "summary": r.get::<_, Option<String>>(11)?,
    }))
}

pub fn get_log(conn: &Connection, page: i64, per_page: i64, f: &EventFilter) -> rusqlite::Result<serde_json::Value> {
    let (where_sql, params) = where_and_params(f);
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM windows_event {where_sql}"),
        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLS} FROM windows_event {where_sql} ORDER BY time DESC, id DESC LIMIT ? OFFSET ?"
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

/// F2 相似事件聚合：按（事件 ID, IP, 摘要前缀）GROUP BY，返回聚合行（×N 压 4625 洪水/扫描噪声）
pub fn group_log(conn: &Connection, page: i64, per_page: i64, f: &EventFilter) -> rusqlite::Result<serde_json::Value> {
    let (where_sql, params) = where_and_params(f);
    let total: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM (SELECT 1 FROM windows_event {where_sql}
             GROUP BY event_id, IFNULL(ip,''), substr(IFNULL(summary,''),1,60))"
        ),
        rusqlite::params_from_iter(params.iter().map(|p| p.as_ref())),
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT event_id, IFNULL(ip,''), substr(IFNULL(summary,''),1,60), COUNT(*), MIN(time), MAX(time)
         FROM windows_event {where_sql}
         GROUP BY event_id, IFNULL(ip,''), substr(IFNULL(summary,''),1,60)
         ORDER BY 4 DESC LIMIT ? OFFSET ?"
    ))?;
    let mut all = params;
    all.push(Box::new(per_page));
    all.push(Box::new((page - 1) * per_page));
    let rows = stmt
        .query_map(rusqlite::params_from_iter(all.iter().map(|p| p.as_ref())), |r| {
            Ok(json!({
                "eventId": r.get::<_, Option<i64>>(0)?, "ip": r.get::<_, Option<String>>(1)?,
                "key": r.get::<_, String>(2)?, "count": r.get::<_, i64>(3)?,
                "t0": r.get::<_, i64>(4)?, "t1": r.get::<_, i64>(5)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let undated = undated_count(conn, f)?;
    Ok(json!({ "total": total, "undatedCount": undated, "data": rows, "grouped": true }))
}

pub fn fuzzy_search(conn: &Connection, q: &str, page: i64, per_page: i64) -> rusqlite::Result<serde_json::Value> {
    // C1：FTS5 trigram 加速（q≥3 字符且批次已建虚表，旧批次/短词回退 LIKE）；
    // P3：MATCH 执行失败（虚表异常等）回退 LIKE 而非整查失败
    if let Some(phrase) = crate::services::fts::phrase(conn, q, "win_fts") {
        if let Ok(total) = crate::services::fts::count(conn, "win_fts", "windows_event", &phrase) {
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLS} FROM windows_event
             WHERE rowid IN (SELECT rowid FROM win_fts WHERE win_fts MATCH ?1)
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

/// 单条事件详情（含 data_json 完整扁平字段）
pub fn event_detail(conn: &Connection, id: i64) -> rusqlite::Result<serde_json::Value> {
    conn.query_row(
        "SELECT id, source_file, record_id, time, event_id, provider, channel, level, login_type, user, ip, summary, data_json
         FROM windows_event WHERE id = ?1",
        [id],
        |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "sourceFile": r.get::<_, String>(1)?,
                "recordId": r.get::<_, Option<i64>>(2)?,
                "time": r.get::<_, i64>(3)?,
                "eventId": r.get::<_, Option<i64>>(4)?,
                "provider": r.get::<_, Option<String>>(5)?,
                "channel": r.get::<_, Option<String>>(6)?,
                "level": r.get::<_, Option<i64>>(7)?,
                "loginType": r.get::<_, Option<i64>>(8)?,
                "user": r.get::<_, Option<String>>(9)?,
                "ip": r.get::<_, Option<String>>(10)?,
                "summary": r.get::<_, Option<String>>(11)?,
                "data": serde_json::from_slice::<serde_json::Value>(
                    r.get::<_, String>(12)?.as_bytes()
                ).unwrap_or(serde_json::Value::Null),
            }))
        },
    )
}

/// 统计：文件分布 / 事件 ID Top / 登录失败 IP Top / 时间范围
pub fn stats(conn: &Connection) -> rusqlite::Result<serde_json::Value> {
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM windows_event", [], |r| r.get(0))?;
    // TLSC-01：时间范围只计有效时间——采集器未给出时间的事件（time=0）照常入库计数，
    // 但不得把起点拉成 0（与 database / memory / forensics 的统计同口径；整批无有效时间时为 [0, 0]）
    let (min_t, max_t): (i64, i64) = conn.query_row(
        "SELECT MIN(time), MAX(time) FROM windows_event WHERE time > 0",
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
    Ok(json!({
        "total": total,
        "timeRange": [min_t, max_t],
        "byFile": group("SELECT source_file, COUNT(*) FROM windows_event GROUP BY source_file ORDER BY 2 DESC LIMIT 20")?,
        "topEventIds": group("SELECT CAST(event_id AS TEXT), COUNT(*) FROM windows_event GROUP BY event_id ORDER BY 2 DESC LIMIT 20")?,
        "failedLogonIps": group("SELECT ip, COUNT(*) FROM windows_event WHERE event_id=4625 AND ip IS NOT NULL GROUP BY ip ORDER BY 2 DESC LIMIT 15")?,
        "topIps": group("SELECT ip, COUNT(*) FROM windows_event WHERE ip IS NOT NULL GROUP BY ip ORDER BY 2 DESC LIMIT 15")?,
        "serviceInstalls": group("SELECT summary, COUNT(*) FROM windows_event WHERE event_id=7045 GROUP BY summary ORDER BY MAX(time) DESC LIMIT 50")?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 建一个只含（时间, 摘要）的事件批次库；目录由守卫在测试结束时删除
    fn batch(times: &[i64]) -> (crate::services::BatchDirGuard, Connection) {
        let dir = std::env::temp_dir().join(format!("tracelens-win-range-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let guard = crate::services::BatchDirGuard::new(dir.clone());
        let conn = crate::services::windows::db::create_for_import(&dir).unwrap();
        for (i, t) in times.iter().enumerate() {
            conn.execute(
                "INSERT INTO windows_event(source_file, time, event_id, summary) VALUES ('tlsc:win_console_history', ?1, 0, ?2)",
                rusqlite::params![*t, format!("line {i}")],
            ).unwrap();
        }
        (guard, conn)
    }

    /// TLSC-01：批次时间范围只计有效时间——采集器未给出时间的事件（time=0）不得把起点拉成 0
    #[test]
    fn stats_time_range_ignores_undated_events() {
        let (_guard, conn) = batch(&[0, 1_795_549_290, 1_718_636_752, 0]);
        let s = stats(&conn).unwrap();
        assert_eq!(s["total"], 4, "无时间事件照常计数");
        assert_eq!(s["timeRange"], json!([1_718_636_752, 1_795_549_290]));
    }

    /// 整批都没有有效时间：时间范围保持 [0, 0]，下游据此判定「无有效时间」
    #[test]
    fn stats_time_range_stays_zero_when_nothing_is_dated() {
        let (_guard, conn) = batch(&[0, 0]);
        let s = stats(&conn).unwrap();
        assert_eq!(s["timeRange"], json!([0, 0]));
    }

    /// TLSC-03：时间筛选三态（all/include_undated/undated）与 undatedCount 返回
    #[test]
    fn get_log_time_modes_and_undated_count() {
        let (_guard, conn) = batch(&[0, 1_700_000_100, 1_700_000_200, 0]);
        // 默认 all + 时间窗：排除 time=0，但 undatedCount=2 可见
        let r_all = get_log(&conn, 1, 20, &EventFilter {
            time_start: Some(1_700_000_050), time_end: Some(1_700_000_250), ..Default::default()
        }).unwrap();
        assert_eq!(r_all["total"], 2);
        assert_eq!(r_all["undatedCount"], 2);
        // include_undated + 时间窗：混排返回 4 条
        let r_inc = get_log(&conn, 1, 20, &EventFilter {
            time_start: Some(1_700_000_050), time_end: Some(1_700_000_250),
            time_mode: Some("include_undated".into()), ..Default::default()
        }).unwrap();
        assert_eq!(r_inc["total"], 4);
        assert_eq!(r_inc["undatedCount"], 2);
        // undated：仅返回无时间行（忽略时间窗）
        let r_only = get_log(&conn, 1, 20, &EventFilter {
            time_start: Some(1_700_000_050), time_mode: Some("undated".into()), ..Default::default()
        }).unwrap();
        assert_eq!(r_only["total"], 2);
        assert_eq!(r_only["undatedCount"], 2);
        assert!(r_only["data"].as_array().unwrap().iter().all(|row| row["time"] == 0));
    }
}
