//! 主机取证查询/统计：时间线分页（时间语义过滤）、模糊、按 parser/desc_kind/主机聚合。
//! F5 全局检索与 Q7 超级时间线复用本查询面。

use rusqlite::Connection;
use serde_json::{json, Value};

#[derive(Default)]
pub struct EventFilter {
    pub desc_kind: Option<String>,
    pub parser: Option<String>,
    pub hostname: Option<String>,
    pub keyword: Option<String>,
    pub time_start: Option<i64>,
    pub time_end: Option<i64>,
}

pub fn get_log(conn: &Connection, page: i64, per_page: i64, f: &EventFilter) -> rusqlite::Result<Value> {
    let mut wheres: Vec<String> = Vec::new();
    let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    if let Some(v) = &f.desc_kind {
        wheres.push(format!("desc_kind LIKE ?{} ESCAPE '\\'", params.len() + 1));
        params.push(Box::new(crate::services::fts::like_pattern(v)));
    }
    if let Some(v) = &f.parser {
        wheres.push(format!("parser LIKE ?{} ESCAPE '\\'", params.len() + 1));
        params.push(Box::new(crate::services::fts::like_pattern(v)));
    }
    if let Some(v) = &f.hostname {
        wheres.push(format!("hostname LIKE ?{} ESCAPE '\\'", params.len() + 1));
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
        wheres.push(format!("(message LIKE ? ESCAPE '\\'{n} OR extra LIKE ? ESCAPE '\\'{n} OR username LIKE ? ESCAPE '\\'{n})", n = params.len() + 1));
        params.push(Box::new(crate::services::fts::like_pattern(v)));
    }
    let where_sql = if wheres.is_empty() { String::new() } else { format!("WHERE {}", wheres.join(" AND ")) };
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM forensics_event {where_sql}"),
        rusqlite::params_from_iter(params.iter().map(|b| b.as_ref())),
        |r| r.get(0),
    )?;
    let sql = format!(
        "SELECT id, time, desc_kind, source, parser, message, hostname, username, extra
         FROM forensics_event {where_sql} ORDER BY time ASC, id ASC LIMIT {per_page} OFFSET {}",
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
        "SELECT COUNT(*) FROM forensics_event WHERE message LIKE ?1 ESCAPE '\\' OR extra LIKE ?1 ESCAPE '\\' OR hostname LIKE ?1 ESCAPE '\\' OR parser LIKE ?1 ESCAPE '\\'",
        [&kw],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT id, time, desc_kind, source, parser, message, hostname, username, extra
         FROM forensics_event WHERE message LIKE ?1 ESCAPE '\\' OR extra LIKE ?1 ESCAPE '\\' OR hostname LIKE ?1 ESCAPE '\\' OR parser LIKE ?1 ESCAPE '\\'
         ORDER BY time ASC, id ASC LIMIT ?2 OFFSET ?3",
    )?;
    let rows = stmt
        .query_map(rusqlite::params![kw, per_page, (page - 1) * per_page], row_json)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "total": total, "data": rows }))
}

fn row_json(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "time": r.get::<_, i64>(1)?,
        "descKind": r.get::<_, Option<String>>(2)?, "source": r.get::<_, Option<String>>(3)?,
        "parser": r.get::<_, Option<String>>(4)?, "message": r.get::<_, Option<String>>(5)?,
        "hostname": r.get::<_, Option<String>>(6)?, "username": r.get::<_, Option<String>>(7)?,
        "extra": r.get::<_, Option<String>>(8)?,
    }))
}

pub fn stats(conn: &Connection) -> rusqlite::Result<Value> {
    let total: i64 = conn.query_row("SELECT COUNT(*) FROM forensics_event", [], |r| r.get(0))?;
    let group = |sql: &str| -> rusqlite::Result<Vec<Value>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map([], |r| Ok(json!({ "value": r.get::<_, String>(0)?, "count": r.get::<_, i64>(1)? })))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    };
    let by_desc = group("SELECT IFNULL(desc_kind,'-'), COUNT(*) FROM forensics_event GROUP BY desc_kind ORDER BY COUNT(*) DESC LIMIT 20")?;
    let by_parser = group("SELECT IFNULL(parser,'-'), COUNT(*) FROM forensics_event GROUP BY parser ORDER BY COUNT(*) DESC LIMIT 20")?;
    let by_host = group("SELECT IFNULL(hostname,'-'), COUNT(*) FROM forensics_event GROUP BY hostname ORDER BY COUNT(*) DESC LIMIT 10")?;
    let daily = group("SELECT date(time, 'unixepoch', 'localtime'), COUNT(*) FROM forensics_event WHERE time > 0 GROUP BY 1 ORDER BY 1 ASC")?;
    let (min_t, max_t): (i64, i64) = conn.query_row(
        "SELECT MIN(time), MAX(time) FROM forensics_event WHERE time > 0",
        [],
        |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
    )?;
    Ok(json!({
        "total": total, "timeRange": [min_t, max_t],
        "byDesc": by_desc, "byParser": by_parser, "byHost": by_host, "daily": daily,
    }))
}
