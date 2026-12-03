//! 中间件会话还原 + Webshell 行为模型（E4）：按 (源IP, UA) 相邻请求间隔 < gap 聚合会话；
//! 每会话输出请求序列特征与 Webshell 可疑分（纯排序提示，不自动定性——宁缺毋滥）。
//! dumpio POST 体（M18 MiddlewareErrorEvent）按 IP + 会话时间窗关联为上传直接证据。

use rusqlite::Connection;
use serde_json::{json, Value};

#[derive(Clone)]
struct Req {
    time: i64,
    ip: String,
    ua: String,
    method: String,
    uri: String,
    status: i64,
    resp_ms: Option<i64>,
    refer: Option<String>,
}

/// Webshell 行为打分纯函数（各特征独立权重；返回 0~10 与命中理由）
pub fn webshell_score(
    posts: i64,
    top_uri_count: i64,
    fast_post200: i64,
    no_refer_posts: i64,
    dumpio_hits: i64,
) -> (i64, Vec<String>) {
    let mut score = 0;
    let mut reasons = Vec::new();
    if posts > 0 {
        score += 2;
        reasons.push(format!("POST 请求 {posts} 次（上传面）"));
    }
    if top_uri_count >= 3 {
        score += 2;
        reasons.push(format!("同 URI 重复访问达 {top_uri_count} 次（Webshell 固定入口）"));
    } else if top_uri_count == 2 {
        score += 1;
    }
    if fast_post200 > 0 {
        score += 1;
        reasons.push(format!("POST→200 且响应极短 {fast_post200} 次（命令执行回显特征）"));
    }
    if no_refer_posts > 0 {
        score += 1;
        reasons.push(format!("{no_refer_posts} 次 POST 无 Referer（直连入口）"));
    }
    if dumpio_hits > 0 {
        score += 3;
        reasons.push(format!("命中 dumpio POST 体 {dumpio_hits} 条（上传/回显直接证据）"));
    }
    (score, reasons)
}

/// 会话还原：ip 过滤可空；gap_sec 默认 300（秒，1~3600 夹取）。返回按可疑分降序的会话列表
pub fn sessions(conn: &Connection, ip_filter: Option<&str>, gap_sec: i64) -> anyhow::Result<Value> {
    let gap = if gap_sec <= 0 { 300 } else { gap_sec.min(3600) };
    // 拉取请求流（上限保护；按 IP+时间排序便于相邻间隔判定）。
    // GA-D7：URI/UA/Refer 为 BLOB——CAST AS TEXT 在 GB18030 等非 UTF-8 批次上得到非法 UTF-8，
    // get::<String> 报错后 filter_map 把整行吞掉；改取原始字节 + lossy 解码
    let mut stmt = conn.prepare(
        "SELECT 时间, IFNULL(源IP,''), UserAgent, IFNULL(方法,''),
                URI, IFNULL(状态码,0), 响应耗时, Refer
         FROM MiddlewareAccessLog
         WHERE (?1 IS NULL OR 源IP = ?1) AND 时间 > 0
         ORDER BY 源IP ASC, 时间 ASC LIMIT 100000",
    )?;
    let rows: Vec<Req> = stmt
        .query_map(rusqlite::params![ip_filter], |r| {
            let ua = String::from_utf8_lossy(&r.get::<_, Option<Vec<u8>>>(2)?.unwrap_or_default()).into_owned();
            let uri = String::from_utf8_lossy(&r.get::<_, Option<Vec<u8>>>(4)?.unwrap_or_default()).into_owned();
            let refer = r
                .get::<_, Option<Vec<u8>>>(7)?
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            Ok(Req {
                time: r.get(0)?,
                ip: r.get(1)?,
                ua,
                method: r.get(3)?,
                uri,
                status: r.get(5)?,
                resp_ms: r.get(6)?,
                refer,
            })
        })?
        .filter_map(Result::ok)
        .collect();
    drop(stmt);

    // 分会话：同 (IP, UA) 且相邻间隔 ≤ gap
    let mut sessions: Vec<Vec<&Req>> = Vec::new();
    let mut cur: Vec<&Req> = Vec::new();
    for r in &rows {
        let break_session = match cur.last() {
            Some(prev) => prev.ip != r.ip || prev.ua != r.ua || r.time - prev.time > gap,
            None => false,
        };
        if break_session && !cur.is_empty() {
            sessions.push(std::mem::take(&mut cur));
        }
        cur.push(r);
    }
    if !cur.is_empty() {
        sessions.push(cur);
    }

    // dumpio 证据（IP 粒度，时间窗内计数）
    let mut dumpio_by_ip: std::collections::HashMap<String, Vec<i64>> = std::collections::HashMap::new();
    if let Ok(mut st) = conn.prepare(
        "SELECT IFNULL(ip,''), line_no FROM MiddlewareErrorEvent WHERE kind='dumpio'",
    ) {
        let pairs: Vec<(String, i64)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for (ip, _ln) in pairs {
            dumpio_by_ip.entry(ip).or_default().push(0);
        }
    }
    // dumpio 行没有精确时间（按文件行近似），以 IP 维度整体关联
    let dumpio_count = |ip: &str| -> i64 { dumpio_by_ip.get(ip).map(|v| v.len() as i64).unwrap_or(0) };

    let mut out = Vec::new();
    for s in &sessions {
        if s.is_empty() {
            continue;
        }
        let ip = s[0].ip.clone();
        let ua = s[0].ua.clone();
        let t0 = s.first().map(|r| r.time).unwrap_or(0);
        let t1 = s.last().map(|r| r.time).unwrap_or(0);
        let posts = s.iter().filter(|r| r.method.eq_ignore_ascii_case("POST")).count() as i64;
        let errors = s.iter().filter(|r| r.status >= 400).count() as i64;
        let no_refer_posts = s
            .iter()
            .filter(|r| r.method.eq_ignore_ascii_case("POST") && r.refer.as_deref().unwrap_or("").is_empty())
            .count() as i64;
        // 同 URI 重复 Top
        let mut uri_count: std::collections::HashMap<&str, i64> = std::collections::HashMap::new();
        for r in s.iter() {
            *uri_count.entry(r.uri.as_str()).or_insert(0) += 1;
        }
        let top_uri = uri_count.iter().max_by_key(|(_, c)| **c);
        let (top_uri_str, top_count) = top_uri.map(|(u, c)| (u.to_string(), *c)).unwrap_or_default();
        // POST→200 且响应极短（<100ms，IIS time-taken 毫秒口径；未知耗时不算）
        let fast_post200 = s
            .iter()
            .filter(|r| r.method.eq_ignore_ascii_case("POST") && r.status == 200 && r.resp_ms.unwrap_or(i64::MAX) < 100)
            .count() as i64;
        let dumpio = dumpio_count(&ip);
        let (score, reasons) = webshell_score(posts, top_count, fast_post200, no_refer_posts, dumpio);
        out.push(json!({
            "ip": ip, "ua": ua, "t0": t0, "t1": t1,
            "requests": s.len(), "posts": posts, "errors": errors,
            "errRatio": if s.is_empty() { 0.0 } else { errors as f64 / s.len() as f64 },
            "topUri": top_uri_str, "topUriCount": top_count,
            "fastPost200": fast_post200, "noReferPosts": no_refer_posts,
            "dumpio": dumpio, "score": score, "reasons": reasons,
            "sample": s.iter().take(8).map(|r| json!({
                "time": r.time, "method": r.method, "uri": r.uri, "status": r.status, "respMs": r.resp_ms,
            })).collect::<Vec<_>>(),
        }));
    }
    out.sort_by(|a, b| b["score"].as_i64().cmp(&a["score"].as_i64()));
    Ok(json!({ "sessions": out, "gapSec": gap_sec, "total": out.len() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_weights() {
        // 全特征命中 → 高分
        let (s, r) = webshell_score(3, 5, 2, 3, 1);
        assert!(s >= 9, "score={s}");
        assert!(r.iter().any(|x| x.contains("dumpio")));
        // 干净会话（浏览型 GET）→ 0
        let (s0, r0) = webshell_score(0, 1, 0, 0, 0);
        assert_eq!((s0, r0.len()), (0, 0));
    }
}
