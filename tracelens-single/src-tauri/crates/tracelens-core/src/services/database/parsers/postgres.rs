//! PostgreSQL 日志解析器：logging_collector 输出（log_statement=all / log_connections 场景）。
//! 行结构：`%m [%p] %h %u@%d LEVEL:  message`（log_line_prefix 变体宽容：以 `LEVEL:␣␣` 锚定，
//! 前缀列数不固定）；`\t` 开头的行为多行语句折行，回填当前事件。
//! 时间显式带时区词（如 UTC）按该时区解释，缺省按本机时区（与 oracle 同语义）。

use super::DatabaseEvent;
use chrono::{Local, NaiveDateTime};

pub struct PostgresParser;

/// 单事件 content 截断（含折行回填上限）
const CONTENT_CAP: usize = 4000;

/// 级别词（双空格跟随，PG 特有排版）
const LEVELS: [&str; 8] = [" LOG:  ", " FATAL:  ", " ERROR:  ", " WARNING:  ", " DETAIL:  ", " HINT:  ", " STATEMENT:  ", " QUERY:  "];

impl super::SourceParser for PostgresParser {
    fn source(&self) -> &'static str {
        "postgresql"
    }
    fn name(&self) -> &'static str {
        "PostgreSQL log"
    }
    fn detect(&self, fname: &str, sample: &str) -> bool {
        let f = fname.to_ascii_lowercase();
        f.contains("postgres") && f.ends_with(".log")
            || LEVELS.iter().any(|l| sample.contains(l))
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        parse_pg(lines)
    }
}

/// 前缀解析结果：时间/主机/用户/库
struct Prefix {
    time: i64,
    ip: Option<String>,
    user: Option<String>,
    db: Option<String>,
}

fn parse_pg(lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
    let mut out: Vec<DatabaseEvent> = Vec::new();
    let mut cur: Option<usize> = None; // 折行回填下标
    for raw in lines {
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            // GA-D8：折行中的空行不中断回填（COPY … TO PROGRAM 输出常含空行，
            // 原样丢弃会只剩前半段语句）；无待回填事件时保持原状
            if let Some(i) = cur {
                let c = &mut out[i].content;
                if c.chars().count() < CONTENT_CAP {
                    c.push('\n');
                }
            }
            continue;
        }
        if line.starts_with('\t') {
            if let Some(i) = cur {
                let c = &mut out[i].content;
                if c.chars().count() < CONTENT_CAP {
                    c.push('\n');
                    c.push_str(line.trim());
                }
            }
            continue;
        }
        // 级别词锚定（取最先出现者）
        let hit = LEVELS
            .iter()
            .filter_map(|l| line.find(l).map(|p| (p, l)))
            .min_by_key(|(p, _)| *p);
        let Some((pos, level_tok)) = hit else {
            cur = None;
            continue; // 非事件行（CSV 格式日志/残留）
        };
        let level = level_tok.trim().trim_end_matches(':');
        let msg = line[pos + level_tok.len()..].trim();
        let prefix = parse_prefix(&line[..pos]);
        cur = None;
        if msg.starts_with("disconnection:") {
            continue; // 会话结束行（低取证价值，连接行已覆盖归因）
        }
        let ev = match level {
            "FATAL" | "ERROR" if msg.contains("password authentication failed") => {
                let user = msg
                    .split("for user \"")
                    .nth(1)
                    .and_then(|r| r.split('"').next())
                    .filter(|u| !u.is_empty())
                    .map(String::from);
                Some(auth_event(&prefix, user, msg))
            }
            "STATEMENT" => Some(statement_event(&prefix, msg)),
            "LOG" if msg.starts_with("statement: ") => {
                Some(statement_event(&prefix, msg.trim_start_matches("statement: ")))
            }
            "LOG" if msg.starts_with("duration: ") && msg.contains("statement: ") => {
                let sql = msg.rsplit("statement: ").next().unwrap_or("");
                Some(statement_event(&prefix, sql))
            }
            "LOG" if msg.starts_with("connection received") => {
                // host= 参数比前缀 %h 更可靠（认证前的 [unknown] 阶段）
                let ip = msg
                    .split("host=")
                    .nth(1)
                    .and_then(|r| r.split_whitespace().next())
                    .filter(|h| !h.starts_with('['))
                    .map(String::from)
                    .or_else(|| prefix.ip.clone());
                Some(DatabaseEvent {
                    source: "postgresql".into(),
                    kind: "connection".into(),
                    time: prefix.time,
                    ip,
                    hostname: None,
                    user: prefix.user.clone(),
                    program: None,
                    service: prefix.db.clone(),
                    content: line.to_string(),
                    summary: format!("连接 {}", prefix.ip.as_deref().unwrap_or("?")),
                })
            }
            "LOG" if msg.starts_with("connection authorized") || msg.starts_with("connection authenticated") => {
                Some(DatabaseEvent {
                    source: "postgresql".into(),
                    kind: "connection".into(),
                    time: prefix.time,
                    ip: prefix.ip.clone(),
                    hostname: None,
                    user: prefix.user.clone(),
                    program: None,
                    service: prefix.db.clone(),
                    content: line.to_string(),
                    summary: format!(
                        "连接认证 user={} → {}",
                        prefix.user.as_deref().unwrap_or("?"),
                        prefix.db.as_deref().unwrap_or("?")
                    ),
                })
            }
            "FATAL" | "ERROR" => Some(DatabaseEvent {
                source: "postgresql".into(),
                kind: "error".into(),
                time: prefix.time,
                ip: prefix.ip.clone(),
                hostname: None,
                user: prefix.user.clone(),
                program: None,
                service: prefix.db.clone(),
                content: line.to_string(),
                summary: format!("{level} {}", head(msg, 100)),
            }),
            "WARNING" => Some(DatabaseEvent {
                source: "postgresql".into(),
                kind: "warn".into(),
                time: prefix.time,
                ip: prefix.ip.clone(),
                hostname: None,
                user: prefix.user.clone(),
                program: None,
                service: prefix.db.clone(),
                content: line.to_string(),
                summary: format!("WARNING {}", head(msg, 100)),
            }),
            _ => Some(DatabaseEvent {
                source: "postgresql".into(),
                kind: "event".into(),
                time: prefix.time,
                ip: prefix.ip.clone(),
                hostname: None,
                user: prefix.user.clone(),
                program: None,
                service: prefix.db.clone(),
                content: line.to_string(),
                summary: head(msg, 120),
            }),
        };
        if let Some(mut e) = ev {
            if e.content.chars().count() > CONTENT_CAP {
                e.content = e.content.chars().take(CONTENT_CAP).collect();
            }
            out.push(e);
            cur = Some(out.len() - 1);
        }
    }
    out
}

fn head(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn auth_event(p: &Prefix, user: Option<String>, msg: &str) -> DatabaseEvent {
    let ip = p.ip.clone().unwrap_or_default();
    let user = user.or_else(|| p.user.clone());
    let label = user.as_deref().unwrap_or("?").to_string();
    DatabaseEvent {
        source: "postgresql".into(),
        kind: "auth_failed".into(),
        time: p.time,
        ip: p.ip.clone(),
        hostname: None,
        user,
        program: None,
        service: p.db.clone(),
        content: msg.to_string(),
        summary: format!("认证失败 {label}@{ip}"),
    }
}

fn statement_event(p: &Prefix, sql: &str) -> DatabaseEvent {
    DatabaseEvent {
        source: "postgresql".into(),
        kind: "statement".into(),
        time: p.time,
        ip: p.ip.clone(),
        hostname: None,
        user: p.user.clone(),
        program: None,
        service: p.db.clone(),
        content: sql.chars().take(CONTENT_CAP).collect(),
        summary: format!("执行语句 {}", head(sql, 80)),
    }
}

/// 前缀解析：`2026-10-24 10:34:43.703 UTC [112] 172.20.0.66 postgres@postgres`
/// （[pid] 前可能无时区词；[pid] 后 host 与 user@db 顺序/缺省均宽容）
fn parse_prefix(prefix: &str) -> Prefix {
    let toks: Vec<&str> = prefix.split_whitespace().collect();
    let time = pg_time(&toks);
    let pid_pos = toks.iter().position(|t| t.starts_with('[') && t.ends_with(']'));
    let mut ip = None;
    let mut user = None;
    let mut db = None;
    if let Some(p) = pid_pos {
        for t in &toks[p + 1..] {
            if let Some((u, d)) = t.split_once('@') {
                if u != "[unknown]" && !u.is_empty() {
                    user = Some(u.to_string());
                }
                if d != "[unknown]" && !d.is_empty() {
                    db = Some(d.to_string());
                }
            } else if ip.is_none() {
                ip = Some(t.to_string());
            }
        }
    }
    // [local]/[unknown] 主机置空
    let ip = ip.filter(|h| !h.starts_with('['));
    Prefix { time, ip, user, db }
}

/// `2026-10-24 10:34:43.703 UTC`：显式时区词按 UTC/GMT 解释，缺省本机时区
fn pg_time(toks: &[&str]) -> i64 {
    if toks.len() < 2 {
        return 0;
    }
    let naive = format!("{} {}", toks[0], toks[1]);
    let Some(n) = NaiveDateTime::parse_from_str(&naive, "%Y-%m-%d %H:%M:%S%.f").ok() else {
        return 0;
    };
    match toks.get(2) {
        Some(&tz) if !tz.starts_with('[') && (tz == "UTC" || tz == "GMT") => n.and_utc().timestamp(),
        _ => n.and_local_timezone(Local).single().map(|d| d.timestamp()).unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::SourceParser as _;

    #[test]
    fn pg_statement_copy_program_and_auth() {
        let lines: Vec<String> = vec![
            "2026-10-24 10:34:43.698 UTC [112] 172.20.0.66 [unknown]@[unknown] LOG:  connection received: host=172.20.0.66 port=52230".into(),
            "2026-10-24 10:34:43.703 UTC [112] 172.20.0.66 postgres@postgres FATAL:  password authentication failed for user \"postgres\"".into(),
            "2026-10-24 10:34:43.703 UTC [112] 172.20.0.66 postgres@postgres DETAIL:  Connection matched file \"/var/lib/postgresql/data/pg_hba.conf\" line 128".into(),
            "2026-10-24 10:34:48.763 UTC [117] 172.20.0.66 postgres@postgres LOG:  statement: COPY (SELECT '') TO PROGRAM 'id > /tmp/pwned_by_pg.txt 2>&1';".into(),
            "2026-10-24 10:34:49.780 UTC [120] 172.20.0.66 postgres@postgres LOG:  statement: SELECT pg_read_file('/etc/passwd', 0, 500);".into(),
        ];
        let evs = parse_pg(&mut lines.into_iter());
        assert_eq!(evs.len(), 5, "{evs:?}");
        assert_eq!(evs[0].kind, "connection");
        assert_eq!(evs[0].ip.as_deref(), Some("172.20.0.66"));
        assert_eq!(evs[1].kind, "auth_failed");
        assert_eq!(evs[1].user.as_deref(), Some("postgres"));
        assert_eq!(evs[1].summary, "认证失败 postgres@172.20.0.66");
        assert_eq!(evs[2].kind, "event"); // DETAIL 上下文行
        assert_eq!(evs[3].kind, "statement");
        assert!(evs[3].content.contains("TO PROGRAM"));
        assert_eq!(evs[3].ip.as_deref(), Some("172.20.0.66"));
        assert_eq!(evs[3].service.as_deref(), Some("postgres"));
        // 2026-10-24 10:34:48 UTC
        assert_eq!(evs[3].time, 1792838088);
    }

    #[test]
    fn pg_local_and_empty_prefix_variants() {
        let lines: Vec<String> = vec![
            "2026-10-24 10:13:30.139 UTC [48]  @ LOG:  starting PostgreSQL 17.11 (Debian 17.11-1.pgdg13+2)".into(),
            "2026-10-24 10:13:30.289 UTC [58] [local] [unknown]@[unknown] LOG:  connection received: host=[local]".into(),
            "2026-10-24 10:13:30.293 UTC [58] [local] postgres@postgres LOG:  statement: SELECT 1 FROM pg_database WHERE datname = 'vulnapp' ;".into(),
            "\tcontinuation of previous statement".into(),
            "2026-10-24 10:13:31.000 UTC [58] [local] postgres@postgres LOG:  disconnection: session time: 0:00:00.001 user=postgres database=postgres host=[local]".into(),
        ];
        let evs = parse_pg(&mut lines.into_iter());
        // 启动行 + 连接行 + 语句行（disconnection 跳过）
        assert_eq!(evs.len(), 3, "{evs:?}");
        assert_eq!(evs[0].kind, "event");
        assert!(evs[0].ip.is_none());
        // [local] 连接行 ip 置空；语句行归因 user=postgres
        assert!(evs[1].ip.is_none());
        assert_eq!(evs[2].kind, "statement");
        assert_eq!(evs[2].user.as_deref(), Some("postgres"));
        assert!(evs[2].content.contains("continuation"), "折行应回填");
    }

    #[test]
    fn detect_signature() {
        let s = "2026-01-01 00:00:00.000 UTC [1]  @ LOG:  starting PostgreSQL 17";
        assert!(PostgresParser.detect("postgresql.log", s));
        assert!(PostgresParser.detect("x.log", s));
        assert!(!PostgresParser.detect("x.log", "some app ERROR: single space"));
        assert!(!PostgresParser.detect("x.log", "hello world"));
    }
}
