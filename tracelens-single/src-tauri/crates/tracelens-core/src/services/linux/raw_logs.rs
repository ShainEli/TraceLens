//! raw/varlog 中系统/audit 日志的流式补充；Web 访问日志交由中间件派生管线。
use super::collector::LinuxEvent;
use anyhow::Result;
use chrono::{Datelike, TimeZone};
use std::path::{Path, PathBuf};

pub(super) fn parse_into(
    files: &[PathBuf],
    hostname: &str,
    mut sink: impl FnMut(&Path, LinuxEvent) -> Result<()>,
) -> Result<Vec<serde_json::Value>> {
    let audit_re = regex::Regex::new(r"audit\((\d+)(?:\.\d+)?:")?;
    let ip_re = regex::Regex::new(r"(?:addr=|src=|from )([0-9a-fA-F:.]+)")?;
    let hex_args = regex::Regex::new(r"(?:^|\s)(?:proctitle|a\d+)=([0-9a-fA-F]{4,})(?:\s|$)")?;
    let mut reports = Vec::new();
    for file in files {
        let name = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !(name.starts_with("syslog")
            || name.starts_with("messages")
            || name.starts_with("audit.log"))
        {
            continue;
        }
        let audit = name.starts_with("audit.log");
        let anchor = std::fs::metadata(file)?
            .modified()
            .ok()
            .map(chrono::DateTime::<chrono::Local>::from)
            .unwrap_or_else(chrono::Local::now);
        let mut reader = crate::services::middleware::parser::UniversalLines::new(
            std::io::BufReader::new(std::fs::File::open(file)?),
        );
        let mut n = 0u64;
        while let Some(raw) = reader.next_line()? {
            let line = crate::services::middleware::detector::decode_bytes(&raw);
            if line.trim().is_empty() {
                continue;
            }
            let time = audit_re
                .captures(&line)
                .and_then(|c| c[1].parse::<i64>().ok())
                .unwrap_or_else(|| syslog_time(&line, anchor));
            let source = if audit
                && ["type=EXECVE", "type=PROCTITLE", "type=SYSCALL"]
                    .iter()
                    .any(|s| line.contains(s))
            {
                "CommandHistory"
            } else if audit {
                "AuditLog"
            } else {
                "Syslog"
            };
            let ip = ip_re
                .captures(&line)
                .map(|c| c[1].to_owned())
                .filter(|s| s.parse::<std::net::IpAddr>().is_ok());
            let mut line = super::collector::mask_crypt(&line);
            if audit {
                let decoded: Vec<String> = hex_args
                    .captures_iter(&line)
                    .filter_map(|c| {
                        let hex = &c[1];
                        if hex.len() % 2 != 0 {
                            return None;
                        }
                        let bytes = (0..hex.len())
                            .step_by(2)
                            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
                            .collect::<std::result::Result<Vec<_>, _>>()
                            .ok()?;
                        String::from_utf8(bytes).ok().map(|s| s.replace('\0', " "))
                    })
                    .collect();
                if !decoded.is_empty() {
                    line.push_str(&format!(" [audit 参数解码：{}]", decoded.join(" ")));
                }
            }
            let inferred = !audit
                && line
                    .split_whitespace()
                    .next()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .is_none();
            let summary = format!(
                "{}{}",
                line.chars().take(300).collect::<String>(),
                if time == 0 {
                    " [无有效事件时间]"
                } else if inferred {
                    " [年份按文件时间推断]"
                } else {
                    ""
                }
            );
            sink(
                file,
                LinuxEvent {
                    source: source.into(),
                    kind: if audit { "auditd" } else { "syslog" }.into(),
                    time,
                    hostname: hostname.into(),
                    user: None,
                    ip,
                    path: file
                        .strip_prefix(file.parent().unwrap_or(Path::new("")))
                        .unwrap_or(file)
                        .to_string_lossy()
                        .into_owned(),
                    summary,
                    content: line,
                },
            )?;
            n += 1;
        }
        reports.push(serde_json::json!({"file": name, "events": n, "type": "raw-system-log"}));
    }
    Ok(reports)
}

fn syslog_time(line: &str, anchor: chrono::DateTime<chrono::Local>) -> i64 {
    if let Some(ts) = line
        .split_whitespace()
        .next()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
    {
        return ts.timestamp();
    }
    let Some(prefix) = line.get(..15) else {
        return 0;
    };
    let mut best = None;
    // 无年份 syslog 用文件时间最近的年份；不把推断时间当成原始精确时间。
    for year in [anchor.year() - 1, anchor.year(), anchor.year() + 1] {
        if let Ok(dt) =
            chrono::NaiveDateTime::parse_from_str(&format!("{year} {prefix}"), "%Y %b %e %H:%M:%S")
        {
            if let Some(t) = chrono::Local
                .from_local_datetime(&dt)
                .earliest()
                .map(|t| t.timestamp())
            {
                if best.is_none_or(|old: i64| {
                    (t - anchor.timestamp()).abs() < (old - anchor.timestamp()).abs()
                }) {
                    best = Some(t);
                }
            }
        }
    }
    best.unwrap_or(0)
}
