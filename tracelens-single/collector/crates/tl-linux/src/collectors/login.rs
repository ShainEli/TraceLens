//! ln_login：SSH 登录（成功/失败/无效用户）、sudo/su 提权、wtmp/btmp 会话、journal 兜底

use anyhow::Result;
use regex::Regex;
use serde_json::json;
use std::sync::OnceLock;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::sysinfo;

struct LoginPatterns {
    accept: Regex,
    fail: Regex,
    invalid: Regex,
    sudo: Regex,
    su: Regex,
    su_session: Regex,
}

fn patterns() -> &'static LoginPatterns {
    static P: OnceLock<LoginPatterns> = OnceLock::new();
    P.get_or_init(|| LoginPatterns {
        accept: Regex::new(r"Accepted\s+(?<method>\S+)\s+for\s+(?:invalid user\s+)?(?<user>\S+)\s+from\s+(?<ip>\S+)\s+port\s+(?<port>\d+)").unwrap(),
        fail: Regex::new(r"Failed\s+(?<method>\S+)\s+for\s+(?:invalid user\s+)?(?<user>\S+)\s+from\s+(?<ip>\S+)\s+port\s+(?<port>\d+)").unwrap(),
        invalid: Regex::new(r"Invalid user\s+(?<user>\S+)\s+from\s+(?<ip>\S+)\s+port\s+\d+").unwrap(),
        sudo: Regex::new(r"sudo:\s+(?<user>\S+)\s+:.*?USER=(?<runas>\S+)\s*;\s*COMMAND=(?<cmd>.*)").unwrap(),
        su_session:Regex::new(r"su(?:-l)?\[\d+\]:.*pam_unix\(su(?:-l)?:session\): session opened for user (?<to>[^\s(]+)(?:\(uid=\d+\))? by (?<by>[^\s(]+)").unwrap(),
        su: Regex::new(r"su\[\d+\]:\s+(?<res>Failed|Successful)\s+su\s+for\s+(?<to>\S+)\s+by\s+(?<by>\S+)").unwrap(),
    })
}

/// 行首时间戳剥离：ISO（journalctl short-iso）或 syslog 三段式（无年份）→ (unix秒, 消息体)
pub fn split_ts(line: &str) -> (Option<i64>, String) {
    split_ts_at(line, chrono::Utc::now())
}

fn split_ts_at(line: &str, reference: chrono::DateTime<chrono::Utc>) -> (Option<i64>, String) {
    let line = line.trim_end();
    if let Some(head) = line.split_whitespace().next() {
        if head.len() >= 19 && head.as_bytes()[0].is_ascii_digit() {
            return (timefmt::parse_unix(head), line.to_string());
        }
    }
    let head = line
        .split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");
    (
        sysinfo::syslog_time_to_unix(&head, reference),
        line.to_string(),
    )
}

/// One classifier for file and journal sources; original messages remain evidence.
fn classify(msg: &str) -> Option<(&'static str, serde_json::Value)> {
    let p = patterns();
    if let Some(c) = p.accept.captures(msg) {
        Some((
            "ln_login.ssh_ok",
            json!({"user":&c["user"],"src_ip":&c["ip"],"method":&c["method"],"port":&c["port"]}),
        ))
    } else if let Some(c) = p.fail.captures(msg) {
        Some((
            "ln_login.ssh_failed",
            json!({"user":&c["user"],"src_ip":&c["ip"],"method":&c["method"],"port":&c["port"]}),
        ))
    } else if let Some(c) = p.invalid.captures(msg) {
        Some((
            "ln_login.invalid_user",
            json!({"user":&c["user"],"src_ip":&c["ip"]}),
        ))
    } else if let Some(c) = p.sudo.captures(msg) {
        Some((
            "ln_login.sudo",
            json!({"user":&c["user"],"runas":&c["runas"],"cmd":c["cmd"].trim()}),
        ))
    } else if let Some(c) = p.su.captures(msg) {
        Some((
            "ln_login.su",
            json!({"result":&c["res"],"to":&c["to"],"by":&c["by"]}),
        ))
    } else {
        p.su_session.captures(msg).map(|c| {
            (
                "ln_login.su",
                json!({"result":"Successful","to":&c["to"],"by":&c["by"]}),
            )
        })
    }
}

fn key(ts: Option<i64>, typ: &str, data: &serde_json::Value) -> String {
    format!("{ts:?}|{typ}|{data}")
}

pub struct LoginCollector;

impl Collector for LoginCollector {
    fn id(&self) -> &'static str {
        "ln_login"
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items = 0;
        let mut problems = Vec::new();
        let mut seen = std::collections::HashMap::<String, u64>::new();
        let mut files = Vec::new();
        match std::fs::read_dir(ctx.path("var/log")) {
            Ok(rd) => {
                for e in rd {
                    match e {
                        Ok(e) => {
                            let name = e.file_name().to_string_lossy().into_owned();
                            if ["auth.log", "secure", "wtmp", "btmp"].iter().any(|prefix| {
                                name == *prefix
                                    || name.starts_with(&format!("{prefix}."))
                                    || name.starts_with(&format!("{prefix}-"))
                            }) {
                                files.push(e.path());
                            }
                        }
                        Err(e) => problems.push(e.to_string()),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => problems.push(format!("var/log: {e}")),
        }
        files.sort();
        for f in files {
            let name = f.file_name().unwrap().to_string_lossy();
            let bytes = match read_log_bytes(&f) {
                Ok(v) => v,
                Err(e) => {
                    problems.push(format!("{name}: {e}"));
                    continue;
                }
            };
            let rel = format!("/var/log/{name}");
            let binary = name.starts_with("wtmp") || name.starts_with("btmp");
            if binary {
                if bytes.len() % 384 != 0 {
                    problems.push(format!(
                        "{rel}: 非 384 字节布局或尾部残缺 {} 字节",
                        bytes.len() % 384
                    ));
                }
                let typ = if name.starts_with("wtmp") {
                    "ln_login.wtmp_session"
                } else {
                    "ln_login.btmp_failed"
                };
                for (i, r) in sysinfo::parse_wtmp(&bytes).into_iter().enumerate() {
                    if !(0..=9).contains(&r.typ) {
                        problems.push(format!("{rel}: 记录 {i} 非法 ut_type"));
                        continue;
                    }
                    if (name.starts_with("wtmp") && r.typ != sysinfo::UT_USER_PROCESS)
                        || r.user.is_empty()
                    {
                        continue;
                    }
                    if r.ts <= 0 {
                        problems.push(format!("{rel}: 记录 {i} 无有效时间"));
                    }
                    out.emit((r.ts>0).then(||timefmt::fmt_unix(r.ts)).as_deref(), typ, &json!({"user":r.user,"src_ip":r.host,"tty":r.line,"file":rel,"offset":i*384,
                        "line":format!("{} login user={} from={} tty={}",if name.starts_with("wtmp") {"Accepted"} else {"Failed"},r.user,r.host,r.line)}))?;
                    items += 1;
                }
            } else {
                let reference = std::fs::metadata(&f)
                    .and_then(|m| m.modified())
                    .ok()
                    .map(chrono::DateTime::<chrono::Utc>::from)
                    .unwrap_or_else(chrono::Utc::now);
                for line in String::from_utf8_lossy(&bytes).lines() {
                    let (ts, _) = split_ts_at(line, reference);
                    if let Some((typ, mut data)) = classify(line) {
                        if !ctx.in_window(ts) {
                            continue;
                        }
                        *seen.entry(key(ts, typ, &data)).or_default() += 1;
                        data["line"] = json!(line);
                        data["file"] = json!(rel);
                        data["timeBasis"] = json!(if ts.is_none() {
                            "unparsed"
                        } else if line.starts_with(|c: char| c.is_ascii_digit()) {
                            "explicit"
                        } else {
                            "local_timezone_inferred_year"
                        });
                        if ts.is_none() {
                            problems.push(format!("{rel}: 认证事件时间无法解析"));
                        }
                        out.emit(ts.map(timefmt::fmt_unix).as_deref(), typ, &data)?;
                        items += 1;
                    }
                }
            }
        }
        // File existence does not prove coverage. Query all authentication identifiers and
        // remove only the matching multiplicity from text sources (not within journal).
        if ctx.real_root {
            let mut cmd = std::process::Command::new("journalctl");
            cmd.args([
                "--no-pager",
                "--reverse",
                "-o",
                "json",
                "SYSLOG_IDENTIFIER=sshd",
                "+",
                "SYSLOG_IDENTIFIER=ssh",
                "+",
                "SYSLOG_IDENTIFIER=sudo",
                "+",
                "SYSLOG_IDENTIFIER=su",
                "+",
                "SYSLOG_IDENTIFIER=su-l",
            ]);
            match crate::command::capture(cmd, 30, 32 * 1024 * 1024) {
                Ok(result) => {
                    if let Some(e) = result.problem {
                        problems.push(format!("journal auth: {e}"));
                    }
                    if !result.stderr.trim().is_empty() {
                        problems.push(format!(
                            "journal auth: {}",
                            result.stderr.chars().take(512).collect::<String>()
                        ));
                    }
                    for line in String::from_utf8_lossy(&result.stdout).lines() {
                        let v: serde_json::Value = match serde_json::from_str(line) {
                            Ok(v) => v,
                            Err(_) => {
                                problems.push("journal auth JSON 不完整".into());
                                continue;
                            }
                        };
                        let message = v["MESSAGE"].as_str().unwrap_or("");
                        let identifier = v["SYSLOG_IDENTIFIER"].as_str().unwrap_or("");
                        let pid = v["SYSLOG_PID"]
                            .as_str()
                            .or_else(|| v["_PID"].as_str())
                            .unwrap_or("0");
                        let msg = format!("{identifier}[{pid}]: {message}");
                        // sudo text commonly omits the PID; normalize for the shared regex.
                        let msg = if identifier == "sudo" {
                            format!("sudo: {message}")
                        } else {
                            msg
                        };
                        if let Some((typ, mut data)) = classify(&msg) {
                            let ts = v["__REALTIME_TIMESTAMP"]
                                .as_str()
                                .and_then(|s| s.parse::<i64>().ok())
                                .map(|t| t / 1_000_000);
                            if !ctx.in_window(ts) {
                                continue;
                            }
                            let k = key(ts, typ, &data);
                            if let Some(n) = seen.get_mut(&k) {
                                if *n > 0 {
                                    *n -= 1;
                                    continue;
                                }
                            }
                            data["line"] = json!(msg);
                            data["file"] = json!("journal");
                            data["cursor"] = v["__CURSOR"].clone();
                            data["timeBasis"] = json!("journal_realtime");
                            out.emit(ts.map(timefmt::fmt_unix).as_deref(), typ, &data)?;
                            items += 1;
                        }
                    }
                }
                Err(e) => problems.push(format!("journal auth: {e}")),
            }
        }
        Ok(crate::diagnostics::outcome(items, problems))
    }
}

fn read_log_bytes(p: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(p)?;
    let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
    if ["xz", "bz2", "zst"].contains(&ext) {
        return Err(std::io::Error::other("压缩格式未解析，原件由 raw 来源保全"));
    }
    let reader: Box<dyn Read> = if ext == "gz" {
        Box::new(flate2::read::GzDecoder::new(f))
    } else {
        Box::new(f)
    };
    let mut bytes = Vec::new();
    reader.take(128 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 128 * 1024 * 1024 {
        return Err(std::io::Error::other("解析单文件超过 128MiB，原件另行保全"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn syslog_spaces_and_classifier() {
        let su = classify(
            "su[123]: pam_unix(su:session): session opened for user root(uid=0) by audit(uid=1000)",
        )
        .unwrap();
        assert_eq!(su.0, "ln_login.su");
        assert_eq!(su.1["to"], "root");
        assert_eq!(su.1["by"], "audit");
        assert!(split_ts(
            "Nov  7 12:34:56 host sshd[1]: Accepted password for u from 192.0.2.1 port 22"
        )
        .0
        .is_some());
        assert!(classify("sudo: u : USER=root ; COMMAND=/bin/id").is_some());
        assert_eq!(
            classify("sshd: Invalid user x from 192.0.2.2 port 22")
                .unwrap()
                .1["src_ip"],
            "192.0.2.2"
        );
    }
}
