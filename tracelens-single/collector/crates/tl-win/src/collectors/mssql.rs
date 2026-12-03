//! win_mssql：MSSQL 错误日志登录审计（ERRORLOG* 探测 + 行解析 18456 等）

use anyhow::Result;
#[cfg(any(windows, test))]
use regex::Regex;
#[cfg(windows)]
use serde_json::json;
#[cfg(any(windows, test))]
use std::sync::OnceLock;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};
#[cfg(windows)]
use walkdir::WalkDir;

pub struct MssqlCollector;

#[cfg(any(windows, test))]
fn login_lines(text: &str) -> impl Iterator<Item = regex::Captures<'_>> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let pattern = RE.get_or_init(|| {
        Regex::new(r"^(?<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?).*?(?<body>Login (?<result>failed|succeeded)\b.*)$").unwrap()
    });
    text.lines().filter_map(|line| pattern.captures(line))
}

#[cfg(windows)]
fn log_files(errors: &mut Vec<String>) -> Vec<std::path::PathBuf> {
    use crate::syshelp;
    use std::path::PathBuf;

    let mut sources = std::collections::BTreeMap::new();
    for key in [
        r"SOFTWARE\Microsoft\Microsoft SQL Server",
        r"SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server",
    ] {
        for instance in syshelp::reg_subkeys(key) {
            let params = format!(r"{key}\{instance}\MSSQLServer\Parameters");
            for index in 0..32 {
                let Some(arg) = syshelp::reg_string(&params, &format!("SQLArg{index}")) else {
                    break;
                };
                if let Some(path) = arg.strip_prefix("-e") {
                    let path = PathBuf::from(path.trim().trim_matches('"'));
                    if path.is_absolute() {
                        sources.insert(path, true);
                    } else {
                        errors.push(format!("{params}: 无法识别错误日志路径 {path:?}"));
                    }
                    break;
                }
            }
        }
    }

    for var in ["ProgramFiles", "ProgramFiles(x86)"] {
        let Some(base) = std::env::var_os(var) else {
            continue;
        };
        let base = PathBuf::from(base).join("Microsoft SQL Server");
        match std::fs::symlink_metadata(&base) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => {}
        }
        for entry in WalkDir::new(&base).max_depth(4) {
            match entry {
                Ok(entry)
                    if entry.file_type().is_dir()
                        && entry
                            .file_name()
                            .to_string_lossy()
                            .eq_ignore_ascii_case("Log") =>
                {
                    sources
                        .entry(entry.path().join("ERRORLOG"))
                        .or_insert(false);
                }
                Ok(_) => {}
                Err(e) => errors.push(e.to_string()),
            }
        }
    }

    let mut logs = std::collections::BTreeSet::new();
    for (source, configured) in sources {
        let (Some(parent), Some(name)) = (source.parent(), source.file_name()) else {
            continue;
        };
        let name = name.to_string_lossy().to_ascii_lowercase();
        let rotated = format!("{name}.");
        match std::fs::read_dir(parent) {
            Ok(entries) => {
                let mut found = false;
                for entry in entries {
                    match entry {
                        Ok(entry) => {
                            let candidate =
                                entry.file_name().to_string_lossy().to_ascii_lowercase();
                            if candidate == name
                                || candidate.strip_prefix(&rotated).is_some_and(|n| {
                                    !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
                                })
                            {
                                found |= candidate == name;
                                logs.insert(entry.path());
                            }
                        }
                        Err(e) => errors.push(format!("{}: {e}", parent.display())),
                    }
                }
                if configured && !found {
                    errors.push(format!("{}: 配置的当前错误日志不存在", source.display()));
                }
            }
            Err(e) => errors.push(format!("{}: {e}", parent.display())),
        }
    }
    logs.into_iter().collect()
}

impl Collector for MssqlCollector {
    fn id(&self) -> &'static str {
        "win_mssql"
    }

    fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        #[cfg(windows)]
        {
            use chrono::TimeZone;
            let mut items = 0;
            let mut errors = Vec::new();
            let mut unresolved_times = 0;
            for log in log_files(&mut errors) {
                if !tl_core::is_plain_file(&log) {
                    errors.push(format!("{}: 无法访问普通日志文件", log.display()));
                    continue;
                }
                let bytes = match std::fs::read(&log) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        errors.push(format!("{}: {e}", log.display()));
                        continue;
                    }
                };
                let text = crate::syshelp::decode_maybe_utf16(&bytes);
                let rel = log.to_string_lossy();
                for c in login_lines(&text) {
                    let ts =
                        chrono::NaiveDateTime::parse_from_str(&c["ts"], "%Y-%m-%d %H:%M:%S%.f")
                            .ok()
                            .and_then(|dt| chrono::Local.from_local_datetime(&dt).single())
                            .map(|dt| dt.timestamp());
                    if ts.is_none() {
                        unresolved_times += 1;
                    }
                    let kind = if &c["result"] == "failed" {
                        "win_mssql.login_failed"
                    } else {
                        "win_mssql.login_ok"
                    };
                    out.emit(
                        ts.map(tl_core::timefmt::fmt_unix).as_deref(),
                        kind,
                        &json!({ "file": rel, "line": &c["body"], "local_time": &c["ts"] }),
                    )?;
                    items += 1;
                }
            }
            if unresolved_times > 0 {
                errors.push(format!(
                    "{unresolved_times} 条事件的本地时间无法唯一确定，已保留原始时间"
                ));
            }
            Ok(if errors.is_empty() {
                Outcome::ok(items)
            } else {
                Outcome::degraded(items, errors.join("; "))
            })
        }

        #[cfg(not(windows))]
        {
            let _ = out;
            Ok(Outcome::ok(0))
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_utf16_sql_login_lines_and_preserves_result() {
        let text = "2026-11-20 10:11:12.34 Logon Login succeeded for user 'failed'.
2026-11-20 10:12:00 Logon Login failed for user 'guest'.";
        let mut bytes = vec![0xff, 0xfe];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        let decoded = crate::syshelp::decode_maybe_utf16(&bytes);
        let results: Vec<_> = super::login_lines(&decoded)
            .map(|row| row["result"].to_owned())
            .collect();
        assert_eq!(results, ["succeeded", "failed"]);
    }
}
