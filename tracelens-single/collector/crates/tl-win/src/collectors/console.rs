//! win_console_history：PowerShell 控制台历史（各用户 PSReadLine ConsoleHost_history.txt，逐行）

use anyhow::Result;
#[cfg(windows)]
use serde_json::json;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

pub struct ConsoleCollector;

#[cfg(windows)]
const MAX_LINES_PER_FILE: usize = 5000;

impl Collector for ConsoleCollector {
    fn id(&self) -> &'static str {
        "win_console_history"
    }

    fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        #[cfg(windows)]
        {
            use crate::syshelp;
            let mut items = 0;
            let mut errors = Vec::new();
            for (user, home) in syshelp::user_profiles() {
                let dir = home.join(r"AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine");
                let entries = match std::fs::read_dir(&dir) {
                    Ok(entries) => entries,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        errors.push(format!("{}: {e}", dir.display()));
                        continue;
                    }
                };
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(e) => {
                            errors.push(format!("{}: {e}", dir.display()));
                            continue;
                        }
                    };
                    let name = entry.file_name();
                    if !name
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .ends_with("_history.txt")
                    {
                        continue;
                    }
                    let path = entry.path();
                    if !tl_core::is_plain_file(&path) {
                        errors.push(format!("{}: 无法访问普通历史文件", path.display()));
                        continue;
                    }
                    let bytes = match std::fs::read(&path) {
                        Ok(bytes) => bytes,
                        Err(e) => {
                            errors.push(format!("{}: {e}", path.display()));
                            continue;
                        }
                    };
                    let text = syshelp::decode_maybe_utf16(&bytes);
                    let mut lines = text.lines().rev().filter(|line| !line.trim().is_empty());
                    let recent: Vec<_> = lines.by_ref().take(MAX_LINES_PER_FILE).collect();
                    if lines.next().is_some() {
                        errors.push(format!(
                            "{}: 只保留最近 {MAX_LINES_PER_FILE} 行",
                            path.display()
                        ));
                    }
                    let file = path.to_string_lossy();
                    for line in recent.into_iter().rev() {
                        out.emit(
                            None,
                            "win_console_history.line",
                            &json!({ "user": user, "file": file, "line": line }),
                        )?;
                        items += 1;
                    }
                }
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
            Ok(Outcome::degraded(0, "win_console_history 仅 Windows 平台"))
        }
    }
}
