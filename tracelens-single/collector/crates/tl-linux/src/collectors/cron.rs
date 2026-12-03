//! ln_cron：计划任务（crontab 系 / spool / cron.{hourly,daily,…} / systemd timer）

use anyhow::Result;
use serde_json::json;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::sysinfo;

pub struct CronCollector;

impl Collector for CronCollector {
    fn id(&self) -> &'static str {
        "ln_cron"
    }

    fn filter_time(&self) -> bool {
        false
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut problems = Vec::new();

        // 逐行 crontab 文件（平台"可疑 cron"按行内容正则，必须保留原始行）
        let mut line_files = vec!["/etc/crontab".to_string(), "/etc/anacrontab".to_string()];
        for d in ["/etc/cron.d", "/var/spool/cron/crontabs", "/var/spool/cron"] {
            {
                for e in crate::diagnostics::entries(&ctx.path(d), &mut problems)
                    .into_iter()
                    .filter(|e| e.path().is_file())
                {
                    line_files.push(format!("{d}/{}", e.file_name().to_string_lossy()));
                }
            }
        }
        for f in &line_files {
            let Some(text) = crate::diagnostics::read(&ctx.path(f), &mut problems) else {
                continue;
            };
            let ts =
                sysinfo::mtime_unix(&ctx.path(f.trim_start_matches('/'))).map(timefmt::fmt_unix);
            for line in text
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            {
                out.emit(
                    ts.as_deref(),
                    "ln_cron.entry",
                    &json!({ "path": f, "line": line }),
                )?;
                items += 1;
            }
        }

        // 目录型任务（脚本文件整体入库，头部 2KB）
        for d in [
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
        ] {
            {
                for e in crate::diagnostics::entries(&ctx.path(d), &mut problems)
                    .into_iter()
                    .filter(|e| e.path().is_file())
                {
                    let path = format!("{d}/{}", e.file_name().to_string_lossy());
                    let Some(head) = crate::diagnostics::read(&ctx.path(&path), &mut problems)
                    else {
                        continue;
                    };
                    let ts = sysinfo::mtime_unix(&ctx.path(path.trim_start_matches('/')))
                        .map(timefmt::fmt_unix);
                    out.emit(
                        ts.as_deref(),
                        "ln_cron.entry",
                        &json!({ "path": path, "line": head }),
                    )?;
                    items += 1;
                }
            }
        }

        let timers = crate::systemd::collect(ctx, out, ".timer", "ln_cron.entry")?;
        items += timers.items;
        if let Some(reason) = timers.degraded {
            problems.push(reason);
        }

        Ok(crate::diagnostics::outcome(items, problems))
    }
}
