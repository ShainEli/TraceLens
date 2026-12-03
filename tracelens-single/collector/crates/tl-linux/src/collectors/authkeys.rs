//! ln_authkeys：authorized_keys 授权公钥（含权限 / mtime / 属主）

use anyhow::Result;
use serde_json::json;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::collectors::startup::user_homes;
use crate::sysinfo;

pub struct AuthKeysCollector;

impl Collector for AuthKeysCollector {
    fn id(&self) -> &'static str {
        "ln_authkeys"
    }

    fn filter_time(&self) -> bool {
        false
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut problems = Vec::new();
        let config = crate::diagnostics::read(&ctx.path("etc/ssh/sshd_config"), &mut problems)
            .unwrap_or_default();
        let mut templates = vec![
            ".ssh/authorized_keys".to_string(),
            ".ssh/authorized_keys2".to_string(),
        ];
        for line in config
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
        {
            let mut f = line.split_whitespace();
            match f.next().unwrap_or("").to_ascii_lowercase().as_str() {
                "authorizedkeysfile" => {
                    templates.extend(f.filter(|v| *v != "none").map(str::to_string))
                }
                "include" | "match" | "authorizedkeyscommand" => problems.push(
                    "sshd Include/Match/AuthorizedKeysCommand 未求值，需核对动态授权范围".into(),
                ),
                _ => (),
            }
        }
        templates.sort();
        templates.dedup();
        for (home, user) in user_homes(ctx) {
            for template in &templates {
                let expanded = template
                    .replace("%h", &format!("/{home}"))
                    .replace("%u", &user);
                if expanded.contains('%') || expanded.split('/').any(|c| c == "..") {
                    problems.push(format!("授权路径未安全解析: {template}"));
                    continue;
                }
                let rel = if expanded.starts_with('/') {
                    expanded.trim_start_matches('/').to_string()
                } else {
                    format!("{home}/{expanded}")
                };
                let p = ctx.path(&rel);
                let Some(text) = crate::diagnostics::read(&p, &mut problems) else {
                    continue;
                };
                let keys: Vec<&str> = text
                    .lines()
                    .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
                    .collect();
                let mtime = sysinfo::mtime_unix(&p);
                out.emit(
                    mtime.map(timefmt::fmt_unix).as_deref(),
                    "ln_authkeys.entry",
                    &json!({
                        "path": format!("/{rel}"), "user": user,
                        "mode": sysinfo::mode_octal(&p), "key_count": keys.len(),
                        "line": keys.join("\n"),
                    }),
                )?;
                items += 1;
            }
        }
        Ok(crate::diagnostics::outcome(items, problems))
    }
}
