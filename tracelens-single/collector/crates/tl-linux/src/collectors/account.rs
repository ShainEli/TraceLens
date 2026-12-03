//! ln_account：账户审计（passwd/shadow/可登录用户/root 账户/sudoers/关键文件 mtime）

use anyhow::Result;
use serde_json::json;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::sysinfo;

/// 关键文件近期变更清单（原版 RecentChanges 同源语义）
const KEY_FILES: &[&str] = &[
    "etc/passwd",
    "etc/shadow",
    "etc/sudoers",
    "etc/crontab",
    "etc/rc.local",
    "root/.ssh/authorized_keys",
];

pub struct AccountCollector;

impl Collector for AccountCollector {
    fn id(&self) -> &'static str {
        "ln_account"
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut degraded: Option<String> = None;
        let mut problems = Vec::new();

        // passwd 逐行（含 shell/uid 结构化字段）
        let passwd_text =
            crate::diagnostics::read(&ctx.path("etc/passwd"), &mut problems).unwrap_or_default();
        let entries = sysinfo::parse_passwd(&passwd_text);
        for line in passwd_text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
        {
            out.emit(None, "ln_account.passwd", &json!({ "line": line }))?;
            items += 1;
        }

        // shadow（需 root）——SEC-05：crypt 哈希不离开受害主机。
        // 只上报 账户名/算法前缀/空口令/锁定状态；需要哈希原件时由 --with-raw 的原件保全通道兜底
        match ctx.read_string("etc/shadow") {
            Some(text) => {
                let active: Vec<&str> = text
                    .lines()
                    .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
                    .collect();
                let sanitized: Vec<String> = active
                    .iter()
                    .filter_map(|l| {
                        let f: Vec<&str> = l.split(':').collect();
                        if f.len() < 3 {
                            return None;
                        }
                        let hash = f[1];
                        let status: String = if hash.is_empty() {
                            "空口令".into()
                        } else if hash.starts_with('!') || hash.starts_with('*') {
                            "锁定/禁用".into()
                        } else {
                            hash.split('$')
                                .nth(1)
                                .map(|a| format!("${a}$ 算法"))
                                .unwrap_or_else(|| "crypt(DES)".into())
                        };
                        Some(format!("{}: {}", f[0], status))
                    })
                    .collect();
                out.emit(
                    None,
                    "ln_account.shadow",
                    &json!({ "line": sanitized.join("\n"), "count": active.len() }),
                )?;
                items += 1;
            }
            None => degraded = Some("shadow 不可读（需 root）".into()),
        }

        // 可登录用户 / root 账户
        let login_users = sysinfo::login_users(&entries);
        out.emit(None, "ln_account.login_users", &json!({ "line": format!("login_users n={} [{}]", login_users.len(), login_users.join(",")), "count": login_users.len() }))?;
        items += 1;
        let roots: Vec<&str> = entries
            .iter()
            .filter(|e| e.uid == 0)
            .map(|e| e.user.as_str())
            .collect();
        out.emit(None, "ln_account.root_accounts", &json!({ "line": format!("uid0_count={} accounts=[{}]", roots.len(), roots.join(",")), "count": roots.len() }))?;
        items += 1;

        // sudoers（主文件 + sudoers.d/*）
        let mut sudoers_files: Vec<String> = vec!["etc/sudoers".into()];
        {
            for e in crate::diagnostics::entries(&ctx.path("etc/sudoers.d"), &mut problems)
                .into_iter()
                .filter(|e| e.path().is_file())
            {
                sudoers_files.push(format!("etc/sudoers.d/{}", e.file_name().to_string_lossy()));
            }
        }
        for f in &sudoers_files {
            if let Some(text) = crate::diagnostics::read(&ctx.path(f), &mut problems) {
                for line in text
                    .lines()
                    .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                {
                    out.emit_state(
                        sysinfo::mtime_unix(&ctx.path(f))
                            .map(timefmt::fmt_unix)
                            .as_deref(),
                        "ln_account.sudoers",
                        &json!({ "path": format!("/{f}"), "line": line }),
                    )?;
                    items += 1;
                }
            }
        }

        // 关键文件 mtime
        for f in KEY_FILES {
            let p = ctx.path(f);
            if let Some(m) = sysinfo::mtime_unix(&p) {
                if ctx.in_window(Some(m)) {
                    out.emit(
                        Some(timefmt::fmt_unix(m).as_str()),
                        "ln_account.file_change",
                        &json!({ "path": format!("/{f}"), "mtime": m }),
                    )?;
                    items += 1;
                }
            }
        }

        if let Some(d) = degraded {
            problems.push(d);
        }
        Ok(crate::diagnostics::outcome(items, problems))
    }
}
