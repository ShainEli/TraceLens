//! ln_startup：启动项（rc.local / init.d / systemd *.wants / profile.d / 用户 shell rc）

use anyhow::Result;
use serde_json::json;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};
use walkdir::WalkDir;

use crate::sysinfo;

pub struct StartupCollector;

impl Collector for StartupCollector {
    fn id(&self) -> &'static str {
        "ln_startup"
    }

    fn filter_time(&self) -> bool {
        false
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut problems = Vec::new();

        // 单文件启动脚本
        {
            let f = "etc/rc.local";
            if let Some(text) = crate::diagnostics::read(&ctx.path(f), &mut problems) {
                emit_file(ctx, out, &mut items, f, &text)?;
            }
        }

        // init.d 脚本
        {
            for e in crate::diagnostics::entries(&ctx.path("etc/init.d"), &mut problems)
                .into_iter()
                .filter(|e| e.path().is_file())
            {
                let rel = format!("etc/init.d/{}", e.file_name().to_string_lossy());
                let Some(head) = crate::diagnostics::read(&e.path(), &mut problems) else {
                    continue;
                };
                emit_file(ctx, out, &mut items, &rel, &head)?;
            }
        }

        // systemd 启用单元（*.wants 目录内符号链接 → 目标）
        for base in [
            "etc/systemd/system",
            "usr/lib/systemd/system",
            "lib/systemd/system",
        ] {
            let wants: Vec<_> = WalkDir::new(ctx.path(base))
                .max_depth(2)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_type().is_dir() && e.file_name().to_string_lossy().ends_with(".wants")
                })
                .collect();
            for w in wants {
                if let Ok(rd) = std::fs::read_dir(w.path()) {
                    for e in rd.filter_map(|e| e.ok()) {
                        let target = std::fs::read_link(e.path())
                            .map(|t| t.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let rel = format!(
                            "/{}",
                            e.path()
                                .strip_prefix(&ctx.root)
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_else(|_| e.path().to_string_lossy().into_owned())
                                .replace('\\', "/")
                        );
                        out.emit(
                            None,
                            "ln_startup.entry",
                            &json!({ "path": rel, "line": format!("enabled → {target}") }),
                        )?;
                        items += 1;
                    }
                }
            }
        }

        // profile.d 与用户 shell rc
        {
            for e in crate::diagnostics::entries(&ctx.path("etc/profile.d"), &mut problems)
                .into_iter()
                .filter(|e| e.path().is_file())
            {
                let rel = format!("etc/profile.d/{}", e.file_name().to_string_lossy());
                let Some(head) = crate::diagnostics::read(&e.path(), &mut problems) else {
                    continue;
                };
                emit_file(ctx, out, &mut items, &rel, &head)?;
            }
        }
        for (home, user) in user_homes(ctx) {
            for rc in [
                ".bashrc",
                ".profile",
                ".bash_profile",
                ".zshrc",
                ".zprofile",
            ] {
                let rel = format!("{home}/{rc}");
                if let Some(head) = crate::diagnostics::read(&ctx.path(&rel), &mut problems) {
                    emit_user_rc(ctx, out, &mut items, &rel, &user, &head)?;
                }
            }
        }

        Ok(crate::diagnostics::outcome(items, problems))
    }
}

fn emit_file(
    ctx: &Ctx,
    out: &mut ShardWriter,
    items: &mut u64,
    rel: &str,
    head: &str,
) -> std::io::Result<()> {
    let ts = sysinfo::mtime_unix(&ctx.path(rel)).map(tl_core::timefmt::fmt_unix);
    out.emit(
        ts.as_deref(),
        "ln_startup.entry",
        &json!({ "path": format!("/{rel}"), "line": head }),
    )?;
    *items += 1;
    Ok(())
}

fn emit_user_rc(
    ctx: &Ctx,
    out: &mut ShardWriter,
    items: &mut u64,
    rel: &str,
    user: &str,
    head: &str,
) -> std::io::Result<()> {
    let ts = sysinfo::mtime_unix(&ctx.path(rel)).map(tl_core::timefmt::fmt_unix);
    out.emit(
        ts.as_deref(),
        "ln_startup.entry",
        &json!({ "path": format!("/{rel}"), "user": user, "line": head }),
    )?;
    *items += 1;
    Ok(())
}

/// home 目录清单：("root", "root") + /home/<user>
pub(crate) fn user_homes(ctx: &Ctx) -> Vec<(String, String)> {
    let mut homes = std::collections::BTreeSet::new();
    if let Some(text) = ctx.read_string("etc/passwd") {
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<_> = line.split(':').collect();
            if f.len() >= 7 && valid_home(f[5]) {
                homes.insert((f[5].trim_start_matches('/').to_string(), f[0].to_string()));
            }
        }
    }
    homes.insert(("root".into(), "root".into()));
    if let Ok(rd) = std::fs::read_dir(ctx.path("home")) {
        for e in rd.flatten().filter(|e| e.path().is_dir()) {
            let home = format!("home/{}", e.file_name().to_string_lossy());
            if !homes.iter().any(|(h, _)| h == &home) {
                homes.insert((home, e.file_name().to_string_lossy().into_owned()));
            }
        }
    }
    homes.into_iter().collect()
}

fn valid_home(p: &str) -> bool {
    p.starts_with('/')
        && p != "/"
        && ![
            "/nonexistent",
            "/dev",
            "/proc",
            "/sys",
            "/bin",
            "/sbin",
            "/usr",
            "/var",
            "/run",
            "/etc",
        ]
        .contains(&p)
        && !p.split('/').any(|s| s == "..")
        && !["/proc/", "/sys/", "/dev/"]
            .iter()
            .any(|s| p.starts_with(s))
}
