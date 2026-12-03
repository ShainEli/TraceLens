//! ln_process：进程快照（/proc 全量：pid/ppid/命令行/映像/用户/启动时间，可选 --hash）

use anyhow::Result;
use serde_json::json;
use sha2::{Digest, Sha256};
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::sysinfo;

pub struct ProcessCollector;

impl Collector for ProcessCollector {
    fn id(&self) -> &'static str {
        "ln_process"
    }

    fn filter_time(&self) -> bool {
        false
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut problems = Vec::new();
        let passwd = sysinfo::parse_passwd(&ctx.read_string("etc/passwd").unwrap_or_default());
        // 系统启动时刻（create_ts = btime + starttime/100，clk_tck 固定 100 为 Linux 通用值）
        let btime: i64 = ctx
            .read_string("proc/stat")
            .and_then(|t| {
                t.lines()
                    .find_map(|l| l.strip_prefix("btime ").and_then(|v| v.trim().parse().ok()))
            })
            .unwrap_or(0);

        for e in crate::diagnostics::entries(&ctx.path("proc"), &mut problems) {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(pid) = name.parse::<i64>() else {
                continue;
            };
            if pid <= 0 {
                continue;
            }
            let dir = e.path();
            let comm = crate::diagnostics::read(&dir.join("comm"), &mut problems)
                .unwrap_or_default()
                .trim()
                .to_string();
            // cmdline：NUL 分隔参数
            let cmdline = std::fs::read(dir.join("cmdline"))
                .inspect_err(|e| {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        problems.push(format!("pid={pid} cmdline: {e}"));
                    }
                })
                .map(|b| {
                    String::from_utf8_lossy(&b)
                        .split('\0')
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            let exe = std::fs::read_link(dir.join("exe"))
                .inspect_err(|e| {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        problems.push(format!("pid={pid} exe: {e}"));
                    }
                })
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let stat_text = std::fs::read_to_string(dir.join("stat")).unwrap_or_default();
            let (ppid, create_ts) = parse_stat(&stat_text, btime);
            // uid：/proc/<pid>/status 的 Uid 行第一个值
            let uid = ctx
                .read_string(&format!("proc/{pid}/status"))
                .and_then(|t| {
                    t.lines().find_map(|l| {
                        l.strip_prefix("Uid:").and_then(|r| {
                            r.split_whitespace()
                                .next()
                                .and_then(|v| v.parse::<u32>().ok())
                        })
                    })
                })
                .unwrap_or(u32::MAX);
            let user = if uid == u32::MAX {
                String::new()
            } else {
                sysinfo::uid_to_user(&passwd, uid)
            };

            let exe_deleted = exe.ends_with(" (deleted)");
            let mut data = json!({
                "pid": pid, "ppid": ppid, "name": comm, "user": user,
                "cmdline": cmdline, "exe": exe,
                "exe_deleted": exe_deleted,
            });
            let sha = if ctx.hash && !exe.is_empty() {
                hash_file(&ctx.path(exe.trim_start_matches('/')))
            } else {
                None
            };
            if let Some(h) = sha {
                data["sha256"] = json!(h);
            }
            out.emit(
                create_ts.map(timefmt::fmt_unix).as_deref(),
                "ln_process.proc",
                &data,
            )?;
            items += 1;
        }
        Ok(crate::diagnostics::outcome(items, problems))
    }
}

/// /proc/<pid>/stat → (ppid, 启动时间)。comm 可含空格括号，从最后一个 ')' 后切分。
fn parse_stat(text: &str, btime: i64) -> (i64, Option<i64>) {
    let Some(rest) = text.rsplit_once(')') else {
        return (0, None);
    };
    let f: Vec<&str> = rest.1.split_whitespace().collect();
    // f[0]=state f[1]=ppid … f[19]=starttime（对应整行第 4/22 字段）
    let ppid = f.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    let create = f
        .get(19)
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&t| t > 0)
        .map(|t| btime + t / 100);
    (ppid, create)
}

/// sha256（读取上限 2GB 防御异常大文件）
fn hash_file(p: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > 2 * 1024 * 1024 * 1024 {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(format!("{:x}", hasher.finalize()))
}
