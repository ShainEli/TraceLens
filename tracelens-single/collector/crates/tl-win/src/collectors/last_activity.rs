//! win_last_activity：执行与文件痕迹（Prefetch 解析 + UserAssist 执行计数 + Recent 快捷方式目标提取）
//! Amcache 离线 hive 加载为 M4 评估项。

use anyhow::Result;
use serde_json::json;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::syshelp;

pub struct LastActivityCollector;

const MAX_PREFETCH: usize = 2000;
const MAX_RECENT: usize = 5000;

impl Collector for LastActivityCollector {
    fn id(&self) -> &'static str {
        "win_last_activity"
    }

    fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut reasons: Vec<String> = Vec::new();

        #[cfg(windows)]
        {
            // 1) Prefetch（C:\Windows\Prefetch\*.pf，需管理员读；拒绝 → 降级）
            // Windows 10+ 的件多为 MAM（XPRESS Huffman）压缩：先解压再解析。
            // 解不开或不完整的保全原件并计数，不静默当作无执行痕迹
            let pf_dir = r"C:\Windows\Prefetch";
            match std::fs::read_dir(pf_dir) {
                Ok(rd) => {
                    let mut count = 0usize;
                    let mut unparsed = 0usize;
                    let mut incomplete = 0usize;
                    let mut unpreserved = 0usize;
                    for e in rd.filter_map(|e| e.ok()).filter(|e| e.path().is_file()) {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if !name.to_ascii_lowercase().ends_with(".pf") {
                            continue;
                        }
                        if count >= MAX_PREFETCH {
                            reasons.push(format!("Prefetch 超 {MAX_PREFETCH} 截断"));
                            break;
                        }
                        count += 1;
                        let decoded = std::fs::read(e.path())
                            .map_err(|error| error.to_string())
                            .and_then(|bytes| syshelp::decode_prefetch(&bytes));
                        let mut preserve = false;
                        match decoded {
                            Ok((Some(pf), false)) => emit_exec(out, &pf)?,
                            // 头部可用但解压不完整：执行痕迹仍可参考，原件一并保全供离线复核
                            Ok((Some(pf), true)) => {
                                incomplete += 1;
                                emit_exec(out, &pf)?;
                                preserve = true;
                            }
                            Ok((None, _)) | Err(_) => {
                                unparsed += 1;
                                preserve = true;
                            }
                        }
                        if preserve && out.add_raw(&e.path(), &format!("prefetch/{name}")).is_err() {
                            unpreserved += 1;
                        }
                    }
                    if unparsed > 0 {
                        reasons.push(format!("{unparsed}/{count} 个 Prefetch 无法解析（非标准格式或损坏）；原件尽力保全"));
                    }
                    if incomplete > 0 {
                        reasons.push(format!("{incomplete}/{count} 个 Prefetch 解压不完整（长度不足）；原件已保全，可离线复核"));
                    }
                    if unpreserved > 0 {
                        reasons.push(format!("{unpreserved} 个 Prefetch 原件保全失败（文件被占用或已变化）"));
                    }
                }
                Err(e) => reasons.push(format!("Prefetch 不可读（需管理员）：{e}")),
            }

            // 2) UserAssist（当前用户执行计数：键名 ROT13，值 win8+ 布局 run_count@4 / last_exec FILETIME@60）
            {
                const UA: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";
                for guid in syshelp::reg_cu_subkeys(UA) {
                    let count_key = format!(r"{UA}\{guid}\Count");
                    for name in crate::collectors::autorun::cu_value_names(&count_key) {
                        let Some(raw) = syshelp::reg_cu_binary(&count_key, &name) else { continue };
                        if raw.len() < 68 {
                            continue;
                        }
                        let run_count = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                        let ft = i64::from_le_bytes(raw[60..68].try_into().unwrap_or([0; 8]));
                        let decoded = syshelp::rot13(&name);
                        items += 1;
                        out.emit(
                            syshelp::filetime_to_unix(ft).map(timefmt::fmt_unix).as_deref(),
                            "win_last_activity.userassist",
                            &json!({
                                "guid": guid, "name": decoded, "run_count": run_count,
                                "line": format!("userassist {decoded} ×{run_count}"),
                            }),
                        )?;
                    }
                }
            }

            // 3) Recent 快捷方式（每用户最近打开的文件/目录）
            for (user, home) in syshelp::user_profiles() {
                let dir = home.join(r"AppData\Roaming\Microsoft\Windows\Recent");
                let Ok(rd) = std::fs::read_dir(&dir) else { continue };
                let mut count = 0usize;
                for e in rd.filter_map(|e| e.ok()).filter(|e| e.path().is_file()) {
                    if count >= MAX_RECENT {
                        reasons.push(format!("Recent 超 {MAX_RECENT} 截断（{user}）"));
                        break;
                    }
                    let name = e.file_name().to_string_lossy().into_owned();
                    if !name.to_ascii_lowercase().ends_with(".lnk") {
                        continue;
                    }
                    count += 1;
                    let Some(bytes) = std::fs::read(e.path()).ok() else { continue };
                    let Some(target) = syshelp::lnk_target(&bytes) else { continue };
                    let mtime = std::fs::metadata(e.path()).ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64);
                    items += 1;
                    out.emit(
                        mtime.map(timefmt::fmt_unix).as_deref(),
                        "win_last_activity.file_open",
                        &json!({ "user": user, "lnk": name, "target": target, "line": format!("{user} 打开 {target}") }),
                    )?;
                }
            }
        }

        #[cfg(not(windows))]
        {
            reasons.push("win_last_activity 仅 Windows 平台".into());
        }

        Ok(match reasons.is_empty() {
            true => Outcome::ok(items),
            false => Outcome::degraded(items, reasons.join("；")),
        })
    }
}

/// 一条 Prefetch 执行记录（可执行名 / 运行次数 / 最近运行时间）
#[cfg(windows)]
fn emit_exec(out: &mut ShardWriter, pf: &syshelp::PrefetchInfo) -> std::io::Result<()> {
    out.emit(
        pf.last_run.map(timefmt::fmt_unix).as_deref(),
        "win_last_activity.exec",
        &json!({
            "exe": pf.exe, "run_count": pf.run_count, "last_run_ts": pf.last_run,
            "line": format!("prefetch {} ×{} last={}", pf.exe, pf.run_count, pf.last_run.map(timefmt::fmt_unix).unwrap_or_default()),
        }),
    )
}
