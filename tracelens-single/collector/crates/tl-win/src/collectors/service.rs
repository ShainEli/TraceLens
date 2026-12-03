//! sys_service：服务清单（注册表 HKLM\...\Services：类型/启动/镜像/属主/安装时间）

use anyhow::Result;
use serde_json::json;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::syshelp;

pub struct ServiceCollector;

const SERVICE_BASE: &str = r"SYSTEM\CurrentControlSet\Services";
const MAX_SERVICES: usize = 8000;

impl Collector for ServiceCollector {
    fn id(&self) -> &'static str {
        "sys_service"
    }

    fn category(&self) -> tl_core::Category {
        tl_core::Category::Snapshots
    }

    fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut degraded: Option<String> = None;

        #[cfg(windows)]
        {
            let mut names = syshelp::reg_subkeys(SERVICE_BASE);
            if names.len() > MAX_SERVICES {
                names.truncate(MAX_SERVICES);
                degraded = Some(format!("服务超 {MAX_SERVICES} 截断"));
            }
            for name in names {
                let sub = format!(r"{SERVICE_BASE}\{name}");
                let start = syshelp::reg_dword(&sub, "Start").unwrap_or_default();
                let stype = syshelp::reg_dword(&sub, "Type").unwrap_or_default();
                let image = syshelp::reg_string(&sub, "ImagePath").unwrap_or_default();
                let display = syshelp::reg_string(&sub, "DisplayName")
                    .or_else(|| syshelp::reg_string(&sub, "Description"))
                    .unwrap_or_default();
                let account = syshelp::reg_string(&sub, "ObjectName").unwrap_or_default();
                let install_ts = syshelp::reg_key_mtime(&sub);
                items += 1;
                out.emit(
                    install_ts.map(timefmt::fmt_unix).as_deref(),
                    "sys_service.svc",
                    &json!({
                        "name": name, "display": display,
                        "service_type": service_type(stype), "start": start_code(start),
                        "image_path": image, "account": account, "install_ts": install_ts,
                    }),
                )?;
            }
        }

        #[cfg(not(windows))]
        {
            degraded = Some("sys_service 仅 Windows 平台".into());
        }

        Ok(match degraded {
            Some(d) => Outcome::degraded(items, d),
            None => Outcome::ok(items),
        })
    }
}

/// Start 值 → 稳定码（前端/平台渲染中文）
fn start_code(v: u32) -> &'static str {
    match v {
        0 => "boot", 1 => "system", 2 => "auto", 3 => "manual", 4 => "disabled", _ => "other",
    }
}

/// Type 位 → 稳定码（内核驱动/自有进程/共享进程）
fn service_type(v: u32) -> &'static str {
    match v & 0x3FF {
        0x001 => "kernel_driver",
        0x002 => "fs_driver",
        0x004 | 0x008 => "adapter",
        0x010 => "own_process",
        0x020 => "share_process",
        0x100 => "own_interactive",
        _ => "unknown",
    }
}
