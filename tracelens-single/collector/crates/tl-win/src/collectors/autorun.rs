//! sys_autorun：持久化启动项（Run/RunOnce 注册表 HKLM/HKCU + 启动文件夹 lnk 目标 + Winlogon 劫持位）
//! WMI 事件订阅检测需解析 CIM 库，M4 评估。

use anyhow::Result;
use serde_json::json;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::syshelp;

pub struct AutorunCollector;

impl Collector for AutorunCollector {
    fn id(&self) -> &'static str {
        "sys_autorun"
    }

    fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        #[cfg(windows)]
        let degraded: Option<String>;
        #[cfg(not(windows))]
        let degraded: Option<String>;

        #[cfg(windows)]
        {
            const RUN_BASE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
            // 1) Run / RunOnce（HKLM 两视图 + HKCU 当前用户）
            let hklm_keys = [
                (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "hklm_run"),
                (r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "hklm_runonce"),
                (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "hklm_run_wow64"),
                (r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "hklm_runonce_wow64"),
            ];
            for (sub, tag) in hklm_keys {
                for name in value_names(sub) {
                    let Some(v) = syshelp::reg_string(sub, &name) else { continue };
                    items += emit_run_key(out, tag, &name, &v, sub)?;
                }
            }
            for sub in [format!(r"{RUN_BASE}\Run"), format!(r"{RUN_BASE}\RunOnce")] {
                for name in cu_value_names(&sub) {
                    let Some(v) = syshelp::reg_cu_string(&sub, &name) else { continue };
                    items += emit_run_key(out, "hkcu_run", &name, &v, &sub)?;
                }
            }

            // 2) 启动文件夹（公共 + 每用户，lnk/exe/bat/cmd）
            let common = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup";
            items += walk_startup(out, common, "")?;
            for (user, home) in syshelp::user_profiles() {
                let dir = home.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
                items += walk_startup(out, &dir.to_string_lossy(), &user)?;
            }

            // 3) Winlogon 劫持位（Shell/Userinit/Taskman）
            const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
            for name in ["Shell", "Userinit", "Taskman", "AppSetup"] {
                if let Some(v) = syshelp::reg_string(WINLOGON, name) {
                    if !v.is_empty() {
                        items += 1;
                        out.emit(None, "sys_autorun.winlogon", &json!({
                            "name": name, "value": v, "line": format!("{name} = {v}"),
                        }))?;
                    }
                }
            }
            // 4) WMI 永久事件订阅（root\subscription 三类消费者 + 定时器）
            #[cfg(windows)]
            {
                items += wmi_subscriptions(out);
            }
            degraded = None;
        }

        #[cfg(not(windows))]
        {
            degraded = Some("sys_autorun 仅 Windows 平台".into());
        }

        Ok(match degraded {
            Some(d) => Outcome::degraded(items, d),
            None => Outcome::ok(items),
        })
    }
}

fn emit_run_key(out: &mut ShardWriter, hive: &str, name: &str, value: &str, sub: &str) -> Result<u64> {
    out.emit(None, "sys_autorun.run_key", &json!({
        "hive": hive, "key": sub, "name": name, "value": value,
        "line": format!("{hive}\\{name} = {value}"),
    }))?;
    Ok(1)
}

/// HKLM 键下值名枚举（只取名字，值由调用方读取）
#[cfg(windows)]
fn value_names(subkey: &str) -> Vec<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY_LOCAL_MACHINE, KEY_READ};
    let mut out = Vec::new();
    let sub = syshelp::to_wide(subkey);
    unsafe {
        let mut hkey = HKEY_LOCAL_MACHINE;
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(sub.as_ptr()), None, KEY_READ, &mut hkey).0 != 0 {
            return out;
        }
        let mut buf = [0u16; 512];
        for i in 0.. {
            let mut len = buf.len() as u32;
            if RegEnumValueW(hkey, i, Some(windows::core::PWSTR(buf.as_mut_ptr())), &mut len, None, None, None, None).0 != 0 {
                break;
            }
            out.push(syshelp::wide_to_string(&buf[..len as usize]));
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

/// HKCU 键下值名枚举（last_activity UserAssist 复用）
#[cfg(windows)]
pub(crate) fn cu_value_names(subkey: &str) -> Vec<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY_CURRENT_USER, KEY_READ};
    let mut out = Vec::new();
    let sub = syshelp::to_wide(subkey);
    unsafe {
        let mut hkey = HKEY_CURRENT_USER;
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sub.as_ptr()), None, KEY_READ, &mut hkey).0 != 0 {
            return out;
        }
        let mut buf = [0u16; 512];
        for i in 0.. {
            let mut len = buf.len() as u32;
            if RegEnumValueW(hkey, i, Some(windows::core::PWSTR(buf.as_mut_ptr())), &mut len, None, None, None, None).0 != 0 {
                break;
            }
            out.push(syshelp::wide_to_string(&buf[..len as usize]));
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

/// 启动文件夹条目（lnk 目标尽力提取）
#[allow(unused_variables)]
fn walk_startup(out: &mut ShardWriter, dir: &str, user: &str) -> Result<u64> {
    #[cfg(windows)]
    {
        let mut items = 0u64;
        let Ok(rd) = std::fs::read_dir(dir) else { return Ok(0) };
        for e in rd.filter_map(|e| e.ok()).filter(|e| e.path().is_file()) {
            let path = e.path();
            let ext = path.extension().and_then(|x| x.to_str()).unwrap_or_default().to_ascii_lowercase();
            if !matches!(ext.as_str(), "lnk" | "exe" | "bat" | "cmd" | "vbs" | "js" | "ps1") {
                continue;
            }
            let target = std::fs::read(&path).ok().and_then(|b| syshelp::lnk_target(&b)).unwrap_or_default();
            let mtime = std::fs::metadata(&path).ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64);
            items += 1;
            out.emit(
                mtime.map(timefmt::fmt_unix).as_deref(),
                "sys_autorun.startup_folder",
                &json!({
                    "path": path.to_string_lossy(), "user": user, "target": target,
                    "line": if target.is_empty() {
                        format!("startup: {}", path.to_string_lossy())
                    } else {
                        format!("startup → {target}")
                    },
                }),
            )?;
        }
        Ok(items)
    }
    #[cfg(not(windows))]
    {
        Ok(0)
    }
}

/// WMI 永久订阅检测（COM 连 root\subscription；失败返回 0——依赖 WMI 服务可用）
#[cfg(windows)]
fn wmi_subscriptions(out: &mut ShardWriter) -> u64 {
    use windows::core::BSTR;
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
    use windows::Win32::System::Variant::VARIANT;
    use windows::Win32::System::Wmi::{IWbemClassObject, IWbemLocator, WbemLocator, WBEM_GENERIC_FLAG_TYPE};

    unsafe {
        if CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_err() {
            return 0;
        }
        let Ok(locator) = CoCreateInstance::<_, IWbemLocator>(&WbemLocator, None, CLSCTX_INPROC_SERVER) else {
            return 0;
        };
        let Ok(services) = locator.ConnectServer(
            &BSTR::from(r"root\subscription"),
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            0,
            &BSTR::new(),
            None,
        ) else {
            return 0;
        };
        let mut items = 0u64;
        let targets: &[(&str, &[&str])] = &[
            ("__EventFilter", &["Name", "Query"]),
            ("__CommandLineEventConsumer", &["Name", "CommandLineTemplate"]),
            ("__ActiveScriptEventConsumer", &["Name", "ScriptText"]),
            ("__TimerInstruction", &["TimerId"]),
        ];
        for (class, fields) in targets {
            let Ok(it) = services.ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(format!("SELECT * FROM {class}")),
                WBEM_GENERIC_FLAG_TYPE(0),
                None,
            ) else {
                continue;
            };
            loop {
                let mut objs: [Option<IWbemClassObject>; 1] = [None];
                let mut ret = 0u32;
                if it.Next(-1, &mut objs, &mut ret).is_err() || ret == 0 {
                    break;
                }
                let Some(obj) = &objs[0] else { break };
                let mut parts: Vec<String> = Vec::new();
                for f in *fields {
                    let mut val = VARIANT::default();
                    let mut ty = 0i32;
                    let mut flavor = 0i32;
                    let name_w = syshelp::to_wide(f);
                    if obj
                        .Get(
                            windows::core::PCWSTR(name_w.as_ptr()),
                            0,
                            &mut val as *mut VARIANT,
                            Some(&mut ty as *mut i32),
                            Some(&mut flavor as *mut i32),
                        )
                        .is_ok()
                    {
                        let s = syshelp::variant_to_string(&val);
                        if !s.is_empty() {
                            parts.push(format!("{f}={s}"));
                        }
                    }
                }
                items += 1;
                let _ = out.emit(None, "sys_autorun.wmi_subscription", &json!({
                    "class": class, "fields": parts.join(" "),
                    "line": format!("WMI 订阅 {class}：{}", parts.join(" ")),
                }));
            }
        }
        items
    }
}

