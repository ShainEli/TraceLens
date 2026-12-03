//! sys_info：主机信息（主机名/OS/运行时长/时区/网卡 IP/已装软件清单）单对象快照

use anyhow::Result;
use serde_json::json;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::syshelp;

pub struct SysInfoCollector;

impl Collector for SysInfoCollector {
    fn id(&self) -> &'static str {
        "sys_info"
    }

    fn category(&self) -> tl_core::Category {
        tl_core::Category::Snapshots
    }

    fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut data = serde_json::Map::new();

        #[cfg(windows)]
        {
            use windows::core::PWSTR;
            use windows::Win32::System::SystemInformation::{GetComputerNameExW, ComputerNameDnsHostname, GetTickCount64};

            unsafe {
                // 主机名
                let mut buf = [0u16; 256];
                let mut len = buf.len() as u32;
                if GetComputerNameExW(ComputerNameDnsHostname, Some(PWSTR(buf.as_mut_ptr())), &mut len).is_ok() {
                    data.insert("hostname".into(), json!(syshelp::wide_to_string(&buf[..len as usize])));
                }
                // OS 版本（RtlGetVersion）
                if let Some(os) = os_version() {
                    data.insert("os".into(), json!(os));
                }
                // 运行时长
                data.insert("uptime_s".into(), json!(GetTickCount64() / 1000));
                // 时区
                if let Some(tz) = tz_name() {
                    data.insert("tz".into(), json!(tz));
                }
                // 网卡与 IP
                if let Some(adapters) = adapters() {
                    data.insert("adapters".into(), json!(adapters));
                }
                // 补丁清单（WMI Win32_QuickFixEngineering；WMI 服务不可用时缺省）
                if let Some(patches) = patches() {
                    data.insert("patches".into(), json!(patches));
                }
                // 加域状态（NetGetJoinInformation）
                if let Some((joined, domain)) = join_info() {
                    data.insert("domain_joined".into(), json!(joined));
                    if !domain.is_empty() {
                        data.insert("domain".into(), json!(domain));
                    }
                }
                // 管理员组成员（本地 Administrators，域成员以 域\名 呈现）
                if let Some(admins) = administrators() {
                    data.insert("admins".into(), json!(admins));
                }
                // 已装软件（Uninstall 两视图）
                data.insert("software".into(), json!(software_inventory()));
            }

            // 注册表取版本（RtlGetVersion 绑定不稳，且注册表信息更全）
            fn os_version() -> Option<String> {
                let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
                let build = crate::syshelp::reg_string(base, "CurrentBuildNumber")?;
                let disp = crate::syshelp::reg_string(base, "DisplayVersion");
                let b: u32 = build.trim().parse().ok()?;
                let product = if b >= 22000 { "Windows 11" } else { "Windows 10" };
                Some(match disp {
                    Some(d) if !d.is_empty() => format!("{product} {d} (build {build})"),
                    _ => format!("{product} (build {build})"),
                })
            }

            unsafe fn tz_name() -> Option<String> {
                use windows::Win32::System::Time::GetDynamicTimeZoneInformation;
                use windows::Win32::System::Time::DYNAMIC_TIME_ZONE_INFORMATION;
                let mut tz = DYNAMIC_TIME_ZONE_INFORMATION::default();
                if GetDynamicTimeZoneInformation(&mut tz) != 0 {
                    return None;
                }
                let s = syshelp::wide_to_string(&tz.TimeZoneKeyName);
                (!s.is_empty()).then_some(s)
            }

            unsafe fn adapters() -> Option<Vec<serde_json::Value>> {
                use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};
                use windows::Win32::NetworkManagement::IpHelper::GetAdaptersAddresses;
                use windows::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_ANYCAST;
                use windows::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_DNS_SERVER;
                use windows::Win32::NetworkManagement::IpHelper::GAA_FLAG_SKIP_MULTICAST;
                use windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH;

                let mut size = 0u32;
                let _ = GetAdaptersAddresses(AF_UNSPEC.0 as u32, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, None, None, &mut size);
                if size == 0 {
                    return None;
                }
                let mut buf = vec![0u8; size as usize];
                if GetAdaptersAddresses(
                    AF_UNSPEC.0 as u32,
                    GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                    None,
                    Some(buf.as_mut_ptr() as *mut _),
                    &mut size,
                ) != 0
                {
                    return None;
                }
                let mut out = Vec::new();
                let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
                while !cur.is_null() {
                    let ad = &*cur;
                    // FriendlyName 为 PWSTR：按 NUL 计长
                    let mut nlen = 0usize;
                    while *ad.FriendlyName.0.add(nlen) != 0 {
                        nlen += 1;
                    }
                    let name = syshelp::wide_to_string(std::slice::from_raw_parts(ad.FriendlyName.0, nlen));
                    let mut ips: Vec<String> = Vec::new();
                    let mut ua = ad.FirstUnicastAddress;
                    while !ua.is_null() {
                        let u = &*ua;
                        let sa = u.Address.lpSockaddr;
                        if !sa.is_null() {
                            let fam = (*sa).sa_family;
                            if fam == AF_INET {
                                let sin = &*(sa as *const windows::Win32::Networking::WinSock::SOCKADDR_IN);
                                let b = sin.sin_addr.S_un.S_un_b;
                                ips.push(format!("{}.{}.{}.{}", b.s_b1, b.s_b2, b.s_b3, b.s_b4));
                            } else if fam == AF_INET6 {
                                let sin6 = &*(sa as *const windows::Win32::Networking::WinSock::SOCKADDR_IN6);
                                let b = sin6.sin6_addr.u.Byte;
                                ips.push(b.chunks(2).map(|g| format!("{:02x}{:02x}", g[0], g[1])).collect::<Vec<_>>().join(":"));
                            }
                        }
                        ua = u.Next;
                    }
                    if !ips.is_empty() {
                        out.push(json!({ "name": name, "ips": ips }));
                    }
                    cur = ad.Next;
                }
                Some(out)
            }

            fn software_inventory() -> Vec<serde_json::Value> {                let mut out = Vec::new();
                for view in [
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                ] {
                    for sub in syshelp::reg_subkeys(view) {
                        let key = format!(r"{view}\{sub}");
                        let name = syshelp::reg_string(&key, "DisplayName");
                        let Some(name) = name else { continue };
                        if name.trim().is_empty() {
                            continue;
                        }
                        out.push(json!({
                            "name": name,
                            "version": syshelp::reg_string(&key, "DisplayVersion").unwrap_or_default(),
                            "publisher": syshelp::reg_string(&key, "Publisher").unwrap_or_default(),
                            "date": syshelp::reg_string(&key, "InstallDate").unwrap_or_default(),
                        }));
                        if out.len() >= 2000 {
                            return out;
                        }
                    }
                }
                out
            }

            /// 补丁清单：WMI root\cimv2 查 Win32_QuickFixEngineering（上限 500 条）
            fn patches() -> Option<Vec<serde_json::Value>> {
                use windows::core::BSTR;
                use windows::Win32::System::Com::{
                    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
                    EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
                };
                use windows::Win32::System::Variant::VARIANT;
                use windows::Win32::System::Wmi::{IWbemClassObject, IWbemLocator, WbemLocator, WBEM_GENERIC_FLAG_TYPE};

                unsafe {
                    if CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_err() {
                        return None;
                    }
                    let Ok(locator) = CoCreateInstance::<_, IWbemLocator>(&WbemLocator, None, CLSCTX_INPROC_SERVER) else {
                        return None;
                    };
                    let Ok(services) = locator.ConnectServer(
                        &BSTR::from(r"root\cimv2"),
                        &BSTR::new(),
                        &BSTR::new(),
                        &BSTR::new(),
                        0,
                        &BSTR::new(),
                        None,
                    ) else {
                        return None;
                    };
                    // 经提供程序的查询要求代理带模拟级别，否则 ExecQuery 返回 WBEM_E_ACCESS_DENIED。
                    // 此前缺这一步，补丁清单在本机一直静默为空
                    CoSetProxyBlanket(&services, 10, 0, None, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE).ok()?;
                    let Ok(it) = services.ExecQuery(
                        &BSTR::from("WQL"),
                        &BSTR::from("SELECT HotFixID, Description, InstalledOn FROM Win32_QuickFixEngineering"),
                        WBEM_GENERIC_FLAG_TYPE(0),
                        None,
                    ) else {
                        return None;
                    };
                    let mut out = Vec::new();
                    loop {
                        let mut objs: [Option<IWbemClassObject>; 1] = [None];
                        let mut ret = 0u32;
                        if it.Next(-1, &mut objs, &mut ret).is_err() || ret == 0 {
                            break;
                        }
                        let Some(obj) = &objs[0] else { break };
                        let get = |f: &str| -> String {
                            let mut val = VARIANT::default();
                            let mut ty = 0i32;
                            let mut flavor = 0i32;
                            let w = crate::syshelp::to_wide(f);
                            if obj
                                .Get(
                                    windows::core::PCWSTR(w.as_ptr()),
                                    0,
                                    &mut val as *mut VARIANT,
                                    Some(&mut ty as *mut i32),
                                    Some(&mut flavor as *mut i32),
                                )
                                .is_ok()
                            {
                                crate::syshelp::variant_to_string(&val)
                            } else {
                                String::new()
                            }
                        };
                        let id = get("HotFixID");
                        if id.is_empty() {
                            continue;
                        }
                        out.push(json!({
                            "id": id,
                            "desc": get("Description"),
                            "installed_on": get("InstalledOn"),
                        }));
                        if out.len() >= 500 {
                            break;
                        }
                    }
                    Some(out)
                }
            }

            /// 加域状态与域名（NetGetJoinInformation）
            unsafe fn join_info() -> Option<(bool, String)> {
                use windows::Win32::NetworkManagement::NetManagement::{
                    NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName, NETSETUP_JOIN_STATUS,
                };
                let mut buf = windows::core::PWSTR::null();
                let mut st = NETSETUP_JOIN_STATUS::default();
                if NetGetJoinInformation(None, &mut buf, &mut st) != 0 {
                    return None;
                }
                let domain = if buf.is_null() {
                    String::new()
                } else {
                    let mut n = 0usize;
                    while *buf.0.add(n) != 0 {
                        n += 1;
                    }
                    crate::syshelp::wide_to_string(std::slice::from_raw_parts(buf.0, n))
                };
                let joined = st == NetSetupDomainName;
                let _ = NetApiBufferFree(Some(buf.as_ptr() as *const core::ffi::c_void));
                Some((joined, domain))
            }

            /// 本地 Administrators 组成员（level 3 直接给 域\名）
            unsafe fn administrators() -> Option<Vec<String>> {
                use windows::Win32::NetworkManagement::NetManagement::{
                    NetApiBufferFree, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_3,
                    MAX_PREFERRED_LENGTH,
                };
                let wgroup = crate::syshelp::to_wide("Administrators");
                let mut buf: *mut u8 = std::ptr::null_mut();
                let mut read = 0u32;
                let mut total = 0u32;
                let rc = NetLocalGroupGetMembers(
                    None,
                    windows::core::PCWSTR(wgroup.as_ptr()),
                    3,
                    &mut buf,
                    MAX_PREFERRED_LENGTH,
                    &mut read,
                    &mut total,
                    None,
                );
                if rc != 0 {
                    return None;
                }
                let list = std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_3, read as usize);
                let out = list
                    .iter()
                    .filter_map(|m| {
                        if m.lgrmi3_domainandname.is_null() {
                            return None;
                        }
                        let mut n = 0usize;
                        while *m.lgrmi3_domainandname.0.add(n) != 0 {
                            n += 1;
                        }
                        let s = crate::syshelp::wide_to_string(std::slice::from_raw_parts(m.lgrmi3_domainandname.0, n));
                        (!s.is_empty()).then_some(s)
                    })
                    .collect();
                let _ = NetApiBufferFree(Some(buf as *const core::ffi::c_void));
                Some(out)
            }
        }

        data.insert("arch".into(), json!(std::env::consts::ARCH));
        out.emit(None, "sys_info.report", &serde_json::Value::Object(data))?;
        Ok(Outcome::ok(1))
    }
}
