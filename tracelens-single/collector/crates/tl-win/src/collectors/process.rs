//! sys_process：进程快照（Toolhelp32 + 全路径/创建时间/属主/命令行，尽力而为但缺口可见）

use anyhow::Result;
use serde_json::json;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::syshelp;

pub struct ProcessCollector;

impl Collector for ProcessCollector {
    fn id(&self) -> &'static str {
        "sys_process"
    }

    fn category(&self) -> tl_core::Category {
        tl_core::Category::Snapshots
    }

    fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut degraded: Option<String> = None;

        #[cfg(windows)]
        {
            use windows::Win32::Foundation::CloseHandle;
            use windows::Win32::System::Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
            };

            unsafe {
                // 系统服务的进程只对持有调试权限的调用方开放内存读取；提权令牌才持有该权限
                enable_debug_privilege();
                let snap = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
                    Ok(h) => h,
                    Err(e) => anyhow::bail!("进程快照失败：{e}"),
                };
                let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
                let mut ok = Process32FirstW(snap, &mut entry).is_ok();
                // 第一段：进程清单与各进程能直接读到的详情
                let mut procs: Vec<ProcEntry> = Vec::new();
                while ok {
                    let pid = entry.th32ProcessID;
                    let ppid = entry.th32ParentProcessID as i64;
                    let name = syshelp::wide_to_string(&entry.szExeFile);
                    if pid != 0 {
                        procs.push((pid, ppid, name, probe_detail(pid)));
                    }
                    ok = Process32NextW(snap, &mut entry).is_ok();
                }
                let _ = CloseHandle(snap);

                // 第二段：标准用户打不开系统服务进程的句柄，创建时间读不到；WMI 对全部进程都给出创建时间。
                // 只在有缺口时查一次，全部能直接读到（提权 + 调试权限）时不查
                let mut wmi_filled = 0usize;
                if procs.iter().any(|(_, _, _, detail)| detail.create.is_none()) {
                    if let Some(times) = wmi_creation_times() {
                        wmi_filled = fill_creation_times(&mut procs, &times);
                    }
                }

                let mut no_cmdline = 0usize;
                let mut no_detail = 0usize;
                let mut no_create = 0usize;
                for (pid, ppid, name, detail) in procs {
                    if detail.exe.is_empty() {
                        no_detail += 1;
                    }
                    if detail.create.is_none() {
                        no_create += 1;
                    }
                    let has_cmdline = detail.cmdline.is_some();
                    if !has_cmdline {
                        no_cmdline += 1;
                    }
                    items += 1;
                    out.emit(
                        detail.create.map(tl_core::timefmt::fmt_unix).as_deref(),
                        "sys_process.proc",
                        &json!({
                            "pid": pid as i64, "ppid": ppid, "name": name,
                            "exe": detail.exe, "user": detail.user, "create_ts": detail.create, "cmdline": detail.cmdline.unwrap_or_default(),
                        }),
                    )?;
                }
                // 缺口必须可见：系统与受保护进程永远读不到命令行，不代表进程清单有遗漏
                let mut reasons: Vec<String> = Vec::new();
                if no_cmdline > 0 {
                    let mut text = format!("{no_cmdline} 个进程读不到命令行（系统或受保护进程）");
                    if no_detail > 0 {
                        text.push_str(&format!("，其中 {no_detail} 个连映像路径也读不到"));
                    }
                    if !syshelp::is_elevated() {
                        text.push_str("；--elevate 可减少");
                    }
                    reasons.push(text);
                }
                if no_create > 0 {
                    reasons.push(format!("{no_create} 个进程没有创建时间（直接读取被拒，WMI 也未提供）"));
                }
                if wmi_filled > 0 {
                    reasons.push(format!("{wmi_filled} 个进程的创建时间经 WMI 补全"));
                }
                if no_cmdline > 0 || no_create > 0 {
                    degraded = Some(reasons.join("；"));
                }
            }
        }

        #[cfg(not(windows))]
        {
            degraded = Some("sys_process 仅 Windows 平台".into());
        }

        Ok(match degraded {
            Some(d) => Outcome::degraded(items, d),
            None => Outcome::ok(items),
        })
    }
}

/// 单进程的可得详情；读不到的项留空，由调用方统计缺口
#[cfg(windows)]
#[derive(Default)]
struct ProcessDetail {
    exe: String,
    create: Option<i64>,
    user: String,
    /// 读不到命令行与「没有命令行」无法区分，一律记 None
    cmdline: Option<String>,
}

/// 进程清单的一行：(进程号, 父进程号, 映像名, 详情)
#[cfg(windows)]
type ProcEntry = (u32, i64, String, ProcessDetail);

#[cfg(windows)]
mod detail {
    use super::ProcessDetail;
    use crate::syshelp;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Wmi::IWbemClassObject;
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    };

    /// 启用当前进程令牌里的调试权限（仅提权令牌持有；标准用户调用无效果）。
    /// 不启用时系统服务的进程一律拒绝内存读取，提权运行也拿不到它们的命令行
    pub unsafe fn enable_debug_privilege() {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::LUID;
        use windows::Win32::Security::{
            AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
            TOKEN_PRIVILEGES, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let name = syshelp::to_wide("SeDebugPrivilege");
        let mut luid = LUID::default();
        if LookupPrivilegeValueW(None, PCWSTR(name.as_ptr()), &mut luid).is_err() {
            return;
        }
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_err() {
            return;
        }
        let state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
        };
        let _ = AdjustTokenPrivileges(token, false, Some(&state), 0, None, None);
        let _ = CloseHandle(token);
    }

    /// 单进程详情分两段取：路径/创建时间/属主只需受限查询权限（标准用户对绝大多数进程也有）；
    /// 命令行另需内存读权限，单独打开。此前两种权限一次申请，命令行读不到就连路径、创建时间、
    /// 属主一起留空——实机上约四成进程详情全空，含全部 svchost
    pub unsafe fn probe_detail(pid: u32) -> ProcessDetail {
        use windows::Win32::Security::{GetTokenInformation, LookupAccountSidW, TokenUser, TOKEN_QUERY, TOKEN_USER};

        let mut detail = ProcessDetail::default();
        if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            // 全路径
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok() {
                detail.exe = syshelp::wide_to_string(&buf[..len as usize]);
            }
            // 创建时间
            let mut ft = [windows::Win32::Foundation::FILETIME::default(); 4];
            if GetProcessTimes(h, &mut ft[0], &mut ft[1], &mut ft[2], &mut ft[3]).is_ok() {
                let full = ((ft[0].dwHighDateTime as i64) << 32) | ft[0].dwLowDateTime as i64;
                detail.create = syshelp::filetime_to_unix(full);
            }
            // 属主 SID → 账户名
            let mut token = HANDLE::default();
            if OpenProcessToken(h, TOKEN_QUERY, &mut token).is_ok() {
                let mut ret = 0u32;
                let _ = GetTokenInformation(token, TokenUser, None, 0, &mut ret);
                if ret > 0 {
                    let mut buf = vec![0u8; ret as usize];
                    if GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr() as *mut _), ret, &mut ret).is_ok() {
                        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
                        let mut name_buf = [0u16; 256];
                        let mut name_len = name_buf.len() as u32;
                        let mut dom_buf = [0u16; 256];
                        let mut dom_len = dom_buf.len() as u32;
                        let mut use_ty = windows::Win32::Security::SID_NAME_USE::default();
                        let sid = tu.User.Sid;
                        if LookupAccountSidW(None, sid, Some(PWSTR(name_buf.as_mut_ptr())), &mut name_len,
                            Some(PWSTR(dom_buf.as_mut_ptr())), &mut dom_len, &mut use_ty as *mut _).is_ok() {
                            detail.user = syshelp::wide_to_string(&name_buf[..name_len as usize]);
                        }
                    }
                }
                let _ = CloseHandle(token);
            }
            let _ = CloseHandle(h);
        }
        if let Ok(h) = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            detail.cmdline = read_cmdline(h);
            let _ = CloseHandle(h);
        }
        detail
    }

    /// WMI 的 Win32_Process：各进程的创建时间，键为 (进程号, 小写映像名)。COM 或 WMI 不可用时返回 None。
    /// 标准用户打不开系统服务的进程句柄，但 WMI 对全部进程都给出创建时间（实机 428/428）
    pub unsafe fn wmi_creation_times() -> Option<std::collections::HashMap<(u32, String), i64>> {
        use std::collections::HashMap;
        use windows::core::BSTR;
        use windows::Win32::System::Com::{
            CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
            EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
        };
        use windows::Win32::System::Wmi::{IWbemClassObject, IWbemLocator, WbemLocator, WBEM_GENERIC_FLAG_TYPE};

        // 同一线程上别的采集器可能已初始化过 COM：重复调用返回 S_FALSE，不算失败
        if CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_err() {
            return None;
        }
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER).ok()?;
        let services = locator
            .ConnectServer(&BSTR::from(r"root\cimv2"), &BSTR::new(), &BSTR::new(), &BSTR::new(), 0, &BSTR::new(), None)
            .ok()?;
        // 经提供程序的查询（root\cimv2 下的 Win32_*）要求代理带模拟级别；不显式设置时
        // ExecQuery 返回 WBEM_E_ACCESS_DENIED(0x80041003)。实机验证：设置后 389/389 行可得
        CoSetProxyBlanket(&services, 10, 0, None, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE).ok()?;
        let enumerator = services
            .ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from("SELECT ProcessId, Name, CreationDate FROM Win32_Process"),
                WBEM_GENERIC_FLAG_TYPE(0),
                None,
            )
            .ok()?;
        let mut times: HashMap<(u32, String), i64> = HashMap::new();
        loop {
            let mut objects: [Option<IWbemClassObject>; 1] = [None];
            let mut returned = 0u32;
            if enumerator.Next(-1, &mut objects, &mut returned).is_err() || returned == 0 {
                break;
            }
            let Some(object) = &objects[0] else { break };
            let Some(pid) = field_text(object, "ProcessId").and_then(|text| text.parse().ok()) else { continue };
            let Some(name) = field_text(object, "Name") else { continue };
            let Some(created) = field_text(object, "CreationDate").and_then(|text| parse_dmtf_datetime(&text)) else { continue };
            times.entry((pid, name.to_lowercase())).or_insert(created);
        }
        Some(times)
    }

    /// 读 WMI 对象的一个字段为文本；空值或类型不支持时返回 None
    unsafe fn field_text(object: &IWbemClassObject, field: &str) -> Option<String> {
        use windows::core::PCWSTR;
        use windows::Win32::System::Variant::VARIANT;

        let name = syshelp::to_wide(field);
        let mut value = VARIANT::default();
        if object.Get(PCWSTR(name.as_ptr()), 0, &mut value, None, None).is_err() {
            return None;
        }
        // VT_BSTR(8)；VT_DATETIME(101) 是 DMTF 时间串，同样以 BSTR 存放
        let text = match value.Anonymous.Anonymous.vt.0 {
            8 | 101 => {
                let wide: &windows::core::BSTR = std::mem::transmute(&value.Anonymous.Anonymous.Anonymous.bstrVal);
                wide.to_string()
            }
            _ => syshelp::variant_to_string(&value),
        };
        (!text.is_empty()).then_some(text)
    }

    /// WMI 的 DMTF 时间（`YYYYMMDDhhmmss.ffffff+UUU`，末尾是相对 UTC 的分钟偏移，星号表示 UTC）→ unix 秒。
    /// 微秒忽略；字段缺失或格式不符时返回 None
    pub fn parse_dmtf_datetime(text: &str) -> Option<i64> {
        use chrono::TimeZone;
        let bytes = text.as_bytes();
        if bytes.len() != 25 || bytes[14] != b'.' {
            return None;
        }
        let number = |range: std::ops::Range<usize>| std::str::from_utf8(&bytes[range]).ok()?.parse::<i32>().ok();
        let bounded = |range: std::ops::Range<usize>, max: i32| number(range).filter(|value| (0..=max).contains(value));
        // 末 4 位是时区：1 位符号加 3 位分钟偏移；星号表示 UTC
        let year = number(0..4)?;
        let offset = match bytes[21] {
            b'+' => bounded(22..25, 24 * 60)?,
            b'-' => -bounded(22..25, 24 * 60)?,
            b'*' => {
                // 星号表示 UTC：只是替换符号位，后面仍是 3 位数字
                bounded(22..25, 24 * 60)?;
                0
            }
            _ => return None,
        };
        chrono::FixedOffset::east_opt(offset * 60)?
            .with_ymd_and_hms(
                year,
                bounded(4..6, 12)? as u32,
                bounded(6..8, 31)? as u32,
                bounded(8..10, 23)? as u32,
                bounded(10..12, 59)? as u32,
                bounded(12..14, 60)? as u32,
            )
            .single()
            .map(|at| at.timestamp())
    }

    /// 用 WMI 的结果补上直接读不到的创建时间，返回补上的个数。
    /// 进程号与映像名都对得上才采用：WMI 的快照晚于进程清单，期间进程号可能已被复用。
    /// 映射为空（WMI 不可用）时什么都不改，缺口由调用方写进降级原因
    pub fn fill_creation_times(procs: &mut [super::ProcEntry], times: &std::collections::HashMap<(u32, String), i64>) -> usize {
        let mut filled = 0;
        for (pid, _, name, detail) in procs.iter_mut() {
            if detail.create.is_some() {
                continue;
            }
            if let Some(created) = times.get(&(*pid, name.to_lowercase())) {
                detail.create = Some(*created);
                filled += 1;
            }
        }
        filled
    }

    /// 命令行：NtQueryInformationProcess(ProcessBasicInformation) → PEB(x64 +0x20 ProcessParameters)
    /// → RTL_USER_PROCESS_PARAMETERS(+0x70 CommandLine UNICODE_STRING) → ReadProcessMemory。
    /// x86 进程 / 保护进程读失败 → None（不阻断）。
    unsafe fn read_cmdline(h: HANDLE) -> Option<String> {
        use windows::Win32::Foundation::NTSTATUS;
        use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows::Wdk::System::Threading::{NtQueryInformationProcess, PROCESSINFOCLASS};
        // PROCESS_BASIC_INFORMATION(x64)：[exit+pad, peb, r2a, r2b, pid, r3]
        let mut pbi = [0u64; 6];
        let mut ret = 0u32;
        let st: NTSTATUS = NtQueryInformationProcess(
            h,
            PROCESSINFOCLASS(0), // ProcessBasicInformation
            pbi.as_mut_ptr() as *mut _,
            std::mem::size_of_val(&pbi) as u32,
            &mut ret,
        );
        if st.0 != 0 {
            return None;
        }
        let peb = pbi[1];
        if peb == 0 {
            return None;
        }
        let read_u64 = |addr: u64, buf: &mut [u8]| -> bool {
            ReadProcessMemory(h, addr as *const _, buf.as_mut_ptr() as *mut _, buf.len(), None).is_ok()
        };
        // PEB + 0x20 → ProcessParameters
        let mut pp = [0u8; 8];
        if !read_u64(peb + 0x20, &mut pp) {
            return None;
        }
        let params = u64::from_le_bytes(pp);
        // RTL_USER_PROCESS_PARAMETERS + 0x70 → CommandLine UNICODE_STRING{len:u16,max:u16,pad,ptr:u64}
        let mut us = [0u8; 16];
        if !read_u64(params + 0x70, &mut us) {
            return None;
        }
        let len = u16::from_le_bytes([us[0], us[1]]) as usize;
        let ptr = u64::from_le_bytes(us[8..16].try_into().ok()?);
        if len == 0 || len > 32 * 1024 || ptr == 0 {
            return None;
        }
        let mut wbuf = vec![0u8; len];
        if !read_u64(ptr, &mut wbuf) {
            return None;
        }
        let words: Vec<u16> = wbuf.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(syshelp::wide_to_string(&words))
    }
}

#[cfg(windows)]
use detail::{enable_debug_privilege, fill_creation_times, probe_detail, wmi_creation_times};

#[cfg(all(test, windows))]
mod tests {
    use super::ProcessDetail;
    use super::detail::{fill_creation_times, parse_dmtf_datetime};
    use chrono::TimeZone;

    /// WMI 的 DMTF 时间带本地偏移，要换算成 unix 秒；字段缺失或格式不符时返回 None
    #[test]
    fn dmtf_datetime_is_converted_using_its_offset() {
        let expected = chrono::FixedOffset::east_opt(8 * 3600)
            .unwrap()
            .with_ymd_and_hms(2026, 11, 25, 1, 23, 45)
            .single()
            .unwrap()
            .timestamp();
        assert_eq!(parse_dmtf_datetime("20261125012345.123456+480"), Some(expected));
        // 同一时刻的其他写法：UTC、负偏移、星号表示 UTC（星号只替换符号位）
        assert_eq!(parse_dmtf_datetime("20261124172345.000000+000"), Some(expected));
        assert_eq!(parse_dmtf_datetime("20261124122345.500000-300"), Some(expected));
        assert_eq!(parse_dmtf_datetime("20261124172345.000000*000"), Some(expected));
        for bad in [
            "",
            "2026112501234.123456+480",
            "20261125******.******+480",
            "20261325012345.123456+480",
            "20261125012345.123456x480",
            "20261125012345.123456+1500",
        ] {
            assert_eq!(parse_dmtf_datetime(bad), None, "{bad}");
        }
    }

    /// 标准用户打不开系统服务进程：直接读不到的创建时间经 WMI 补上；
    /// 进程号或名称对不上的不补，已有的不覆盖
    #[test]
    fn creation_time_is_filled_only_for_matching_processes() {
        let times = [
            ("svchost.exe", 1111, 1_791_928_800_i64),
            ("explorer.exe", 2222, 1_791_928_900_i64),
        ]
        .into_iter()
        .map(|(name, pid, created)| ((pid, name.to_string()), created))
        .collect();
        let mut procs = vec![
            (1111, 6, "svchost.exe".to_string(), ProcessDetail::default()), // 读不到 → 补上
            (2222, 6, "EXPLORER.EXE".to_string(), ProcessDetail { create: Some(7), ..Default::default() }), // 已有 → 不覆盖
            (1111, 6, "other.exe".to_string(), ProcessDetail::default()), // 名称不符 → 不补
            (3333, 6, "svchost.exe".to_string(), ProcessDetail::default()), // 进程号不符 → 不补
        ];
        assert_eq!(fill_creation_times(&mut procs, &times), 1);
        assert_eq!(procs[0].3.create, Some(1_791_928_800));
        assert_eq!(procs[1].3.create, Some(7));
        assert_eq!(procs[2].3.create, None);
        assert_eq!(procs[3].3.create, None);
    }

    /// WMI 不可用时映射为空：什么都不改，创建时间保持为空
    #[test]
    fn empty_wmi_result_leaves_creation_times_blank() {
        let mut procs = vec![(1111, 6, "svchost.exe".to_string(), ProcessDetail::default())];
        assert_eq!(fill_creation_times(&mut procs, &Default::default()), 0);
        assert_eq!(procs[0].3.create, None);
    }
}
