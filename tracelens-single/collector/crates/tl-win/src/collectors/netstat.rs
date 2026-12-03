//! sys_netstat：全量网络连接（GetExtendedTcpTable/UdpTable 四表 + PID→进程名关联）

use anyhow::Result;
use serde_json::json;
use std::collections::HashMap;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::syshelp;

pub struct NetstatCollector;

impl Collector for NetstatCollector {
    fn id(&self) -> &'static str {
        "sys_netstat"
    }

    fn category(&self) -> tl_core::Category {
        tl_core::Category::Snapshots
    }

    fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut degraded: Option<String> = None;

        #[cfg(windows)]
        {
            use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
            use windows::Win32::NetworkManagement::IpHelper::{
                GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
                MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
            };

            let pid_names = pid_name_map();
            let v4 = |v: u32| v.to_le_bytes().iter().map(|b| b.to_string()).collect::<Vec<_>>().join(".");
            let v6 = |b: [u8; 16]| b.chunks(2).map(|g| format!("{:02x}{:02x}", g[0], g[1])).collect::<Vec<_>>().join(":");
            let port_be = |p: u32| ((p & 0xFFFF) as u16).swap_bytes() as i64;

            unsafe fn fill_buf(get: impl Fn(Option<*mut core::ffi::c_void>, &mut u32) -> u32, size: &mut u32) -> Option<Vec<u8>> {
                // 先探测大小再取数据（TCP/UDP 共用形态；返回 0 = NO_ERROR）
                if get(None, size) != 0 && *size == 0 {
                    return None;
                }
                if *size == 0 {
                    return None;
                }
                let mut buf = vec![0u8; *size as usize];
                if get(Some(buf.as_mut_ptr() as *mut _), size) != 0 {
                    return None;
                }
                Some(buf)
            }

            unsafe {
                // TCP v4/v6
                for af in [AF_INET.0 as u32, AF_INET6.0 as u32] {
                    let get = |ptr: Option<*mut core::ffi::c_void>, size: &mut u32| {
                        GetExtendedTcpTable(ptr, size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
                    };
                    let Some(buf) = fill_buf(get, &mut 0u32) else { continue };
                    let ptr = buf.as_ptr();
                    let n = *(ptr as *const u32);
                    if af == AF_INET.0 as u32 {
                        let rows = std::slice::from_raw_parts(ptr.add(4) as *const MIB_TCPROW_OWNER_PID, n as usize);
                        for r in rows {
                            items += 1;
                            out.emit(None, "sys_netstat.conn", &json!({
                                "proto": "tcp4",
                                "local_addr": v4(r.dwLocalAddr), "local_port": port_be(r.dwLocalPort),
                                "remote_addr": v4(r.dwRemoteAddr), "remote_port": port_be(r.dwRemotePort),
                                "state": tcp_state(r.dwState), "pid": r.dwOwningPid as i64,
                                "image": pid_names.get(&r.dwOwningPid).cloned().unwrap_or_default(),
                            }))?;
                        }
                    } else {
                        let rows = std::slice::from_raw_parts(ptr.add(4) as *const MIB_TCP6ROW_OWNER_PID, n as usize);
                        for r in rows {
                            items += 1;
                            out.emit(None, "sys_netstat.conn", &json!({
                                "proto": "tcp6",
                                "local_addr": v6(r.ucLocalAddr), "local_port": port_be(r.dwLocalPort),
                                "remote_addr": v6(r.ucRemoteAddr), "remote_port": port_be(r.dwRemotePort),
                                "state": tcp_state(r.dwState), "pid": r.dwOwningPid as i64,
                                "image": pid_names.get(&r.dwOwningPid).cloned().unwrap_or_default(),
                            }))?;
                        }
                    }
                }
                // UDP v4/v6
                for af in [AF_INET.0 as u32, AF_INET6.0 as u32] {
                    let get = |ptr: Option<*mut core::ffi::c_void>, size: &mut u32| {
                        GetExtendedUdpTable(ptr, size, false, af, UDP_TABLE_OWNER_PID, 0)
                    };
                    let Some(buf) = fill_buf(get, &mut 0u32) else { continue };
                    let ptr = buf.as_ptr();
                    let n = *(ptr as *const u32);
                    if af == AF_INET.0 as u32 {
                        let rows = std::slice::from_raw_parts(ptr.add(4) as *const MIB_UDPROW_OWNER_PID, n as usize);
                        for r in rows {
                            items += 1;
                            out.emit(None, "sys_netstat.conn", &json!({
                                "proto": "udp4",
                                "local_addr": v4(r.dwLocalAddr), "local_port": port_be(r.dwLocalPort),
                                "remote_addr": "", "remote_port": 0, "state": "UDP",
                                "pid": r.dwOwningPid as i64, "image": pid_names.get(&r.dwOwningPid).cloned().unwrap_or_default(),
                            }))?;
                        }
                    } else {
                        let rows = std::slice::from_raw_parts(ptr.add(4) as *const MIB_UDP6ROW_OWNER_PID, n as usize);
                        for r in rows {
                            items += 1;
                            out.emit(None, "sys_netstat.conn", &json!({
                                "proto": "udp6",
                                "local_addr": v6(r.ucLocalAddr), "local_port": port_be(r.dwLocalPort),
                                "remote_addr": "", "remote_port": 0, "state": "UDP",
                                "pid": r.dwOwningPid as i64, "image": pid_names.get(&r.dwOwningPid).cloned().unwrap_or_default(),
                            }))?;
                        }
                    }
                }
            }
        }

        #[cfg(not(windows))]
        {
            degraded = Some("sys_netstat 仅 Windows 平台".into());
        }

        Ok(match degraded {
            Some(d) => Outcome::degraded(items, d),
            None => Outcome::ok(items),
        })
    }
}

/// TCP 状态码（MIB_TCP_STATE）→ 名称
#[cfg(windows)]
fn tcp_state(s: u32) -> &'static str {
    match s {
        1 => "CLOSED", 2 => "LISTEN", 3 => "SYN_SENT", 4 => "SYN_RCVD", 5 => "ESTABLISHED",
        6 => "FIN_WAIT1", 7 => "FIN_WAIT2", 8 => "CLOSE_WAIT", 9 => "CLOSING", 10 => "LAST_ACK",
        11 => "TIME_WAIT", 12 => "DELETE_TCB", _ => "UNKNOWN",
    }
}

/// PID → 进程名（Toolhelp 快速一遍）
#[cfg(windows)]
fn pid_name_map() -> HashMap<u32, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    let mut map = HashMap::new();
    unsafe {
        if let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            let mut e = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
            if Process32FirstW(snap, &mut e).is_ok() {
                loop {
                    map.insert(e.th32ProcessID, syshelp::wide_to_string(&e.szExeFile));
                    if !Process32NextW(snap, &mut e).is_ok() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
    }
    map
}
