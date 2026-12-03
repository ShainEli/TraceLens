//! evtx 解析：.evtx → 结构化事件（ flattening EventData + 取证增强 + 人读摘要 ）

use anyhow::{anyhow, Result};
use serde_json::{Map, Value};
use std::path::Path;

#[derive(Debug, Clone, serde::Serialize)]
pub struct WinEvent {
    pub source_file: String, // 由上传层填充（如 Security.evtx）
    pub record_id: i64,
    pub time: i64, // unix 秒
    pub event_id: i64,
    pub provider: String,
    pub channel: String,
    pub level: i64,
    pub computer: String, // Event.System.Computer（来源主机名，不入库，供上传层提取批次 hostname）
    pub login_type: Option<i64>,
    pub user: Option<String>,
    pub ip: Option<String>,
    pub data_json: String,
    pub summary: String,
}

/// 解析单个 evtx 文件，逐事件回调；返回 (成功数, 跳过数)
pub fn parse_evtx_file<F: FnMut(WinEvent)>(path: &Path, mut sink: F) -> Result<(u64, u64)> {
    parse_evtx_file_into(path, |event| {
        sink(event);
        Ok(())
    })
}

pub(super) fn parse_evtx_file_into(
    path: &Path,
    mut sink: impl FnMut(WinEvent) -> Result<()>,
) -> Result<(u64, u64)> {
    let settings = evtx::ParserSettings::default().separate_json_attributes(true);
    let mut parser = evtx::EvtxParser::from_path(path)
        .map_err(|e| anyhow!("打开 evtx 失败 {path:?}: {e}"))?
        .with_configuration(settings);
    let mut ok = 0u64;
    let mut skipped = 0u64;
    for rec in parser.records_json_value() {
        match rec {
            Ok(r) => match to_event(&r.data, r.timestamp.as_second(), r.event_record_id as i64) {
                Some(ev) => {
                    sink(ev)?;
                    ok += 1;
                }
                None => skipped += 1,
            },
            Err(_) => skipped += 1,
        }
    }
    Ok((ok, skipped))
}

/// evtx JSON 根 {"Event":{"System":{...},"EventData"/"UserData":{...}}} → WinEvent
pub fn to_event(root: &Value, time: i64, header_record_id: i64) -> Option<WinEvent> {
    let event = root.get("Event")?;
    let system = event.get("System")?;

    let event_id = extract_i64(system.get("EventID"))?;
    // EvtExportLog can renumber file headers. Event Viewer shows the source channel ID.
    let record_id = extract_i64(system.get("EventRecordID")).unwrap_or(header_record_id);
    let provider = system
        .pointer("/Provider/#attributes/Name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let channel = system.get("Channel").and_then(Value::as_str).unwrap_or_default().to_string();
    let computer = system.get("Computer").and_then(Value::as_str).unwrap_or_default().to_string();
    let level = system.get("Level").and_then(|v| extract_i64(Some(v))).unwrap_or(0);

    let raw_data = event.get("EventData").or_else(|| event.get("UserData"));
    let flat = raw_data.map(flatten_data).unwrap_or_default();
    let (login_type, user, ip) = enrich(&flat);
    let summary = summarize(event_id, &flat, &provider, &channel);

    Some(WinEvent {
        source_file: String::new(),
        record_id,
        time,
        event_id,
        provider,
        channel,
        level,
        computer,
        login_type,
        user,
        ip,
        data_json: Value::Object(flat.clone()).to_string(),
        summary,
    })
}

/// 元素可能是数字、或 {"#text": 4624, "#attributes": {...}} 混合内容
fn extract_i64(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::Object(o)) => o.get("#text").and_then(Value::as_i64),
        _ => None,
    }
}

/// EventData 扁平化：
/// {"Data":[{"#attributes":{"Name":"K"},"#text":"v"},...]} 或 {"K":"v"} → {K:v}
pub fn flatten_data(data: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    match data {
        Value::Object(o) => {
            if let Some(Value::Array(items)) = o.get("Data") {
                for item in items {
                    if let Value::Object(io) = item {
                        let name = io
                            .get("#attributes")
                            .and_then(|a| a.get("Name"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let text = io.get("#text").cloned().unwrap_or(Value::Null);
                        if !name.is_empty() {
                            out.insert(name.to_string(), text);
                        }
                    }
                }
            } else {
                for (k, v) in o {
                    if k == "#attributes" {
                        continue;
                    }
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        _ => {}
    }
    out
}

fn s(map: &Map<String, Value>, key: &str) -> Option<String> {
    match map.get(key) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

/// 高价值事件字段增强：登录/账号/服务/PowerShell/RDP（含 TerminalServices 与 RdpClient 字段）
fn enrich(f: &Map<String, Value>) -> (Option<i64>, Option<String>, Option<String>) {
    // A-05：Server 是 RdpClient(1024/1025) 的出站目标，不进入 ip（入站源）列——
    // 否则 correlate topIps 与引擎 RDP actor 会把出站目标误当攻击源，方向反转。
    // 出站目标已由 summarize 的 `→ {Server}` 体现。
    let ip_keys = ["IpAddress", "ClientAddress", "Param3", "Address"];
    let ip = ip_keys.iter().find_map(|k| {
        s(f, k).and_then(|v| {
            let v = v.trim().trim_start_matches("::ffff:").to_string();
            (v != "-" && v != "::1" && !v.is_empty()).then_some(v)
        })
    });
    let user_keys = ["TargetUserName", "SubjectUserName", "Param1", "TargetOutboundUserName", "User"];
    let user = user_keys.iter().find_map(|k| s(f, k).filter(|v| v != "-"));
    let login_type = s(f, "LogonType").and_then(|v| v.parse().ok());
    (login_type, user, ip)
}

/// 常见事件 ID 人读名称（未命中用 provider 兜底）
const EVENT_NAMES: &[(i64, &str)] = &[
    (4624, "登录成功"),
    (4625, "登录失败"),
    (4634, "注销"),
    (4647, "用户发起注销"),
    (4672, "特殊权限登录（管理员）"),
    (4688, "进程创建"),
    (4720, "创建用户账户"),
    (4722, "启用用户账户"),
    (4724, "尝试重置密码"),
    (4726, "删除用户账户"),
    (4732, "加入安全组"),
    (4740, "账户被锁定"),
    (7045, "安装新服务"),
    (1102, "审计日志被清除"),
    (1149, "RDP 远程连接"),
    (21, "RDP 会话登录"),
    (22, "RDP Shell 启动"),
    (23, "RDP 会话断开"),
    (24, "RDP 会话注销"),
    (39, "RDP 会话重连"),
    (40, "RDP 会话断开（重连）"),
    (1024, "RDP 客户端连接"),
    (1025, "RDP 客户端连接详情"),
    (4104, "PowerShell 脚本块执行"),
    (4103, "PowerShell 模块日志"),
    (400, "PowerShell 引擎启动"),
    (600, "PowerShell 就绪"),
    (800, "PowerShell 管道执行"),
];

/// MSSQL 语句高危特征（勒索/拿 shell 常用）
fn mssql_suspicious() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(concat!(
            r"(?i)(xp_cmdshell|sp_oacreate|sp_oamethod|sp_addextendedproc|sp_configure|",
            r"openrowset|opendatasource|sp_executesql|exec\s*(@|xp_)|backup\s+(log|database)|",
            r"create\s+(assembly|proc)|alter\s+assembly|bulk\s+insert|shutdown\s+with\s+nowait|",
            r"sp_dropextendedproc|dbcc\s+writepage)",
        ))
        .expect("内置 MSSQL 特征正则")
    })
}

/// Sysmon 关键事件摘要（provider=Microsoft-Windows-Sysmon 或 Linux-Sysmon）。
/// Sysmon 的 EventID 与 Security 撞号（1/3/7/10/11/13…），必须先按 provider 分派；
/// 摘要带 provider 名与关键字段，供规则库纯文本正则匹配（避开 event_id 撞号）。
fn sysmon_summary(event_id: i64, f: &Map<String, Value>) -> String {
    let field = |k: &str| s(f, k).unwrap_or_else(|| "-".into());
    let name_detail = match event_id {
        1 => format!("进程创建 image={} cmd={} parent={} user={}", field("Image"), field("CommandLine"), field("ParentImage"), field("User")),
        3 => format!("网络连接 image={} → {}:{} ({}) proto={}", field("Image"), field("DestinationIp"), field("DestinationPort"), field("DestinationHostname"), field("Protocol")),
        7 => format!("镜像加载 image={} loaded={} signed={}", field("Image"), field("ImageLoaded"), field("Signed")),
        8 => format!("远程线程注入 source={} → target={}", field("SourceImage"), field("TargetImage")),
        10 => format!("进程访问 source={} → target={} access={}", field("SourceImage"), field("TargetImage"), field("GrantedAccess")),
        11 => format!("文件创建 image={} target={}", field("Image"), field("TargetFilename")),
        12..=14 => format!("注册表 event={} image={} target={} details={}", field("EventType"), field("Image"), field("TargetObject"), field("Details")),
        15 => format!("文件流创建 image={} target={}", field("Image"), field("TargetFilename")),
        17 | 18 => format!("命名管道 image={} pipe={}", field("Image"), field("PipeName")),
        22 => format!("DNS 查询 image={} query={} result={}", field("Image"), field("QueryName"), field("QueryResults")),
        23 | 26 => format!("文件删除 image={} target={}", field("Image"), field("TargetFilename")),
        25 => format!("进程篡改 image={} type={}", field("Image"), field("Type")),
        _ => format!("Sysmon EventID {event_id} image={}", field("Image")),
    };
    format!("[Sysmon] {name_detail}")
}

fn summarize(event_id: i64, f: &Map<String, Value>, provider: &str, channel: &str) -> String {
    // Sysmon：provider 优先分派（ID 与 Security 撞号）
    if provider.contains("Sysmon") {
        let mut out = sysmon_summary(event_id, f);
        if !channel.is_empty() {
            out.push_str(&format!(" [{channel}]"));
        }
        return out;
    }
    let name = EVENT_NAMES.iter().find(|(id, _)| *id == event_id).map(|(_, n)| *n);
    let field = |k: &str| s(f, k).unwrap_or_else(|| "-".into());
    let detail = match event_id {
        // A-04：补认证包/登录进程/状态码/提升令牌——哈希传递识别所需
        // （type 9 seclogo + NTLM / type 3 + 显式凭据等组合要看这些字段）
        4624 | 4625 | 4672 => {
            let mut d = format!(
                "{}(type={}) ip={} host={}",
                field("TargetUserName"),
                field("LogonType"),
                field("IpAddress"),
                field("WorkstationName"),
            );
            let auth = s(f, "AuthenticationPackageName").or_else(|| s(f, "LmPackageName"));
            let logon_proc = s(f, "LogonProcessName");
            if auth.is_some() || logon_proc.is_some() {
                d.push_str(&format!(" auth={} proc={}", auth.unwrap_or_else(|| "-".into()).trim(), logon_proc.unwrap_or_else(|| "-".into()).trim()));
            }
            if let Some(st) = s(f, "Status").or_else(|| s(f, "SubStatus")).filter(|v| v != "-" && v != "0x0") {
                d.push_str(&format!(" status={st}"));
            }
            if let Some(tok) = s(f, "ElevatedToken").filter(|v| v == "%%1842" || v.eq_ignore_ascii_case("yes")) {
                d.push_str(&format!(" elevated={tok}"));
            }
            d
        }
        4688 => format!(
            "{} new={} parent={} {}",
            field("SubjectUserName"),
            s(f, "NewProcessName").unwrap_or_else(|| "-".into()),
            s(f, "ParentProcessName").unwrap_or_else(|| "-".into()),
            field("CommandLine"),
        ),
        4720 | 4722 | 4726 | 4740 => format!("{} by {}", field("TargetUserName"), field("SubjectUserName")),
        7045 => format!("svc={} bin={}", field("ServiceName"), field("ImagePath")),
        1149 => format!("user={} ip={}", field("Param1"), field("Param3")),
        // TerminalServices-LocalSessionManager：21~40
        21 | 22 | 23 | 24 | 39 | 40 => format!("user={} ip={} session={}", field("User"), field("Address"), field("SessionID")),
        // RdpClient（客户端外连）
        1024 | 1025 => format!("→ {}（{}）", field("Server"), field("Name")),
        4104 | 4103 | 800 => {
            let t = s(f, "ScriptBlockText").or_else(|| s(f, "ContextInfo")).unwrap_or_default();
            let t: String = t.chars().take(160).collect();
            format!("{t}")
        }
        _ => String::new(),
    };
    // MSSQL：Application 日志里 provider 含 MSSQL，EventData/文本命中高危 SQL 特征时显式标记
    let mssql_note = if provider.to_ascii_uppercase().contains("MSSQL") {
        f.values()
            .filter_map(Value::as_str)
            .find(|v| mssql_suspicious().is_match(v))
            .map(|v| {
                let t: String = v.chars().take(180).collect();
                format!("⚠ MSSQL 可疑语句：{t}")
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    let base = name.unwrap_or("");
    let mut out = if detail.is_empty() {
        if base.is_empty() {
            format!("EventID {event_id} {provider}")
        } else {
            format!("{base} EventID {event_id}")
        }
    } else {
        format!("{base} {detail}")
    };
    if !mssql_note.is_empty() {
        out = format!("{mssql_note} | {out}");
    }
    if !channel.is_empty() {
        out.push_str(&format!(" [{channel}]"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn security_4625() -> Value {
        json!({
            "Event": {
                "System": {
                    "EventID": 4625,
                    "Channel": "Security",
                    "Level": 0,
                    "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
                    "TimeCreated": {"#attributes": {"SystemTime": "2026-10-13T13:30:00.000Z"}}
                },
                "EventData": {"Data": [
                    {"#attributes": {"Name": "TargetUserName"}, "#text": "admin"},
                    {"#attributes": {"Name": "IpAddress"}, "#text": "203.0.113.9"},
                    {"#attributes": {"Name": "LogonType"}, "#text": "3"},
                    {"#attributes": {"Name": "WorkstationName"}, "#text": "-"}
                ]}
            }
        })
    }

    #[test]
    fn flatten_and_enrich_4625() {
        let ev = to_event(&security_4625(), 1760369400, 42).unwrap();
        assert_eq!(ev.event_id, 4625);
        assert_eq!(ev.user.as_deref(), Some("admin"));
        assert_eq!(ev.ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(ev.login_type, Some(3));
        assert!(ev.summary.contains("登录失败"));
        assert!(ev.summary.contains("203.0.113.9"));
        // data_json 是扁平化后的键值
        let dj: Value = serde_json::from_str(&ev.data_json).unwrap();
        assert_eq!(dj["TargetUserName"], "admin");
    }

    #[test]
    fn computer_field_extracted() {
        let mut v = security_4625();
        v["Event"]["System"]["Computer"] = json!("SHAIN-PC");
        let ev = to_event(&v, 0, 1).unwrap();
        assert_eq!(ev.computer, "SHAIN-PC");
    }

    #[test]
    fn exported_record_uses_original_channel_id() {
        let mut v = security_4625();
        assert_eq!(to_event(&v, 0, 55473).unwrap().record_id, 55473);
        v["Event"]["System"]["EventRecordID"] = json!(373025);
        assert_eq!(to_event(&v, 0, 55473).unwrap().record_id, 373025);
    }

    #[test]
    fn rdp_1149_param_fields() {
        let v = json!({"Event": {
            "System": {"EventID": 1149, "Channel": "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
                       "Provider": {"#attributes": {"Name": "TerminalServices-RemoteConnectionManager"}}},
            "EventData": {"Data": [
                {"#attributes": {"Name": "Param1"}, "#text": "CORP\\jdoe"},
                {"#attributes": {"Name": "Param3"}, "#text": "10.0.0.8"}
            ]}
        }});
        let ev = to_event(&v, 0, 1).unwrap();
        assert_eq!(ev.user.as_deref(), Some("CORP\\jdoe"));
        assert_eq!(ev.ip.as_deref(), Some("10.0.0.8"));
        assert!(ev.summary.contains("RDP"));
    }

    #[test]
    fn service_7045_summary_and_mixed_eventid() {
        // EventID 为混合内容（带 Qualifiers）时也能取出数字
        let v = json!({"Event": {
            "System": {"EventID": {"#text": 7045, "#attributes": {"Qualifiers": 16384}}, "Channel": "System"},
            "EventData": {"Data": [
                {"#attributes": {"Name": "ServiceName"}, "#text": "SneakySvc"},
                {"#attributes": {"Name": "ImagePath"}, "#text": r"C:\Users\pub\svc.exe"}
            ]}
        }});
        let ev = to_event(&v, 0, 1).unwrap();
        assert_eq!(ev.event_id, 7045);
        assert!(ev.summary.contains("SneakySvc") && ev.summary.contains("svc.exe"));
    }
}

#[cfg(test)]
mod real_tests {
    use super::*;

    /// 真实数据冒烟：本机 System.evtx 可读时解析验证结构
    #[test]
    fn parse_local_system_evtx() {
        let p = r"C:\Windows\System32\winevt\Logs\System.evtx";
        if std::fs::File::open(p).and_then(|mut f| {
            use std::io::Read;
            let mut b = [0u8; 8];
            f.read_exact(&mut b)
        })
        .is_err()
        {
            eprintln!("skip: 本机 System.evtx 不可读（权限）");
            return;
        }
        let mut count = 0u64;
        let (ok, skipped) = parse_evtx_file(std::path::Path::new(p), |ev| {
            if count < 3 {
                println!("sample: id={} ch={} sum={}", ev.event_id, ev.channel, ev.summary);
            }
            count += 1;
        })
        .expect("parse");
        println!("ok={ok} skipped={skipped}");
        assert!(ok > 1000, "本机 System.evtx 应有大量事件");
        assert_eq!(count, ok);
    }
}

#[cfg(test)]
mod rdp_mssql_tests {
    use super::*;
    use serde_json::json;

    fn ev_of(v: Value) -> WinEvent {
        to_event(&v, 1760369400, 1).unwrap()
    }

    #[test]
    fn terminal_services_session_events() {
        // LocalSessionManager 21：User/Address 字段
        let v = json!({"Event": {
            "System": {"EventID": 21, "Channel": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                       "Provider": {"#attributes": {"Name": "Microsoft-Windows-TerminalServices-LocalSessionManager"}}},
            "EventData": {"Data": [
                {"#attributes": {"Name": "User"}, "#text": r"CORP\ops"},
                {"#attributes": {"Name": "Address"}, "#text": "10.0.0.9"},
                {"#attributes": {"Name": "SessionID"}, "#text": "3"}
            ]}
        }});
        let ev = ev_of(v);
        assert_eq!(ev.user.as_deref(), Some(r"CORP\ops"));
        assert_eq!(ev.ip.as_deref(), Some("10.0.0.9"));
        assert!(ev.summary.contains("RDP 会话登录") && ev.summary.contains("10.0.0.9"));
    }

    #[test]
    fn logon_4624_enriched_fields_a04() {
        // A-04：4624 摘要带认证包/登录进程/提升令牌（哈希传递识别所需），type 9 + NTLM 形态
        let v = json!({"Event": {
            "System": {"EventID": 4624, "Channel": "Security", "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}}},
            "EventData": {"Data": [
                {"#attributes": {"Name": "TargetUserName"}, "#text": "svc"},
                {"#attributes": {"Name": "LogonType"}, "#text": "9"},
                {"#attributes": {"Name": "AuthenticationPackageName"}, "#text": "NTLM"},
                {"#attributes": {"Name": "LogonProcessName"}, "#text": "seclogo"},
                {"#attributes": {"Name": "ElevatedToken"}, "#text": "%%1842"}
            ]}
        }});
        let ev = ev_of(v);
        assert!(ev.summary.contains("auth=NTLM"), "摘要应含认证包：{}", ev.summary);
        assert!(ev.summary.contains("proc=seclogo"), "摘要应含登录进程：{}", ev.summary);
        assert!(ev.summary.contains("elevated"), "摘要应含提升令牌：{}", ev.summary);
    }

    #[test]
    fn rdp_client_1024_server_field() {
        let v = json!({"Event": {
            "System": {"EventID": 1024, "Channel": "Microsoft-Windows-TerminalServices-ClientActiveXCore/Operational"},
            "EventData": {"Data": [
                {"#attributes": {"Name": "Server"}, "#text": "192.168.1.20"}
            ]}
        }});
        let ev = ev_of(v);
        // A-05：Server 是出站目标，不进 ip（入站源）列——防 correlate/引擎方向反转；
        // 目标仍在 summary 可见。
        assert_eq!(ev.ip, None, "出站 RDP 目标不应进入源 IP 列");
        assert!(ev.summary.contains("RDP 客户端连接") && ev.summary.contains("192.168.1.20"));
    }

    #[test]
    fn mssql_suspicious_statement_flagged() {
        let v = json!({"Event": {
            "System": {"EventID": 33905, "Provider": {"#attributes": {"Name": "MSSQLSERVER"}}, "Channel": "Application"},
            "EventData": {"Data": [
                {"#attributes": {"Name": "Ms_cmdNewOld"}, "#text": "EXEC master..xp_cmdshell 'whoami'"}
            ]}
        }});
        let ev = ev_of(v);
        assert!(ev.summary.contains("⚠ MSSQL 可疑语句"), "实际：{}", ev.summary);
        assert!(ev.summary.contains("xp_cmdshell"));
        // 正常 SQL 不标记
        let ok = json!({"Event": {
            "System": {"EventID": 33905, "Provider": {"#attributes": {"Name": "MSSQLSERVER"}}, "Channel": "Application"},
            "EventData": {"Data": [
                {"#attributes": {"Name": "Ms_cmdNewOld"}, "#text": "SELECT 1"}
            ]}
        }});
        let ev2 = ev_of(ok);
        assert!(!ev2.summary.contains("⚠"));
    }
}
