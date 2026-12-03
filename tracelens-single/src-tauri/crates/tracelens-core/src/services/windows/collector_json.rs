//! Get-Logs-Tool 采集器 JSON 解析：{"<类别>": [ {…}, … ]}
//! 事件型 JSON（PowerShell/Security/RDP/MSSQL/ConsoleHost/UserCheck/RDPClient/Install/
//! TaskSchedule/download/LastActivity）映射为 WinEvent；
//! 快照型（Services/ProcessInfo/NetworkConnections/SystemInformation/BrowseHistory）由调用方记录跳过。

use chrono::{Local, NaiveDateTime};
use serde_json::{Map, Value};

use super::evtx_service::WinEvent;

/// 快照型文件：返回跳过说明；None = 事件型
pub fn snapshot_kind(file_name: &str) -> Option<&'static str> {
    match file_name.to_ascii_lowercase().as_str() {
        "processinfo.json" => Some("进程快照"),
        "network_connections.json" => Some("网络连接快照"),
        "systeminformation.json" => Some("主机信息"),
        "browsehistory.json" => Some("浏览器历史"),
        "services.json" => Some("服务清单快照"),
        _ => None,
    }
}

fn ts(raw: &str) -> i64 {
    let raw = raw.trim();
    if raw.is_empty() {
        return 0;
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(raw, fmt) {
            return dt.and_local_timezone(Local).single().map(|d| d.timestamp()).unwrap_or(0);
        }
    }
    0
}

fn ev(file: &str, item: &Map<String, Value>, event_id: i64, summary: String) -> WinEvent {
    WinEvent {
        source_file: file.to_string(),
        record_id: 0,
        time: str_f(item, &["Time", "InstallTime", "StartTime"]).map(|v| ts(&v)).unwrap_or(0),
        event_id,
        provider: "Get-Logs-Tool".into(),
        channel: channel_of(file).into(),
        level: 0,
        computer: String::new(),
        login_type: None,
        user: str_f(item, &["User", "Account", "OriginalUser"]).filter(|v| !v.is_empty()),
        ip: str_f(item, &["IP", "IpAddress", "RemoteAddress"]).filter(|v| !v.is_empty()),
        data_json: Value::Object(item.clone()).to_string(),
        summary,
    }
}

fn channel_of(file: &str) -> &'static str {
    match file.to_ascii_lowercase().as_str() {
        "powershell.json" => "PowerShell",
        "security.json" => "Security",
        "rdp.json" => "RDP",
        "mssql.json" => "MSSQL",
        "consolehost_history.json" => "ConsoleHost",
        "usercheck.json" => "UserCheck",
        "rdpclient.json" => "RDPClient",
        "installlog.json" => "Install",
        "taskschedule.json" => "TaskSchedule",
        "download.json" => "Download",
        "lastactivity.json" => "LastActivity",
        _ => "Collector",
    }
}

fn str_f(item: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        match item.get(*k) {
            Some(Value::String(s)) if !s.trim().is_empty() => return Some(s.clone()),
            Some(Value::Number(n)) => return Some(n.to_string()),
            _ => {}
        }
    }
    None
}

fn num_id(item: &Map<String, Value>, keys: &[&str]) -> i64 {
    str_f(item, keys).and_then(|v| v.parse().ok()).unwrap_or(0)
}

fn cut(s: String, max: usize) -> String {
    if s.chars().count() <= max {
        s
    } else {
        let t: String = s.chars().take(max).collect();
        format!("{t}…")
    }
}

/// 采集器 JSON 文本 → WinEvent 列表（无法解析时返回空）
pub fn parse(file_name: &str, text: &str) -> Vec<WinEvent> {
    parse_value(file_name, serde_json::from_str::<Value>(text).ok())
}

/// 已解析的采集器 JSON 树 → WinEvent（GA-D1：上传主路径 from_reader 后直接喂入，免整文本缓冲；
/// None 与旧 parse 同口径空结果。取根对象里的第一个数组（{"PowerShell":[…]} 等），所有权移动不再整树 clone）
pub fn parse_value(file_name: &str, v: Option<Value>) -> Vec<WinEvent> {
    let items = match v {
        Some(Value::Object(o)) => match o.into_values().find(|x| x.is_array()) {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };

    let mut out = Vec::with_capacity(items.len());
    for item in items.iter().filter_map(|x| x.as_object()) {
        let f = file_name.to_ascii_lowercase();
        let summary = match f.as_str() {
            "powershell.json" => {
                let id = num_id(item, &["EventId"]);
                let mut s = format!("[PS {id}] {}", str_f(item, &["HostApplication"]).unwrap_or_default());
                if let Some(sb) = str_f(item, &["ScriptBlock"]) {
                    if !sb.is_empty() {
                        s.push_str(&format!(" | {}", cut(sb, 200)));
                    }
                }
                Some(ev(file_name, item, id, cut(s, 400)))
            }
            "rdp.json" => {
                let s = format!(
                    "RDP 登录成功 user={} ip={}",
                    str_f(item, &["User"]).unwrap_or("-".into()),
                    str_f(item, &["IP"]).unwrap_or("-".into())
                );
                Some(ev(file_name, item, 1149, s))
            }
            "consolehost_history.json" => {
                let cmd = str_f(item, &["ScriptBlock", "Command", "History"]).unwrap_or_default();
                Some(ev(file_name, item, 0, cut(format!("控制台历史: {cmd}"), 400)))
            }
            "usercheck.json" => Some(ev(
                file_name,
                item,
                0,
                format!(
                    "用户检查 {}（{}，{}，{}，Clone={}，Hidden={}）",
                    str_f(item, &["User"]).unwrap_or_default(),
                    str_f(item, &["User_info"]).unwrap_or_default(),
                    str_f(item, &["Groups"]).unwrap_or_default(),
                    str_f(item, &["Enabled"]).unwrap_or_default(),
                    str_f(item, &["Clone"]).unwrap_or_default(),
                    str_f(item, &["Hidden"]).unwrap_or_default(),
                ),
            )),
            "rdpclient.json" => Some(ev(
                file_name,
                item,
                num_id(item, &["CommonId"]),
                format!("RDP 客户端连接 → {}", str_f(item, &["IP", "ServerName"]).unwrap_or_default()),
            )),
            "installlog.json" => Some(ev(
                file_name,
                item,
                num_id(item, &["CommonId"]),
                format!(
                    "安装服务 {} bin={}（{}，{}，{}）",
                    str_f(item, &["Service"]).unwrap_or_default(),
                    str_f(item, &["Path"]).unwrap_or_default(),
                    str_f(item, &["Type"]).unwrap_or_default(),
                    str_f(item, &["StartTpye", "StartType"]).unwrap_or_default(),
                    str_f(item, &["Account"]).unwrap_or_default(),
                ),
            )),
            "taskschedule.json" => Some(ev(
                file_name,
                item,
                0,
                format!(
                    "计划任务 {} → {}（hidden={}）",
                    str_f(item, &["TaskName"]).unwrap_or_default(),
                    str_f(item, &["FilePath"]).unwrap_or_default(),
                    str_f(item, &["IsHidden"]).unwrap_or_default()
                ),
            )),
            "download.json" => Some(ev(
                file_name,
                item,
                0,
                format!(
                    "下载[{}] {} → {}",
                    str_f(item, &["BrowserName"]).unwrap_or_default(),
                    str_f(item, &["URL"]).unwrap_or_default(),
                    str_f(item, &["TargetPath"]).unwrap_or_default()
                ),
            )),
            "lastactivity.json" => Some(ev(
                file_name,
                item,
                0,
                format!(
                    "{}: {}",
                    str_f(item, &["Action"]).unwrap_or_default(),
                    str_f(item, &["FilePath", "FileName"]).unwrap_or_default()
                ),
            )),
            // Security/MSSQL/未知格式：通用键值摘要（EventId 若存在则保留）
            _ => {
                let kv: Vec<String> = item
                    .iter()
                    .filter(|(_, v)| v.as_str().map(|s| !s.is_empty() && s.len() < 80).unwrap_or(false))
                    .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or_default()))
                    .collect();
                let id = num_id(item, &["EventId", "CommonId"]);
                Some(ev(file_name, item, id, cut(kv.join(" "), 300)))
            }
        };
        if let Some(e) = summary {
            out.push(e);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powershell_mapping() {
        let text = r#"{"PowerShell":[{"EventId":"400","HostApplication":"powershell.exe -Command whoami","ScriptBlock":"","Time":"2026-10-13 21:39:48"}]}"#;
        let evs = parse("PowerShell.json", text);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].event_id, 400);
        assert!(evs[0].summary.contains("whoami"));
        assert!(evs[0].time > 0);
    }

    #[test]
    fn rdp_client_and_install() {
        let rc = parse("RDPClient.json", r#"{"RDPClient":[{"CommonId":"1024","IP":"10.0.0.8","Time":"2026-10-13 22:07:50"}]}"#);
        assert_eq!(rc[0].event_id, 1024);
        assert_eq!(rc[0].ip.as_deref(), Some("10.0.0.8"));

        let inst = parse(
            "InstallLog.json",
            r#"{"Install":[{"Account":"LocalSystem","CommonId":"7045","Path":"C:\\x\\svc.exe","Service":"Sneaky","StartTpye":"自动启动","Time":"2026-10-13 19:26:00","Type":"用户模式服务"}]}"#,
        );
        assert_eq!(inst[0].event_id, 7045);
        assert!(inst[0].summary.contains("Sneaky"));
        assert_eq!(inst[0].user.as_deref(), Some("LocalSystem"));
    }

    #[test]
    fn snapshot_and_unknown() {
        assert_eq!(snapshot_kind("ProcessInfo.json"), Some("进程快照"));
        assert!(snapshot_kind("PowerShell.json").is_none());
        // 未知格式走通用映射，不 panic
        let evs = parse("Whatever.json", r#"{"X":[{"EventId":"4688","Foo":"bar","Time":"2026-10-13 01:02:03"}]}"#);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].event_id, 4688);
        assert!(evs[0].summary.contains("Foo=bar"));
    }
}
