//! Linux 采集器（HW_getlog）result.linux 解析：{"<类别>": [ {八字段统一 schema}, … ]}
//! 类别：UserLoginInfo/AccountAudit/CronJobsInfo/HostInfo/StartUpInfo/authorized_keysFileInfo/
//!       CommandHistory/NetworkConnectionInfo/ProcessesInfo/LinuxFilesinfo/ServiceFilesInfo

use chrono::{Datelike, NaiveDateTime};
use serde_json::Value;

#[derive(Debug, Clone, serde::Serialize)]
pub struct LinuxEvent {
    pub source: String, // 类别名，如 UserLoginInfo
    pub kind: String,   // type 字段，如 publickey / Webshell / cron
    pub time: i64,      // unix 秒（无效/零时 → 0）
    pub hostname: String,
    pub user: Option<String>,
    pub ip: Option<String>,
    pub path: String,
    pub content: String,
    pub summary: String,
}

/// RFC3339 截断变体（采集器输出 2026-10-12T14:14:09 / …Z / …+08:00；零值 0001-01-01 → 0）
pub fn parse_time(raw: &str) -> i64 {
    let raw = raw.trim();
    if raw.is_empty() {
        return 0;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) {
        return if dt.year() >= 1970 { dt.timestamp() } else { 0 };
    }
    let cut = raw.split_once('.').map(|(h, _)| h).unwrap_or(raw);
    let cut = cut.trim_end_matches('Z').split_once('+').map(|(h, _)| h).unwrap_or(cut);
    for fmt in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(cut, fmt) {
            if dt.year() < 1970 {
                return 0;
            }
            return dt.and_utc().timestamp();
        }
    }
    0
}

fn cut(s: &str, max: usize) -> String {
    let one_line = s.replace(['\n', '\r'], " ⏎ ");
    if one_line.chars().count() <= max {
        one_line
    } else {
        let t: String = one_line.chars().take(max).collect();
        format!("{t}…")
    }
}

/// crypt 哈希脱敏（SEC-05）：`$6$salt$hash`/`$y$j9T$...` 形态整段替换为算法标识——
/// 旧采集包/legacy ShadowMap 全文曾带哈希入库并进 LLM prompt（不可撤回外带第三方 API）。
/// 覆盖 shadow 行与散落文本两种形态
pub(crate) fn mask_crypt(s: &str) -> String {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        // $id$[rounds=n$]salt$hash：算法标识后跟 1~3 个 $ 分段（yescrypt $y$cost$salt$hash 四段形态；
        // 分段字母表含 '=' 容纳 rounds=n；替换串 "$id$…" 的 … 不在字母表内，不会再次命中）
        regex::Regex::new(r"\$[0-9a-zA-Z]{1,3}(?:\$[0-9a-zA-Z./=]+){1,3}")
            .expect("crypt 脱敏正则")
    });
    re.replace_all(s, |c: &regex::Captures| {
        let algo = c.get(0).unwrap().as_str().split('$').nth(1).unwrap_or("").to_string();
        format!("${algo}$…")
    })
    .into_owned()
}

pub struct HostSummary {
    pub hostname: String,
    pub os: Option<String>,
    pub listen: Vec<String>,
}

/// result.linux 文本 → (事件列表, 主机摘要)
pub fn parse(text: &str) -> (Vec<LinuxEvent>, HostSummary) {
    parse_value(serde_json::from_str::<Value>(text).ok())
}

/// 已解析的 result.linux JSON 树 → 事件（GA-D1：上传主路径 from_reader 后直接喂入，免整文本缓冲；
/// None/非对象与旧 parse 同口径空结果——result.linux 之外的杂散 .json 混包不阻断上传）
pub fn parse_value(v: Option<Value>) -> (Vec<LinuxEvent>, HostSummary) {
    let mut host = HostSummary { hostname: String::new(), os: None, listen: Vec::new() };
    let Some(v) = v else {
        return (Vec::new(), host);
    };
    let Some(obj) = v.as_object() else {
        return (Vec::new(), host);
    };

    let mut out = Vec::new();
    for (source, arr) in obj {
        let Some(items) = arr.as_array() else { continue };
        for item in items.iter().filter_map(|x| x.as_object()) {
            let get = |k: &str| item.get(k).and_then(Value::as_str).unwrap_or_default();
            let kind = get("type").to_string();
            let path = get("path").to_string();
            // SEC-05：账户审计内容摄入即脱敏（legacy ShadowMap 全文曾带 crypt 哈希入库）
            let content = if source == "AccountAudit" { mask_crypt(get("content")) } else { get("content").to_string() };
            let user = get("user");
            let hostname = get("hostname").to_string();
            let time = parse_time(get("time"));
            if hostname.is_empty() && host.hostname.is_empty() {
                host.hostname = hostname.clone();
            }

            // 主机摘要（HostInfo 内提取）
            if source == "HostInfo" {
                match kind.as_str() {
                    "Hostname" => host.hostname = content.trim().to_string(),
                    "OS" => host.os = Some(content.lines().next().unwrap_or("").to_string()),
                    "Listen" => host.listen.push(cut(&content, 160)),
                    _ => {}
                }
            }

            let (ip, summary) = summarize(source, &kind, &path, &content, user, get("pid"), get("ppid"));
            out.push(LinuxEvent {
                source: source.clone(),
                kind,
                time,
                hostname,
                user: if user.is_empty() { None } else { Some(user.to_string()) },
                ip,
                path,
                content,
                summary,
            });
        }
    }
    (out, host)
}

pub(crate) fn summarize(
    source: &str,
    kind: &str,
    path: &str,
    content: &str,
    user: &str,
    pid: &str,
    ppid: &str,
) -> (Option<String>, String) {
    let method = match kind {
        "publickey" => "公钥",
        "password" => "密码",
        k => k,
    };
    match source {
        "UserLoginInfo" => {
            let ok = content.contains("Accepted");
            let ip = if path.is_empty() { None } else { Some(path.to_string()) };
            (
                ip.clone(),
                format!("SSH 登录{}（{method}）{user} ← {}", if ok { "成功" } else { "失败" }, ip.as_deref().unwrap_or("-")),
            )
        }
        "AccountAudit" => {
            let name = match kind {
                "PasswdMap" => "passwd 映射",
                "ShadowMap" => "shadow",
                "RootAccounts" => "root 账户",
                "LoginUsers" => "可登录用户",
                "RecentChanges" => "关键文件近期变更",
                k => k,
            };
            // SEC-05：summary 防御性再脱敏（旧批次/其他路径进来的哈希不进检索与 LLM 证据节）
            (None, format!("账户审计·{name} {}", cut(&mask_crypt(content), 200)))
        }
        "CronJobsInfo" => (None, format!("计划任务 {path} {}", cut(content, 200))),
        "HostInfo" => {
            let name = match kind {
                "Hostname" => "主机名",
                "OS" => "操作系统",
                "Uptime" => "运行时长",
                "Listen" => "端口监听",
                k => k,
            };
            (None, format!("主机信息·{name} {}", cut(content, 160)))
        }
        "StartUpInfo" => (None, format!("启动项 {path} {}", cut(content, 120))),
        "authorized_keysFileInfo" => (None, format!("授权公钥（{user}）{}", cut(content, 200))),
        "CommandHistory" => (None, format!("命令历史（{user}）{}", cut(content, 200))),
        "NetworkConnectionInfo" => (None, format!("网络连接 {}", cut(content, 160))),
        "ProcessesInfo" => (None, format!("进程 pid={pid} ppid={ppid} {}", cut(content, 200))),
        "LinuxFilesinfo" => {
            if kind == "Webshell" {
                (None, format!("⚠ Webshell 检出 {path}（{user}）"))
            } else {
                (None, format!("文件扫描·{kind} {path}"))
            }
        }
        "ServiceFilesInfo" => (None, format!("服务文件 {path} {}", cut(content, 160))),
        _ => (None, format!("{source}·{method} {path} {}", cut(content, 160))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_variants() {
        assert_eq!(parse_time("2026-09-21T14:53:01.548+08:00"), parse_time("2026-09-21T06:53:01Z"));
        assert!(parse_time("2026-10-12T14:14:09") > 0);
        assert!(parse_time("2026-09-21T14:53:01.548173937Z") > 0);
        assert_eq!(parse_time("0001-01-01T00:00:00"), 0);
        assert_eq!(parse_time("1900-01-01T00:00:00"), 0);
        assert_eq!(parse_time(""), 0);
    }

    /// SEC-05：crypt 哈希脱敏——$id$salt$hash 形态整段替换为算法标识
    #[test]
    fn crypt_masking() {
        let shadow_line = "root:$6$xlkS0Q7g$H8jJvJmV5Q9wXyZabc.defGhIJKlMnOpQrStUvWxYz0123456789:19800:0:99999:7:::";
        let masked = mask_crypt(shadow_line);
        assert!(masked.contains("$6$…"), "{masked}");
        assert!(!masked.contains("H8jJvJmV"), "哈希本体不残留：{masked}");
        assert!(masked.starts_with("root:"), "账户名保留");
        // yescrypt / sha512-crypt rounds 变体
        let y = mask_crypt("svc:$y$j9T$salt1234$hashhashhashhash1234:19700::::::");
        assert!(y.contains("$y$…"), "{y}");
        assert!(!y.contains("hashhashhash"));
        // 普通文本不受影响
        assert_eq!(mask_crypt("价格 $5$ 优惠力度 300 元"), "价格 $5$ 优惠力度 300 元");
    }

    #[test]
    fn ssh_and_webshell_mapping() {
        let text = r#"{
          "UserLoginInfo": [
            {"hostname":"h","pid":"","ppid":"","user":"root","path":"1.2.3.4","type":"password","time":"2026-10-12T14:14:09","content":"SSH Login: Failed"},
            {"hostname":"h","pid":"","ppid":"","user":"shain","path":"10.0.0.1","type":"publickey","time":"2026-10-12T14:14:10Z","content":"SSH Login: Accepted"}
          ],
          "LinuxFilesinfo": [
            {"hostname":"h","pid":"","ppid":"","user":"www","path":"/var/www/sh.php","type":"Webshell","time":"2026-10-11T10:00:00","content":""}
          ],
          "HostInfo": [
            {"hostname":"h","pid":"","ppid":"","user":"","path":"","type":"Hostname","time":"","content":"k8s-master"}
          ]
        }"#;
        let (evs, host) = parse(text);
        assert_eq!(evs.len(), 4);
        assert_eq!(evs[0].ip.as_deref(), Some("1.2.3.4"));
        assert!(evs[0].summary.contains("失败") && evs[0].summary.contains("密码"));
        assert!(evs[1].summary.contains("成功") && evs[1].summary.contains("公钥"));
        assert!(evs[2].summary.contains("⚠ Webshell"));
        assert_eq!(host.hostname, "k8s-master");
    }
}
