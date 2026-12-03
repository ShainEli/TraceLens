//! Oracle 日志解析器：listener.log（CONNECT_DATA 轻量括号扫描，无新依赖）+ alert.log（ORA- 行抓取）。
//! 时间无时区 → 按本机时区解释（与 IIS 同语义；测试期望值同规则生成，跨时区可移植）。

use super::DatabaseEvent;
use chrono::{Local, NaiveDateTime};

pub struct ListenerParser;
pub struct AlertParser;

impl super::SourceParser for ListenerParser {
    fn source(&self) -> &'static str {
        "oracle_listener"
    }
    fn name(&self) -> &'static str {
        "Oracle listener.log"
    }
    fn detect(&self, fname: &str, sample: &str) -> bool {
        let f = fname.to_ascii_lowercase();
        f.contains("listener") || sample.contains("CONNECT_DATA") || sample.contains("* establish *")
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        lines.filter_map(|l| parse_listener_line(&l)).collect()
    }
}

impl super::SourceParser for AlertParser {
    fn source(&self) -> &'static str {
        "oracle_alert"
    }
    fn name(&self) -> &'static str {
        "Oracle alert.log"
    }
    fn detect(&self, fname: &str, sample: &str) -> bool {
        let f = fname.to_ascii_lowercase();
        f.starts_with("alert") || (sample.contains("ORA-") && !sample.contains("CONNECT_DATA"))
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        parse_alert(lines)
    }
}

/// 顶层命名段：(NAME (payload))…（深度扫描；` * ` 分隔符不含括号，不影响）
fn top_segments(line: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = line.chars().collect();
    let mut segs = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '(' {
            let mut j = i + 1;
            let mut name = String::new();
            while j < chars.len() && chars[j] != '=' && chars[j] != ')' {
                name.push(chars[j]);
                j += 1;
            }
            if j < chars.len() && chars[j] == '=' {
                let mut depth = 1;
                let mut k = j + 1;
                let start = k;
                while k < chars.len() {
                    if chars[k] == '(' {
                        depth += 1;
                    } else if chars[k] == ')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    k += 1;
                }
                segs.push((name.trim().to_string(), chars[start..k.min(chars.len())].iter().collect()));
                i = k + 1;
                continue;
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    segs
}

/// 段内叶子键值：KEY=VAL，VAL 止于 '(' 或 ')'（TNS 值内不含括号）
fn pairs_in(payload: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = payload.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        // 找 KEY=VAL：KEY 为字母数字/下划线
        let key_start = i;
        while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
            i += 1;
        }
        if i > key_start && i < chars.len() && chars[i] == '=' {
            let key: String = chars[key_start..i].iter().collect();
            i += 1;
            let val_start = i;
            while i < chars.len() && chars[i] != '(' && chars[i] != ')' {
                i += 1;
            }
            let val: String = chars[val_start..i].iter().collect();
            out.push((key, val.trim().to_string()));
        } else {
            i = if i == key_start { i + 1 } else { i };
        }
    }
    out
}

fn seg_pairs(segs: &[(String, String)], name: &str) -> Vec<(String, String)> {
    segs.iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, p)| pairs_in(p))
        .unwrap_or_default()
}

fn pair<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.is_empty() && *v != "unknown")
}

/// 常见 TNS retcode → 失败含义（自研文案）
fn retcode_label(code: i32) -> &'static str {
    match code {
        12514 => "TNS:listener 当前无法识别请求的服务",
        12518 => "TNS:监听程序无法接受客户机连接",
        12525 => "TNS:监听程序尚未接收到客户的连接请求",
        12528 => "TNS:监听程序:所有适用例程都阻塞新连接",
        12535 => "TNS:操作超时",
        12537 => "TNS:连接已关闭",
        12541 => "TNS:无监听程序",
        12543 => "TNS:目标主机不存在",
        12545 => "因目标主机或对象不存在而连接失败",
        12560 => "TNS:协议适配器错误",
        12564 => "TNS:连接被客户机或目标主机中断",
        12570 => "TNS:数据包分析器失败",
        12170 => "TNS:连接超时",
        _ => "连接失败（未知 TNS 码，可查 Oracle 文档）",
    }
}

fn local_ts(naive: NaiveDateTime) -> Option<i64> {
    naive.and_local_timezone(Local).single().map(|d| d.timestamp())
}

/// listener 单行 → 事件；无 ADDRESS 且无 CONNECT_DATA 的注册/心跳行跳过
fn parse_listener_line(line: &str) -> Option<DatabaseEvent> {
    let line = line.trim_end_matches(['\r', '\n']).trim();
    if line.is_empty() {
        return None;
    }
    // 行格式：TIME * seg... * action * service * retcode（` * ` 分隔，段内不含该串）
    let parts: Vec<&str> = line.split(" * ").collect();
    if parts.len() < 3 {
        return None;
    }
    let time = NaiveDateTime::parse_from_str(parts[0].trim(), "%d-%b-%Y %H:%M:%S")
        .ok()
        .and_then(local_ts)
        .unwrap_or(0);
    let segs = top_segments(line);
    if segs.is_empty() {
        return None; // service_update 等无括号行不产事件
    }
    let cd = seg_pairs(&segs, "CONNECT_DATA");
    let addr = seg_pairs(&segs, "ADDRESS");
    let ip = pair(&addr, "HOST").map(String::from);
    let retcode: i32 = parts.last().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let program = pair(&cd, "PROGRAM").map(String::from);
    let summary = if retcode != 0 {
        format!(
            "establish 失败 retcode={retcode}（{}）program={}",
            retcode_label(retcode),
            program.as_deref().unwrap_or("-")
        )
    } else {
        format!(
            "establish 成功 service={} program={}",
            pair(&cd, "SERVICE_NAME").unwrap_or("-"),
            program.as_deref().unwrap_or("-")
        )
    };
    Some(DatabaseEvent {
        source: "oracle_listener".into(),
        kind: if retcode != 0 { "listener_error".into() } else { "listener_connect".into() },
        time,
        ip,
        hostname: pair(&cd, "HOST").map(String::from),
        user: pair(&cd, "USER").map(String::from),
        program,
        service: pair(&cd, "SERVICE_NAME").map(String::from),
        content: line.to_string(),
        summary,
    })
}

/// alert.log：ORA-\\d+ 行（截前后各 1 行上下文）；时间取本行/邻行可解析的行首时间，否则沿用最近已知时间
fn parse_alert(lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
    let mut out = Vec::new();
    let mut last_time: i64 = 0;
    let clean = |s: String| s.trim_end_matches(['\r', '\n']).to_string();
    // GA-D1 流式化：hits 索引物化 + get(i±1) 随机访问 → prev/cur/next 滑窗；
    // 时间取值优先级（cur→prev→next）与上下文拼装（prev\\ncur\\nnext）语义逐条不变
    let mut prev: Option<String> = None;
    let mut cur: Option<String> = lines.next().map(clean);
    while let Some(cur_line) = cur.take() {
        let next: Option<String> = lines.next().map(clean);
        if cur_line.contains("ORA-") {
            let time = [Some(&cur_line), prev.as_ref(), next.as_ref()]
                .iter()
                .filter_map(|l| l.and_then(|s| parse_alert_time(s)))
                .next()
                .unwrap_or(last_time);
            last_time = time;
            let mut content = String::new();
            if let Some(p) = &prev {
                content.push_str(p);
                content.push('\n');
            }
            content.push_str(&cur_line);
            if let Some(n) = &next {
                content.push('\n');
                content.push_str(n);
            }
            let ora = cur_line
                .split_whitespace()
                .find(|w| w.starts_with("ORA-"))
                .unwrap_or("ORA-?")
                .to_string();
            out.push(DatabaseEvent {
                source: "oracle_alert".into(),
                kind: "alert_ora".into(),
                time,
                ip: None,
                hostname: None,
                user: None,
                program: None,
                service: None,
                content: content.chars().take(2000).collect(),
                summary: format!("alert 报错 {ora}"),
            });
        }
        prev = Some(cur_line);
        cur = next;
    }
    out
}

/// alert 行首时间：ISO 变体（2026-10-19T16:57:31[.fff][+08:00]）或 ctime（Mon Oct 19 16:57:31 2026）
fn parse_alert_time(line: &str) -> Option<i64> {
    let t = line.trim();
    let iso = if t.len() >= 19 {
        let head: String = t.chars().take(19).collect();
        NaiveDateTime::parse_from_str(&head, "%Y-%m-%dT%H:%M:%S").ok()
    } else {
        None
    };
    iso.or_else(|| NaiveDateTime::parse_from_str(t, "%a %b %d %H:%M:%S %Y").ok())
        .or_else(|| NaiveDateTime::parse_from_str(t, "%a %b %e %H:%M:%S %Y").ok())
        .and_then(local_ts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_success_line() {
        let line = "19-OCT-2026 16:57:31 * (CONNECT_DATA=(SERVICE_NAME=orcl)(CID=(PROGRAM=python3)(HOST=atk)(USER=root))) * (ADDRESS=(PROTOCOL=tcp)(HOST=152.237.230.31)(PORT=44312)) * establish * orcl * 0";
        let ev = parse_listener_line(line).unwrap();
        assert_eq!(ev.kind, "listener_connect");
        assert_eq!(ev.ip.as_deref(), Some("152.237.230.31"));
        assert_eq!(ev.program.as_deref(), Some("python3"));
        assert_eq!(ev.service.as_deref(), Some("orcl"));
        assert_eq!(ev.hostname.as_deref(), Some("atk"));
        assert_eq!(ev.user.as_deref(), Some("root"));
        // 本机时区语义：期望值同规则生成
        let naive = NaiveDateTime::parse_from_str("2026-10-19 16:57:31", "%Y-%m-%d %H:%M:%S").unwrap();
        assert_eq!(ev.time, local_ts(naive).unwrap());
    }

    #[test]
    fn listener_failed_retcode_and_unknown_data() {
        let line = "19-OCT-2026 17:01:02 * (CONNECT_DATA=(SERVICE_NAME=CLDBExtension))(ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.8)(PORT=51000)) * establish * CLDBExtension * 12514";
        let ev = parse_listener_line(line).unwrap();
        assert_eq!(ev.kind, "listener_error");
        assert!(ev.summary.contains("retcode=12514") && ev.summary.contains("无法识别"));
        // <unknown connect data> 行仍取 IP
        let u = "19-OCT-2026 17:02:00 * <unknown connect data> * (ADDRESS=(PROTOCOL=tcp)(HOST=1.2.3.4)(PORT=9)) * establish * * 0";
        let ev2 = parse_listener_line(u).unwrap();
        assert_eq!(ev2.ip.as_deref(), Some("1.2.3.4"));
        assert!(ev2.program.is_none());
        // 注册行（无括号）跳过
        assert!(parse_listener_line("19-OCT-2026 17:03:00 * service_update * orcl * 0").is_none());
    }

    #[test]
    fn alert_ora_with_context() {
        let lines: Vec<String> = vec![
            "2026-10-19T16:58:10.123000+08:00".into(),
            "ORA-00600: internal error code, arguments: [kdsgrp1]".into(),
            "Errors in file /u01/diag/rdbms/orcl/orcl/trace/orcl_ora_1234.trc".into(),
            "plain line".into(),
        ];
        let evs = parse_alert(&mut lines.into_iter());
        assert_eq!(evs.len(), 1);
        let ev = &evs[0];
        assert_eq!(ev.kind, "alert_ora");
        assert!(ev.summary.contains("ORA-00600"));
        assert!(ev.content.contains("internal error") && ev.content.contains("Errors in file"));
        assert!(ev.time > 0, "应从邻行解析时间");
    }
}
