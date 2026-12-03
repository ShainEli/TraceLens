//! MongoDB 解析器：mongod.log（结构化 JSON 日志）+ audit.log（审计日志，JSON Lines，Enterprise）。
//! mongod.log 实测格式（MongoDB 7 社区版）：22943/22944 连接行 attr.remote+connectionId（ctx=connN），
//! 认证成败 5286306/5286307 attr.client 直带 IP（慢查询等命令行无 IP——按 ctx 查连接映射归因）。
//! audit.log（Enterprise）：{"atype":"authenticate",...,"remote":{"ip":...},"result":...}——
//! createUser/dropDatabase 为后门/破坏取证锚点（社区版无审计；全量命令口径 --slowms=1 可代偿）。

use super::DatabaseEvent;
use chrono::DateTime;
use std::collections::HashMap;

pub struct MongoLogParser;
pub struct MongoAuditParser;

/// 单事件 content 截断（慢查询 attr.command 可能很大）
const CONTENT_CAP: usize = 4000;

impl super::SourceParser for MongoLogParser {
    fn source(&self) -> &'static str {
        "mongodb_log"
    }
    fn name(&self) -> &'static str {
        "MongoDB log"
    }
    fn detect(&self, fname: &str, sample: &str) -> bool {
        // mongod.log 行有 "msg"/"s" 字段；audit 行有 "atype"（先于本解析器注册的均不会撞车）
        (fname.to_ascii_lowercase().contains("mongod") && sample.contains("\"$date\""))
            || (sample.contains("\"$date\"") && sample.contains("\"msg\"") && sample.contains("\"s\""))
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        parse_mongod(lines)
    }
}

impl super::SourceParser for MongoAuditParser {
    fn source(&self) -> &'static str {
        "mongodb_audit"
    }
    fn name(&self) -> &'static str {
        "MongoDB audit"
    }
    fn detect(&self, fname: &str, sample: &str) -> bool {
        sample.contains("\"atype\"") || (fname.to_ascii_lowercase().contains("audit") && sample.contains("\"$date\""))
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        parse_audit(lines)
    }
}

fn cap(s: &str) -> String {
    s.chars().take(CONTENT_CAP).collect()
}

/// {"$date":"2026-10-25T02:00:00.123+00:00"} → unix 秒（RFC3339 带偏移，绝对时刻）
fn parse_date(v: &serde_json::Value) -> i64 {
    v.as_object()
        .and_then(|o| o.get("$date"))
        .and_then(|d| d.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.timestamp())
        .unwrap_or(0)
}

/// attr.client / attr.remote = "1.2.3.4:5678" → "1.2.3.4"（IPv6 [::1]:p 同形）
fn remote_ip(v: Option<&serde_json::Value>) -> Option<String> {
    let s = v?.as_str()?;
    let host = s.rsplit_once(':').map(|(h, _)| h).unwrap_or(s);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty()).then(|| host.to_string())
}

fn evt(kind: &str, time: i64, ip: Option<String>, user: Option<String>, service: Option<String>, summary: String, line: &str) -> DatabaseEvent {
    DatabaseEvent {
        source: "mongodb_log".into(),
        kind: kind.into(),
        time,
        ip,
        hostname: None,
        user,
        program: None,
        service,
        content: cap(line),
        summary,
    }
}

fn parse_mongod(lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
    let mut out = Vec::new();
    // connectionId → remote IP（22943 建立，22944 清除；慢查询等命令行 ctx=connN 据此归因）
    let mut conns: HashMap<String, String> = HashMap::new();
    for raw in lines {
        let line = raw.trim_end_matches(['\r', '\n']);
        if !line.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        let Some(obj) = v.as_object() else { continue };
        let time = parse_date(&v);
        let id = obj.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
        let ctx = obj.get("ctx").and_then(|x| x.as_str()).unwrap_or("");
        let msg = obj.get("msg").and_then(|x| x.as_str()).unwrap_or("");
        let attr = obj.get("attr");
        let sev = obj.get("s").and_then(|x| x.as_str()).unwrap_or("");
        match id {
            // 连接接受：建立 connN → IP 映射（实测 attr 键为 connectionId）
            22943 => {
                let ip = attr.and_then(|a| remote_ip(a.get("remote")));
                let conn_id = attr
                    .and_then(|a| a.get("connectionId").or_else(|| a.get("connId")))
                    .and_then(|x| x.as_i64());
                if let (Some(ip), Some(cid)) = (&ip, conn_id) {
                    conns.insert(format!("conn{cid}"), ip.clone());
                }
                if let Some(ip) = ip {
                    out.push(evt("connect", time, Some(ip.clone()), None, None, format!("连接接受 {ip}"), line));
                }
            }
            22944 => {
                let conn_id = attr
                    .and_then(|a| a.get("connectionId").or_else(|| a.get("connId")))
                    .and_then(|x| x.as_i64());
                if let Some(cid) = conn_id {
                    conns.remove(&format!("conn{cid}"));
                }
            }
            // 认证成功（7.x：5286306 "Successfully authenticated" attr.client；旧版 54900 无 client）
            5286306 | 54900 => {
                let user = attr.and_then(|a| a.get("user")).and_then(|x| x.as_str()).unwrap_or("");
                let db = attr.and_then(|a| a.get("db")).and_then(|x| x.as_str()).unwrap_or("");
                let ip = attr.and_then(|a| remote_ip(a.get("client"))).or_else(|| conns.get(ctx).cloned());
                out.push(evt("connect", time, ip, Some(user.into()), Some(db.into()), format!("认证成功 {user}@{db}"), line));
            }
            // 认证失败（7.x：5286307 "Failed to authenticate" attr.client；旧版 54901-3 "Authentication failed"）
            5286307 | 54901 | 54902 | 54903 => {
                let user = attr.and_then(|a| a.get("user")).and_then(|x| x.as_str()).unwrap_or("");
                let ip = attr.and_then(|a| remote_ip(a.get("client"))).or_else(|| conns.get(ctx).cloned());
                out.push(evt("auth_failed", time, ip, Some(user.into()), None, format!("认证失败 {user}"), line));
            }
            _ => {
                if msg == "Slow query" {
                    let ns = attr.and_then(|a| a.get("ns")).and_then(|x| x.as_str()).unwrap_or("");
                    let dur = attr.and_then(|a| a.get("durationMillis")).and_then(|x| x.as_i64()).unwrap_or(0);
                    // 首命令名（slowms 全量口径下 createUser/dropDatabase 等也走此通道，语义可见）
                    let cmd_name = attr
                        .and_then(|a| a.get("command"))
                        .and_then(|c| c.as_object())
                        .and_then(|o| o.keys().next())
                        .cloned()
                        .unwrap_or_default();
                    let ip = conns.get(ctx).cloned();
                    out.push(evt("query", time, ip, None, Some(ns.into()), format!("慢查询 {ns} {cmd_name} {dur}ms"), line));
                } else if msg == "dropDatabase" {
                    // 删库完成行（id 20336；20337/20338 为进度行、REPL oplog 行为噪声）
                    let db = attr.and_then(|a| a.get("db")).and_then(|x| x.as_str()).unwrap_or("");
                    let ip = conns.get(ctx).cloned();
                    out.push(evt("command", time, ip, None, Some(db.into()), format!("Drop database {db}"), line));
                } else if sev == "E" {
                    let head: String = msg.chars().take(100).collect();
                    let ip = conns.get(ctx).cloned();
                    out.push(evt("warn", time, ip, None, None, head, line));
                }
            }
        }
    }
    out
}

fn audit_evt(kind: &str, time: i64, ip: Option<String>, user: Option<String>, summary: String, line: &str) -> DatabaseEvent {
    DatabaseEvent {
        source: "mongodb_audit".into(),
        kind: kind.into(),
        time,
        ip,
        hostname: None,
        user,
        program: None,
        service: None,
        content: cap(line),
        summary,
    }
}

fn parse_audit(lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
    let mut out = Vec::new();
    for raw in lines {
        let line = raw.trim_end_matches(['\r', '\n']);
        if !line.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        let Some(obj) = v.as_object() else { continue };
        let time = parse_date(&v);
        let atype = obj.get("atype").and_then(|x| x.as_str()).unwrap_or("");
        let ip = obj
            .get("remote")
            .and_then(|r| r.get("ip"))
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let user = obj
            .get("user")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        match atype {
            "authenticate" => {
                let result = obj.get("result").and_then(|x| x.as_i64()).unwrap_or(0);
                let p_user = obj
                    .get("param")
                    .and_then(|p| p.get("user"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                if result != 0 {
                    let err = obj.get("errMsg").and_then(|x| x.as_str()).unwrap_or("");
                    out.push(audit_evt(
                        "auth_failed",
                        time,
                        ip,
                        Some(p_user.into()),
                        format!("认证失败 {p_user}（{err}）"),
                        line,
                    ));
                } else {
                    out.push(audit_evt("connect", time, ip, Some(p_user.into()), format!("认证成功 {p_user}"), line));
                }
            }
            "createUser" => {
                let names: Vec<String> = obj
                    .get("param")
                    .and_then(|p| p.get("users"))
                    .and_then(|u| u.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|u| u.get("user").and_then(|x| x.as_str()))
                            .map(|s| s.to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                out.push(audit_evt(
                    "event",
                    time,
                    ip,
                    user.clone(),
                    format!("创建用户 {}（后门嫌疑）", names.join(",")),
                    line,
                ));
            }
            "dropDatabase" => {
                let db = obj.get("param").and_then(|p| p.get("db")).and_then(|x| x.as_str()).unwrap_or("");
                out.push(audit_evt("command", time, ip, user.clone(), format!("删除数据库 {db}"), line));
            }
            "shutdown" => out.push(audit_evt("warn", time, ip, user.clone(), "数据库关闭".into(), line)),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::SourceParser;

    fn logline(id: i64, ctx: &str, msg: &str, attr: &str) -> String {
        format!(r#"{{"t":{{"$date":"2026-10-25T02:00:00.123+00:00"}},"s":"I","c":"ACCESS","id":{id},"ctx":"{ctx}","msg":"{msg}","attr":{attr}}}"#)
    }

    #[test]
    fn mongod_conn_map_and_auth() {
        // 7.x 实测：认证行 attr.client 直带 IP；旧版 54902 走 ctx 查连接映射
        let lines = vec![
            logline(22943, "listener", "Connection accepted", r#"{"remote":"172.20.0.68:51234","connectionId":12,"connectionCount":1}"#),
            logline(5286307, "conn13", "Failed to authenticate", r#"{"client":"172.20.0.68:51240","user":"root","db":"admin","error":"AuthenticationFailed: SCRAM authentication failed","result":18}"#),
            logline(5286306, "conn12", "Successfully authenticated", r#"{"client":"172.20.0.68:51241","mechanism":"SCRAM-SHA-256","user":"root","db":"admin"}"#),
            logline(54902, "conn12", "Authentication failed", r#"{"user":"root2","db":"admin","error":"AuthenticationFailed"}"#),
        ];
        let out = parse_mongod(&mut lines.into_iter());
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].kind, "connect");
        assert_eq!(out[0].ip.as_deref(), Some("172.20.0.68"));
        assert_eq!(out[1].kind, "auth_failed");
        assert_eq!(out[1].ip.as_deref(), Some("172.20.0.68")); // attr.client 直取
        assert_eq!(out[1].user.as_deref(), Some("root"));
        assert_eq!(out[2].kind, "connect");
        assert_eq!(out[2].service.as_deref(), Some("admin"));
        assert_eq!(out[3].kind, "auth_failed");
        assert_eq!(out[3].ip.as_deref(), Some("172.20.0.68")); // 旧版 ctx=conn12 → 映射
    }

    #[test]
    fn mongod_slow_query_and_ended() {
        let lines = vec![
            logline(22943, "listener", "Connection accepted", r#"{"remote":"172.20.0.68:51240","connectionId":7,"connectionCount":1}"#),
            r#"{"t":{"$date":"2026-10-25T02:00:05.000+00:00"},"s":"I","c":"COMMAND","id":51803,"ctx":"conn7","msg":"Slow query","attr":{"type":"command","ns":"victimdata.big","appName":"mongosh 2.13.0","command":{"find":"big","sort":{"x":-1}},"durationMillis":318}}"#.into(),
            logline(22944, "conn7", "Connection ended", r#"{"remote":"172.20.0.68:51240","connectionId":7,"connectionCount":0}"#),
        ];
        let out = parse_mongod(&mut lines.into_iter());
        assert_eq!(out.len(), 2); // ended 不产事件
        let slow = out.iter().find(|e| e.kind == "query").unwrap();
        assert_eq!(slow.service.as_deref(), Some("victimdata.big"));
        assert!(slow.summary.contains("318ms"));
        assert_eq!(slow.ip.as_deref(), Some("172.20.0.68")); // ctx=conn7 归因
    }

    #[test]
    fn mongod_dropdb_and_errors() {
        let lines = vec![
            logline(22943, "listener", "Connection accepted", r#"{"remote":"172.20.0.68:51240","connectionId":7,"connectionCount":1}"#),
            logline(20337, "conn7", "dropDatabase - starting", r#"{"db":"victimdata"}"#),
            logline(20336, "conn7", "dropDatabase", r#"{"db":"victimdata","numCollectionsDropped":1}"#),
            r#"{"t":{"$date":"2026-10-24T18:15:18.497+00:00"},"s":"I","c":"REPL","id":7360105,"ctx":"conn7","msg":"Wrote oplog entry for dropDatabase","attr":{"namespace":"victimdata.$cmd"}}"#.into(),
            r#"{"t":{"$date":"2026-10-24T18:15:19.000+00:00"},"s":"E","c":"NETWORK","id":1,"ctx":"conn7","msg":"Some error"}"#.into(),
        ];
        let out = parse_mongod(&mut lines.into_iter());
        assert_eq!(out.len(), 3); // 进度行/oplog 行跳过；E 级别 → warn
        let drop = out.iter().find(|e| e.kind == "command").unwrap();
        assert!(drop.summary.contains("victimdata"));
        assert_eq!(drop.ip.as_deref(), Some("172.20.0.68"));
        assert!(drop.content.contains("\"msg\":\"dropDatabase\""));
        assert!(out.iter().any(|e| e.kind == "warn"));
    }

    #[test]
    fn audit_auth_create_drop() {
        let lines = vec![
            r#"{"atype":"authenticate","ts":{"$date":"2026-10-25T02:00:01.000+00:00"},"local":{"ip":"172.20.0.24","port":27017},"remote":{"ip":"172.20.0.68","port":51234},"user":"root@admin","errCode":18,"errMsg":"Authentication failed","result":18,"param":{"user":"root","db":"admin","mechanism":"SCRAM-SHA-256"}}"#.into(),
            r#"{"atype":"authenticate","ts":{"$date":"2026-10-25T02:00:02.000+00:00"},"local":{"ip":"172.20.0.24","port":27017},"remote":{"ip":"172.20.0.68","port":51235},"user":"root@admin","result":0,"param":{"user":"root","db":"admin"}}"#.into(),
            r#"{"atype":"createUser","ts":{"$date":"2026-10-25T02:00:03.000+00:00"},"local":{"ip":"172.20.0.24","port":27017},"remote":{"ip":"172.20.0.68","port":51235},"user":"root@admin","param":{"users":[{"user":"svc_mongo","db":"admin","roles":[{"role":"root","db":"admin"}]}]},"result":0}"#.into(),
            r#"{"atype":"dropDatabase","ts":{"$date":"2026-10-25T02:00:04.000+00:00"},"local":{"ip":"172.20.0.24","port":27017},"remote":{"ip":"172.20.0.68","port":51235},"user":"root@admin","param":{"db":"victimdata"},"result":0}"#.into(),
        ];
        let out = parse_audit(&mut lines.into_iter());
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].kind, "auth_failed");
        assert_eq!(out[0].ip.as_deref(), Some("172.20.0.68"));
        assert_eq!(out[1].kind, "connect");
        let create = &out[2];
        assert_eq!(create.kind, "event");
        assert!(create.summary.contains("svc_mongo"));
        assert!(create.content.contains("\"atype\":\"createUser\""));
        assert_eq!(out[3].kind, "command");
        assert!(out[3].summary.contains("victimdata"));
    }

    #[test]
    fn detect_mongo_signatures() {
        let mongod = r#"{"t":{"$date":"2026-10-25T02:00:00.123+00:00"},"s":"I","c":"NETWORK","id":22943,"ctx":"listener","msg":"connection accepted","attr":{"remote":"1.2.3.4:5"}}"#;
        assert!(super::MongoLogParser.detect("mongod.log", mongod));
        assert!(super::MongoLogParser.detect("x.log", mongod));
        let audit = r#"{"atype":"authenticate","ts":{"$date":"2026-10-25T02:00:01.000+00:00"},"remote":{"ip":"1.2.3.4"}}"#;
        assert!(super::MongoAuditParser.detect("audit.log", audit));
        assert!(!super::MongoLogParser.detect("audit.log", audit)); // audit 无 msg/s 字段不误抢
    }
}
