//! MySQL 日志解析器：general.log（会话感知归因）+ error.log（[MY-xxxxx] 行）。
//! general.log：`TS\t Id Cmd\tArgument`，Connect 行含 user@host（会话映射 → Query/Execute 归因 IP/用户/库）；
//! 无时间戳前缀的行为多行语句折行，回填当前语句。时间戳字面 Z 后缀按 UTC 解释。
//! 系统初始化会话（localhost/socket）的语句不入事件库——16 万行级启动噪声，
//! 且 help_topic 帮助文本内含 "Access denied for user" 等字样会造成规则误报（D1 实测数据集结论）。

use super::DatabaseEvent;
use chrono::NaiveDateTime;
use std::collections::HashMap;

pub struct GeneralParser;
pub struct ErrorParser;

/// 单事件 content 截断（含折行回填上限）
const CONTENT_CAP: usize = 4000;

impl super::SourceParser for GeneralParser {
    fn source(&self) -> &'static str {
        "mysql_general"
    }
    fn name(&self) -> &'static str {
        "MySQL general.log"
    }
    fn detect(&self, fname: &str, sample: &str) -> bool {
        // Cmd 列特征（id 右对齐 → " Query\t" 前必有空格）；表头 "Time  Id Command    Argument" 兜底
        sample.contains(" Query\t") || sample.contains(" Connect\t")
            || (fname.to_ascii_lowercase().contains("general") && sample.contains("Command"))
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        parse_general(lines)
    }
}

impl super::SourceParser for ErrorParser {
    fn source(&self) -> &'static str {
        "mysql_error"
    }
    fn name(&self) -> &'static str {
        "MySQL error.log"
    }
    fn detect(&self, _fname: &str, sample: &str) -> bool {
        // [MY-xxxxx] 错误码标记为 MySQL error log 独有签名
        sample.contains("[MY-")
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        parse_error(lines)
    }
}

/// general.log 时间戳：`2026-10-24T10:13:32.436813Z`（字面 Z → UTC）
fn parse_utc(head: &str) -> Option<i64> {
    let t = head.trim().trim_end_matches('Z');
    NaiveDateTime::parse_from_str(t, "%Y-%m-%dT%H:%M:%S%.f")
        .ok()
        .map(|n| n.and_utc().timestamp())
}

/// 本地系统会话判定（host 空/回环）
fn is_local(host: &str) -> bool {
    host.is_empty() || host == "localhost" || host == "127.0.0.1" || host == "::1"
}

fn parse_general(lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
    let mut out: Vec<DatabaseEvent> = Vec::new();
    // 线程 id → (user, host, db)：Connect 建立映射，语句行据此归因；Quit 清除
    let mut sessions: HashMap<String, (String, String, String)> = HashMap::new();
    let mut cur: Option<usize> = None; // 当前多行语句事件下标（折行回填）
    for raw in lines {
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            cur = None;
            continue;
        }
        let Some((head, rest)) = line.split_once('\t') else {
            // 服务重启横幅/表头（entrypoint 临时库初始化会产生多段）→ 会话表重置，不并入折行
            if line.contains("started with:") || line.starts_with("Tcp port:") || line.starts_with("Time ") {
                sessions.clear();
                cur = None;
                continue;
            }
            // 无前缀折行 → 回填当前语句
            if let Some(i) = cur {
                let c = &mut out[i].content;
                if c.chars().count() < CONTENT_CAP {
                    c.push('\n');
                    c.push_str(line.trim_end());
                }
            }
            continue;
        };
        let Some((id_cmd, arg)) = rest.split_once('\t') else {
            cur = None;
            continue; // 表头/残缺行
        };
        let time = parse_utc(head).unwrap_or(0);
        let Some((thread, cmd)) = id_cmd.trim().rsplit_once(' ') else {
            cur = None;
            continue;
        };
        let thread = thread.trim().to_string();
        match cmd {
            "Connect" => {
                cur = None;
                if let Some((user, ip)) = parse_denied(arg) {
                    sessions.remove(&thread);
                    out.push(DatabaseEvent {
                        source: "mysql_general".into(),
                        kind: "auth_failed".into(),
                        time,
                        ip: Some(ip.clone()),
                        hostname: None,
                        user: Some(user.clone()),
                        program: None,
                        service: None,
                        content: arg.to_string(),
                        summary: format!("认证失败 {user}@{ip}（密码错误）"),
                    });
                } else if let Some((user, host, db)) = parse_connect_session(arg) {
                    sessions.insert(thread, (user.clone(), host.clone(), db.clone()));
                    // 本地系统会话（root@localhost/Socket 启动噪声）不产事件，只留会话映射供语句过滤
                    if is_local(&host) {
                        continue;
                    }
                    let via = if arg.contains("Socket") { "Socket" } else { "TCP" };
                    out.push(DatabaseEvent {
                        source: "mysql_general".into(),
                        kind: "connect".into(),
                        time,
                        ip: if host.is_empty() { None } else { Some(host.clone()) },
                        hostname: None,
                        user: Some(user.clone()),
                        program: None,
                        service: if db.is_empty() { None } else { Some(db.clone()) },
                        content: arg.to_string(),
                        summary: format!(
                            "连接 {user}@{host} → {}（{via}）",
                            if db.is_empty() { "-" } else { db.as_str() }
                        ),
                    });
                }
            }
            "Query" | "Execute" => {
                // 无会话映射的线程为内部 bootstrap/日志截断前会话——语句不入库（9k 级初始化噪声）
                let Some((_, host, _)) = sessions.get(&thread) else {
                    cur = None;
                    continue;
                };
                // 本地系统会话语句不入库（启动噪声 + help 文本误报源）；
                // GA-D11 例外：仅保留 bootstrap 绝不出现的强攻击指标（INTO OUTFILE/DUMPFILE 落地、
                // LOAD_FILE 读取）——真实演练数据两轮校准：MySQL 8 初始化自带 7 条
                // CREATE USER/GRANT（mysql.sys 等系统账户）与 1 条 DROP DATABASE IF EXISTS test，
                // 宽关键词都会把噪声放进来
                let local = is_local(host);
                let stmt_txt = arg.trim();
                if local
                    && !["into outfile", "into dumpfile", "load_file("]
                        .iter()
                        .any(|k| stmt_txt.to_ascii_lowercase().contains(k))
                {
                    cur = None;
                    continue;
                }
                let (user, ip, db) = {
                    let (u, h, d) = sessions.get(&thread).unwrap();
                    (
                        Some(u.clone()),
                        Some(if local { "localhost".to_string() } else { h.clone() }),
                        if d.is_empty() { None } else { Some(d.clone()) },
                    )
                };
                let head_txt: String = stmt_txt.chars().take(80).collect();
                out.push(DatabaseEvent {
                    source: "mysql_general".into(),
                    kind: "query".into(),
                    time,
                    ip,
                    hostname: None,
                    user,
                    program: None,
                    service: db,
                    content: stmt_txt.chars().take(CONTENT_CAP).collect(),
                    summary: format!("{}{cmd} {head_txt}", if local { "[本地会话] " } else { "" }),
                });
                cur = Some(out.len() - 1);
            }
            "Init DB" => {
                // 协议级切库：更新会话库，不单独立事件（USE 语句以 Query 行呈现）
                if let Some(s) = sessions.get_mut(&thread) {
                    s.2 = arg.trim().to_string();
                }
                cur = None;
            }
            "Quit" => {
                sessions.remove(&thread);
                cur = None;
            }
            _ => {
                cur = None; // Prepare/Close stmt/Field list 等低取证价值命令
            }
        }
    }
    out
}

/// Connect 行 → (user, host, db)；形态：`root@172.20.0.66 on  using TCP/IP` / `root@localhost on mysql using Socket`
fn parse_connect_session(arg: &str) -> Option<(String, String, String)> {
    let head = arg.split_once(" on ").map(|(h, _)| h).unwrap_or(arg);
    let (u, h) = head.split_once('@')?;
    let db = arg
        .split_once(" on ")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .filter(|d| !d.is_empty() && *d != "using")
        .unwrap_or("")
        .to_string();
    Some((u.trim().to_string(), h.trim().to_string(), db))
}

/// `Access denied for user 'root'@'172.20.0.66' (using password: YES)` → (user, host)
fn parse_denied(arg: &str) -> Option<(String, String)> {
    let rest = arg.split("Access denied for user '").nth(1)?;
    let (u, r) = rest.split_once('\'')?;
    let h = r.trim_start().strip_prefix("@'")?.split('\'').next()?;
    if u.is_empty() || h.is_empty() {
        return None;
    }
    Some((u.to_string(), h.to_string()))
}

/// 剥一层 `[...]`：返回 (内容, 其后文本)；非该形态返回 (None, 原文)
fn bracket(r: &str) -> (Option<&str>, &str) {
    match r.strip_prefix('[').and_then(|x| x.split_once(']')) {
        Some((inner, tail)) => (Some(inner), tail),
        None => (None, r),
    }
}

/// error.log：`TS Id [Level] [MY-xxxxx] [Component] message`
fn parse_error(lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
    let mut out = Vec::new();
    for raw in lines {
        let line = raw.trim_end_matches(['\r', '\n']);
        let Some(sp) = line.find(' ') else { continue };
        let time = parse_utc(&line[..sp]).unwrap_or(0);
        if time == 0 {
            continue; // 表头/残留行
        }
        let mut rest = line[sp + 1..].trim_start();
        // 线程号 token（可缺）
        if let Some((t, r)) = rest.split_once(' ') {
            if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
                rest = r;
            }
        }
        // 依次剥 [Level] [MY-code] [Component]
        let (level, r2) = bracket(rest);
        let (code, r3) = bracket(r2);
        let (_component, msg) = bracket(r3);
        if level.is_none() && code.is_none() {
            continue;
        }
        let msg = msg.trim();
        let level = level.unwrap_or_default().to_ascii_lowercase();
        if let Some((user, ip)) = parse_denied(msg) {
            out.push(DatabaseEvent {
                source: "mysql_error".into(),
                kind: "auth_failed".into(),
                time,
                ip: Some(ip),
                hostname: None,
                user: Some(user),
                program: None,
                service: None,
                content: line.to_string(),
                summary: "认证失败（密码错误）".into(),
            });
            continue;
        }
        let code_tag = code.map(|c| format!("MY-{c} ")).unwrap_or_default();
        let head_txt: String = msg.chars().take(100).collect();
        out.push(DatabaseEvent {
            source: "mysql_error".into(),
            kind: level.clone(),
            time,
            ip: None,
            hostname: None,
            user: None,
            program: None,
            service: None,
            content: line.to_string(),
            summary: format!("MySQL [{level}] {code_tag}{head_txt}"),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::SourceParser as _;

    /// GA-D11：本地会话的强攻击指标语句保留（bootstrap 噪声仍滤除）
    #[test]
    fn general_local_dangerous_kept_noise_filtered() {
        let lines: Vec<String> = vec![
            "Time                 Id Command    Argument".into(),
            "2026-10-24T10:00:00.000000Z	    5 Connect	root@localhost on  using Socket".into(),
            "2026-10-24T10:00:01.000000Z	    5 Query	CREATE USER 'mysql.sys'@'localhost'".into(),
            "2026-10-24T10:00:02.000000Z	    5 Query	SHOW DATABASES".into(),
            "2026-10-24T10:00:03.000000Z	    5 Query	SELECT 'x' INTO OUTFILE '/var/lib/mysql-files/shell.php'".into(),
            "2026-10-24T10:00:04.000000Z	    5 Query	SELECT LOAD_FILE('/etc/passwd')".into(),
            "2026-10-24T10:00:05.000000Z	    5 Query	DROP DATABASE IF EXISTS test".into(),
        ];
        let evs = parse_general(&mut lines.into_iter());
        assert_eq!(evs.len(), 2, "仅强攻击指标入库：{evs:?}");
        assert!(evs.iter().all(|e| e.ip.as_deref() == Some("localhost")), "本地归因为 localhost：{evs:?}");
        assert!(evs[0].summary.contains("[本地会话]"), "{}", evs[0].summary);
        assert!(evs[0].content.contains("INTO OUTFILE"));
        assert!(evs[1].content.contains("LOAD_FILE"));
        assert!(!evs.iter().any(|e| e.content.contains("CREATE USER")), "bootstrap 建户噪声不入库");
        assert!(!evs.iter().any(|e| e.content.contains("SHOW DATABASES")), "普通本地查询不入库");
        assert!(!evs.iter().any(|e| e.content.contains("DROP DATABASE")), "初始化的 DROP DATABASE IF EXISTS test 不入库");
    }

    #[test]
    fn general_connect_query_denied_attribution() {
        let lines: Vec<String> = vec![
            "Time                 Id Command    Argument".into(),
            "2026-10-24T11:16:30.194435Z\t  110 Connect\troot@172.20.0.66 on  using TCP/IP".into(),
            "2026-10-24T11:16:30.194471Z\t  110 Connect\tAccess denied for user 'root'@'172.20.0.66' (using password: YES)".into(),
            "2026-10-24T11:16:35.100000Z\t  118 Connect\troot@172.20.0.66 on  using TCP/IP".into(),
            "2026-10-24T11:16:35.200000Z\t  118 Query\tSHOW DATABASES".into(),
            "2026-10-24T11:16:35.300000Z\t  118 Query\tUSE vulnapp".into(),
            "2026-10-24T11:16:36.000000Z\t  118 Quit".into(),
        ];
        let evs = parse_general(&mut lines.into_iter());
        // connect(尝试) + auth_failed + connect(成功) + query×2（Quit 不产事件）
        assert_eq!(evs.len(), 5, "{evs:?}");
        assert_eq!(evs[0].kind, "connect");
        assert_eq!(evs[1].kind, "auth_failed");
        assert_eq!(evs[1].ip.as_deref(), Some("172.20.0.66"));
        assert_eq!(evs[1].user.as_deref(), Some("root"));
        assert_eq!(evs[2].kind, "connect");
        // Query 归因到会话 IP；时间按 UTC 解释（2026-10-24T11:16:35.2Z）
        assert_eq!(evs[3].kind, "query");
        assert_eq!(evs[3].ip.as_deref(), Some("172.20.0.66"));
        assert_eq!(evs[3].user.as_deref(), Some("root"));
        assert_eq!(evs[3].time, 1792840595);
        assert_eq!(evs[4].summary, "Query USE vulnapp");
    }

    #[test]
    fn general_local_unmapped_filtered_and_folded_lines() {
        let lines: Vec<String> = vec![
            "2026-10-24T10:13:32.436886Z\t    6 Connect\troot@localhost on mysql using Socket".into(),
            "2026-10-24T10:13:32.500000Z\t    6 Query\tINSERT INTO help_topic (name) VALUES".into(),
            "('CURRENT_USER','Syntax: Access denied for user')".into(), // 折行（help 帮助文本）
            "2026-10-24T10:13:33.000000Z\t    7 Query\tSELECT 1".into(), // 无 Connect 会话（bootstrap）→ 丢弃
            "/usr/sbin/mysqld, Version: 8.4.13. started with:".into(), // 重启横幅 → 会话表重置
            "Tcp port: 3306  Unix socket: /tmp/x.sock".into(),
            "Time                 Id Command    Argument".into(),
            "2026-10-24T10:20:00.000000Z\t   12 Connect\twebapp@172.20.0.10 on vulnapp using TCP/IP".into(),
            "2026-10-24T10:20:01.000000Z\t   12 Query\tSELECT id FROM users WHERE id=1".into(),
            "  AND status='active'".into(), // 远程会话折行 → 回填
        ];
        let evs = parse_general(&mut lines.into_iter());
        // 本地会话/未映射会话语句均不入库；横幅重置后远程会话正常归因
        assert_eq!(evs.len(), 2, "{evs:?}");
        assert_eq!(evs[0].kind, "connect");
        assert_eq!(evs[0].ip.as_deref(), Some("172.20.0.10"));
        assert_eq!(evs[1].kind, "query");
        assert_eq!(evs[1].ip.as_deref(), Some("172.20.0.10"));
        assert_eq!(evs[1].service.as_deref(), Some("vulnapp"));
        assert!(evs[1].content.contains("AND status='active'"), "折行应回填：{}", evs[1].content);
    }

    #[test]
    fn error_log_levels_and_denied() {
        let lines: Vec<String> = vec![
            "2026-10-24T10:13:31.561954Z 0 [System] [MY-010116] [Server] /usr/sbin/mysqld (mysqld 8.4.13) starting as process 1".into(),
            "2026-10-24T11:16:30.194476Z 110 [Note] [MY-010926] [Server] Access denied for user 'root'@'172.20.0.66' (using password: YES)".into(),
            "2026-10-24T11:17:00.000000Z 7 [Warning] [MY-010119] [Server] Aborted connection 7 to db".into(),
            "plain line without structure".into(),
        ];
        let evs = parse_error(&mut lines.into_iter());
        assert_eq!(evs.len(), 3, "{evs:?}");
        assert_eq!(evs[0].kind, "system");
        assert_eq!(evs[1].kind, "auth_failed");
        assert_eq!(evs[1].ip.as_deref(), Some("172.20.0.66"));
        assert_eq!(evs[1].user.as_deref(), Some("root"));
        assert_eq!(evs[2].kind, "warning");
        assert!(evs[2].summary.contains("MY-010119"));
    }

    #[test]
    fn detect_signatures() {
        let g = "Time  Id Command\n2026-01-01T00:00:00Z\t  1 Query\tSELECT 1";
        assert!(GeneralParser.detect("general.log", g));
        assert!(GeneralParser.detect("x.log", g));
        let e = "2026-01-01T00:00:00Z 0 [System] [MY-010116] [Server] starting";
        assert!(ErrorParser.detect("error.log", e));
        assert!(!ErrorParser.detect("general.log", g));
        assert!(!GeneralParser.detect("error.log", e));
    }
}
