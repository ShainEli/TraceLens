//! postfix 解析器：mail.log（smtpd 行）。
//! 认证失败 `warning: host[ip]: SASL LOGIN authentication failed` → auth_failed；
//! `client=..[ip], sasl_method=.., sasl_username=..` → connect（认证成功）；
//! `connect from ..[ip]` → connect（TCP 首连锚点）；`NOQUEUE: reject` / `lost connection after AUTH` → warn。
//! 时间戳双格式：Debian rsyslog 实测 RFC3339（`2026-10-24T18:20:37.754721+00:00`，绝对时刻），
//! 传统 syslog（`Oct 25 18:00:01`）无年份/时区——按当前年推断、超当前+24h 回退一年、本机时区。
//! 泛化行 `warning: SASL authentication failure: Password verification failed`（无 IP）跳过——
//! 同一次失败的下一条 host[ip] 行才带归因与用户名。

use super::DatabaseEvent;
use chrono::{Datelike, Local, NaiveDateTime, Utc};

pub struct PostfixParser;

impl super::SourceParser for PostfixParser {
    fn source(&self) -> &'static str {
        "postfix"
    }
    fn name(&self) -> &'static str {
        "postfix mail.log"
    }
    fn detect(&self, fname: &str, sample: &str) -> bool {
        let f = fname.to_ascii_lowercase();
        (f.contains("mail.log") && sample.contains("postfix/"))
            || sample.contains("postfix/smtpd")
            || (sample.contains("SASL") && sample.contains("authentication failed"))
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        parse_postfix(lines)
    }
}

/// 行内取最后一段 `[x.x.x.x]` 方括号内容（host[ip] 形态；IPv6 [::1] 同形）
fn last_bracket(s: &str) -> Option<String> {
    let end = s.rfind(']')?;
    let start = s[..end].rfind('[')?;
    let ip = &s[start + 1..end];
    (!ip.is_empty()).then(|| ip.to_string())
}

/// 行首时间戳：RFC3339（Debian rsyslog 默认模板，带偏移绝对时刻）或传统 syslog（无年份按当前年，
/// 超+24h 回退一年；无时区按本机）
fn syslog_time(head: &str) -> i64 {
    let head = head.trim();
    if head.starts_with(|c: char| c.is_ascii_digit()) {
        // RFC3339：`2026-10-24T18:20:37.754721+00:00`
        if let Some(t) = head.split_whitespace().next() {
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(t) {
                return dt.timestamp();
            }
        }
        return 0;
    }
    let year = Local::now().year();
    // `Oct 25 18:00:05 mail` → 取前三 token（月 日 时间），剥掉 hostname
    let toks: Vec<&str> = head.split_whitespace().collect();
    if toks.len() < 3 {
        return 0;
    }
    let ts = format!("{} {} {}", toks[0], toks[1], toks[2]);
    let n = NaiveDateTime::parse_from_str(&format!("{year} {ts}"), "%Y %b %e %H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(&format!("{year} {ts}"), "%Y %b %d %H:%M:%S"));
    let Ok(mut n) = n else { return 0 };
    if n.and_utc().timestamp() > Utc::now().timestamp() + 86_400 {
        if let Ok(d) = NaiveDateTime::parse_from_str(&format!("{} {}", year - 1, ts), "%Y %b %e %H:%M:%S") {
            n = d;
        }
    }
    n.and_local_timezone(Local).single().map(|d| d.timestamp()).unwrap_or(0)
}

fn parse_postfix(lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
    let mut out = Vec::new();
    for raw in lines {
        let line = raw.trim_end_matches(['\r', '\n']);
        // `Oct 25 18:00:01 mail postfix/smtpd[123]: ...`——只看 smtpd 行（qmgr/cleanup/smtp 为投递噪声）
        if !line.contains("postfix/smtpd") {
            continue;
        }
        let Some(p) = line.find("postfix/smtpd") else { continue };
        let colon = line[p..].find(':').map(|i| p + i).unwrap_or(0);
        // CRS-03：p-1 可能落在多字节字符中间（中文主机名紧邻时），切到 p 即可（split_whitespace 容忍尾随空格）
        let head = &line[..p];
        let msg = line[colon + 1..].trim();
        let time = syslog_time(head);
        let (kind, ip, user, summary) = if msg.starts_with("warning:") && msg.contains("SASL") && msg.contains("authentication failed") {
            // 泛化失败行（无 IP 方括号）跳过——同次失败的下一条 host[ip] 行带完整归因
            match last_bracket(msg) {
                Some(ip) => {
                    let summary = format!("SMTP 认证失败（{ip}）");
                    ("auth_failed", Some(ip), None, summary)
                }
                None => continue,
            }
        } else if msg.contains("sasl_username=") {
            let ip = last_bracket(msg.split("sasl_method").next().unwrap_or(""));
            let user = msg
                .split("sasl_username=")
                .nth(1)
                .and_then(|u| u.split_whitespace().next())
                .map(|u| u.to_string());
            ("connect", ip, user, format!("SMTP 认证成功 {}", msg.split("sasl_username=").nth(1).unwrap_or("")))
        } else if msg.starts_with("connect from") {
            ("connect", last_bracket(msg), None, "SMTP 连接建立".into())
        } else if msg.starts_with("NOQUEUE: reject") {
            let ip = last_bracket(msg);
            ("warn", ip, None, format!("SMTP 拒绝：{}", msg.split("RCPT from").nth(1).unwrap_or(msg).chars().take(80).collect::<String>()))
        } else if msg.contains("lost connection after AUTH") || msg.contains("timeout after AUTH") {
            ("warn", last_bracket(msg), None, format!("SMTP 认证后断连/超时：{msg}"))
        } else {
            continue;
        };
        let summary: String = summary.chars().take(120).collect();
        out.push(DatabaseEvent {
            source: "postfix".into(),
            kind: kind.into(),
            time,
            ip,
            hostname: None,
            user,
            program: None,
            service: None,
            content: line.to_string(),
            summary,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::SourceParser;

    #[test]
    fn postfix_kinds() {
        let lines = vec![
            r#"2026-10-24T18:20:37.754721+00:00 mail postfix/master[1]: daemon started -- version 3.8"#.into(), // 非 smtpd → 跳过
            r#"2026-10-24T18:20:37.754721+00:00 mail postfix/smtpd[100]: connect from attacker.lab[172.20.0.66]"#.into(),
            // 泛化失败行（无 IP）→ 跳过，由下一条 host[ip] 行承载
            r#"2026-10-24T18:20:37.758715+00:00 mail postfix/smtpd[100]: warning: SASL authentication failure: Password verification failed"#.into(),
            r#"2026-10-24T18:20:37.758975+00:00 mail postfix/smtpd[100]: warning: attacker.lab[172.20.0.66]: SASL LOGIN authentication failed: authentication failure, sasl_username=smtpuser"#.into(),
            r#"2026-10-24T18:20:41.903608+00:00 mail postfix/smtpd[100]: 3A1B2C4D: client=unknown[172.20.0.30], sasl_method=LOGIN, sasl_username=smtpuser"#.into(),
            r#"2026-10-24T18:20:42.903608+00:00 mail postfix/smtpd[100]: NOQUEUE: reject: RCPT from unknown[172.20.0.66]: 554 5.7.1 <outside@example.com>: Relay access denied; from=<evil@x> to=<y> proto=ESMTP helo=<attacker>"#.into(),
            // 传统 syslog 短格式（老系统）
            r#"Oct 25 18:00:05 mail postfix/smtpd[100]: lost connection after AUTH from unknown[172.20.0.99]"#.into(),
            r#"Oct 25 18:00:06 mail postfix/qmgr[90]: 3A1B2C4D: from=<evil@x>, size=500, nrcpt=1 (queue active)"#.into(), // qmgr 跳过
        ];
        let out = parse_postfix(&mut lines.into_iter());
        assert_eq!(out.len(), 5);
        assert_eq!(out[0].kind, "connect");
        assert_eq!(out[0].ip.as_deref(), Some("172.20.0.66"));
        assert_eq!(out[0].time, chrono::DateTime::parse_from_rfc3339("2026-10-24T18:20:37.754721+00:00").unwrap().timestamp());
        assert_eq!(out[1].kind, "auth_failed");
        assert_eq!(out[1].ip.as_deref(), Some("172.20.0.66"));
        assert!(out[1].time > 0);
        assert_eq!(out[2].kind, "connect");
        assert_eq!(out[2].user.as_deref(), Some("smtpuser"));
        assert_eq!(out[3].kind, "warn");
        assert!(out[3].summary.contains("Relay access denied"));
        assert_eq!(out[4].kind, "warn");
        assert_eq!(out[4].ip.as_deref(), Some("172.20.0.99"));
        assert!(out[4].time > 0); // 传统格式年份推断
    }

    #[test]
    fn postfix_cjk_hostname_no_panic() {
        // CRS-03：多字节字符紧邻 "postfix/smtpd" 时 head 切片曾落在字符中间 panic
        let lines = vec![
            "Oct 25 18:00:05 中文主机名postfix/smtpd[100]: connect from unknown[1.2.3.4]".to_string(),
            "2026-10-24T18:20:37.754721+00:00 邮件服务器postfix/smtpd[100]: lost connection after AUTH from unknown[1.2.3.4]".to_string(),
        ];
        let out = parse_postfix(&mut lines.into_iter());
        assert_eq!(out.len(), 2, "中文前缀行正常解析不 panic");
        assert_eq!(out[0].kind, "connect");
    }

    #[test]
    fn detect_postfix() {
        let s = r#"Oct 25 18:00:02 mail postfix/smtpd[100]: warning: h[1.2.3.4]: SASL LOGIN authentication failed"#;
        assert!(PostfixParser.detect("mail.log", s));
        assert!(PostfixParser.detect("x.log", s));
        assert!(!PostfixParser.detect("readme.txt", "hello world"));
    }
}
