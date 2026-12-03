//! vsftpd 解析器：vsftpd.log（xferlog_std_format=NO 风格）。
//! 行形如 `Sun Oct 25 18:00:01 2026 [pid 9] [ftpuser] OK LOGIN: Client "1.2.3.4"`；
//! FAIL LOGIN → auth_failed、OK LOGIN → connect、上传/下载/删除等操作 → command（落地与拖库取证锚点）。
//! 时间无时区（守护进程本地时间，同 redis.log 口径）；user 取方括号登录名，IP 取 Client 引号段。

use super::DatabaseEvent;
use chrono::{Local, NaiveDateTime};

pub struct VsftpdParser;

impl super::SourceParser for VsftpdParser {
    fn source(&self) -> &'static str {
        "vsftpd"
    }
    fn name(&self) -> &'static str {
        "vsftpd log"
    }
    fn detect(&self, fname: &str, sample: &str) -> bool {
        let f = fname.to_ascii_lowercase();
        f.contains("vsftpd")
            || (sample.contains("] [") && sample.contains(": Client \"") && sample.contains("LOGIN"))
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        parse_vsftpd(lines)
    }
}

/// `Sun Oct 25 18:00:01 2026 [pid 9] [ftpuser] OK LOGIN: Client "1.2.3.4"[, "...", 13 bytes, ...]`
/// token 化解析（日为 1~2 位，cday 空格填充天然被 split_whitespace 吸收）
fn parse_vsftpd(lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
    let mut out = Vec::new();
    for raw in lines {
        let line = raw.trim_end_matches(['\r', '\n']);
        // [pid N] [user] 前是时间戳，之后是 `OK|FAIL OP: Client "ip"..., detail`
        let Some(p0) = line.find("[pid ") else { continue };
        let head = &line[..p0];
        let rest = &line[p0..];
        // rest = `[pid 9] [ftpuser] OK LOGIN: Client ...`：先断 `[pid N]`，再取 `[user]`
        let Some((_, seg2)) = rest.split_once("] [") else { continue };
        let Some((user, op_seg)) = seg2.split_once(']') else { continue };
        let op_seg = op_seg.trim();
        let Some((verb_seg, tail)) = op_seg.split_once(": ") else { continue };
        // verb_seg 形如 `9] OK LOGIN`（pid 闭合括号 + 状态 + 操作名）
        let verb_toks: Vec<&str> = verb_seg.split_whitespace().collect();
        if verb_toks.len() < 2 {
            continue;
        }
        let (status, op) = (verb_toks[verb_toks.len() - 2], verb_toks[verb_toks.len() - 1]);
        let ip = tail
            .strip_prefix("Client \"")
            .and_then(|t| t.split('"').next())
            .unwrap_or("")
            .to_string();
        let ip_opt = (!ip.is_empty()).then_some(ip.clone());
        let time = parse_time(head.trim());
        let (kind, summary) = match (status, op) {
            ("FAIL", "LOGIN") => ("auth_failed", format!("FTP 登录失败 {user}（{ip}）")),
            ("OK", "LOGIN") => ("connect", format!("FTP 登录成功 {user}（{ip}）")),
            ("OK", _) => ("command", format!("FTP {op}（{ip}）{tail}")),
            ("FAIL", _) => ("warn", format!("FTP {op} 失败（{ip}）")),
            _ => continue,
        };
        let summary: String = summary.chars().take(120).collect();
        out.push(DatabaseEvent {
            source: "vsftpd".into(),
            kind: kind.into(),
            time,
            ip: ip_opt,
            hostname: None,
            user: Some(user.to_string()),
            program: None,
            service: None,
            content: line.to_string(),
            summary,
        });
    }
    out
}

/// `Sun Oct 25 18:00:01 2026` → 本机时区 unix 秒（7 段式 split_whitespace 容错）
fn parse_time(head: &str) -> i64 {
    let toks: Vec<&str> = head.split_whitespace().collect();
    if toks.len() < 5 {
        return 0;
    }
    let Some(&y) = toks.get(4) else { return 0 };
    let s = format!("{} {} {} {}", toks[1], toks[2], toks[3], y);
    let Ok(n) = NaiveDateTime::parse_from_str(&s, "%b %e %H:%M:%S %Y")
        .or_else(|_| NaiveDateTime::parse_from_str(&s, "%b %d %H:%M:%S %Y"))
    else {
        return 0;
    };
    n.and_local_timezone(Local).single().map(|d| d.timestamp()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::SourceParser;

    #[test]
    fn vsftpd_kinds() {
        let lines = vec![
            r#"[pid 8] [ftpuser] BAD LINE"#.to_string(), // 无时间头/残缺 → 跳过
            r#"Sun Oct 25 18:00:01 2026 [pid 9] [ftpuser] FAIL LOGIN: Client "172.20.0.66""#.into(),
            r#"Sun Oct 25 18:00:05 2026 [pid 10] [ftpuser] OK LOGIN: Client "172.20.0.66""#.into(),
            r#"Sun Oct 25 18:00:07 2026 [pid 10] [ftpuser] OK UPLOAD: Client "172.20.0.66", "shell.php", 13 bytes, 4.1Kbyte/sec"#.into(),
            r#"Sun Oct  5 18:00:07 2026 [pid 10] [ftpuser] OK DOWNLOAD: Client "172.20.0.30", "/shell.php", 13 bytes, 5.0Kbyte/sec"#.into(),
        ];
        let out = parse_vsftpd(&mut lines.into_iter());
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].kind, "auth_failed");
        assert_eq!(out[0].ip.as_deref(), Some("172.20.0.66"));
        assert_eq!(out[0].user.as_deref(), Some("ftpuser"));
        assert!(out[0].time > 0);
        assert_eq!(out[1].kind, "connect");
        assert_eq!(out[2].kind, "command");
        assert!(out[2].summary.contains("UPLOAD"));
        assert!(out[2].content.contains("shell.php"));
        assert_eq!(out[3].kind, "command"); // 个位日（双空格）宽容
    }

    #[test]
    fn detect_vsftpd() {
        let s = r#"Sun Oct 25 18:00:01 2026 [pid 9] [ftpuser] FAIL LOGIN: Client "1.2.3.4""#;
        assert!(VsftpdParser.detect("vsftpd.log", s));
        assert!(VsftpdParser.detect("xferlog.txt", s));
        assert!(!VsftpdParser.detect("readme.txt", "hello world"));
    }
}
