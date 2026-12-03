//! Redis 日志解析器：redis.log（生命周期行）+ AOF 增量文件（RESP2 帧流 → 逐命令事件）。
//! AOF 仅记录数据集写命令（SET/DEL/FLUSHALL 等；CONFIG SET dir/dbfilename 不落 AOF，
//! 需 MONITOR 记录/取证文本佐证）；无时间戳 → time=0，ip 未知（结合 redis.log 与容器网络侧证据关联）。

use super::DatabaseEvent;
use chrono::NaiveDateTime;

pub struct RedisLogParser;
pub struct RedisAofParser;

/// 命令 content 截断
const CMD_CAP: usize = 500;

impl super::SourceParser for RedisLogParser {
    fn source(&self) -> &'static str {
        "redis_log"
    }
    fn name(&self) -> &'static str {
        "Redis log"
    }
    fn detect(&self, fname: &str, sample: &str) -> bool {
        let f = fname.to_ascii_lowercase();
        let aofish = f.ends_with(".aof") || f.ends_with(".rdb") || f.contains("manifest");
        (!aofish && f.contains("redis"))
            || sample.contains("Redis version=")
            || sample.contains("oO0OoO0OoO0Oo")
            || sample.contains("Ready to accept connections")
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        parse_redis_log(lines)
    }
}

impl super::SourceParser for RedisAofParser {
    fn source(&self) -> &'static str {
        "redis_aof"
    }
    fn name(&self) -> &'static str {
        "Redis AOF"
    }
    fn detect(&self, fname: &str, sample: &str) -> bool {
        // Redis 7 多部 AOF 的增量文件为纯 RESP 帧流（`*N` 数组头 + `$len` 批量串）
        fname.to_ascii_lowercase().ends_with(".aof") && sample.trim_start().starts_with('*')
    }
    fn parse(&self, _fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
        parse_aof(lines)
    }
}

/// redis.log：`1:C 24 Oct 2026 10:13:29.392 # WARNING ...`（时间无时区 → 本机时区语义）
/// 结构恒定：[pid:role, 日, 月, 年, 时:分:秒.毫秒, 级别符, 消息...]
fn parse_redis_log(lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
    let mut out = Vec::new();
    for raw in lines {
        let line = raw.trim_end_matches(['\r', '\n']);
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 7 || !toks[0].contains(':') {
            continue; // 横幅/残缺行
        }
        let time = parse_redis_time(&toks).unwrap_or(0);
        let level = toks[5];
        if !["#", "*", "-", "."].contains(&level) {
            continue; // 非级别行
        }
        let msg = toks[6..].join(" ");
        let kind = if level == "#" { "warn" } else { "event" };
        let head: String = msg.chars().take(120).collect();
        out.push(DatabaseEvent {
            source: "redis_log".into(),
            kind: kind.into(),
            time,
            ip: None,
            hostname: None,
            user: None,
            program: None,
            service: None,
            content: line.to_string(),
            summary: head,
        });
    }
    out
}

/// toks[1..5] = ["24", "Oct", "2026", "10:13:29.392"]（本机时区）
fn parse_redis_time(toks: &[&str]) -> Option<i64> {
    let s = format!("{} {} {} {}", toks[1], toks[2], toks[3], toks[4]);
    let n = NaiveDateTime::parse_from_str(&s, "%d %b %Y %H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(&s, "%e %b %Y %H:%M:%S%.f"))
        .ok()?;
    Some(n.and_local_timezone(chrono::Local).single()?.timestamp())
}

/// AOF RESP 帧流 → 逐命令事件（`*N` + N×(`$len` + payload)；payload 含换行时按字节计数回拼）
fn parse_aof(lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent> {
    // EVD-07：AOF 为 CRLF 分帧——trim 掉的 \r 必须在 $N 字节计数与回拼中一并还原，
    // 否则值内含 CRLF 时字节凑不满、多吞后续行，帧错位级联。
    // GA-D1 流式化：clean/had_cr 双向量整集物化 → 单遍状态机（last_had_cr 记上一值行行尾，
    // 与原 had_cr[i-1] 索引回引等价）
    let mut out = Vec::new();
    // 读一个分帧单元：Some((净行, 原行尾是否 \r)) / None = EOF
    let mut next_unit = || -> Option<(String, bool)> {
        lines.next().map(|l| {
            let had_cr = l.ends_with('\r');
            (l.trim_end_matches(['\r', '\n']).to_string(), had_cr)
        })
    };
    while let Some((line, _)) = next_unit() {
        let Some(argc) = line.strip_prefix('*').and_then(|v| v.trim().parse::<usize>().ok()) else {
            continue; // 容错跳过（帧损坏/RDB 序言残留）
        };
        let mut args: Vec<String> = Vec::with_capacity(argc.min(64));
        for _ in 0..argc {
            let Some((hdr, _)) = next_unit() else { break };
            let Some(need) = hdr.strip_prefix('$').and_then(|v| v.trim().parse::<usize>().ok()) else {
                // 内联参数形态（罕见写入口）整行取用
                args.push(hdr);
                continue;
            };
            let mut val = String::new();
            let mut got = 0usize;
            let mut last_had_cr = false;
            while got < need {
                let Some((body, had_cr)) = next_unit() else { break };
                if got > 0 {
                    // 行间分隔符按原始行尾还原（上一行 CRLF 则补 \r\n，否则 \n）
                    let sep = if last_had_cr { "\r\n" } else { "\n" };
                    val.push_str(sep);
                    got += sep.len();
                }
                val.push_str(&body);
                got += body.len();
                last_had_cr = had_cr;
            }
            args.push(val);
        }
        if !args.is_empty() {
            out.push(command_event(&args));
        }
    }
    out
}

fn command_event(args: &[String]) -> DatabaseEvent {
    let content: String = args
        .iter()
        .map(|a| a.chars().take(200).collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(CMD_CAP)
        .collect();
    let summary: String = content.chars().take(100).collect();
    DatabaseEvent {
        source: "redis_aof".into(),
        kind: "command".into(),
        time: 0, // AOF 无时间戳
        ip: None,
        hostname: None,
        user: None,
        program: None,
        service: None,
        content,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::SourceParser as _;

    #[test]
    fn redis_log_levels() {
        let lines: Vec<String> = vec![
            "1:C 24 Oct 2026 10:13:29.392 # WARNING Memory overcommit must be enabled!".into(),
            "1:M 24 Oct 2026 10:13:29.392 * Redis version=7.4.11, bits=64, commit=00000000".into(),
            "1:M 24 Oct 2026 10:42:30.100 * Background saving started by fork".into(),
            "garbage line".into(),
        ];
        let evs = parse_redis_log(&mut lines.into_iter());
        assert_eq!(evs.len(), 3, "{evs:?}");
        assert_eq!(evs[0].kind, "warn");
        assert!(evs[0].summary.contains("Memory overcommit"));
        assert_eq!(evs[1].kind, "event");
        assert!(evs[2].time > 0);
    }

    #[test]
    fn aof_resp_frames_with_multiline_value() {
        let lines: Vec<String> = vec![
            "*2".into(),
            "$6".into(),
            "SELECT".into(),
            "$1".into(),
            "0".into(),
            "*3".into(),
            "$3".into(),
            "SET".into(),
            "$6".into(),
            "sshkey".into(),
            "$65".into(),
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDL1r2tGhVZ3R1 attacker@kali".into(),
            "*1".into(),
            "$8".into(),
            "FLUSHALL".into(),
        ];
        let evs = parse_aof(&mut lines.into_iter());
        assert_eq!(evs.len(), 3, "{evs:?}");
        assert_eq!(evs[0].kind, "command");
        assert_eq!(evs[0].content, "SELECT 0");
        assert_eq!(evs[1].content, "SET sshkey ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDL1r2tGhVZ3R1 attacker@kali");
        assert_eq!(evs[1].time, 0);
        assert_eq!(evs[2].content, "FLUSHALL");
    }

    #[test]
    fn aof_multiline_payload_reassembly() {
        // $N 超过单行长度 → 按字节计数回拼多行值
        let lines: Vec<String> = vec![
            "*3".into(),
            "$3".into(),
            "SET".into(),
            "$4".into(),
            "cron".into(),
            "$26".into(),
            "*/1 * * * * /bin/bash -i".into(), // 24 字节 < 26 → 续吃下一行
            "ok".into(),
        ];
        let evs = parse_aof(&mut lines.into_iter());
        assert_eq!(evs.len(), 1, "{evs:?}");
        assert_eq!(evs[0].content, "SET cron */1 * * * * /bin/bash -i\nok");
    }

    /// EVD-07：值内含 CRLF 的 AOF——$N 字节计数按 \r\n 还原，后续帧不再被多吞错位
    #[test]
    fn aof_value_with_crlf() {
        // 真实 AOF 字节流 `*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$6\r\nab\r\ncd\r\n*1\r\n$8\r\nFLUSHALL\r\n`
        // 按行切后 \r 留在行尾；$6 = "ab\r\ncd"（旧行为把 \r\n 当 1 字节 → 多吞 *1 行、帧级联错位）
        let lines: Vec<String> = vec![
            "*3\r".into(),
            "$3\r".into(),
            "SET\r".into(),
            "$1\r".into(),
            "k\r".into(),
            "$6\r".into(),
            "ab\r".into(),
            "cd\r".into(),
            "*1\r".into(),
            "$8\r".into(),
            "FLUSHALL\r".into(),
        ];
        let evs = parse_aof(&mut lines.into_iter());
        assert_eq!(evs.len(), 2, "CRLF 值不应吞掉后续帧：{evs:?}");
        assert_eq!(evs[0].content, "SET k ab\r\ncd");
        assert_eq!(evs[1].content, "FLUSHALL", "后续命令帧对位正确");
    }

    #[test]
    fn detect_signatures() {
        let log = "1:C 24 Oct 2026 10:13:29.392 * oO0OoO0OoO0Oo Redis is starting\n1:M 24 Oct 2026 10:13:29.392 * Redis version=7.4.11";
        assert!(RedisLogParser.detect("redis.log", log));
        assert!(!RedisLogParser.detect("appendonly.aof.1.incr.aof", "*2\n$6"));
        let aof = "*2\r\n$6\r\nSELECT\r\n$1\r\n0\r\n";
        assert!(RedisAofParser.detect("appendonly.aof.1.incr.aof", aof));
        assert!(!RedisAofParser.detect("redis.log", log));
        assert!(!RedisAofParser.detect("x.aof", "REDIS0007 binary preamble"));
    }
}
