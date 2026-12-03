//! 时间规范：一律 RFC3339 UTC 毫秒（如 `2026-10-13T14:08:53.771Z`）；缺失为 null。

use chrono::{DateTime, SecondsFormat, TimeZone, Utc};

/// unix 毫秒 → RFC3339 UTC 毫秒字符串
pub fn fmt_unix_ms(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms)
        .single()
        .map(|d| d.to_rfc3339_opts(SecondsFormat::Millis, true))
        .unwrap_or_default()
}

/// unix 秒 → RFC3339 UTC 毫秒字符串
pub fn fmt_unix(sec: i64) -> String {
    fmt_unix_ms(sec * 1000)
}

/// 当前时刻
pub fn now_ms() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// 解析为 unix 秒：兼容 RFC3339（含/不含毫秒、Z/±offset）、`YYYY-MM-DD HH:MM:SS`（按 UTC）。
/// 无效输入返回 None（调用方输出 null，禁止哨兵时间）。
pub fn parse_unix(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() || s == "null" {
        return None;
    }
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return valid(d.timestamp());
    }
    let cut = s.split_once('.').map(|(h, _)| h).unwrap_or(s);
    let cut = cut.trim_end_matches('Z');
    for fmt in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(d) = chrono::NaiveDateTime::parse_from_str(cut, fmt) {
            return valid(d.and_utc().timestamp());
        }
    }
    None
}

/// 1970 前的时间（Go/旧工具哨兵零值等）一律视为无效
fn valid(sec: i64) -> Option<i64> {
    if sec >= 0 {
        Some(sec)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_variants() {
        // 自洽往返：秒 ↔ RFC3339 字符串 ↔ 秒
        let now = 1760366933_i64;
        let s = fmt_unix(now);
        assert!(s.ends_with('Z') && s.len() == 24, "毫秒精度 RFC3339：{s}");
        assert_eq!(parse_unix(&s), Some(now));
        assert_eq!(parse_unix(&fmt_unix_ms(now * 1000 + 771)), Some(now));
        // 变体：无毫秒 / 空格分隔 / 带时区偏移
        let bare = s.trim_end_matches('Z');
        assert_eq!(parse_unix(bare), Some(now));
        assert_eq!(parse_unix(&bare.replacen('T', " ", 1)), Some(now));
        assert_eq!(parse_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_unix(""), None);
        assert_eq!(parse_unix("0001-01-01T00:00:00Z"), None); // 哨兵零值视为无效
    }
}
