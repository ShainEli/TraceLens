//! 规则匹配：编码探测 + 为一段日志样本选择最合适的解析规则
//! 策略：detect_keyword 命中且正则匹配者优先；否则按 priority 升序取第一条正则命中的规则

use encoding_rs::{GB18030, UTF_8};

use super::parser::MatchedRule;

/// 中间件日志可能是 UTF-8 或 GBK 系编码，解析前先探测转码
pub fn decode_bytes(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    let (s, _, had_errors) = GB18030.decode(raw);
    if had_errors {
        let (s, _, _) = UTF_8.decode(raw);
        s.to_string()
    } else {
        s.to_string()
    }
}

/// Q2：样本编码判定（utf-8 | gb18030 回退 | unknown 双解码失败）——批次健康度信号用
pub fn detect_encoding(raw: &[u8]) -> &'static str {
    if std::str::from_utf8(raw).is_ok() {
        return "utf-8";
    }
    let (_, _, had_errors) = GB18030.decode(raw);
    if had_errors {
        "unknown"
    } else {
        "gb18030"
    }
}

/// 探测有效行上限：防止 O(行数×规则数) 全样本扫描
const DETECT_MAX_LINES: usize = 50;

/// rules 须为已启用的规则、且按 priority 升序排列
/// 样本按三种行尾拆行，跳过空行与 `#` 头行，最多取前 50 条有效行逐行匹配——
/// 首行为 `#Software:`/`#Fields:`/横幅的文件不再整体跳过
pub fn detect<'r>(rules: &'r [MatchedRule], sample: &str) -> Option<&'r MatchedRule> {
    // 探测与解析同口径（M20）：归一化后探测命中 = 解析必命中的一致性不变量
    let lines: Vec<std::borrow::Cow<'_, str>> = sample
        .split(['\r', '\n'])
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .take(DETECT_MAX_LINES)
        .map(super::parser::normalize_ws)
        .collect();
    if lines.is_empty() {
        return None;
    }
    // 规则认领判定：正则命中 +（仅 json_access 规则）样本 JSON 形状行须占多数，防混排文件被误抢
    let claims = |r: &MatchedRule, re: &regex::Regex| -> bool {
        if !lines.iter().any(|l| re.is_match(l)) {
            return false;
        }
        if r.time_format == "json_access" {
            let Some(shape) = super::parser::cached_regex(r#"^\{.*\}\s*$"#) else {
                return false;
            };
            let n = lines.iter().filter(|l| shape.is_match(l)).count();
            n * 2 > lines.len()
        } else {
            true
        }
    };
    // 1) 关键字优先轮：样本级 contains（如 #Fields: 头行）+ 逐行正则
    for r in rules.iter().filter(|r| r.enabled) {
        if let Some(kw) = &r.detect_keyword {
            if sample.contains(kw.as_str()) {
                if let Some(re) = super::parser::cached_regex(&r.pattern) {
                    if claims(r, &re) {
                        return Some(r);
                    }
                }
            }
        }
    }
    // 2) priority 升序轮：第一条有任一有效行命中的规则胜出
    for r in rules.iter().filter(|r| r.enabled) {
        if let Some(re) = super::parser::cached_regex(&r.pattern) {
            if claims(r, &re) {
                return Some(r);
            }
        }
    }
    None
}

/// 从 config.db 载入已启用规则（priority 升序）
pub fn load_enabled_rules() -> rusqlite::Result<Vec<MatchedRule>> {
    let conn = super::config_rules::open()?;
    let mut stmt = conn.prepare(
        "SELECT id, name, middleware_type, pattern, field_map, time_format, detect_keyword, priority
         FROM middleware_rule WHERE enabled=1 ORDER BY priority ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(MatchedRule {
                id: r.get(0)?,
                name: r.get(1)?,
                middleware_type: r.get(2)?,
                pattern: r.get(3)?,
                field_map: r.get(4)?,
                time_format: r.get(5)?,
                detect_keyword: r.get(6)?,
                priority: r.get(7)?,
                enabled: true,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// 跨模块路由探测：目录内是否存在被启用中间件规则认领的文本日志（误传到
/// Windows/Linux 页的中间件日志转中间件管线解析）。每文件取前 64KB 样本，
/// 跳过 evtx/TLSC 保留文件；≤200 文件、单文件 ≥8 字节才判定。
pub fn middleware_claim(dir: &std::path::Path) -> bool {
    let Ok(rules) = load_enabled_rules() else {
        return false;
    };
    if rules.is_empty() {
        return false;
    }
    const SAMPLE: u64 = 64 * 1024;
    for entry in walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .take(200)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".evtx") || name == "manifest.json" || name.ends_with(".db") {
            continue;
        }
        let Ok(mut f) = std::fs::File::open(entry.path()) else { continue };
        use std::io::Read;
        let mut buf = Vec::with_capacity(SAMPLE as usize);
        if f.by_ref().take(SAMPLE).read_to_end(&mut buf).is_err() || buf.len() < 8 {
            continue;
        }
        if detect(&rules, &decode_bytes(&buf)).is_some() {
            return true;
        }
    }
    false
}
