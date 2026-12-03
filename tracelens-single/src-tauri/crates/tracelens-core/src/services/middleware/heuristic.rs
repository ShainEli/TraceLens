//! 启发式兜底解析（M23）：无规则命中时的保险网——引号/方括号感知分词 → 槽位形状分类 →
//! 跨行对齐投票取多数派结构 → 定位规范字段（未知槽一律忽略）。
//! 结构多数派 ≥90% 且试解析成功率 ≥95% 才采纳；永不自动写规则库——由「一键采纳」
//! 把槽位结构反向编译为规则（码表值正则拼装），人工确认后经既有 create_middleware_rule 落库。

use super::parser;

#[derive(Debug, Clone, serde::Serialize)]
pub struct HeuristicPlan {
    pub pattern: String,
    pub time_format: String,
    pub middleware_type: String,
}

const REQ_SLOT: &str = r#""(?P<method>[A-Za-z]+)\s+(?P<uri>[^"]+?)\s+HTTP/[\d.]+""#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Shape {
    Ip,
    BracketTime,
    Request,
    Number,
    Quoted,
    Other,
}

/// 引号/方括号感知分词：`"..."` 与 `[...]` 内的空白不分段（Referer/UA/请求串/括号时间保持完整）
fn split_slots(line: &str) -> Vec<(String, Shape)> {
    let b = line.as_bytes();
    let mut out: Vec<(String, Shape)> = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut in_bracket = false;
    for i in 0..b.len() {
        let c = b[i] as char;
        if c == '"' && (i == 0 || b[i - 1] != b'\\') {
            in_quote = !in_quote;
            cur.push('"');
        } else if !in_quote && c == '[' {
            in_bracket = true;
            cur.push('[');
        } else if !in_quote && c == ']' {
            in_bracket = false;
            cur.push(']');
        } else if !in_quote && !in_bracket && (c == ' ' || c == '\t') {
            if !cur.is_empty() {
                let s = std::mem::take(&mut cur);
                let quoted = s.starts_with('"');
                let shape = classify(&s, quoted);
                out.push((s, shape));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        let quoted = cur.starts_with('"');
        let shape = classify(&cur, quoted);
        out.push((cur, shape));
    }
    out
}

fn is_v4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()))
}

fn classify(tok: &str, quoted: bool) -> Shape {
    if !quoted && tok.starts_with('[') && tok.ends_with(']') && tok.len() > 2 {
        let inner = &tok[1..tok.len() - 1];
        if inner.contains(':') && (inner.contains('/') || inner.contains('-')) {
            return Shape::BracketTime;
        }
    }
    if quoted {
        let inner = tok.trim_matches('"');
        let first = inner.split(' ').next().unwrap_or_default();
        let verb_like = !first.is_empty() && first.chars().all(|c| c.is_ascii_alphabetic());
        if verb_like && inner.contains(" HTTP/") && inner.ends_with(|c: char| c.is_ascii_digit()) {
            return Shape::Request;
        }
        return Shape::Quoted;
    }
    if is_v4(tok) {
        return Shape::Ip;
    }
    if tok == "-"
        || (!tok.is_empty()
            && tok.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
            && tok.chars().all(|c| c.is_ascii_digit() || c == '.'))
    {
        return Shape::Number;
    }
    Shape::Other
}

fn is_ua_like(tok: &str) -> bool {
    let l = tok.to_lowercase();
    ["mozilla", "curl/", "python-", "java/", "okhttp", "wget", "scrapy", "go-http", "apache-httpclient"]
        .iter()
        .any(|k| l.contains(k))
}

/// 对样本行集尝试启发式方案；不达标返回 None（调用方维持现状走 error_scan）
pub fn try_plan(sample_lines: &[String]) -> Option<HeuristicPlan> {
    let valid: Vec<&String> = sample_lines.iter().filter(|l| !l.trim().is_empty()).take(200).collect();
    if valid.len() < 5 {
        return None; // 样本过少不足以下结论
    }
    let tokenized: Vec<Vec<(String, Shape)>> = valid.iter().map(|l| split_slots(l.trim())).collect();
    // 槽数多数派 ≥90%
    let mut arity_counts: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for t in &tokenized {
        *arity_counts.entry(t.len()).or_insert(0) += 1;
    }
    // 计数优先，平票取更大槽数（超集方向：短行才可能由「空槽省略一个槽位」解释）
    let (&arity, &aligned_n) = arity_counts.iter().max_by_key(|(&a, &n)| (n, a))?;
    let aligned: Vec<&Vec<(String, Shape)>> = tokenized.iter().filter(|t| t.len() == arity).collect();
    // 每槽形状多数派 ≥90%（在多数派槽数行上投票）
    let mut majority: Vec<Shape> = Vec::with_capacity(arity);
    for i in 0..arity {
        let mut counts: std::collections::HashMap<Shape, usize> = std::collections::HashMap::new();
        for t in &aligned {
            *counts.entry(t[i].1).or_insert(0) += 1;
        }
        let (&shape, &cnt) = counts.iter().max_by_key(|(_, n)| **n)?;
        if cnt * 10 < aligned_n * 9 {
            return None; // 槽内形状分歧 >10%
        }
        majority.push(shape);
    }
    // 空槽行（槽数 N-1，空值变量不产槽）：逐行对齐解释出被省略的槽位并标记为可选；
    // 解释成功（N 或 N-1 且可对齐）合计 ≥90% 视为结构多数派成立
    let mut optional = vec![false; arity];
    let mut explained = 0usize;
    for t in tokenized.iter().filter(|t| t.len() + 1 == arity) {
        for k in 0..arity {
            let fits = (0..arity).all(|i| {
                if i == k {
                    return true;
                }
                let j = if i < k { i } else { i - 1 };
                t.get(j).map(|(_, sh)| *sh == majority[i]).unwrap_or(false)
            });
            if fits {
                optional[k] = true;
                explained += 1;
                break;
            }
        }
    }
    if (aligned_n + explained) * 10 < valid.len() * 9 {
        return None; // 结构多数派 <90%
    }
    // 规范字段定位：源IP=首个 IP 槽；时间=首个括号时间槽；方法/URI=首个请求三元组；
    // 状态码=其后首个三位数字；响应大小=其后首个整数；referer/UA=其后按序两个引号串（UA 特征加权纠偏）
    let idx_ip = majority.iter().position(|s| *s == Shape::Ip)?;
    let idx_time = majority.iter().position(|s| *s == Shape::BracketTime)?;
    let idx_req = majority.iter().position(|s| *s == Shape::Request)?;
    let after = |from: usize, want: Shape| -> Option<usize> {
        majority.iter().skip(from).position(|s| *s == want).map(|i| i + from)
    };
    // 状态码=三元组后首个整数；响应大小=其后首个整数（纯数字形状无法区分，按位置推导——设计 §7.1）
    let idx_status = after(idx_req + 1, Shape::Number);
    let idx_size = idx_status.and_then(|st| after(st + 1, Shape::Number));
    let quoted_after: Vec<usize> = (idx_req + 1..arity).filter(|&i| majority[i] == Shape::Quoted).collect();
    let (idx_ref, idx_ua) = if quoted_after.len() >= 2 {
        let ua = quoted_after
            .iter()
            .rev()
            .find(|&&i| aligned.iter().any(|t| t[i].1 == Shape::Quoted && is_ua_like(&t[i].0)))
            .copied()
            .unwrap_or(quoted_after[1]);
        let rf = quoted_after.into_iter().find(|&i| i != ua);
        (rf, Some(ua))
    } else {
        (None, None)
    };

    // 槽位结构反向编译为规则正则（码表值正则拼装；未知槽 \S+ / "[^"]*" 忽略段；
    // 可选槽（空槽行对齐解释所得）按 M21 同款 (?:\s+PAT)? 发射，空槽/有值双命中）
    let mut pattern = String::from("^");
    for i in 0..arity {
        let quoted_slot = majority[i] == Shape::Quoted || majority[i] == Shape::Request;
        let p = if i == idx_ip {
            r"(?P<source_ip>\S+)".to_string()
        } else if i == idx_time {
            r"(?P<time>\[[^\]]*\])".to_string()
        } else if i == idx_req {
            REQ_SLOT.to_string()
        } else if Some(i) == idx_status {
            r"(?P<status>\d{3})".to_string()
        } else if Some(i) == idx_size {
            r"(?P<response_size>\d+|-)".to_string()
        } else if Some(i) == idx_ref {
            r#""(?P<referer>[^"]*)""#.to_string()
        } else if Some(i) == idx_ua {
            r#""(?P<user_agent>[^"]*)""#.to_string()
        } else if quoted_slot {
            r#""[^"]*""#.to_string()
        } else {
            r"\S+".to_string()
        };
        if i == 0 {
            pattern.push_str(&p);
        } else if optional[i] {
            // 可选槽：前置分隔符一并纳入可选组（空槽行唯一空格仍留作后续槽分隔）
            pattern.push_str(&format!(r"(?:\s+{})?", p));
        } else {
            pattern.push_str(r"\s+");
            pattern.push_str(&p);
        }
    }
    if regex::Regex::new(&pattern).is_err() { return None; }
    let time_inner = aligned
        .first()
        .and_then(|t| t.get(idx_time))
        .map(|(s, _)| s.trim_matches(['[', ']']).to_string())
        .unwrap_or_default();
    let time_format = if time_inner.contains('/') { "combined" } else { "none" };
    let plan = HeuristicPlan {
        pattern,
        time_format: time_format.to_string(),
        middleware_type: "heuristic".to_string(),
    };
    // 试解析成功率 ≥95%（EVD-03：if 体为空曾使该门槛形同虚设——任何结构多数派都会被采纳，
    // 且 upload 侧拿到 plan 即 continue，错误日志抽取整条路径被跳过）
    let (hit, total) = trial(&plan, &valid.iter().map(|s| (*s).clone()).collect::<Vec<_>>());
    if total == 0 || hit * 20 < total * 19 {
        return None;
    }
    Some(plan)
}

fn trial(plan: &HeuristicPlan, lines: &[String]) -> (u64, u64) {
    let rule = parser::MatchedRule {
        id: 0,
        name: "heuristic".into(),
        middleware_type: plan.middleware_type.clone(),
        pattern: plan.pattern.clone(),
        field_map: "{}".into(),
        time_format: plan.time_format.clone(),
        detect_keyword: None,
        priority: 100,
        enabled: true,
    };
    let mut hit = 0u64;
    for l in lines {
        let norm = parser::normalize_ws(l);
        if norm.trim().is_empty() {
            continue;
        }
        if parser::parse_line(&rule, &norm).is_some() {
            hit += 1;
        }
    }
    (hit, lines.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CUSTOM_LINES: [&str; 6] = [
        r#"10.1.1.5 alpha [21/Oct/2026:03:24:07 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0 (X)""#,
        r#"10.1.1.6 alpha [21/Oct/2026:03:24:08 +0800] "POST /api?q=1 HTTP/1.1" 404 73 "-" "curl/8.0""#,
        r#"10.1.1.7 alpha [21/Oct/2026:03:24:09 +0800] "HEAD /x HTTP/1.0" 200 0 "-" "Wget/1.2""#,
        r#"10.1.1.8 alpha [21/Oct/2026:03:24:10 +0800] "GET /y HTTP/1.1" 500 12 "-" "python-requests/2.31""#,
        r#"10.1.1.9 alpha [21/Oct/2026:03:24:11 +0800] "GET /z HTTP/1.1" 200 5 "-" "Java/1.8""#,
        r#"10.1.1.10 alpha [21/Oct/2026:03:24:12 +0800] "GET /w HTTP/1.1" 302 0 "-" "okhttp/4.9""#,
    ];

    fn plan_rule(p: &HeuristicPlan) -> parser::MatchedRule {
        parser::MatchedRule {
            id: 0, name: "h".into(), middleware_type: p.middleware_type.clone(), pattern: p.pattern.clone(),
            field_map: "{}".into(), time_format: p.time_format.clone(), detect_keyword: None,
            priority: 100, enabled: true,
        }
    }

    #[test]
    fn adopts_custom_slot_structure() {
        let lines: Vec<String> = CUSTOM_LINES.iter().map(|s| s.to_string()).collect();
        let plan = try_plan(&lines).expect("自定义槽位结构应被采纳");
        assert_eq!(plan.time_format, "combined");
        let rule = plan_rule(&plan);
        let log = parser::parse_line(&rule, &parser::normalize_ws(CUSTOM_LINES[1])).unwrap();
        assert_eq!(log.source_ip, "10.1.1.6");
        assert_eq!(log.method, "POST");
        assert_eq!(String::from_utf8_lossy(&log.uri), "/api?q=1");
        assert_eq!(log.status, Some(404));
        assert_eq!(log.response_size, Some(73));
        assert_eq!(String::from_utf8_lossy(log.user_agent.as_ref().unwrap()), "curl/8.0", "UA 特征加权应选中末位引号串");
        assert!(log.refer.is_some());
    }

    #[test]
    fn variants_with_empty_slot_and_tail_fields() {
        // 空槽（健康检查无 host）+ 尾部自定义字段
        let mut lines: Vec<String> = Vec::new();
        for (i, l) in CUSTOM_LINES.iter().enumerate() {
            if i % 2 == 0 {
                lines.push(format!("{l} extra 0.00{i}"));
            } else {
                // host 空槽（健康检查无 Host 头），尾部字段保留 → 槽数 N-1
                let nol = l.replacen(" alpha ", "  ", 1);
                lines.push(format!("{nol} extra 0.00{i}"));
            }
        }
        let plan = try_plan(&lines).expect("空槽/尾部字段变体应被采纳");
        let rule = plan_rule(&plan);
        // 空槽行（归一化后单空格）与有值行都命中
        assert!(parser::parse_line(&rule, &parser::normalize_ws(&lines[1])).is_some());
        assert!(parser::parse_line(&rule, &parser::normalize_ws(&lines[0])).is_some());
    }

    #[test]
    fn garbage_and_error_log_rejected() {
        // 垃圾文本 / 错误日志行 / 结构分歧 → 不采纳
        let garbage: Vec<String> = ["lorem ipsum dolor", "sit amet consectetur", "adipiscing elit sed",
            "eiusmod tempor incididunt", "ut labore et dolore"].iter().map(|s| s.to_string()).collect();
        assert!(try_plan(&garbage).is_none(), "无 IP/时间/请求结构不应采纳");
        let errors: Vec<String> = [
            "[Sun Oct 21 03:24:07 2026] [client 10.1.1.5:51234] File does not exist: /var/www/x",
            "[Sun Oct 21 03:24:08 2026] [client 10.1.1.6:51235] File does not exist: /var/www/y",
            "[Sun Oct 21 03:24:09 2026] [client 10.1.1.7:51236] File does not exist: /var/www/z",
            "[Sun Oct 21 03:24:10 2026] [client 10.1.1.8:51237] File does not exist: /var/www/w",
            "[Sun Oct 21 03:24:11 2026] [client 10.1.1.9:51238] File does not exist: /var/www/v",
        ].iter().map(|s| s.to_string()).collect();
        assert!(try_plan(&errors).is_none(), "错误日志无请求三元组不应采纳（维持 error_scan 现状）");
    }
}

