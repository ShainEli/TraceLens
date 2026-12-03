//! 格式模板编译器（M21）：站点配置指令（nginx log_format / Apache LogFormat / Tomcat pattern）
//! → 中间件解析规则正则。语义来源从「逆向猜文本」变为「有出处」。
//! 发射规则与 M20 归一化协同：模板字面空格编译为 `\s+`、可空槽编译为 `(?:PAT\s+)?`，
//! 归一化行（空槽多空格折一）与原始行双双命中；未知变量不报错、按可空忽略段处理并在 warnings 列名。

use super::parser;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Compiled {
    pub pattern: String,
    pub time_format: String,
    pub middleware_type: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Nginx,
    ApacheTomcat,
}

/// 变量定义：值正则 / 规范捕获组名（None=忽略段）/ 可空 / 合成样例值 / 是否码表已知
struct VarDef {
    value_re: &'static str,
    group: Option<&'static str>,
    emptyable: bool,
    sample: &'static str,
    known: bool,
}

/// $request / %r 展开为方法+URI+协议三元组（引号由模板字面量天然界定）
const REQ_EXPANSION: &str = r#"(?P<method>[A-Za-z]+)\s+(?P<uri>[^"]+?)\s+HTTP/[\d.]+"#;

fn lookup(family: Family, token: &str) -> VarDef {
    let d = |value_re: &'static str, group: Option<&'static str>, emptyable: bool, sample: &'static str| VarDef {
        value_re, group, emptyable, sample, known: true,
    };
    let unknown = VarDef { value_re: r"\S+", group: None, emptyable: true, sample: "val", known: false };
    match family {
        Family::Nginx => match token {
            "remote_addr" => d(r"\S+", Some("source_ip"), false, "203.0.113.7"),
            "remote_user" => d(r"\S+", Some("user"), false, "-"),
            "time_local" => d(r"[^\]]+", Some("time"), false, "21/Oct/2026:03:24:07 +0800"),
            "time_iso8601" => d(r"\S+", Some("time"), false, "2026-10-21T03:24:07+08:00"),
            "request_method" => d(r"\S+", Some("method"), false, "GET"),
            "request_uri" => d(r#"[^"\s]+"#, Some("uri"), false, "/index.html"),
            "status" => d(r"\d{3}", Some("status"), false, "200"),
            "body_bytes_sent" | "bytes_sent" => d(r"\d+|-", Some("response_size"), false, "512"),
            "http_referer" => d(r#"[^"]*"#, Some("referer"), false, "-"),
            "http_user_agent" => d(r#"[^"]*"#, Some("user_agent"), false, "Mozilla/5.0"),
            // 秒小数口径 R5：忽略；常为行尾锚（其前的 gzip/host 空槽负责消化空串），按不可空发射（事故复盘样例一致）
            "request_time" | "upstream_response_time" => d(r"[\d.]+", None, false, "0.037"),
            "http_x_forwarded_for" => d(r"\S+", None, true, "1.2.3.4"),
            "server_port" | "remote_port" => d(r"\d+", None, true, "8080"),
            "gzip_ratio" | "http_host" | "server_name" | "scheme" => d(r"\S+", None, true, "val"),
            _ => unknown,
        },
        Family::ApacheTomcat => match token {
            "h" | "a" => d(r"\S+", Some("source_ip"), false, "203.0.113.7"),
            "u" => d(r"\S+", Some("user"), false, "-"),
            "l" => d(r"\S+", None, false, "-"),
            "t" => d(r"\[[^\]]*\]", Some("time"), false, "[21/Oct/2026:03:24:07 +0800]"),
            "m" => d(r"\S+", Some("method"), false, "GET"),
            "U" => d(r#"[^"\s]+"#, Some("uri"), false, "/index.html"),
            "s" | ">s" | "<s" => d(r"\d{3}", Some("status"), false, "200"),
            "b" => d(r"\d+|-", Some("response_size"), false, "512"),
            "B" => d(r"\d+", Some("response_size"), false, "512"),
            "{Referer}i" => d(r#"[^"]*"#, Some("referer"), false, "-"),
            "{User-Agent}i" => d(r#"[^"]*"#, Some("user_agent"), false, "Mozilla/5.0"),
            "{X-Forwarded-For}i" => d(r"\S+", None, true, "1.2.3.4"),
            "T" | "D" => d(r"[\d.]+", None, true, "0.037"),
            "v" | "p" => d(r"\S+", None, true, "vhost.local"),
            "q" => d(r#"[^\s"]*"#, None, true, "?x=1"),
            // 其它 %{X}i/%{X}o/未知 %X：可空忽略段
            _ => unknown,
        },
    }
}

/// $request / %r 判定
fn is_request_var(family: Family, token: &str) -> bool {
    match family {
        Family::Nginx => token == "request",
        Family::ApacheTomcat => token == "r",
    }
}

#[derive(PartialEq)]
enum Origin {
    NginxConf,
    ApacheDirective,
    TomcatPattern,
    Bare,
}

/// 从整段 conf / 指令行 / 裸模板串提取模板文本
fn extract_template(input: &str) -> (String, Origin) {
    let trimmed = input.trim();
    // nginx：log_format [escape=…] main '...' '...';（名字/参数 token 后的连续引号串拼接为完整模板）
    if let Some(pos) = trimmed.find("log_format") {
        let rest = &trimmed[pos + "log_format".len()..];
        let chars: Vec<char> = rest.chars().collect();
        let mut i = 0;
        // 跳过名字与参数 token（如 main / escape=json），直至首个引号
        while i < chars.len() && chars[i] != '\'' && chars[i] != '"' {
            i += 1;
        }
        let mut segs: Vec<String> = Vec::new();
        while i < chars.len() && (chars[i] == '\'' || chars[i] == '"') {
            let quote = chars[i];
            i += 1;
            let mut seg = String::new();
            while i < chars.len() && (chars[i] != quote || (i > 0 && chars[i - 1] == '\\')) {
                seg.push(chars[i]);
                i += 1;
            }
            i += 1; // 闭合引号
            segs.push(seg);
            // 段间仅空白且下一字符仍是引号 → 继续拼接
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            if i >= chars.len() || (chars[i] != '\'' && chars[i] != '"') {
                break;
            }
        }
        if !segs.is_empty() {
            // 配置层转义还原：" → "（nginx 单引号串内的字面引号写法）
            return (segs.join("").replace(r#"\""#, "\""), Origin::NginxConf);
        }
    }
    // Apache：LogFormat "..." common（段内 \" 为转义引号，需跳过）
    if let Some(pos) = trimmed.find("LogFormat") {
        let rest = &trimmed[pos + "LogFormat".len()..];
        if let Some(q) = rest.find(['"', '\'']) {
            let quote = rest[q..].chars().next().unwrap();
            let start = q + quote.len_utf8();
            let mut prev_esc = false;
            let mut end = None;
            for (bp, ch) in rest.char_indices() {
                if bp < start {
                    prev_esc = ch == '\\';
                    continue;
                }
                if ch == quote && !prev_esc {
                    end = Some(bp);
                    break;
                }
                prev_esc = ch == '\\';
            }
            if let Some(e) = end {
                // 配置层转义还原：" → "
                return (rest[start..e].replace(r#"\""#, "\""), Origin::ApacheDirective);
            }
        }
    }
    // Tomcat：pattern="%h %l %u %t &quot;%r&quot; %s %b"
    // 先在原始文本上按定界引号提取（内部引号此时还是 &quot; 实体），提取后再反转义
    if let Some(pos) = trimmed.find("pattern=") {
        let rest = trimmed[pos + "pattern=".len()..].trim_start();
        if let Some(q @ ('"' | '\'')) = rest.chars().next() {
            let start = q.len_utf8();
            if let Some(end) = rest[start..].find(q) {
                let raw = rest[start..start + end].to_string();
                return (
                    raw.replace("&quot;", "\"").replace("&#34;", "\""),
                    Origin::TomcatPattern,
                );
            }
        }
    }
    // 裸模板串：去掉外层成对引号与结尾分号
    let mut s = trimmed.trim_end_matches(';').trim().to_string();
    if s.len() >= 2 {
        let first = s.chars().next().unwrap();
        let last = s.chars().last().unwrap();
        if (first == '\'' || first == '"') && first == last {
            s = s[first.len_utf8()..s.len() - last.len_utf8()].to_string();
        }
    }
    (s, Origin::Bare)
}

/// 切分为 (文本, 是否变量)；nginx 按 `$(\w+)`，apache 按 `%(\{..\}x|>x|<x|x|%)`
fn tokenize(family: Family, template: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut lit = String::new();
    let chars: Vec<char> = template.chars().collect();
    let mut i = 0;
    let flush = |lit: &mut String, out: &mut Vec<(String, bool)>| {
        if !lit.is_empty() {
            out.push((std::mem::take(lit), false));
        }
    };
    while i < chars.len() {
        let is_var_start = match family {
            Family::Nginx => chars[i] == '$' && i + 1 < chars.len() && (chars[i + 1].is_alphanumeric() || chars[i + 1] == '_'),
            Family::ApacheTomcat => chars[i] == '%' && i + 1 < chars.len(),
        };
        if !is_var_start {
            lit.push(chars[i]);
            i += 1;
            continue;
        }
        if family == Family::Nginx {
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            flush(&mut lit, &mut out);
            out.push((chars[i + 1..j].iter().collect(), true));
            i = j;
        } else {
            // apache 系：%{Name}x / %>x / %<x / %% / %x
            if chars[i + 1] == '{' {
                if let Some(close) = chars[i + 1..].iter().position(|&c| c == '}') {
                    let end = i + 1 + close; // '}' 下标
                    if end + 1 < chars.len() {
                        let tok: String = chars[i + 1..=end + 1].iter().collect();
                        flush(&mut lit, &mut out);
                        out.push((tok, true));
                        i = end + 2;
                        continue;
                    }
                }
                lit.push(chars[i]);
                i += 1;
            } else if chars[i + 1] == '>' || chars[i + 1] == '<' {
                if i + 2 < chars.len() && chars[i + 2].is_alphabetic() {
                    let tok: String = chars[i + 1..=i + 2].iter().collect();
                    flush(&mut lit, &mut out);
                    out.push((tok, true));
                    i += 3;
                } else {
                    lit.push(chars[i]);
                    i += 1;
                }
            } else if chars[i + 1] == '%' {
                lit.push('%');
                i += 2;
            } else {
                let tok: String = chars[i + 1].to_string();
                flush(&mut lit, &mut out);
                out.push((tok, true));
                i += 2;
            }
        }
    }
    flush(&mut lit, &mut out);
    out
}

/// 编译入口：接受整段 conf / 指令行 / 裸模板串
pub fn compile(input: &str, family_hint: Option<&str>) -> Result<Compiled, String> {
    let (template, origin) = extract_template(input);
    if template.trim().is_empty() {
        return Err("未提取到模板文本（需含 log_format/LogFormat 指令、pattern 属性或裸模板串）".into());
    }
    let family = match family_hint.and_then(parse_family) {
        Some(f) => f,
        None => {
            let has_dollar = template.contains('$');
            let has_pct = template.contains('%');
            match (has_dollar, has_pct) {
                (true, true) => return Err("混家族模板（同时含 $ 与 % 变量），请核对原文".into()),
                (true, false) => Family::Nginx,
                (false, true) => Family::ApacheTomcat,
                (false, false) => return Err("模板未含任何变量记号（nginx 为 $var，Apache/Tomcat 为 %x）".into()),
            }
        }
    };
    let toks = tokenize(family, &template);

    let mut warnings: Vec<String> = Vec::new();
    let mut parts: Vec<String> = Vec::new();
    let mut time_format: Option<&'static str> = None;
    let n = toks.len();
    let next_is_emptyable = |idx: usize| -> bool {
        toks.get(idx + 1)
            .map(|(t, v)| *v && !is_request_var(family, t) && lookup(family, t).emptyable)
            .unwrap_or(false)
    };

    for (idx, (text, is_var)) in toks.iter().enumerate() {
        if !is_var {
            // 字面量：空白段 → `\s+`；首 token 行首空白剥除；
            // 尾部空白段紧邻可空变量时剥除（由可空发射 `(?:\s+PAT)?` 吸收，空槽/有值双命中）；
            // 末个 token 的尾部空白剥除（行已 trim）
            let drop_trailing_ws = next_is_emptyable(idx) || idx + 1 == n;
            let mut leading = idx == 0;
            let mut chunk = String::new();
            let mut pending_ws = false;
            for c in text.chars() {
                if c.is_whitespace() {
                    if !chunk.is_empty() {
                        parts.push(regex::escape(&chunk));
                        chunk.clear();
                    }
                    if !leading {
                        pending_ws = true;
                    }
                } else {
                    if pending_ws {
                        parts.push(r"\s+".to_string());
                        pending_ws = false;
                    }
                    leading = false;
                    chunk.push(c);
                }
            }
            if !chunk.is_empty() {
                parts.push(regex::escape(&chunk));
            } else if pending_ws && !drop_trailing_ws {
                parts.push(r"\s+".to_string());
            }
            continue;
        }
        let token = text.as_str();
        if is_request_var(family, token) {
            parts.push(REQ_EXPANSION.to_string());
            continue;
        }
        let mut def = lookup(family, token);
        if !def.known {
            let sigil = if family == Family::Nginx { "$" } else { "%" };
            warnings.push(format!("未映射变量 {sigil}{token}（已按可空忽略段处理，可在码表扩充）"));
        }
        if token == "upstream_addr" {
            warnings.push("upstream_addr 多上游时含逗号空格（1.1.1.1:80, 2.2.2.2:81），正则按单段匹配可能截断".into());
        }
        // 时间变量 → timeFormat 推断（无时间不入库是既有语义）
        if def.group == Some("time") {
            time_format = Some(match (family, token) {
                (Family::Nginx, "time_iso8601") => "none",
                _ => "combined",
            });
        }
        let quoted_ctx = parts.last().map(|p| p.ends_with('"')).unwrap_or(false)
            && toks.get(idx + 1).map(|(t, v)| !v && t.starts_with('"')).unwrap_or(false);
        if token == "http_x_forwarded_for" || token == "{X-Forwarded-For}i" {
            if quoted_ctx {
                def.value_re = r#"[^"]*"#; // 引号包裹的 xff 无多跳空格问题（R2）
                def.sample = "1.1.1.1, 2.2.2.2";
            } else {
                warnings.push("裸 xff（无引号包裹）多跳值含空格会被截断，建议模板用引号包裹".into());
            }
        }
        match (def.group, def.emptyable) {
            // 可空变量：`(?:\s+PAT)?`（首元素无前导分隔）；相邻字面量空白已被吸收——
            // 空槽缺失/有值/行尾 trim 三态皆命中（有值时 \s+PAT 吃掉值与其前导空格）
            (_, true) => {
                if quoted_ctx {
                    parts.push(format!("(?:{})?", def.value_re));
                } else if parts.is_empty() {
                    parts.push(format!("(?:{})?", def.value_re));
                } else {
                    parts.push(format!(r"(?:\s+{})?", def.value_re));
                }
            }
            (Some(g), false) => parts.push(format!("(?P<{g}>{})", def.value_re)),
            (None, false) => parts.push(format!("(?:{})", def.value_re)),
        }
    }
    let pattern = format!("^{}", parts.concat());
    regex::Regex::new(&pattern).map_err(|e| format!("生成正则编译失败：{e}"))?;
    let time_format = time_format.ok_or("模板无时间变量（无时间不入库），无法生成规则")?;
    let middleware_type = match origin {
        Origin::NginxConf => "nginx".to_string(),
        Origin::ApacheDirective => "apache".to_string(),
        Origin::TomcatPattern => "tomcat".to_string(),
        Origin::Bare => match family {
            Family::Nginx => "nginx".to_string(),
            Family::ApacheTomcat => "apache".to_string(),
        },
    };
    Ok(Compiled { pattern, time_format: time_format.to_string(), middleware_type, warnings })
}

fn parse_family(s: &str) -> Option<Family> {
    match s.to_ascii_lowercase().as_str() {
        "nginx" => Some(Family::Nginx),
        "apache" | "tomcat" | "apache/tomcat" => Some(Family::ApacheTomcat),
        _ => None,
    }
}

/// 按码表样例值合成一行样例（人工核对用）
pub fn preview_sample(input: &str, family_hint: Option<&str>) -> Result<String, String> {
    let (template, _) = extract_template(input);
    let family = match family_hint.and_then(parse_family) {
        Some(f) => f,
        None => {
            let (d, p) = (template.contains('$'), template.contains('%'));
            match (d, p) {
                (true, false) => Family::Nginx,
                (false, true) => Family::ApacheTomcat,
                _ => return Err("模板未含变量记号或混家族".into()),
            }
        }
    };
    // 按模板自身间距重建：字面量保留原文（空白段折为单空格、行首尾剥除），变量原位替换为样例值
    let mut out = String::new();
    let mut started = false;
    for (text, is_var) in tokenize(family, &template) {
        if !is_var {
            for c in text.chars() {
                if c.is_whitespace() {
                    if started && !out.ends_with(' ') {
                        out.push(' ');
                    }
                } else {
                    out.push(c);
                    started = true;
                }
            }
        } else {
            let sample = if is_request_var(family, &text) {
                "GET / HTTP/1.1"
            } else {
                lookup(family, &text).sample
            };
            out.push_str(sample);
            started = true;
        }
    }
    Ok(out.trim_end().to_string())
}

/// 真实样本试算：按编译产物构造临时规则逐行 parse_line，返回 (命中数, 总行数)
pub fn trial_parse(compiled: &Compiled, sample_lines: &[String]) -> (u64, u64) {
    let rule = parser::MatchedRule {
        id: 0,
        name: "trial".into(),
        middleware_type: compiled.middleware_type.clone(),
        pattern: compiled.pattern.clone(),
        field_map: "{}".into(),
        time_format: compiled.time_format.clone(),
        detect_keyword: None,
        priority: 100,
        enabled: true,
    };
    let mut hit = 0u64;
    for l in sample_lines {
        let line = parser::normalize_ws(l);
        if line.trim().is_empty() {
            continue;
        }
        if parser::parse_line(&rule, &line).is_some() {
            hit += 1;
        }
    }
    (hit, sample_lines.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trial_rule(c: &Compiled) -> parser::MatchedRule {
        parser::MatchedRule {
            id: 0, name: "t".into(), middleware_type: c.middleware_type.clone(), pattern: c.pattern.clone(),
            field_map: "{}".into(), time_format: c.time_format.clone(), detect_keyword: None, priority: 100, enabled: true,
        }
    }

    /// 事故复盘形态（设计 §5.4）：http_host 空槽 + gzip 空槽 + 行尾 request_time
    const INCIDENT_TEMPLATE: &str = r#"$remote_addr - $remote_user [$time_local] "$request" $http_host $status $body_bytes_sent "$http_referer" "$http_user_agent" $gzip_ratio $request_time"#;

    #[test]
    fn worked_example_incident_template() {
        let c = compile(INCIDENT_TEMPLATE, None).unwrap();
        assert_eq!(c.time_format, "combined");
        assert_eq!(c.middleware_type, "nginx");
        // 空槽行（原始多空格 与 归一化后 双命中）
        let line1 = r#"10.120.79.22 - - [21/Oct/2026:03:24:11 +0800] "GET / HTTP/1.1" www.zdt.fund 200 1050 "-" "Chrome/57"  0.001"#;
        let line2 = r#"10.120.79.25 - - [21/Oct/2026:03:24:07 +0800] "HEAD / HTTP/1.0"  200 0 "-" "-" "-"   0.037"#;
        let rule = trial_rule(&c);
        for line in [line1, line2] {
            let norm = parser::normalize_ws(line);
            let raw_log = parser::parse_line(&rule, line.trim()).expect("原始行应命中");
            let norm_log = parser::parse_line(&rule, &norm).expect("归一化行应命中");
            assert_eq!(raw_log.status, norm_log.status);
        }
        let log = parser::parse_line(&rule, parser::normalize_ws(line2).as_ref()).unwrap();
        assert_eq!(log.source_ip, "10.120.79.25");
        assert_eq!(log.method, "HEAD");
        assert_eq!(log.status, Some(200), "http_host 空槽被可空段消化");
        assert_eq!(log.response_size, Some(0));
        assert_eq!(String::from_utf8_lossy(log.user_agent.as_ref().unwrap()), "-");
        // 行尾可空槽：gzip 空、request_time 也空（归一化 trim 行尾空白后仍应命中）
        let line3 = r#"10.120.79.26 - - [21/Oct/2026:03:24:07 +0800] "GET /x HTTP/1.1" h.example 200 12 "-" "UA" 0.001"#;
        let norm3 = parser::normalize_ws(line3);
        assert!(parser::parse_line(&rule, &norm3).is_some(), "gzip 空槽行尾行应命中：{norm3}");
    }

    #[test]
    fn three_families_official_templates() {
        // nginx 官方 combined
        let c = compile(r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent""#, None).unwrap();
        let line = r#"203.0.113.7 - - [21/Oct/2026:03:24:07 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0""#;
        let log = parser::parse_line(&trial_rule(&c), line).unwrap();
        assert_eq!(log.source_ip, "203.0.113.7");
        assert_eq!(log.status, Some(200));
        // Apache combined（LogFormat 指令整行提取）
        let c2 = compile(
            r#"LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" combined"#,
            None,
        ).unwrap();
        assert_eq!(c2.middleware_type, "apache");
        let line2 = r#"203.0.113.7 - - [21/Oct/2026:03:24:07 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0""#;
        let log2 = parser::parse_line(&trial_rule(&c2), line2).unwrap();
        assert_eq!(log2.source_ip, "203.0.113.7");
        assert_eq!(log2.status, Some(200));
        assert_eq!(log2.response_size, Some(512));
        // Tomcat server.xml pattern 属性（&quot; 实体）
        let c3 = compile(
            r#"<Valve className="org.apache.catalina.valves.AccessLogValve" pattern="%h %l %u %t &quot;%r&quot; %s %b" />"#,
            None,
        ).unwrap();
        assert_eq!(c3.middleware_type, "tomcat");
        let line3 = r#"203.0.113.7 - - [21/Oct/2026:03:24:07 +0800] "GET /index.html HTTP/1.1" 200 512"#;
        let log3 = parser::parse_line(&trial_rule(&c3), line3).unwrap();
        assert_eq!(log3.source_ip, "203.0.113.7");
        assert_eq!(log3.method, "GET");
    }

    #[test]
    fn nginx_conf_directive_extraction() {
        // 整段 conf + 多段引号拼接
        let conf = "# user nginx;\nhttp {\n    log_format main '$remote_addr - $remote_user [$time_local] '\n                   '\"$request\" $status $body_bytes_sent';\n}";
        let c = compile(conf, None).unwrap();
        let line = r#"203.0.113.7 - - [21/Oct/2026:03:24:07 +0800] "GET / HTTP/1.1" 200 512"#;
        assert!(parser::parse_line(&trial_rule(&c), line).is_some());
        // escape=json 参数与名字并存
        let c2 = compile(r#"log_format escape=json main '$remote_addr [$time_local] "$request" $status';"#, None).unwrap();
        let line2 = r#"203.0.113.7 [21/Oct/2026:03:24:07 +0800] "GET / HTTP/1.1" 200"#;
        assert!(parser::parse_line(&trial_rule(&c2), line2).is_some());
    }

    #[test]
    fn unknown_vars_and_warnings() {
        let c = compile(r#"$remote_addr $weird_token [$time_local] "$request" $status"#, None).unwrap();
        assert!(c.warnings.iter().any(|w| w.contains("$weird_token")), "{:?}", c.warnings);
        // xff 裸 → 截断警告；引号包裹 → 无警告且可含空格
        let bare = compile(r#"$remote_addr [$time_local] "$request" $status $http_x_forwarded_for"#, None).unwrap();
        assert!(bare.warnings.iter().any(|w| w.contains("xff")));
        let quoted = compile(r#"$remote_addr [$time_local] "$request" $status "$http_x_forwarded_for""#, None).unwrap();
        assert!(quoted.warnings.iter().all(|w| !w.contains("xff")));
        let line = r#"203.0.113.7 [21/Oct/2026:03:24:07 +0800] "GET / HTTP/1.1" 200 "1.1.1.1, 2.2.2.2""#;
        assert!(parser::parse_line(&trial_rule(&quoted), line).is_some());
    }

    #[test]
    fn malformed_inputs_rejected() {
        assert!(compile("no variables here", None).is_err(), "无变量记号");
        assert!(compile("plain text log line", None).is_err());
        assert!(compile(r#"$remote_addr "$request" $status"#, None).is_err(), "无时间变量");
        assert!(compile(r#"$remote_addr %h [$time_local] "$request" $status"#, None).is_err(), "混家族");
    }

    #[test]
    fn codebook_roundtrip_every_known_var() {
        // 码表自洽（设计 §5.7）：模板→编译→按样例值合成行→编译正则命中该行。
        // 时间变量（值含空格）由规范位置（nginx [$time_local] / apache %t 自带括号）覆盖，不进裸中槽位。
        // 与 $request 展开共用 method/uri 组名的变量（request_method/request_uri）走无 $request 模板
        let nginx_vars = [
            "remote_user", "body_bytes_sent", "bytes_sent", "http_referer", "http_user_agent",
            "request_time", "upstream_response_time", "http_x_forwarded_for",
            "server_port", "remote_port", "gzip_ratio", "http_host", "server_name",
            "scheme", "unknown_zzz",
        ];
        for v in nginx_vars {
            let template = format!(r#"$remote_addr ${v} [$time_local] "$request" $status"#);
            let c = compile(&template, None).unwrap_or_else(|e| panic!("nginx {v}: {e}"));
            let sample = preview_sample(&template, None).unwrap();
            let norm = parser::normalize_ws(&sample);
            let re = regex::Regex::new(&c.pattern).unwrap();
            assert!(re.is_match(&norm), "nginx var={v} sample={sample} pattern={}", c.pattern);
        }
        for v in ["request_method", "request_uri", "status"] {
            let template = format!(r#"$remote_addr ${v} [$time_local] $body_bytes_sent"#);
            let c = compile(&template, None).unwrap_or_else(|e| panic!("nginx {v}: {e}"));
            let sample = preview_sample(&template, None).unwrap();
            let norm = parser::normalize_ws(&sample);
            assert!(regex::Regex::new(&c.pattern).unwrap().is_match(&norm), "nginx var={v} sample={sample} pattern={}", c.pattern);
        }
        // ISO 时间变量走独立形态
        let iso_tpl = r#"$remote_addr [$time_iso8601] "$request" $status $body_bytes_sent"#;
        let c = compile(iso_tpl, None).unwrap();
        assert_eq!(c.time_format, "none");
        let sample = preview_sample(iso_tpl, None).unwrap();
        assert!(regex::Regex::new(&c.pattern).unwrap().is_match(&parser::normalize_ws(&sample)));

        // 锚位变量（h/a/s/>s/b/B/r/m/U）已在模板固定位出现，中槽插入会重复组名——不重复测
        let apache_vars = ["u", "l",
            "{Referer}i", "{User-Agent}i", "{X-Forwarded-For}i", "T", "D", "v", "p", "q", "{Foo}o"];
        for v in apache_vars {
            let template = format!("%h %l %{} %t \"%r\" %>s %b", v);
            let c = compile(&template, None).unwrap_or_else(|e| panic!("apache {v}: {e}"));
            let sample = preview_sample(&template, None).unwrap();
            let norm = parser::normalize_ws(&sample);
            let re = regex::Regex::new(&c.pattern).unwrap();
            assert!(re.is_match(&norm), "apache var=%{v} sample={sample} pattern={}", c.pattern);
        }
    }
}


