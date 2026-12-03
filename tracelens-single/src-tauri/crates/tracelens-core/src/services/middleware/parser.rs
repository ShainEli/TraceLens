//! 中间件日志单行解析：named capture group → AccessLog 字段

use chrono::{DateTime, Local, NaiveDateTime};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MatchedRule {
    pub id: i64,
    pub name: String,
    pub middleware_type: String,
    pub pattern: String,
    pub field_map: String,
    pub time_format: String,
    pub detect_keyword: Option<String>,
    pub priority: i64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessLog {
    pub time: i64, // unix 秒
    pub source_ip: String,
    pub source_port: Option<i64>,
    pub method: String,
    pub uri: Vec<u8>, // 原版 URI 列为 BLOB
    pub status: Option<i64>,
    pub request_size: Option<i64>,
    pub response_size: Option<i64>,
    pub response_time: Option<i64>,
    pub refer: Option<Vec<u8>>,
    pub user_agent: Option<Vec<u8>>,
    pub middleware_type: String,
    /// X-Forwarded-For 链（真实客户端归因；组名 xff/x_forwarded_for/real_ip/client_ip 或 fieldMap
    /// 显式映射，另支持「逗号分隔 ≥2 个 IP」形状的未认领组自动识别）
    pub xff: Option<Vec<u8>>,
}

/// XFF 链形状：逗号分隔 ≥2 个 IPv4/IPv6（单 IP 不自动认领，避免误抢业务字段）
fn looks_like_xff_chain(v: &str) -> bool {
    let parts: Vec<&str> = v.split(',').map(str::trim).filter(|p| !p.is_empty()).collect();
    parts.len() >= 2 && parts.iter().all(|p| p.parse::<std::net::IpAddr>().is_ok())
}

/// 时间解析：按规则的 time_format 分派
/// combined          13/Oct/2026:10:00:00 +0800
/// chinese_combined  13/六月/2026:10:00:00 +0800
/// iis               2026-10-13 10:00:00（本地时间）
pub fn parse_time(time_format: &str, raw: &str) -> Option<i64> {
    let raw = raw.trim().trim_matches(['[', ']']);
    match time_format {
        // A-17：combined 兼容毫秒时间戳（Splunk Web 默认 [13/Jul/2023:21:09:51.252 +0000]）——
        // 先按无毫秒解析，失败再试带 %.3f 的变体，整包不再因毫秒而 0% 解析。
        "combined" => DateTime::parse_from_str(raw, "%d/%b/%Y:%H:%M:%S %z")
            .or_else(|_| DateTime::parse_from_str(raw, "%d/%b/%Y:%H:%M:%S%.f %z"))
            .ok()
            .map(|d| d.timestamp()),
        "chinese_combined" => {
            let s = replace_chinese_month(raw);
            DateTime::parse_from_str(&s, "%d/%b/%Y:%H:%M:%S %z")
                .or_else(|_| DateTime::parse_from_str(&s, "%d/%b/%Y:%H:%M:%S%.f %z"))
                .ok()
                .map(|d| d.timestamp())
        }
        "iis" => naive_to_ts(raw, "%Y-%m-%d %H:%M:%S"),
        _ => parse_any(raw),
    }
}

fn replace_chinese_month(s: &str) -> String {
    // 长的先替换，避免"十月"吃掉"十一月"的前缀
    let map = [
        ("十一月", "Nov"),
        ("十二月", "Dec"),
        ("一月", "Jan"),
        ("二月", "Feb"),
        ("三月", "Mar"),
        ("四月", "Apr"),
        ("五月", "May"),
        ("六月", "Jun"),
        ("七月", "Jul"),
        ("八月", "Aug"),
        ("九月", "Sep"),
        ("十月", "Oct"),
    ];
    let mut out = s.to_string();
    for (cn, en) in map {
        out = out.replace(cn, en);
    }
    out
}

fn naive_to_ts(raw: &str, fmt: &str) -> Option<i64> {
    NaiveDateTime::parse_from_str(raw, fmt)
        .ok()
        .and_then(|dt| dt.and_local_timezone(Local).single())
        .map(|dt| dt.timestamp())
}

/// 未知格式时的兜底：依次尝试常见格式（含 RFC3339 带小数秒/偏移）
fn parse_any(raw: &str) -> Option<i64> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.timestamp());
    }
    const FMTS: &[&str] = &[
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y.%m.%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%SZ",
        "%d/%b/%Y:%H:%M:%S %z",
        // Redis 日志行首时间（21 Oct 2026 03:24:11）
        "%d %b %Y %H:%M:%S",
    ];
    for fmt in FMTS {
        if let Some(ts) = naive_to_ts(raw, fmt) {
            return Some(ts);
        }
    }
    None
}

/// 规则正则编译缓存：detect/parse 热路径逐行复用（Regex clone 为 Arc 语义，廉价）
pub(crate) fn cached_regex(pattern: &str) -> Option<regex::Regex> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, regex::Regex>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(re) = guard.get(pattern) {
        return Some(re.clone());
    }
    match regex::Regex::new(pattern) {
        Ok(re) => {
            guard.insert(pattern.to_string(), re.clone());
            Some(re)
        }
        Err(_) => None,
    }
}

/// 超长行截断上限（防无行尾的二进制/畸形文件撑爆内存，与 tl-core 1MB 截断口径一致）
const MAX_LINE: usize = 1024 * 1024;

/// 通用流式行读取：`\n`、`\r`、`\r\n` 均断行（fill_buf 扫描，内存与文件大小无关）
pub struct UniversalLines<R: std::io::BufRead> {
    reader: R,
    done: bool,
}

impl<R: std::io::BufRead> UniversalLines<R> {
    pub fn new(reader: R) -> Self {
        Self { reader, done: false }
    }

    /// 返回下一段不含行尾符的行字节；文件结束返回 None；末尾无行尾符的残行也会产出
    pub fn next_line(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        if self.done {
            return Ok(None);
        }
        let mut line: Vec<u8> = Vec::with_capacity(512);
        loop {
            // 先扫出（分隔符字节, 其后一字节, 分隔符前长度），块内借用结束后再 consume
            let found = {
                let buf = match self.reader.fill_buf() {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                if buf.is_empty() {
                    self.done = true;
                    return Ok(if line.is_empty() { None } else { Some(line) });
                }
                buf.iter()
                    .position(|&b| b == b'\n' || b == b'\r')
                    .map(|pos| (buf[pos], buf.get(pos + 1).copied(), pos))
            };
            match found {
                None => {
                    // 缓冲内无分隔符：整段并入（不超行上限），继续读
                    let len = {
                        let buf = self.reader.fill_buf()?;
                        let take = buf.len().min(MAX_LINE.saturating_sub(line.len()));
                        line.extend_from_slice(&buf[..take]);
                        buf.len()
                    };
                    self.reader.consume(len);
                }
                Some((b'\n', _, pos)) => {
                    let buf = self.reader.fill_buf()?;
                    let take = pos.min(MAX_LINE.saturating_sub(line.len()));
                    line.extend_from_slice(&buf[..take]);
                    self.reader.consume(pos + 1);
                    return Ok(Some(line));
                }
                Some((b'\r', peek, pos)) => {
                    let buf = self.reader.fill_buf()?;
                    let take = pos.min(MAX_LINE.saturating_sub(line.len()));
                    line.extend_from_slice(&buf[..take]);
                    match peek {
                        Some(_) => {
                            // \r 后随非 \n 字节：CRLF 消费 2，CR-only 消费 1
                            let extra = if peek == Some(b'\n') { 2 } else { 1 };
                            self.reader.consume(pos + extra);
                            return Ok(Some(line));
                        }
                        None => {
                            // \r 恰在缓冲末尾：消费后须看下一字节决定是否吞 \n
                            self.reader.consume(pos + 1);
                            let nb = match self.reader.fill_buf() {
                                Ok(b) => b,
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                Err(e) => return Err(e),
                            };
                            if nb.first() == Some(&b'\n') {
                                self.reader.consume(1);
                            }
                            return Ok(Some(line));
                        }
                    }
                }
                Some(_) => unreachable!(),
            }
        }
    }
}

/// IIS W3C 动态列：按最近一条 `#Fields:` 指令的列名表解析数据行（列状态由 upload 维护）
/// date+time→time（本机时区）、c-ip→source_ip、s-port→source_port、cs-method→method、
/// cs-uri-stem(+cs-uri-query≠'-')→uri、sc-status→status、sc-bytes→response_size、cs-bytes→request_size、
/// time-taken→response_time（毫秒）、cs(User-Agent)→user_agent、cs(Referer)→referer；`-` 置 None
pub fn parse_w3c(columns: &[String], values: &[&str], middleware_type: &str) -> Option<AccessLog> {
    if columns.is_empty() || columns.len() != values.len() {
        return None;
    }
    let get = |name: &str| {
        values
            .iter()
            .zip(columns.iter())
            .find(|(_, c)| c.as_str() == name)
            .map(|(v, _)| *v)
    };
    let date = get("date")?;
    let time = get("time")?;
    // W3C time 列可能带毫秒小数（10:00:00.123），截断后再与 date 拼接
    let time = time.split('.').next().unwrap_or(time);
    let ts = parse_time("iis", &format!("{date} {time}"))?;
    let uri = match get("cs-uri-stem") {
        Some(stem) => match get("cs-uri-query") {
            Some(q) if q != "-" && !q.is_empty() => format!("{stem}?{q}"),
            _ => stem.to_string(),
        },
        None => String::new(),
    };
    let opt = |name: &str| get(name).filter(|v| *v != "-").map(str::to_string);
    Some(AccessLog {
        time: ts,
        source_ip: get("c-ip").unwrap_or("-").to_string(),
        source_port: opt("s-port").and_then(|s| s.parse().ok()),
        method: get("cs-method").unwrap_or("-").to_string(),
        uri: uri.into_bytes(),
        status: opt("sc-status").and_then(|s| s.parse().ok()),
        request_size: opt("cs-bytes").and_then(|s| s.parse().ok()),
        response_size: opt("sc-bytes").and_then(|s| s.parse().ok()),
        // time-taken 单位毫秒，个别站点输出小数
        response_time: opt("time-taken").and_then(|s| s.parse::<f64>().ok().map(|f| f as i64)),
        refer: opt("cs(Referer)").map(String::into_bytes),
        user_agent: opt("cs(User-Agent)").map(String::into_bytes),
        middleware_type: middleware_type.to_string(),
        xff: None,
    })
}

/// 引号外连续空白折叠为单空格；行首尾 trim；未变化时零拷贝返回（M20）。
/// 站点自定义 log_format 的空值变量在行内留下连续空格「空槽」，归一化后单空格正则即可命中；
/// 引号内（Referer/UA/$request）原样保留取证无损；`\"`（Apache 转义）不算定界符。
pub fn normalize_ws(line: &str) -> std::borrow::Cow<'_, str> {
    let b = line.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut in_quote = false;
    let mut pending_space = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'"' && (i == 0 || b[i - 1] != b'\\') {
            if pending_space {
                out.push(b' ');
                pending_space = false;
            }
            in_quote = !in_quote;
            out.push(c);
            i += 1;
        } else if !in_quote && (c == b' ' || c == b'\t') {
            let mut j = i;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                j += 1;
            }
            // pending 延迟到确有后续内容再落格：天然实现行首/行尾 trim
            if !out.is_empty() && j < b.len() {
                pending_space = true;
            }
            i = j;
        } else {
            if pending_space {
                out.push(b' ');
                pending_space = false;
            }
            out.push(c);
            i += 1;
        }
    }
    if out == b {
        std::borrow::Cow::Borrowed(line)
    } else {
        // 多字节 UTF-8 序字节均 ≥0x80，不会与空白/引号混淆，按字节处理安全
        std::borrow::Cow::Owned(String::from_utf8_lossy(&out).into_owned())
    }
}

/// JSON 访问日志行（M22）：结构化键名 → AccessLog（k8s ingress / nginx escape=json / Traefik）。
/// 多别名宽容：JSON number 或字符串数字均可；`request` 整串按「方法 URI HTTP/x」拆分，多余段并入 URI；
/// 键指纹（IP/请求/状态/大小/UA/Referer/时间）命中 ≥3 才认领，时间不可解析行跳过（无时间不入库语义）。
pub fn parse_json_line(line: &str, middleware_type: &str) -> Option<AccessLog> {
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    let obj = v.as_object()?;
    let s = |keys: &[&str]| -> Option<String> {
        keys.iter().find_map(|k| {
            match obj.get(*k)? {
                serde_json::Value::String(x) if !x.is_empty() => Some(x.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            }
        })
    };
    const IP_K: &[&str] = &["remote_addr", "client_ip", "ip", "clientIP", "ClientHost", "client_address"];
    const REQ_K: &[&str] = &["request"];
    const METHOD_K: &[&str] = &["request_method", "method", "RequestMethod"];
    const URI_K: &[&str] = &["request_uri", "uri", "path", "url", "URL", "RequestPath"];
    const QUERY_K: &[&str] = &["request_query", "query"];
    const STATUS_K: &[&str] = &["status", "status_code", "response_status", "DownstreamStatus"];
    const SIZE_K: &[&str] = &["body_bytes_sent", "bytes_sent", "bytes", "response_size", "DownstreamContentSize"];
    const UA_K: &[&str] = &["http_user_agent", "user_agent", "agent", "userAgent"];
    const REF_K: &[&str] = &["http_referer", "referer", "referrer"];
    const XFF_K: &[&str] = &["http_x_forwarded_for", "x_forwarded_for", "x-forwarded-for", "xff"];
    const TIME_K: &[&str] = &["time_local", "time_iso8601", "@timestamp", "timestamp", "time", "StartUTC"];
    let time_raw = s(TIME_K)?;
    // 键指纹门槛
    let fingerprint = [s(IP_K).is_some(), s(REQ_K).or_else(|| s(METHOD_K)).is_some(), s(STATUS_K).is_some(), s(SIZE_K).is_some(), s(UA_K).is_some(), s(REF_K).is_some()].iter().filter(|x| **x).count();
    if fingerprint < 3 {
        return None;
    }
    let (method, uri) = match s(REQ_K) {
        Some(req) => {
            // "GET /a b HTTP/1.1"：首 token 方法，尾部 " HTTP/x" 剥离，中间全归 URI（未编码空格 payload 保全）
            let mut parts = req.splitn(2, ' ');
            let m = parts.next().unwrap_or_default().to_string();
            let rest = parts.next().unwrap_or_default();
            let uri = match rest.rsplit_once(" HTTP/") {
                Some((u, _)) => u.to_string(),
                None => rest.to_string(),
            };
            (m, uri)
        }
        None => {
            let mut u = s(URI_K).unwrap_or_default();
            if let Some(q) = s(QUERY_K).filter(|q| !q.is_empty()) {
                u = format!("{u}?{q}");
            }
            (s(METHOD_K).unwrap_or_default(), u)
        }
    };
    Some(AccessLog {
        time: parse_time("none", &time_raw)?,
        source_ip: s(IP_K).unwrap_or_default(),
        source_port: None,
        method,
        uri: uri.into_bytes(),
        status: s(STATUS_K).and_then(|v| v.parse().ok()),
        request_size: None,
        response_size: s(SIZE_K).and_then(|v| v.trim_start_matches('-').parse().ok()),
        response_time: None, // request_time/upstream_response_time/duration：秒小数口径 R5，忽略
        refer: s(REF_K).map(String::into_bytes),
        user_agent: s(UA_K).map(String::into_bytes),
        middleware_type: middleware_type.to_string(),
        xff: s(XFF_K).map(String::into_bytes),
    })
}

/// A-16：结构化 `key="value"` 访问日志（Splunk/部分 nginx 导出：`src_ip="1.1.1.3" status="200" ...`）。
/// Rust regex 无 lookahead 做不了单条正则乱序抽取，故走专用键值对解析路径（与 json_access 同构接入）。
pub fn parse_kv_line(line: &str, middleware_type: &str) -> Option<AccessLog> {
    static KV: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = KV.get_or_init(|| regex::Regex::new(r#"([A-Za-z_][A-Za-z0-9_]*)="([^"]*)""#).unwrap());
    let mut map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for c in re.captures_iter(line) {
        map.insert(c[1].to_ascii_lowercase(), c[2].to_string());
    }
    if map.is_empty() {
        return None;
    }
    let g = |keys: &[&str]| -> Option<String> {
        keys.iter().find_map(|k| map.get(*k).filter(|v| !v.is_empty() && v.as_str() != "-").cloned())
    };
    const IP_K: &[&str] = &["src_ip", "src", "remote_addr", "client_ip", "clientip", "ip"];
    const METHOD_K: &[&str] = &["http_method", "request_method", "method"];
    const URI_K: &[&str] = &["uri_path", "request_uri", "uri", "path", "url"];
    const QUERY_K: &[&str] = &["uri_query", "request_query", "query"];
    const STATUS_K: &[&str] = &["status", "status_code"];
    const SIZE_K: &[&str] = &["bytes_out", "body_bytes_sent", "bytes_sent", "bytes", "response_size"];
    const UA_K: &[&str] = &["http_user_agent", "user_agent", "agent"];
    const REF_K: &[&str] = &["http_referer", "referer", "referrer"];
    const XFF_K: &[&str] = &["http_x_forwarded_for", "x_forwarded_for", "xff"];
    const TIME_K: &[&str] = &["time_local", "time_iso8601", "timestamp", "time"];
    let time_raw = g(TIME_K)?;
    // 键指纹门槛：至少命中 IP + 方法/URI + 状态 三类，防把任意 key=val 文本误抢
    let fp = [g(IP_K).is_some(), g(METHOD_K).or_else(|| g(URI_K)).is_some(), g(STATUS_K).is_some(), g(UA_K).is_some()]
        .iter().filter(|x| **x).count();
    if fp < 3 {
        return None;
    }
    let mut uri = g(URI_K).unwrap_or_default();
    if let Some(q) = g(QUERY_K) {
        uri = format!("{uri}?{q}");
    }
    Some(AccessLog {
        time: parse_time("none", &time_raw)?,
        source_ip: g(IP_K).unwrap_or_default(),
        source_port: None,
        method: g(METHOD_K).unwrap_or_default(),
        uri: uri.into_bytes(),
        status: g(STATUS_K).and_then(|v| v.parse().ok()),
        request_size: g(&["bytes_in"]).and_then(|v| v.parse().ok()),
        response_size: g(SIZE_K).and_then(|v| v.parse().ok()),
        response_time: None,
        refer: g(REF_K).map(String::into_bytes),
        user_agent: g(UA_K).map(String::into_bytes),
        middleware_type: middleware_type.to_string(),
        xff: g(XFF_K).map(String::into_bytes),
    })
}

/// 单行 → AccessLog：收集命名组 → 应用 fieldMap（组名→逻辑字段名重映射）→ 组装
/// IIS 由 uri_stem+uri_query 组合出 URI
pub fn parse_line(rule: &MatchedRule, line: &str) -> Option<AccessLog> {
    let re = cached_regex(&rule.pattern)?;
    let caps = re.captures(line.trim_start())?;

    // 1) 全部命名组 → 字段表
    let mut fields: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for name in re.capture_names().flatten() {
        if let Some(m) = caps.name(name) {
            fields.insert(name.to_string(), m.as_str().to_string());
        }
    }

    // 2) fieldMap：{"组名": "逻辑字段名"}（如 {"src": "source_ip"}；同名映射幂等）
    if let Ok(map) = serde_json::from_str::<std::collections::HashMap<String, String>>(&rule.field_map) {
        for (from, to) in map {
            if let Some(v) = fields.remove(&from) {
                fields.insert(to, v);
            }
        }
    }

    let g = |name: &str| fields.get(name).cloned();
    let time = parse_time(&rule.time_format, &g("time")?)?;
    // XFF：显式组名/fieldMap 映射优先；否则未认领字段里识别 XFF 链形状
    let canonical: &[&str] = &["time", "source_ip", "source_port", "method", "uri", "uri_stem", "uri_query",
        "status", "request_size", "response_size", "response_time", "referer", "user_agent"];
    let mut xff = ["xff", "x_forwarded_for", "real_ip", "client_ip"].iter().find_map(|k| g(k));
    if xff.is_none() {
        xff = fields.iter()
            .find(|(k, v)| !canonical.contains(&k.as_str()) && looks_like_xff_chain(v))
            .map(|(_, v)| v.clone());
    }
    let uri = match (g("uri"), g("uri_stem")) {
        (Some(u), _) => u,
        (None, Some(stem)) => match g("uri_query") {
            Some(q) if q != "-" => format!("{stem}?{q}"),
            _ => stem,
        },
        _ => String::new(),
    };

    Some(AccessLog {
        time,
        source_ip: g("source_ip").unwrap_or_default(),
        source_port: g("source_port").and_then(|s| s.parse().ok()),
        method: g("method").unwrap_or_default(),
        uri: uri.into_bytes(),
        status: g("status").and_then(|s| s.parse().ok()),
        request_size: g("request_size").and_then(|s| s.trim_start_matches('-').parse().ok()),
        response_size: g("response_size").and_then(|s| s.trim_start_matches('-').parse().ok()),
        response_time: g("response_time").and_then(|s| s.trim_start_matches('-').parse().ok()),
        refer: g("referer").map(String::into_bytes),
        user_agent: g("user_agent").map(String::into_bytes),
        middleware_type: rule.middleware_type.clone(),
        xff: xff.map(String::into_bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(fmt: &str, pattern: &str) -> MatchedRule {
        MatchedRule {
            id: 1,
            name: "t".into(),
            middleware_type: "nginx".into(),
            pattern: pattern.into(),
            field_map: "{}".into(),
            time_format: fmt.into(),
            detect_keyword: None,
            priority: 1,
            enabled: true,
        }
    }

    #[test]
    fn time_combined() {
        // 输入带 +0800 偏移：21:30(+08) == 13:30(UTC)，时间戳按绝对时刻校验
        let ts = parse_time("combined", "13/Oct/2026:21:30:00 +0800").unwrap();
        let dt = chrono::DateTime::from_timestamp(ts, 0).unwrap();
        assert_eq!(dt.format("%Y-%m-%d %H:%M:%S UTC").to_string(), "2026-10-13 13:30:00 UTC");
    }

    #[test]
    fn time_chinese_month() {
        let ts = parse_time("chinese_combined", "13/六月/2026:21:30:00 +0800").unwrap();
        let dt = chrono::DateTime::from_timestamp(ts, 0).unwrap();
        assert_eq!(dt.format("%m-%d %H:%M").to_string(), "06-13 13:30");
        // 十一月不被"十月"前缀破坏
        let ts2 = parse_time("chinese_combined", "13/十一月/2026:21:30:00 +0800").unwrap();
        let dt2 = chrono::DateTime::from_timestamp(ts2, 0).unwrap();
        assert_eq!(dt2.format("%m %H:%M").to_string(), "11 13:30");
    }

    #[test]
    fn time_iis() {
        // iis 无时区：按本机时区解释，期望值按同一规则生成
        let ts = parse_time("iis", "2026-10-13 10:00:00").unwrap();
        let naive = chrono::NaiveDateTime::parse_from_str("2026-10-13 10:00:00", "%Y-%m-%d %H:%M:%S").unwrap();
        let expected = naive.and_local_timezone(chrono::Local).single().unwrap().timestamp();
        assert_eq!(ts, expected);
    }

    #[test]
    fn normalize_ws_shapes() {
        use std::borrow::Cow;
        // 已归一化行：零拷贝快路径
        let keep = r#"1.2.3.4 - - [13/Oct/2026:21:30:00 +0800] "GET /a HTTP/1.1" 200 5 "-" "Mozilla/5.0 (X)""#;
        assert!(matches!(normalize_ws(keep), Cow::Borrowed(_)));
        // 引号外空槽折叠、行首尾 trim、tab 折叠
        assert_eq!(normalize_ws("  a   b\t c  "), "a b c");
        // 引号内多空格/引号内行首尾保留（取证无损）
        assert_eq!(normalize_ws(r#"a  "x  y "  b"#), r#"a "x  y " b"#);
        // `\"` 转义不算定界符：其后的空槽仍按引号内语义保留
        assert_eq!(normalize_ws(r#""a\"b  c""#), r#""a\"b  c""#);
        // 事故原始形态：请求引号后 http_host 空槽 + gzip 空槽
        let line = "10.120.79.25 - - [21/Oct/2026:03:24:07 +0800] \"HEAD / HTTP/1.0\"  200 0 \"-\" \"-\" \"-\"   0.037";
        assert!(normalize_ws(line).contains("\" 200 0 \"-\" \"-\" \"-\" 0.037"));
    }

    #[test]
    fn json_access_line_variants() {
        // nginx escape=json 全键形态
        let l1 = r#"{"remote_addr":"10.1.1.5","time_local":"21/Oct/2026:03:24:11 +0800","request":"GET /a?x=1 HTTP/1.1","status":200,"body_bytes_sent":512,"http_referer":"-","http_user_agent":"curl/8.0"}"#;
        let log = parse_json_line(l1, "json").unwrap();
        assert_eq!(log.source_ip, "10.1.1.5");
        assert_eq!(log.method, "GET");
        assert_eq!(String::from_utf8_lossy(&log.uri), "/a?x=1");
        assert_eq!(log.status, Some(200));
        assert_eq!(log.response_size, Some(512));
        assert_eq!(String::from_utf8_lossy(log.user_agent.as_ref().unwrap()), "curl/8.0");
        // Traefik 别名 + method/uri 分键 + ISO 时间
        let l2 = r#"{"ClientHost":"1.2.3.4","DownstreamStatus":404,"DownstreamContentSize":0,"RequestMethod":"POST","RequestPath":"/api/x","StartUTC":"2026-10-21T03:24:11Z"}"#;
        let log = parse_json_line(l2, "traefik").unwrap();
        assert_eq!(log.source_ip, "1.2.3.4");
        assert_eq!(log.method, "POST");
        assert_eq!(String::from_utf8_lossy(&log.uri), "/api/x");
        assert_eq!(log.status, Some(404));
        // 字符串数字 + request 未编码空格（多余段并入 URI）
        let l3 = r#"{"ip":"5.6.7.8","time":"2026-10-21 03:24:11","request":"GET /a b HTTP/1.1","status":"200","bytes":"12","user_agent":"x"}"#;
        let log = parse_json_line(l3, "json").unwrap();
        assert_eq!(String::from_utf8_lossy(&log.uri), "/a b");
        assert_eq!(log.status, Some(200));
        assert_eq!(log.response_size, Some(12));
        // 键指纹 <3 / 非 JSON / 缺时间 → 不认领
        assert!(parse_json_line(r#"{"a":1}"#, "json").is_none());
        assert!(parse_json_line(r#"{"ip":"1.2.3.4","status":200,"time":"2026-10-21 03:24:11"}"#, "json").is_none(), "指纹 2 不足");
        assert!(parse_json_line("plain text", "json").is_none());
        assert!(parse_json_line(r#"{"ip":"1.2.3.4","status":200,"method":"GET","time":"not-a-time"}"#, "json").is_none(), "时间不可解析跳行");
    }

    #[test]
    fn nginx_line_parse() {
        let r = rule("combined",
            r#"^(?P<source_ip>\S+) - - \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<uri>/[^"]*) HTTP/\d+\.\d+" (?P<status>\d{3}) (?P<response_size>\d+) "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)""#);
        let line = r#"10.1.1.5 - - [13/Oct/2026:21:30:00 +0800] "GET /admin/login.php?id=1 HTTP/1.1" 200 512 "-" "sqlmap/1.7""#;
        let log = parse_line(&r, line).unwrap();
        assert_eq!(log.source_ip, "10.1.1.5");
        assert_eq!(log.method, "GET");
        assert_eq!(String::from_utf8_lossy(&log.uri), "/admin/login.php?id=1");
        assert_eq!(log.status, Some(200));
        assert_eq!(String::from_utf8_lossy(log.user_agent.as_ref().unwrap()), "sqlmap/1.7");
    }

    #[test]
    fn universal_lines_cr_only() {
        // CR-only 行尾（IIS 真实包）：整文件曾被视为一行导致探测必败
        let mut r = UniversalLines::new(std::io::Cursor::new(b"a\rb\rc"));
        assert_eq!(r.next_line().unwrap().unwrap(), b"a");
        assert_eq!(r.next_line().unwrap().unwrap(), b"b");
        assert_eq!(r.next_line().unwrap().unwrap(), b"c");
        assert!(r.next_line().unwrap().is_none());
    }

    #[test]
    fn universal_lines_crlf_and_mixed() {
        let mut r = UniversalLines::new(std::io::Cursor::new(b"x\r\ny\nz\r\n"));
        assert_eq!(r.next_line().unwrap().unwrap(), b"x");
        assert_eq!(r.next_line().unwrap().unwrap(), b"y");
        assert_eq!(r.next_line().unwrap().unwrap(), b"z");
        assert!(r.next_line().unwrap().is_none());
    }

    #[test]
    fn universal_lines_no_trailing_newline_and_empty() {
        let mut r = UniversalLines::new(std::io::Cursor::new(b"tail"));
        assert_eq!(r.next_line().unwrap().unwrap(), b"tail");
        assert!(r.next_line().unwrap().is_none());

        let mut r = UniversalLines::new(std::io::Cursor::new(b""));
        assert!(r.next_line().unwrap().is_none());

        // 空行逐一产出（含 CRLF 空行、CR-only 空行），由调用方过滤
        let mut r = UniversalLines::new(std::io::Cursor::new(b"\r\n\r\n"));
        assert!(r.next_line().unwrap().unwrap().is_empty());
        assert!(r.next_line().unwrap().unwrap().is_empty());
        assert!(r.next_line().unwrap().is_none());
    }

    #[test]
    fn universal_lines_cr_at_buffer_boundary() {
        // \r 恰在缓冲末尾、\n 在下一次填充：BufReader 容量压到最小构造边界场景
        let data = b"aa\r\nbb";
        let mut r = UniversalLines::new(std::io::BufReader::with_capacity(3, std::io::Cursor::new(data)));
        assert_eq!(r.next_line().unwrap().unwrap(), b"aa");
        assert_eq!(r.next_line().unwrap().unwrap(), b"bb");
        assert!(r.next_line().unwrap().is_none());
    }

    #[test]
    fn universal_lines_overlong_line_truncated() {
        let data = vec![b'x'; MAX_LINE + 100];
        let mut r = UniversalLines::new(std::io::Cursor::new(data));
        let line = r.next_line().unwrap().unwrap();
        assert_eq!(line.len(), MAX_LINE);
        assert!(r.next_line().unwrap().is_none());
    }

    #[test]
    fn w3c_dynamic_columns() {
        let cols: Vec<String> = ["date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query",
            "s-port", "c-ip", "cs(User-Agent)", "sc-status", "sc-bytes", "time-taken", "cs(Referer)"]
            .iter().map(|s| s.to_string()).collect();
        let vals: Vec<&str> = ["2026-10-19", "16:57:31", "10.0.0.5", "GET", "/shell.jsp", "cmd=whoami",
            "49712", "152.237.230.31", "python-requests/2.31", "200", "812", "1093.5", "-"].to_vec();
        let log = parse_w3c(&cols, &vals, "iis").unwrap();
        assert_eq!(log.source_ip, "152.237.230.31");
        assert_eq!(log.source_port, Some(49712));
        assert_eq!(log.method, "GET");
        assert_eq!(String::from_utf8_lossy(&log.uri), "/shell.jsp?cmd=whoami");
        assert_eq!(log.status, Some(200));
        assert_eq!(log.response_size, Some(812));
        assert_eq!(log.response_time, Some(1093));
        assert!(log.refer.is_none(), "'-' 应置 None");
        assert_eq!(String::from_utf8_lossy(log.user_agent.as_ref().unwrap()), "python-requests/2.31");
        // 时间按本机时区解释，期望值同规则生成
        let naive = chrono::NaiveDateTime::parse_from_str("2026-10-19 16:57:31", "%Y-%m-%d %H:%M:%S").unwrap();
        let expected = naive.and_local_timezone(chrono::Local).single().unwrap().timestamp();
        assert_eq!(log.time, expected);
    }

    #[test]
    fn w3c_mismatched_and_missing_columns() {
        let cols: Vec<String> = ["date", "time", "c-ip"].iter().map(|s| s.to_string()).collect();
        assert!(parse_w3c(&cols, &["2026-10-19", "16:57:31"], "iis").is_none(), "列数不齐");
        assert!(parse_w3c(&[], &["x"], "iis").is_none(), "空列名表");
        // 缺 date/time：无时间即不入库
        let cols2: Vec<String> = ["c-ip", "cs-method"].iter().map(|s| s.to_string()).collect();
        assert!(parse_w3c(&cols2, &["1.2.3.4", "GET"], "iis").is_none());
    }
}

#[cfg(test)]
mod fieldmap_tests {
    use super::*;

    #[test]
    fn field_map_remaps_group_names() {
        // 自定义格式：组名 client / req_path / code，经 fieldMap 映射到标准字段
        let mut r = rule("none",
            r#"^(?P<client>\d+\.\d+\.\d+\.\d+)\|(?P<req_path>/\S+)\|(?P<code>\d{3})\|(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})"#);
        r.field_map = r#"{"client":"source_ip","req_path":"uri","code":"status","ts":"time"}"#.into();
        let log = parse_line(&r, "10.1.1.7|/shell.jsp?cmd=whoami|200|2026-10-13 09:00:00").unwrap();
        assert_eq!(log.source_ip, "10.1.1.7");
        assert_eq!(String::from_utf8_lossy(&log.uri), "/shell.jsp?cmd=whoami");
        assert_eq!(log.status, Some(200));
        assert!(log.time > 0);
    }

    #[test]
    fn field_map_partial_is_safe() {
        // 只映射一部分：未映射的命名组仍按原名生效
        let mut r = rule("combined",
            r#"^(?P<client>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<uri>/[^ ]*)"#);
        r.field_map = r#"{"client":"source_ip"}"#.into();
        let log = parse_line(&r, r#"1.2.3.4 [13/Oct/2026:21:30:00 +0800] "GET /x.html"#).unwrap();
        assert_eq!(log.source_ip, "1.2.3.4");
        assert_eq!(log.method, "GET");
        assert!(log.time > 0);
    }

    fn rule(fmt: &str, pattern: &str) -> MatchedRule {
        MatchedRule {
            id: 1, name: "t".into(), middleware_type: "other".into(), pattern: pattern.into(),
            field_map: "{}".into(), time_format: fmt.into(), detect_keyword: None,
            priority: 100, enabled: true,
        }
    }
}
