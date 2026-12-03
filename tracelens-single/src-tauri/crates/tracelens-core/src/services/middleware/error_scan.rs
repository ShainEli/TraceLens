//! 错误日志高价值行抽取（M18）：对未被访问规则认领的文件流式扫描错误特征行，
//! 存批次级 MiddlewareErrorEvent 表。轻方案——不做全量入库，只留攻击取证相关行：
//! apache/nginx `[client ip:port]` 行（含 dumpio POST 体）、tomcat/catalina ERROR/SEVERE/Exception
//! 与 Java 栈帧行（Jasper 编译错是 Webshell 落地的直接证据）。

use std::path::Path;

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ErrorRow {
    pub file: String,
    pub line_no: i64,
    /// client_error（apache/nginx [client ip]）/ dumpio（POST 体）/ app_error（ERROR/SEVERE/Exception/栈帧）
    pub kind: &'static str,
    pub ip: Option<String>,
    pub content: String,
}

/// 每文件抽取上限
const MAX_ROWS_PER_FILE: usize = 5000;
/// content 截断
const CONTENT_CAP: usize = 2000;

/// [client addr] 取 IP：IPv4/IPv6 语义判定——本身是合法 IP 则整体保留；
/// 尾段为纯数字端口且余部仍为合法 IP 才剥离（裸 IPv6 如 ::1 不再被 rsplit 截成 ":"）
fn strip_port(addr: &str) -> String {
    if addr.parse::<std::net::IpAddr>().is_ok() {
        return addr.to_string();
    }
    if let Some((host, port)) = addr.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) && host.parse::<std::net::IpAddr>().is_ok() {
            return host.to_string();
        }
    }
    String::new()
}

/// 单行识别：返回 (kind, ip)
pub fn classify(line: &str) -> Option<(&'static str, Option<String>)> {
    let t = line.trim();
    if t.is_empty() {
        return None;
    }
    // apache/nginx: [client 1.2.3.4:5678] / [client 1.2.3.4] / [client ::1]（P3：v6 无端口的
    // rsplit 会截出 ":" 垃圾主机段——改 IpAddr 语义判定，仅当尾段是纯数字端口时才剥离）
    if let Some(rest) = t.find("[client ") {
        let seg = &t[rest + 8..];
        let end = seg.find(']').unwrap_or(0);
        let addr = &seg[..end.min(seg.len())];
        let ip = strip_port(addr);
        if !ip.is_empty() {
            // dumpio 行（Apache mod_dumpio：POST 请求体，Webshell 上传直接证据）
            let kind = if t.contains("dumpio_in") || t.contains("dumpio_out") { "dumpio" } else { "client_error" };
            return Some((kind, Some(ip)));
        }
    }
    // dumpio 无 [client] 前缀形态
    if t.starts_with("dumpio_in") || t.starts_with("dumpio_out") {
        return Some(("dumpio", None));
    }
    // tomcat/catalina：ERROR / SEVERE（级别词出现在时间戳后，大小写敏感避免误吃 URI 中的小写 error）
    // / Exception / Jasper 编译错 / Java 栈帧行
    if t.contains("SEVERE") || t.contains("ERROR") {
        return Some(("app_error", None));
    }
    if t.contains("Exception") || t.contains("JasperException") || t.contains("compileClassForJava") {
        return Some(("app_error", None));
    }
    if t.starts_with("\tat ") || t.starts_with("at org.apache.jsp.") {
        return Some(("app_error", None));
    }
    None
}

/// 流式抽取一个文件的错误行（行号从 1 起）
pub fn scan(file: &Path, fname: &str) -> Vec<ErrorRow> {
    let Ok(f) = std::fs::File::open(file) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut reader = crate::services::middleware::parser::UniversalLines::new(std::io::BufReader::new(f));
    let mut line_no = 0i64;
    while let Ok(Some(raw)) = reader.next_line() {
        line_no += 1;
        if out.len() >= MAX_ROWS_PER_FILE {
            break;
        }
        let line = crate::services::middleware::detector::decode_bytes(&raw);
        if let Some((kind, ip)) = classify(&line) {
            out.push(ErrorRow {
                file: fname.to_string(),
                line_no,
                kind,
                ip,
                content: line.chars().take(CONTENT_CAP).collect(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_kinds() {
        let (k, ip) = classify("[Sun Oct 19 16:00:00 2026] [client 152.237.230.31:44312] PHP Fatal error: ...").unwrap();
        assert_eq!(k, "client_error");
        assert_eq!(ip.as_deref(), Some("152.237.230.31"));
        let (k, _) = classify("[client 10.0.0.8] dumpio_in: header").unwrap();
        assert_eq!(k, "dumpio");
        assert!(classify("dumpio_in: 74 bytes - POST /upload.jsp").is_some());
        let (k, _) = classify("19-Oct-2026 17:00:00.123 ERROR [main] org.apache.catalina.core: something").unwrap();
        assert_eq!(k, "app_error");
        assert!(classify("java.lang.ClassNotFoundException: exploit.Shell").is_some());
        assert!(classify("\tat org.apache.jsp.shell_jsp._jspService(shell_jsp.java:88)").is_some());
        // 普通行不命中
        assert!(classify("127.0.0.1 - - [19/Oct/2026:16:00:00 +0800] \"GET / HTTP/1.1\" 200 512").is_none());
        assert!(classify("normal text line").is_none());
    }

    #[test]
    fn scan_file_lines_numbered() {
        let dir = std::env::temp_dir().join(format!("tl-mwerr-{}", std::process::id()));
        let _guard_dir = crate::testutil::TempRoot::adopt(dir.clone());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("error.log");
        std::fs::write(&p, concat!(
            "start banner\n",
            "[client 1.2.3.4:80] File does not exist: /www/shell.php\n",
            "noise\n",
            "java.lang.NullPointerException\n",
            "\tat org.apache.jsp.x(y.java:1)\n",
        ))
        .unwrap();
        let rows = scan(&p, "error.log");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].line_no, 2);
        assert_eq!(rows[0].kind, "client_error");
        assert_eq!(rows[0].ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(rows[2].kind, "app_error");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
