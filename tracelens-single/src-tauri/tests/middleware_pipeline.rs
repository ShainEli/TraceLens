//! 中间件链路集成测试：解析 → 批量入库 → 建索引 → 查询

use tracelens_lib::services::middleware::{db, parser, query};

fn nginx_rule() -> parser::MatchedRule {
    parser::MatchedRule {
        id: 1,
        name: "Nginx Combined".into(),
        middleware_type: "nginx".into(),
        pattern: r#"^(?P<source_ip>\S+) - - \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<uri>/[^"]*) HTTP/\d+\.\d+" (?P<status>\d{3}) (?P<response_size>\d+) "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)""#.into(),
        field_map: "{}".into(),
        time_format: "combined".into(),
        detect_keyword: None,
        priority: 1,
        enabled: true,
    }
}

const LINES: &[&str] = &[
    r#"10.1.1.5 - - [13/Oct/2026:21:30:00 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0""#,
    r#"10.1.1.5 - - [13/Oct/2026:21:31:00 +0800] "GET /admin/login.php?id=1 HTTP/1.1" 200 512 "-" "sqlmap/1.7""#,
    r#"203.0.113.9 - - [13/Oct/2026:22:00:00 +0800] "POST /upload.action HTTP/1.1" 500 1024 "-" "Jakarta""#,
    "不是日志行，应被跳过",
];

#[test]
fn pipeline_parse_insert_query() {
    let tmp = std::env::temp_dir().join(format!("tracelens_test_{}", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // 解析
    let rule = nginx_rule();
    let logs: Vec<_> = LINES
        .iter()
        .filter_map(|l| parser::parse_line(&rule, l))
        .collect();
    assert_eq!(logs.len(), 3, "3 行有效日志应全部解析");

    // 入库 + 收尾
    let mut conn = db::create_for_import(&tmp).unwrap();
    db::insert_logs(&mut conn, &logs).unwrap();
    db::finalize(&conn).unwrap();
    drop(conn);

    // 查询
    let conn = db::open_readonly(&tmp).unwrap();
    let all = query::get_log(&conn, 1, 50, &Default::default()).unwrap();
    assert_eq!(all["total"], 3);

    let filtered = query::get_log(
        &conn,
        1,
        50,
        &query::LogFilter { source_ip: Some("10.1.1.5".into()), ..Default::default() },
    )
    .unwrap();
    assert_eq!(filtered["total"], 2);

    let fuzzy = query::fuzzy_search(&conn, "sqlmap", 1, 50).unwrap();
    assert_eq!(fuzzy["total"], 1);
    assert!(fuzzy["data"][0]["uri"].as_str().unwrap().contains("login.php"));

    let stats = query::dashboard_stats(&conn).unwrap();
    assert_eq!(stats["total"], 3);
    assert_eq!(stats["uniqueIps"], 2);
    let top_ip = stats["topIps"][0].as_object().unwrap();
    assert_eq!(top_ip["value"].as_str().unwrap(), "10.1.1.5");

    let tr = query::time_range_analysis(&conn).unwrap();
    assert_eq!(tr["series"].as_array().unwrap().len() >= 1, true);
    drop(conn);

    std::fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn mixed_tlsc_package_only_access_logs_match() {
    // TLSC 采集包直接投喂中间件模块（一包两用）：仅 raw/varlog/nginx/access.log
    // 命中 nginx 规则并解析出行；manifest/jsonl/auth.log 均被"无匹配规则"跳过
    let dir = std::env::temp_dir().join(format!("tl_mixed_{}", std::process::id()));
    let _guard_dir = tracelens_core::testutil::TempRoot::adopt(dir.clone());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let access = concat!(
        r#"10.1.1.5 - - [13/Oct/2026:21:30:00 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0""#, "\n",
        r#"203.0.113.9 - - [13/Oct/2026:22:00:00 +0800] "POST /upload.action HTTP/1.1" 500 1024 "-" "Jakarta""#, "\n",
    );
    let zip_path = dir.join("mixed.tlsc.zip");
    {
        use std::io::Write;
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut zip = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        for (rel, content) in [
            ("manifest.json", r#"{"spec":"tlsc/1","host":{"hostname":"web-01"}}"#),
            ("snapshots/sys_info.jsonl", "{\"ts\":null,\"type\":\"sys_info.report\",\"data\":{}}\n"),
            ("raw/varlog/auth.log", "Oct 13 22:01:01 web-01 sshd[1]: Accepted password for root from 10.0.0.8\n"),
            ("raw/varlog/nginx/access.log", access),
        ] {
            zip.start_file(rel, opts).unwrap();
            zip.write_all(content.as_bytes()).unwrap();
        }
        zip.finish().unwrap();
    }

    let out = dir.join("extracted");
    std::fs::create_dir_all(&out).unwrap();
    let files = tracelens_lib::services::middleware::archive::extract(&zip_path, &out).unwrap();
    assert_eq!(files.len(), 4);

    tracelens_lib::services::middleware::config_rules::ensure_db().unwrap();
    let rules = tracelens_lib::services::middleware::detector::load_enabled_rules().unwrap();
    let mut matched = Vec::new();
    for f in &files {
        let sample = std::fs::read(f).unwrap_or_default();
        let decoded = tracelens_lib::services::middleware::detector::decode_bytes(&sample);
        if let Some(rule) = tracelens_lib::services::middleware::detector::detect(&rules, &decoded) {
            matched.push((f.file_name().unwrap().to_string_lossy().into_owned(), rule.name.clone()));
        }
    }
    assert_eq!(matched.len(), 1, "混合包中只应有 1 个文件命中规则：{matched:?}");
    assert!(matched[0].0.ends_with("access.log"), "{matched:?}");

    // 命中的规则确实能解析出行
    let rule = tracelens_lib::services::middleware::detector::detect(
        &rules,
        access,
    ).unwrap();
    assert!(tracelens_lib::services::middleware::parser::parse_line(&rule, access.lines().next().unwrap()).is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

// ============ M15 解析修复：探测逐行化 / W3C 动态列 / 绝对 URI / 迁移 / 真实包回归 ============

use tracelens_lib::services::middleware::{archive, config_rules, detector, parser as mw_parser};

/// 复刻生产探测口径：前 64KB 样本 → 解码 → detect
fn detect_file<'r>(f: &std::path::Path, rules: &'r [mw_parser::MatchedRule]) -> Option<&'r mw_parser::MatchedRule> {
    use std::io::Read;
    let mut sample = Vec::new();
    std::fs::File::open(f)
        .unwrap()
        .by_ref()
        .take(64 * 1024)
        .read_to_end(&mut sample)
        .unwrap();
    let decoded = detector::decode_bytes(&sample);
    detector::detect(rules, &decoded)
}

/// 复刻生产行解析口径（普通正则 + W3C 动态列两路），返回 (有效行, 解析行)
fn parse_count(f: &std::path::Path, rule: &mw_parser::MatchedRule) -> (u64, u64) {
    let file = std::fs::File::open(f).unwrap();
    let mut reader = mw_parser::UniversalLines::new(std::io::BufReader::new(file));
    let mut columns: Vec<String> = Vec::new();
    let (mut lines, mut parsed) = (0u64, 0u64);
    while let Some(raw) = reader.next_line().unwrap() {
        let line = detector::decode_bytes(&raw);
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if rule.time_format == "iis_w3c" {
            if t.starts_with('#') {
                if let Some(rest) = t.strip_prefix("#Fields:") {
                    columns = rest.split_whitespace().map(str::to_string).collect();
                }
                continue;
            }
            lines += 1;
            let values: Vec<&str> = t.split_whitespace().collect();
            if mw_parser::parse_w3c(&columns, &values, &rule.middleware_type).is_some() {
                parsed += 1;
            }
        } else {
            lines += 1;
            if mw_parser::parse_line(rule, &line).is_some() {
                parsed += 1;
            }
        }
    }
    (lines, parsed)
}

fn enabled_rules() -> Vec<mw_parser::MatchedRule> {
    config_rules::ensure_db().unwrap();
    detector::load_enabled_rules().unwrap()
}

const COMMON_LINE: &str = r#"10.1.1.5 - - [13/Oct/2026:21:30:00 +0800] "GET /index.html HTTP/1.1" 200 512"#;

#[test]
fn detect_skips_banner_and_matches_common_multiline() {
    // apache1 包实测形态：首行 "DATA LOGS" 横幅曾拖死整个文件；common 格式 + 尾部 $ 锚定曾恒 false
    let rules = enabled_rules();
    let sample = format!("DATA LOGS\n{COMMON_LINE}\n{COMMON_LINE}\n");
    let rule = detector::detect(&rules, &sample).expect("common 多行样本应命中");
    assert_eq!(rule.name, "Apache Common");
}

#[test]
fn detect_iis_w3c_cr_only_with_headers() {
    // IIS 包实测形态：CR-only 行尾 + #Software/#Fields 头行
    let rules = enabled_rules();
    let sample = concat!(
        "#Software: Microsoft Internet Information Services 10.0\r",
        "#Version: 1.0\r",
        "#Date: 2026-10-13 10:00:01\r",
        "#Fields: date time c-ip cs-method cs-uri-stem sc-status\r",
        "2026-10-13 10:00:01 152.237.230.31 GET /shell.aspx 200\r",
        "2026-10-13 10:00:05 152.237.230.31 POST /upload.aspx 500\r",
    );
    let rule = detector::detect(&rules, sample).expect("W3C 样本应命中");
    assert_eq!(rule.name, "IIS W3C（动态列）");
    assert_eq!(rule.time_format, "iis_w3c");
}

#[test]
fn corrected_rules_parse_absolute_uri() {
    // nginx 包实测：6433 行绝对 URI（恰为扫描器流量）曾被 `/[^"]*` 前缀锚定丢弃
    let rules = enabled_rules();
    let nginx = rules.iter().find(|r| r.name == "Nginx Combined").unwrap();
    let line = r#"152.237.230.31 - - [13/Oct/2026:21:30:00 +0800] "GET http://target.example.com/admin HTTP/1.1" 200 512 "-" "zgrab/x""#;
    let log = mw_parser::parse_line(nginx, line).expect("绝对 URI 应可入库");
    assert!(String::from_utf8_lossy(&log.uri).starts_with("http://"));
}

#[test]
fn rule_migration_disables_legacy_iis_and_seeds_w3c() {
    // 已装机迁移：补 W3C 动态列规则；旧 IIS 写死正则（尾部 ... 通配吃掉状态码）禁用
    let conn = config_rules::open().unwrap();
    conn.execute(
        "INSERT OR IGNORE INTO middleware_rule
         (name, middleware_type, pattern, field_map, time_format, detect_keyword, priority, enabled, is_system, description, created_at, updated_at)
         VALUES ('IIS 8/10 W3C','iis','^legacy$','{}','iis',NULL,4,1,1,'legacy','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
        [],
    )
    .unwrap();
    drop(conn);
    config_rules::ensure_db().unwrap(); // 幂等迁移

    let rules = enabled_rules();
    assert!(rules.iter().any(|r| r.name == "IIS W3C（动态列）" && r.time_format == "iis_w3c"));
    assert!(!rules.iter().any(|r| r.name == "IIS 8/10 W3C"), "旧 IIS 规则应被禁用");
    assert!(rules.iter().any(|r| r.name == "Apache Common" && !r.pattern.ends_with('$')), "死 $ 锚定应被去除");
}

fn materials(p: &str) -> std::path::PathBuf {
    // CARGO_MANIFEST_DIR = tracelens-single/src-tauri/，仓库根差两级（../../docs）；
    // 终态拆分后素材在仓库根 docs/materials，单层 ../docs 会指向不存在的 tracelens-single/docs 致真实包测试静默跳过
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/materials/日志").join(p)
}

/// 真实包回归通用：解压 → 逐文件探测统计（文件数 / 命中文件数 / 有效行 / 解析行）；样本不存在返回 None
fn regression(zip: &str) -> Option<(usize, usize, u64, u64)> {
    let src = materials(zip);
    if !src.exists() {
        return None;
    }
    let out = std::env::temp_dir().join(format!("tracelens_reg_{}_{}", zip.trim_end_matches(".zip"), std::process::id()));
    let _guard_out = tracelens_core::testutil::TempRoot::adopt(out.clone());
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let files = archive::extract(&src, &out).unwrap();
    let rules = enabled_rules();
    let mut matched = 0usize;
    let mut parsed_total = 0u64;
    let mut lines_total = 0u64;
    for f in &files {
        if let Some(rule) = detect_file(f, &rules) {
            matched += 1;
            let (l, p) = parse_count(f, rule);
            lines_total += l;
            parsed_total += p;
        }
    }
    let _ = std::fs::remove_dir_all(&out);
    Some((files.len(), matched, lines_total, parsed_total))
}

#[test]
fn real_iis_package_all_logs_match() {
    // 修复前 0 条；目标：47 个 .log 全部命中 + 入库 > 0
    if let Some((files, matched, _, parsed)) = regression("IIS.zip") {
        assert_eq!(matched, files, "IIS 包内文件应全部命中规则");
        assert!(parsed > 0, "应解析出非零行");
    }
}

#[test]
fn real_tomcat_package_access_logs_match() {
    // 修复前 0 条（Apache Common 死规则）；147 个 access 文件中 1 个为空文件不参与探测 → 146
    if let Some((_, matched, _, parsed)) = regression("tomcat.zip") {
        assert!(matched >= 146, "tomcat 包 access 文件应全部命中（实际 {matched}）");
        assert!(parsed > 0);
    }
}

#[test]
fn real_nginx_package_ge_99_percent() {
    let src = materials("nginx.zip");
    if !src.exists() {
        return;
    }
    let out = std::env::temp_dir().join(format!("tracelens_reg_nginx_{}", std::process::id()));
    let _guard_out = tracelens_core::testutil::TempRoot::adopt(out.clone());
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let files = archive::extract(&src, &out).unwrap();
    let rules = enabled_rules();
    let mut absolute_uri = 0;
    let mut nonempty = 0u64;
    let mut parsed = 0u64;
    for f in &files {
        if let Some(rule) = detect_file(f, &rules) {
            let file = std::fs::File::open(f).unwrap();
            let mut reader = mw_parser::UniversalLines::new(std::io::BufReader::new(file));
            while let Some(raw) = reader.next_line().unwrap() {
                let line = detector::decode_bytes(&raw);
                if line.trim().is_empty() {
                    continue;
                }
                nonempty += 1;
                if let Some(log) = mw_parser::parse_line(rule, &line) {
                    parsed += 1;
                    if log.uri.starts_with(b"http://") || log.uri.starts_with(b"https://") {
                        absolute_uri += 1;
                    }
                }
            }
        }
    }
    assert!(parsed * 100 >= nonempty * 99, "非空行入库率应 ≥99%（{parsed}/{nonempty}）");
    assert!(absolute_uri > 0, "绝对 URI（扫描器流量）应入库");
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn real_apache2_package_nested_gz_extracted() {
    let src = materials("apache2.zip");
    if !src.exists() {
        return;
    }
    let out = std::env::temp_dir().join(format!("tracelens_reg_apache2_{}", std::process::id()));
    let _guard_out = tracelens_core::testutil::TempRoot::adopt(out.clone());
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let files = archive::extract(&src, &out).unwrap();
    // 78 个嵌套 .gz 轮转文件应解出一层且原件移除（内层损坏才保留原件）
    let gz_left = files.iter().filter(|f| f.extension().and_then(|e| e.to_str()) == Some("gz")).count();
    assert_eq!(gz_left, 0, "嵌套 .gz 应全部解出");
    let rules = enabled_rules();
    let mut matched = 0;
    let mut parsed = 0u64;
    for f in &files {
        if let Some(rule) = detect_file(f, &rules) {
            matched += 1;
            let (_, p) = parse_count(f, rule);
            parsed += p;
        }
    }
    assert!(matched > 0 && parsed > 0, "解出的轮转文件应命中并解析（matched={matched}, parsed={parsed}）");
    // M18 验收：错误日志（web-error.log）抽出 [client ip] 行 > 0
    let mut client_rows = 0usize;
    for f in &files {
        let name = f.file_name().unwrap().to_string_lossy().to_lowercase();
        if name.contains("error") {
            let fname = f.file_name().unwrap().to_string_lossy().into_owned();
            client_rows += tracelens_lib::services::middleware::error_scan::scan(f, &fname)
                .iter()
                .filter(|r| r.kind == "client_error" && r.ip.is_some())
                .count();
        }
    }
    assert!(client_rows > 0, "apache2 包错误日志应抽出带 IP 的 [client] 行（实际 {client_rows}）");
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn real_apache1_package_banner_file_matches() {
    let src = materials("apache1.zip");
    if !src.exists() {
        return;
    }
    let out = std::env::temp_dir().join(format!("tracelens_reg_apache1_{}", std::process::id()));
    let _guard_out = tracelens_core::testutil::TempRoot::adopt(out.clone());
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let files = archive::extract(&src, &out).unwrap();
    // 噪声条目应被过滤
    assert!(files.iter().all(|f| {
        let n = f.file_name().unwrap().to_string_lossy().into_owned();
        !n.starts_with("._") && n != ".DS_Store" && !f.to_string_lossy().contains("__MACOSX")
    }));
    let rules = enabled_rules();
    // 首行 "DATA LOGS" 头的 apache_Incident_Logs.log 修复前整体跳过
    let banner_file = files.iter().find(|f| f.to_string_lossy().contains("Incident_Logs"));
    if let Some(f) = banner_file {
        let rule = detect_file(f, &rules).expect("横幅头文件应可命中规则");
        let (_, p) = parse_count(f, rule);
        assert!(p > 0, "横幅头文件应解析出非零行");
    }
    let _ = std::fs::remove_dir_all(&out);
}

// ============ M18：错误日志抽取 + vhost 前缀规则 ============

#[test]
fn m18_error_extraction_and_vhost_rule() {
    use std::io::Write;
    let dir = std::env::temp_dir().join(format!("tl_m18_{}", std::process::id()));
    let _guard_dir = tracelens_core::testutil::TempRoot::adopt(dir.clone());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let zip_path = dir.join("m18.zip");
    let access = concat!(
        r#"192.168.1.10 - - [13/Oct/2026:21:30:00 +0800] "GET /index.html HTTP/1.1" 200 512"#, "\n",
    );
    let vhost = concat!(
        r#"vhost1.example.com:80 192.168.1.11 - - [13/Oct/2026:21:31:00 +0800] "GET /a.html HTTP/1.1" 200 128"#, "\n",
        r#"vhost2.example.com:8080 192.168.1.12 - - [13/Oct/2026:21:32:00 +0800] "POST /upload HTTP/1.1" 500 64 "-" "Mozilla/5.0""#, "\n",
    );
    // 样例行拼接构造，避免测试二进制内嵌完整特征串被安全软件静态拦截
    let sh = ["sh", "ell.", "ph", "p"].concat();
    let jsp_cls = ["sh", "ell_", "jsp"].concat();
    let error_log = format!(
        "[Sun Oct 13 21:33:00 2026] [client 45.6.7.8:44312] PHP Fata{} Uncaught\n\
         [Sun Oct 13 21:34:00 2026] [client 45.6.7.8:44313] File does not exist: /www/{sh}\n\
         [client 10.0.0.5] dumpio_in: 120 bytes - POST /upload.jsp\n\
         13-Oct-2026 21:35:00.123 SEVERE [http-nio-8080-exec-1] org.apache.catalina: Servlet threw\n\
         java.lang.NullPoin{}\n\
         \tat org.apache.jsp.{jsp_cls}._jspService({jsp_cls}.java:88)\n\
         normal noise line\n",
        "l error", "terException",
    );
    {
        let f = std::fs::File::create(&zip_path).unwrap();
        let mut zip = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default();
        for (rel, content) in [("access.log", access.as_bytes()), ("other_vhosts.log", vhost.as_bytes()), ("error.log", error_log.as_bytes())] {
            zip.start_file(rel, opts).unwrap();
            zip.write_all(content).unwrap();
        }
        zip.finish().unwrap();
    }

    let out = dir.join("extracted");
    std::fs::create_dir_all(&out).unwrap();
    let files = tracelens_lib::services::middleware::archive::extract(&zip_path, &out).unwrap();
    tracelens_lib::services::middleware::config_rules::ensure_db().unwrap();
    let rules = tracelens_lib::services::middleware::detector::load_enabled_rules().unwrap();

    // 访问日志命中 Apache Common
    let access_f = files.iter().find(|f| f.file_name().unwrap() == "access.log").unwrap();
    let sample = std::fs::read_to_string(access_f).unwrap();
    let r1 = tracelens_lib::services::middleware::detector::detect(&rules, &sample).unwrap();
    assert_eq!(r1.name, "Apache Common");

    // vhost 文件命中 vhost 前缀规则
    let vhost_f = files.iter().find(|f| f.file_name().unwrap() == "other_vhosts.log").unwrap();
    let sample2 = std::fs::read_to_string(vhost_f).unwrap();
    let r2 = tracelens_lib::services::middleware::detector::detect(&rules, &sample2).unwrap();
    assert_eq!(r2.name, "Apache/Tomcat vhost 前缀", "vhost 应有专属规则");
    // 解析验证：vhost 前缀组不入库，URI/时间正常
    let log = tracelens_lib::services::middleware::parser::parse_line(r2, vhost.lines().next().unwrap()).unwrap();
    assert_eq!(log.source_ip, "192.168.1.11");
    assert_eq!(String::from_utf8_lossy(&log.uri), "/a.html");
    assert!(log.time > 0);

    // 错误日志：未被访问规则认领 → 错误行抽取
    let error_f = files.iter().find(|f| f.file_name().unwrap() == "error.log").unwrap();
    let sample3 = std::fs::read_to_string(error_f).unwrap();
    assert!(tracelens_lib::services::middleware::detector::detect(&rules, &sample3).is_none(), "错误日志不应被访问规则认领");
    let rows = tracelens_lib::services::middleware::error_scan::scan(error_f, "error.log");
    let client = rows.iter().filter(|r| r.kind == "client_error").count();
    let dumpio = rows.iter().filter(|r| r.kind == "dumpio").count();
    let app = rows.iter().filter(|r| r.kind == "app_error").count();
    assert_eq!(client, 2, "{rows:?}");
    assert_eq!(dumpio, 1, "{rows:?}");
    assert_eq!(app, 3, "SEVERE + Exception + 栈帧：{rows:?}");
    assert!(rows.iter().any(|r| r.ip.as_deref() == Some("45.6.7.8")));

    // 入库 → 分页查询过滤
    let mut conn = tracelens_lib::services::middleware::db::create_for_import(&out).unwrap();
    tracelens_lib::services::middleware::db::insert_errors(&mut conn, &rows).unwrap();
    tracelens_lib::services::middleware::db::finalize(&conn).unwrap();
    drop(conn);
    let conn = tracelens_lib::services::middleware::db::open_readonly(&out).unwrap();
    let all = tracelens_lib::services::middleware::db::query_errors(&conn, 1, 10, None, None, None).unwrap();
    assert_eq!(all["total"], 6);
    let by_ip = tracelens_lib::services::middleware::db::query_errors(&conn, 1, 10, None, Some("45.6.7.8"), None).unwrap();
    assert_eq!(by_ip["total"], 2);
    let by_kind = tracelens_lib::services::middleware::db::query_errors(&conn, 1, 10, Some("dumpio"), None, None).unwrap();
    assert_eq!(by_kind["total"], 1);

    let _ = std::fs::remove_dir_all(&dir);
}

// ============ 格式宽容化修复（2026-10-22）：空值变量空槽 + 可选 host 字段 ============

/// access(1).zip 实测形态：log_format 含空值变量（如 $gzip_ratio 未命中时输出空串）在行内留下
/// 连续空格空槽，部分行请求后带 $http_host 域名（健康检查 HTTP/1.0 无 Host 头时为空即空槽），
/// 行尾追加 upstream 自定义字段。修复前：字面单空格分隔 → 188,582 行全不命中 → 0 入库。
#[test]
fn custom_nginx_format_empty_slots_and_optional_host_parse() {
    let rules = enabled_rules();
    let sample = concat!(
        // 无 host（空槽：引号后双空格、xff 后三空格、行尾双空格）+ 尾部 upstream 字段
        r#"10.120.79.25 - - [21/Oct/2026:03:24:07 +0800] "HEAD / HTTP/1.0"  200 0 "-" "-" "-"   121.37.182.123:9090 200 0.037  0.037"#, "\n",
        // 带 host 域名 token + xff 多级代理列表（引号内逗号空格原样保留）
        r#"10.120.79.22 - - [21/Oct/2026:03:24:11 +0800] "GET / HTTP/1.1" www.zdt.fund 200 1050 "-" "Chrome/57" "47.103.140.171, 10.120.67.85"   10.121.56.221:18088 200 0.001  0.001"#, "\n",
        // host 行 + 301 + upstream 字段缺省为 - 的变体
        r#"10.120.79.11 - - [21/Oct/2026:03:24:21 +0800] "GET / HTTP/1.1" jgt.zdt.fund 301 169 "-" "Blackbox Exporter/0.25.0" "180.167.125.158, 10.120.68.20"   - - 0.000  -"#, "\n",
        // 空槽行 + 3 位数字响应大小：可选段不吃纯数字 status/size（回溯自愈）
        r#"10.120.79.4 - - [21/Oct/2026:03:24:07 +0800] "GET /a HTTP/1.0"  200 304 "-" "-" "-"   10.0.0.1:80 200 0.001  0.001"#, "\n",
        // 标准单空格行不受影响（回归保护）
        r#"10.1.1.5 - - [13/Oct/2026:21:30:00 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0""#, "\n",
    );
    let rule = detector::detect(&rules, sample).expect("空槽/可选 host 变体应命中 Nginx Combined");
    assert_eq!(rule.name, "Nginx Combined");

    let logs: Vec<_> = sample.lines().filter_map(|l| mw_parser::parse_line(rule, l)).collect();
    assert_eq!(logs.len(), 5, "五种行形态应全部解析");
    assert_eq!(logs[0].source_ip, "10.120.79.25");
    assert_eq!(logs[0].method, "HEAD");
    assert_eq!(logs[0].status, Some(200));
    assert_eq!(logs[0].response_size, Some(0));
    assert!(logs[0].time > 0);
    // host 行：可选段吃掉域名 token，status/response_size 不被误吃
    assert_eq!(logs[1].status, Some(200));
    assert_eq!(logs[1].response_size, Some(1050));
    assert_eq!(String::from_utf8_lossy(logs[1].user_agent.as_ref().unwrap()), "Chrome/57");
    assert_eq!(logs[2].status, Some(301));
    assert_eq!(logs[2].response_size, Some(169));
    // 空槽 + 3 位 size：status/size 不错位
    assert_eq!(logs[3].status, Some(200));
    assert_eq!(logs[3].response_size, Some(304));
    // 标准行
    assert_eq!(logs[4].status, Some(200));
    assert_eq!(logs[4].response_size, Some(512));
}

/// 防回退：可选 host 段不得让 Nginx 规则错位吃掉标准 Tomcat 双尺寸行
#[test]
fn optional_host_segment_keeps_tomcat_rule_distinct() {
    let rules = enabled_rules();
    let std_tomcat =
        r#"10.1.1.5 - - [13/Oct/2026:21:30:00 +0800] "GET /a.php HTTP/1.1" 200 512 1024 "-" "Mozilla/5.0""#;
    let nginx = rules.iter().find(|r| r.name == "Nginx Combined").unwrap();
    assert!(detector::detect(&rules, std_tomcat).is_some());
    assert!(mw_parser::parse_line(nginx, std_tomcat).is_none(), "标准 tomcat 行不应被 Nginx 规则错位命中");
    let tomcat = rules.iter().find(|r| r.name == "Tomcat Combined").unwrap();
    let log = mw_parser::parse_line(tomcat, std_tomcat).expect("标准 tomcat 行应由 Tomcat 规则解析");
    assert_eq!(log.status, Some(200));
    assert_eq!(log.response_size, Some(512));
    assert_eq!(log.request_size, Some(1024));

    // tomcat 变体 + host token：仍由 Tomcat 规则认领且不错位
    let tomcat_host =
        r#"10.120.79.22 - - [21/Oct/2026:03:24:11 +0800] "GET / HTTP/1.1" www.zdt.fund 200 1050 2048 "-" "Chrome/57""#;
    let log2 = mw_parser::parse_line(tomcat, tomcat_host).expect("tomcat+host 行应可解析");
    assert_eq!(log2.status, Some(200));
    assert_eq!(log2.response_size, Some(1050));
    assert_eq!(log2.request_size, Some(2048));

    // vhost 前缀行不被 Nginx 规则吃掉前缀
    let vhost =
        r#"www.x.com:80 10.1.1.5 - - [13/Oct/2026:21:30:00 +0800] "GET /a.php HTTP/1.1" 200 512 "-" "Mozilla/5.0""#;
    assert!(mw_parser::parse_line(nginx, vhost).is_none(), "vhost 前缀行不应把 端口前缀 当 source_ip");
    let rule = detector::detect(&rules, vhost).unwrap();
    assert_eq!(rule.name, "Apache/Tomcat vhost 前缀");
}

/// 真实包回归：access(1).zip（自定义 nginx log_format，188,582 行）修复前 0 命中，目标 100%
#[test]
fn real_access1_custom_format_full_match() {
    if let Some((files, matched, lines, parsed)) = regression("access(1).zip") {
        assert_eq!(files, 1);
        assert_eq!(matched, 1, "access.log 应被规则认领");
        assert_eq!(parsed, lines, "全部有效行应入库（{parsed}/{lines}）");
        assert!(parsed > 100_000, "真实包应有 18 万级行数（实际 {parsed}）");
    }
}

// ==================== M20 归一化 / M22 JSON / M23 启发式 ====================

#[test]
fn m20_normalization_carries_empty_slots_with_simple_rule() {
    // 设计 §4.5：宽容化五形态用例改由「单空格规则 + 归一化」复跑——证明归一化可独立扛住空槽
    let simple = mw_parser::MatchedRule {
        id: 99, name: "单空格简化规则".into(), middleware_type: "nginx".into(),
        pattern: r#"^(?P<source_ip>\S+) - (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Za-z]+) (?P<uri>[^"]+?) HTTP/[\d.]+" (?P<status>\d{3}) (?P<response_size>\d+|-)"#.into(),
        field_map: "{}".into(), time_format: "combined".into(), detect_keyword: None,
        priority: 99, enabled: true,
    };
    // 事故形态：引号后 http_host 空槽（两空格）+ 行尾 gzip/request_time 空槽
    let raw = r#"10.120.79.25 - - [21/Oct/2026:03:24:07 +0800] "HEAD / HTTP/1.0"  200 0"#;
    let norm = mw_parser::normalize_ws(raw);
    assert_eq!(norm, r#"10.120.79.25 - - [21/Oct/2026:03:24:07 +0800] "HEAD / HTTP/1.0" 200 0"#);
    let log = mw_parser::parse_line(&simple, &norm).expect("归一化后单空格规则应命中空槽行");
    assert_eq!(log.status, Some(200));
    // 引号内多空格取证无损
    let ua_raw = r#"1.2.3.4 - - [21/Oct/2026:03:24:07 +0800] "GET / HTTP/1.1" 200 1 "-" "Mozilla/5.0 (Windows  NT)""#;
    let log2 = mw_parser::parse_line(&simple, &mw_parser::normalize_ws(ua_raw));
    assert!(log2.is_some());
}

#[test]
fn m22_json_access_log_detection_and_parse() {
    // nginx escape=json 全键 → JSON 规则认领 + 键映射入库
    let rules = enabled_rules();
    let json_lines: Vec<String> = (1..=6).map(|i| {
        format!(r#"{{"remote_addr":"10.1.1.{i}","time_local":"21/Oct/2026:03:24:0{i} +0800","request":"GET /a{i} HTTP/1.1","status":200,"body_bytes_sent":{i},"http_referer":"-","http_user_agent":"Mozilla/5.0"}}"#)
    }).collect();
    let sample = json_lines.iter().map(|s| format!("{s}\n")).collect::<String>();
    let rule = detector::detect(&rules, &sample).expect("JSON 主导样本应被认领");
    assert_eq!(rule.name, "JSON 访问日志");
    assert_eq!(rule.time_format, "json_access");
    let log = mw_parser::parse_json_line(&json_lines[0], "json").unwrap();
    assert_eq!(log.source_ip, "10.1.1.1");
    assert_eq!(String::from_utf8_lossy(&log.uri), "/a1");

    // 防误抢：普通文本主导 + 少量 JSON 行混排 → 不得被 JSON 规则抢走
    let mut mixed = String::new();
    for _ in 0..30 {
        mixed.push_str(&format!("{COMMON_LINE}\n"));
    }
    mixed.push_str(&json_lines[0]);
    mixed.push('\n');
    let rule2 = detector::detect(&rules, &mixed).expect("混排样本应命中普通规则");
    assert_ne!(rule2.time_format, "json_access", "JSON 少数派不得认领混排文件");
}

#[test]
fn m23_heuristic_fallback_and_rule_adoption() {
    use tracelens_lib::services::middleware::heuristic;
    // 无规则命中的自定义槽位格式（alpha 槽不匹配任何内置规则）
    let tmp = std::env::temp_dir().join(format!("tracelens_m23_{}", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let mut content = String::new();
    for i in 1..=8 {
        content.push_str(&format!(
            r#"10.1.1.{i} beta [21/Oct/2026:03:24:0{i} +0800] "GET /p{i} HTTP/1.1" 200 {i}0 "-" "Mozilla/5.0 (X{i})""#,
        ));
        content.push('\n');
    }
    let f = tmp.join("custom.log");
    std::fs::write(&f, &content).unwrap();

    let rules = enabled_rules();
    assert!(detect_file(&f, &rules).is_none(), "自定义格式不应命中既有规则");

    // 启发式兜底采纳 → 打标解析
    let lines: Vec<String> = content.lines().map(str::to_string).collect();
    let plan = heuristic::try_plan(&lines).expect("启发式应采纳");
    let hr = mw_parser::MatchedRule {
        id: 0, name: "heuristic".into(), middleware_type: plan.middleware_type.clone(),
        pattern: plan.pattern.clone(), field_map: "{}".into(), time_format: plan.time_format.clone(),
        detect_keyword: None, priority: 100, enabled: true,
    };
    let (lines_n, parsed) = parse_count(&f, &hr);
    assert_eq!(lines_n, 8);
    assert!(parsed >= 8, "启发式规则应全量解析（实际 {parsed}）");

    // 一键采纳为规则 → 同款文件直接命中（优先级 1）
    let rule_json = serde_json::json!({
        "name": format!("[自动生成] 启发式 m23-{}", std::process::id()),
        "middlewareType": plan.middleware_type, "pattern": plan.pattern,
        "fieldMap": "{}", "timeFormat": plan.time_format, "detectKeyword": null,
        "priority": 1, "enabled": true,
    });
    config_rules::create(&rule_json).unwrap();
    let rules2 = enabled_rules();
    let claimed = detect_file(&f, &rules2).expect("采纳后应直接命中规则");
    assert_ne!(claimed.time_format, "json_access");
    assert!(claimed.pattern.contains("source_ip"));
    // 清理：删除测试生成的用户规则
    let conn = config_rules::open().unwrap();
    conn.execute("DELETE FROM middleware_rule WHERE name = ?1", [rule_json["name"].as_str().unwrap()]).unwrap();
    drop(conn);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn a6_database_log_rules_parse() {
    // A6.3：MySQL 错误日志 / PostgreSQL / Redis 系统规则（种子迁移幂等）
    let rules = enabled_rules();
    let mysql = rules.iter().find(|r| r.name == "MySQL 错误日志").expect("MySQL 规则种子");
    let line = r#"2026-10-21T03:24:11.123456Z 123 [Note] [MY-010931] [Server] Access denied for user 'root'@'10.1.1.5' (using password: YES)"#;
    let log = mw_parser::parse_line(mysql, line).expect("MySQL 错误行应解析");
    assert_eq!(log.source_ip, "10.1.1.5");
    assert!(log.time > 0);

    let pg = rules.iter().find(|r| r.name == "PostgreSQL 标准日志").expect("PG 规则种子");
    let line2 = r#"2026-10-21 03:24:11.123 UTC [1234] LOG:  connection received: host=10.1.1.6 port=5555"#;
    let log2 = mw_parser::parse_line(pg, line2).expect("PG 行应解析");
    assert_eq!(log2.source_ip, "10.1.1.6");

    let redis = rules.iter().find(|r| r.name == "Redis 日志").expect("Redis 规则种子");
    let line3 = "12345:M 21 Oct 2026 03:24:11.123 # Server initialized";
    let log3 = mw_parser::parse_line(redis, line3).expect("Redis 行应解析");
    assert!(log3.time > 0);
}
