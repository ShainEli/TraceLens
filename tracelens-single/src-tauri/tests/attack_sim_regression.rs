//! 模拟攻击日志回归（2026-10-24 攻防演练数据集）：
//! Apache+PHP/Tomcat 靶场（SQLi/命令执行/文件上传/Filter 内存马）与
//! MySQL/PG/Redis/Oracle 日志（爆破/拖库/COPY PROGRAM/未授权写盘）。
//! 数据库侧 D1 已落地：mysql_general/mysql_error/postgresql/redis_log/redis_aof 五解析器 +
//! 规则打标 + 失败登录聚合/危险语句清单两卡。
//! 素材缺失自动跳过。

use std::path::{Path, PathBuf};

/// 进程内串行锁：database_parsers 与 mw_full_pipeline 并行共用 database_dir（before 快照 + 清理
/// 会互相误删批次，时序偶发 os error 3）——共用目录的测试串行执行
static SEQ: std::sync::Mutex<()> = std::sync::Mutex::new(());
use tracelens_lib::services::middleware::{archive, config_rules, detector, parser as mw_parser};

fn materials(p: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/materials/日志").join(p)
}

/// 攻击机容器固定 IP（docker 静态地址）
const ATTACKER: &str = "172.20.0.66";

fn detect_file<'r>(f: &Path, rules: &'r [mw_parser::MatchedRule]) -> Option<&'r mw_parser::MatchedRule> {
    use std::io::Read;
    let mut sample = Vec::new();
    std::fs::File::open(f).unwrap().by_ref().take(64 * 1024).read_to_end(&mut sample).unwrap();
    let decoded = detector::decode_bytes(&sample);
    detector::detect(rules, &decoded)
}

fn parse_count(f: &Path, rule: &mw_parser::MatchedRule) -> (u64, u64) {
    let file = std::fs::File::open(f).unwrap();
    let mut reader = mw_parser::UniversalLines::new(std::io::BufReader::new(file));
    let (mut lines, mut parsed) = (0u64, 0u64);
    while let Some(raw) = reader.next_line().unwrap() {
        let line = detector::decode_bytes(&raw);
        let t = line.trim();
        if t.is_empty() { continue; }
        lines += 1;
        if mw_parser::parse_line(rule, &line).is_some() { parsed += 1; }
    }
    (lines, parsed)
}

/// ①中间件包逐文件探测：Apache access（combined）与 Tomcat access（common）应高比例解析
#[test]
fn attack_sim_mw_detector() {
    let zip = materials("模拟攻击_web中间件_apache_tomcat.zip");
    if !zip.exists() { eprintln!("skip: 中间件攻击包不存在"); return; }
    config_rules::ensure_db().unwrap();
    let rules = detector::load_enabled_rules().unwrap();
    let out = std::env::temp_dir().join(format!("tl_attack_mw_{}", std::process::id()));
    let _guard_out = tracelens_core::testutil::TempRoot::adopt(out.clone());
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let files = archive::extract(&zip, &out).unwrap();
    let mut access_checked = 0;
    for f in &files {
        if f.is_dir() { continue; }
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        let is_access = name.contains("access");
        if let Some(rule) = detect_file(f, &rules) {
            let (l, p) = parse_count(f, rule);
            let pct = (p * 100).checked_div(l).unwrap_or(0);
            println!("  {} => [{}] {}/{} ({pct}%)", name, rule.name, p, l);
            if is_access {
                access_checked += 1;
                assert!(pct >= 95, "{name} 访问日志解析率应 ≥95%（实际 {pct}%）");
            }
        }
    }
    assert!(access_checked >= 2, "应至少探测到 apache 与 tomcat 两份访问日志");
    let _ = std::fs::remove_dir_all(&out);
}

/// ②中间件全链路：dumpio/app_error 错误事件、攻击 IP 行为面、T4 高置信、F1 high、E4 会话打分
#[test]
fn attack_sim_mw_full_pipeline() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    let zip = materials("模拟攻击_web中间件_apache_tomcat.zip");
    if !zip.exists() { eprintln!("skip: 中间件攻击包不存在"); return; }
    config_rules::ensure_db().unwrap();
    tracelens_lib::services::trace::rules::ensure_db().unwrap();
    let before: Vec<String> = std::fs::read_dir(tracelens_lib::web_dir())
        .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    let summary = tracelens_lib::services::middleware::upload::process_with(zip.to_str().unwrap(), |_, _, _| {}).unwrap();
    let id = summary["id"].as_str().unwrap().to_string();
    let batch = tracelens_lib::web_dir().join(&id);
    assert!(summary["totalLogs"].as_u64().unwrap_or(0) >= 400, "访问日志应入库 ≥400 行");

    let conn = rusqlite::Connection::open_with_flags(batch.join("log.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let count_kind = |k: &str| -> i64 {
        conn.query_row("SELECT COUNT(*) FROM MiddlewareErrorEvent WHERE kind=?1", [k], |r| r.get(0)).unwrap()
    };
    let dumpio = count_kind("dumpio");
    let app_err = count_kind("app_error");
    assert!(dumpio > 0, "dumpio POST 体应有错误事件（cmd.php 命令执行直接证据）");
    assert!(app_err > 0, "catalina SEVERE/Exception 应有 app_error 事件（JSP 异常栈帧）");
    // 攻击机行为面
    let attacker_rows: i64 = conn.query_row("SELECT COUNT(*) FROM MiddlewareAccessLog WHERE 源IP=?1", [ATTACKER], |r| r.get(0)).unwrap();
    assert!(attacker_rows >= 35, "攻击机 {ATTACKER} 应有 ≥35 条访问（实际 {attacker_rows}）");
    for kw in ["sqlmap", "cmd.jsp", "inject.jsp", "manager/html"] {
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM MiddlewareAccessLog WHERE URI LIKE ?1 OR UserAgent LIKE ?1",
            [format!("%{}%", kw)], |r| r.get(0)).unwrap();
        assert!(n > 0, "关键字[{kw}]应有命中");
    }

    // 溯源引擎：T4 Web 入口高置信（POST /cmd.php 200 利用成功加分）+ F1 high
    let meta: serde_json::Value = serde_json::from_slice(&std::fs::read(batch.join("meta.json")).unwrap()).unwrap();
    let anchor = meta["timeRange"][1].as_i64().unwrap_or(0);
    let r = tracelens_lib::services::trace::engine::analyze(&tracelens_lib::services::trace::engine::TraceQuery {
        module: Some("middleware".into()),
        batch_id: Some(id.clone()),
        attack_time: anchor,
        window_hours: 12,
    }).unwrap();
    let t4 = r["types"].as_array().unwrap().iter().find(|v| v["id"] == "T4").expect("应定性 T4");
    assert_eq!(t4["confidence"], "高", "利用成功（webshell 200）应判高置信：{t4}");
    let risk = tracelens_lib::services::risk::summarize(&r);
    assert_eq!(risk["level"], "high", "F1 风险应 high：{risk}");
    // D4：内存马注入链组合谓词（E5 时序：cmd.jsp/shell.jsp 使用 → inject.jsp 注入，同主体 .66）
    let mstype = r["types"].as_array().unwrap().iter().find(|v| v["id"] == "mw-shell-then-memshell");
    assert!(mstype.is_some(), "应输出内存马注入链组合定性：{}", r["types"]);
    let ms = mstype.unwrap();
    assert_eq!(ms["composite"], true, "组合谓词条目应标 composite：{ms}");
    assert!(ms["actors"].as_array().unwrap().iter().any(|a| a["actor"] == ATTACKER), "注入链主体应为攻击机：{ms}");
    // 注入器 URI 规则作为 T4 证据出现
    assert!(r["evidence"].as_array().unwrap().iter().any(|e| e["rule"] == "m-memshell-inject-uri" && e["actor"] == ATTACKER),
        "证据应含注入器访问命中：{}", r["evidence"]);

    // E4 会话还原：攻击机会话 webshell 打分应居首且含 dumpio 证据理由
    let s = tracelens_lib::services::middleware::session::sessions(&conn, None, 300).unwrap();
    let sessions = s["sessions"].as_array().unwrap();
    let top = sessions.first().expect("应有会话");
    assert!(top["score"].as_i64().unwrap_or(0) >= 7, "Top 会话 webshell 打分应 ≥7：{top}");
    assert!(top["reasons"].to_string().contains("dumpio"), "Top 会话理由应含 dumpio 证据");
    drop(conn);

    // D2 跨源：同时上传数据库日志包（不同批次 ID）→ 全部批次模式（batch_id=None）下
    // 中间件 SQLi 流量与数据库注入语句同 IP 关联 → T4 理由含跨源/注入、证据含数据库模块条目
    let dbzip = materials("模拟攻击_数据库日志_mysql_pg_redis.zip");
    if dbzip.exists() {
        let db_before: Vec<String> = std::fs::read_dir(tracelens_lib::services::database::upload::database_dir())
            .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        tracelens_lib::services::database::upload::process_with(dbzip.to_str().unwrap(), |_, _, _| {}).unwrap();
        let r2 = tracelens_lib::services::trace::engine::analyze(&tracelens_lib::services::trace::engine::TraceQuery {
            module: None,
            batch_id: None,
            attack_time: anchor,
            window_hours: 12,
        }).unwrap();
        assert!(r2["scanned"]["database"].as_u64().unwrap_or(0) >= 1, "数据库批次应被抓取：{}", r2["scanned"]);
        let t4b = r2["types"].as_array().unwrap().iter().find(|v| v["id"] == "T4").expect("全部批次模式应定性 T4");
        let reasons = t4b["reasons"].to_string();
        assert!(reasons.contains("数据库侧注入语句"), "T4 理由应含数据库注入语句：{reasons}");
        let evs = r2["evidence"].as_array().unwrap();
        assert!(evs.iter().any(|e| e["module"] == "database" && e["rule"] == "d-sqli-statement"),
            "证据明细应含数据库侧注入语句命中");
        assert!(evs.iter().any(|e| e["module"] == "database" && e["actor"] == ATTACKER),
            "证据明细应含攻击机 {ATTACKER} 的数据库侧语句");
        if let Ok(it) = std::fs::read_dir(tracelens_lib::services::database::upload::database_dir()) {
            for e in it.filter_map(|e| e.ok()) {
                let n = e.file_name().to_string_lossy().into_owned();
                if !db_before.contains(&n) { let _ = std::fs::remove_dir_all(e.path()); }
            }
        }
    }

    let _ = std::fs::remove_dir_all(&batch);
    if let Ok(it) = std::fs::read_dir(tracelens_lib::web_dir()) {
        for e in it.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !before.contains(&n) { let _ = std::fs::remove_dir_all(e.path()); }
        }
    }
}

/// ③数据库日志包：D1 四解析器接管 MySQL general/error、PG、Redis log/AOF（Oracle 回归不变）；
/// 攻击 IP 归因/失败聚合/危险语句打标全链路断言
#[test]
fn attack_sim_database_parsers() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    tracelens_lib::services::trace::rules::ensure_db().unwrap();
    let before: Vec<String> = std::fs::read_dir(tracelens_lib::services::database::upload::database_dir())
        .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();

    // Oracle：listener+alert 事件 + 攻击机 172.20.0.67 爆破/登录痕迹
    let zip = materials("模拟攻击_oracle.zip");
    if zip.exists() {
        let summary = tracelens_lib::services::database::upload::process_with(zip.to_str().unwrap(), |_, _, _| {}).unwrap();
        let id = summary["id"].as_str().unwrap();
        let batch = tracelens_lib::services::database::upload::database_dir().join(id);
        let conn = rusqlite::Connection::open_with_flags(batch.join("db.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let listener: i64 = conn.query_row("SELECT COUNT(*) FROM database_event WHERE source='oracle_listener'", [], |r| r.get(0)).unwrap();
        let alert: i64 = conn.query_row("SELECT COUNT(*) FROM database_event WHERE source='oracle_alert'", [], |r| r.get(0)).unwrap();
        let attacker_ip: i64 = conn.query_row("SELECT COUNT(*) FROM database_event WHERE ip='172.20.0.67'", [], |r| r.get(0)).unwrap();
        assert!(listener > 0 && alert > 0, "Oracle listener/alert 均应有事件");
        assert!(attacker_ip >= 5, "攻击机 172.20.0.67 应有 ≥5 条事件（实际 {attacker_ip}）");
        let _ = std::fs::remove_dir_all(&batch);
    } else {
        eprintln!("skip: oracle 攻击包不存在");
    }

    // MySQL/PG/Redis 混合包：D1 解析器认领（slow.log/manifest/base.rdb 仍走证据登记）
    let zip = materials("模拟攻击_数据库日志_mysql_pg_redis.zip");
    if zip.exists() {
        let summary = tracelens_lib::services::database::upload::process_with(zip.to_str().unwrap(), |_, _, _| {}).unwrap();
        let id = summary["id"].as_str().unwrap();
        let batch = tracelens_lib::services::database::upload::database_dir().join(id);
        let conn = rusqlite::Connection::open_with_flags(batch.join("db.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let count_where = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        // 五个新源均被解析器认领（非证据登记）
        for src in ["mysql_general", "mysql_error", "postgresql", "redis_log", "redis_aof"] {
            let n = count_where(&format!("SELECT COUNT(*) FROM database_event WHERE source='{src}'"));
            assert!(n > 0, "source={src} 应有事件（实际 {n}）");
        }
        let evidence: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='evidence'");
        assert!(evidence >= 3, "slow.log/manifest/base.rdb 应仍走证据登记（实际 {evidence}）");
        // 攻击机归因：MySQL 爆破（auth_failed）与拖库语句、PG COPY PROGRAM
        let mysql_attacker: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='mysql_general' AND ip='172.20.0.66'");
        assert!(mysql_attacker >= 10, "MySQL 侧攻击机事件 ≥10（含 5 次认证失败+会话语句）实际 {mysql_attacker}");
        let denied: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE kind='auth_failed' AND ip='172.20.0.66'");
        assert!(denied >= 8, "攻击机认证失败 ≥8（MySQL general+error+PG）实际 {denied}");
        let copy_rce: i64 = count_where(
            "SELECT COUNT(*) FROM database_event WHERE source='postgresql' AND kind='statement' AND content LIKE '%TO PROGRAM%' AND ip='172.20.0.66'");
        assert!(copy_rce >= 1, "PG COPY TO PROGRAM 命令执行应带攻击 IP 入库");
        let sqli: i64 = count_where(
            "SELECT COUNT(*) FROM database_event WHERE source='mysql_general' AND content LIKE '%UNION SELECT%'");
        assert!(sqli >= 1, "SQL 注入语句原文应入库（general.log 会话归因）");
        let backdoor: i64 = count_where(
            "SELECT COUNT(*) FROM database_event WHERE source='mysql_general' AND content LIKE '%svc_bak%'");
        assert!(backdoor >= 1, "后门账号创建语句应入库");
        let flush: i64 = count_where(
            "SELECT COUNT(*) FROM database_event WHERE source='redis_aof' AND content LIKE '%FLUSHALL%'");
        assert!(flush >= 1, "Redis FLUSHALL 清痕命令应入库");
        // 本地系统会话（root@localhost 初始化 ~18k 语句）与未知会话语句不应入库
        let local_noise: i64 = count_where(
            "SELECT COUNT(*) FROM database_event WHERE source='mysql_general' AND ((ip IN ('localhost','127.0.0.1')) OR (ip IS NULL AND kind='query'))");
        assert!(local_noise == 0, "本地/未知会话初始化语句不应入库（实际 {local_noise}）");
        // stats：失败登录聚合 + 危险语句 + 规则打标
        let s = tracelens_lib::services::database::query::stats(&conn).unwrap();
        let failed_has_attacker = s["failedLogins"].as_array().map(|a| a.iter().any(|f| f["ip"] == "172.20.0.66" && f["count"].as_i64().unwrap_or(0) >= 8)).unwrap_or(false);
        assert!(failed_has_attacker, "失败登录聚合应含攻击机：{}", s["failedLogins"]);
        let rule_ids: Vec<String> = s["ruleHits"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap_or("").to_string()).collect();
        for want in ["d-db-brute", "d-sqli-statement", "d-db-backdoor-account", "d-pg-copy-program", "d-redis-flush"] {
            assert!(rule_ids.iter().any(|x| x == want), "应命中规则 {want}：{rule_ids:?}");
        }
        assert!(!s["dangerousStatements"].as_array().unwrap().is_empty(), "危险语句清单不应为空");
        let _ = std::fs::remove_dir_all(&batch);
    } else {
        eprintln!("skip: 数据库日志攻击包不存在");
    }

    if let Ok(it) = std::fs::read_dir(tracelens_lib::services::database::upload::database_dir()) {
        for e in it.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !before.contains(&n) { let _ = std::fs::remove_dir_all(e.path()); }
        }
    }
}

/// ④数据库日志经中间件种子规则（A6.3 路径仍并行可用）：MySQL 错误日志/Redis 日志被种子接住；
/// general.log/postgresql.log 在中间件侧无规则（D1 由数据库模块解析器承接，此测试守护种子路径不回退）
#[test]
fn attack_sim_dblogs_via_middleware_rules() {
    let zip = materials("模拟攻击_数据库日志_mysql_pg_redis.zip");
    if !zip.exists() { eprintln!("skip: 数据库日志攻击包不存在"); return; }
    config_rules::ensure_db().unwrap();
    let rules = detector::load_enabled_rules().unwrap();
    let out = std::env::temp_dir().join(format!("tl_attack_dbmw_{}", std::process::id()));
    let _guard_out = tracelens_core::testutil::TempRoot::adopt(out.clone());
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let files = archive::extract(&zip, &out).unwrap();
    let mut covered = 0;
    for f in &files {
        if f.is_dir() { continue; }
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        if let Some(rule) = detect_file(f, &rules) {
            let (l, p) = parse_count(f, rule);
            let pct = (p * 100).checked_div(l).unwrap_or(0);
            println!("  {} => [{}] {}/{} ({pct}%)", name, rule.name, p, l);
            if l >= 50 {
                covered += 1;
                assert!(pct >= 95, "{name} 种子规则解析率应 ≥95%（实际 {pct}%）");
            }
        } else {
            println!("  {} => 未命中（规划 D1 缺口）", name);
        }
    }
    assert!(covered >= 2, "MySQL 错误日志与 Redis 日志应被种子规则覆盖");
    let _ = std::fs::remove_dir_all(&out);
}

/// ⑤M19 数据库族扩展（2026-10-24 真实演练数据集）：MongoDB（社区版 7，--slowms=1 全量命令口径）/
/// vsftpd / postfix(Cyrus SASL) 三源。断言：三源被解析器认领、双攻击机（.66 FTP/SMTP、.68 Mongo）
/// 认证失败归因、后门账号/删库/上传落地证据、七条 M19 规则命中。素材缺失自动跳过。
#[test]
fn attack_sim_m19_database_family() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    tracelens_lib::services::trace::rules::ensure_db().unwrap();
    let before: Vec<String> = std::fs::read_dir(tracelens_lib::services::database::upload::database_dir())
        .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();

    let zip = materials("模拟攻击_数据库日志_mongo_ftp_smtp.zip");
    if zip.exists() {
        let summary = tracelens_lib::services::database::upload::process_with(zip.to_str().unwrap(), |_, _, _| {}).unwrap();
        let id = summary["id"].as_str().unwrap();
        let batch = tracelens_lib::services::database::upload::database_dir().join(id);
        let conn = rusqlite::Connection::open_with_flags(batch.join("db.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let count_where = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        // 三源均被解析器认领（非证据登记）
        for src in ["mongodb_log", "vsftpd", "postfix"] {
            let n = count_where(&format!("SELECT COUNT(*) FROM database_event WHERE source='{src}'"));
            assert!(n > 0, "source={src} 应有事件（实际 {n}）");
        }
        // MongoDB（攻击机 .68）：认证失败（7.x 5286307 attr.client 归因）+ 后门账号 + 删库 + 全量命令
        let mongo_failed: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='mongodb_log' AND kind='auth_failed' AND ip='172.20.0.68'");
        assert!(mongo_failed >= 3, "Mongo 认证失败 ≥3（实际 {mongo_failed}）");
        let backdoor: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='mongodb_log' AND content LIKE '%createUser%' AND content LIKE '%svc_mongo%'");
        assert!(backdoor >= 1, "Mongo 后门账号 createUser(svc_mongo) 应入库（实际 {backdoor}）");
        let dropdb: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='mongodb_log' AND content LIKE '%dropDatabase%'");
        assert!(dropdb >= 1, "Mongo dropDatabase 清痕应入库（实际 {dropdb}）");
        let slow: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='mongodb_log' AND kind='query'");
        assert!(slow >= 5, "slowms=1 全量命令口径应有 Slow query 事件（实际 {slow}）");
        // vsftpd（攻击机 .66）：FAIL LOGIN 爆破 + shell.php 上传落地
        let ftp_failed: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='vsftpd' AND kind='auth_failed' AND ip='172.20.0.66'");
        assert!(ftp_failed >= 3, "FTP 认证失败 ≥3（实际 {ftp_failed}）");
        let upload: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='vsftpd' AND kind='command' AND content LIKE '%OK UPLOAD%' AND content LIKE '%shell.php%'");
        assert!(upload >= 1, "FTP shell.php 上传落地应入库（实际 {upload}）");
        // postfix（攻击机 .66）：SASL 失败（PLAIN+LOGIN 双行）+ 认证成功发信 + 中继被拒
        let smtp_failed: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='postfix' AND kind='auth_failed' AND ip='172.20.0.66'");
        assert!(smtp_failed >= 4, "SMTP SASL 失败 ≥4（实际 {smtp_failed}）");
        let smtp_ok: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='postfix' AND kind='connect' AND user LIKE 'smtpuser%'");
        assert!(smtp_ok >= 1, "SMTP 认证成功（攻击机发信）应入库，user 带领域后缀（实际 {smtp_ok}）");
        let reject: i64 = count_where("SELECT COUNT(*) FROM database_event WHERE source='postfix' AND content LIKE '%NOQUEUE: reject%'");
        assert!(reject >= 1, "SMTP 中继拒绝应入库（实际 {reject}）");
        // stats：规则打标 + 失败登录聚合（双攻击机）
        let s = tracelens_lib::services::database::query::stats(&conn).unwrap();
        let rule_ids: Vec<String> = s["ruleHits"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap_or("").to_string()).collect();
        for want in ["d-mongo-brute", "d-mongo-backdoor-account", "d-mongo-dropdb", "d-ftp-brute", "d-ftp-upload", "d-smtp-brute", "d-smtp-relay-reject"] {
            assert!(rule_ids.iter().any(|x| x == want), "应命中规则 {want}：{rule_ids:?}");
        }
        let failed = s["failedLogins"].as_array().unwrap();
        for ip in ["172.20.0.66", "172.20.0.68"] {
            assert!(failed.iter().any(|f| f["ip"] == ip), "失败登录聚合应含 {ip}：{failed:?}");
        }
        let _ = std::fs::remove_dir_all(&batch);
    } else {
        eprintln!("skip: M19 mongo/ftp/smtp 攻击包不存在");
    }

    if let Ok(it) = std::fs::read_dir(tracelens_lib::services::database::upload::database_dir()) {
        for e in it.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !before.contains(&n) { let _ = std::fs::remove_dir_all(e.path()); }
        }
    }
}
