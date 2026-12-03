//! 溯源增强一期集成测试：E1 组合谓词（零代码加规则即出定性）/ H0 主机注册表 / F1 批次风险评分。
//! 批次建在 tracelens_lib::data_dir()（测试二进制同目录），batch_id 过滤保证确定性。

use tracelens_lib::services::middleware::parser;
use tracelens_lib::services::trace::engine::{self, TraceQuery};
use tracelens_lib::services::windows::{db as wdb, evtx_service::WinEvent};

fn ev(event_id: i64, time: i64, login_type: i64, ip: Option<&str>, user: Option<&str>, provider: &str, summary: &str) -> WinEvent {
    WinEvent {
        source_file: "Security.evtx".into(),
        record_id: 0,
        time,
        event_id,
        provider: provider.into(),
        channel: "Security".into(),
        level: 0,
        computer: String::new(),
        login_type: Some(login_type),
        user: user.map(String::from),
        ip: ip.map(String::from),
        data_json: "{}".into(),
        summary: summary.into(),
    }
}

/// 合成 Windows 批次：50 次失败 → 成功 → 管理员登录；meta 带 hostname/timeRange
fn build_windows_batch(batch: &str, hostname: &str, base: i64) {
    let dir = tracelens_lib::data_dir().join("windows").join(batch);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut events = Vec::new();
    for i in 0..50 {
        events.push(ev(4625, base + i * 30, 10, Some("203.0.113.77"), Some("admin"),
            "Microsoft-Windows-Security-Auditing", "登录失败 admin(type=10) ip=203.0.113.77"));
    }
    events.push(ev(4624, base + 1600, 10, Some("203.0.113.77"), Some("admin"),
        "Microsoft-Windows-Security-Auditing", "登录成功 admin(type=10) ip=203.0.113.77"));
    events.push(ev(4672, base + 1700, 0, Some("203.0.113.77"), Some("admin"),
        "Microsoft-Windows-Security-Auditing", "特殊权限登录 admin"));
    let mut conn = wdb::create_for_import(&dir).unwrap();
    wdb::insert_events(&mut conn, &events).unwrap();
    wdb::finalize(&conn).unwrap();
    drop(conn);
    std::fs::write(dir.join("meta.json"), format!(
        r#"{{"id":"{batch}","name":"enh-synth.zip","hostname":"{hostname}","timeRange":[{base},{},{}]}}"#,
        base, base + 1700
    )).unwrap();
}

#[test]
fn e1_composite_rule_zero_code() {
    tracelens_lib::services::trace::rules::ensure_db().unwrap();
    let base = 1760455000;
    let batch = "traceenh001";
    build_windows_batch(batch, "ENH-E1-HOST", base);

    // 分析员零代码添加序列规则：失败 → 成功 → 管理员登录（independent：attack_type 留空）
    let rule = serde_json::json!({
        "name": "custom-e1-fail-ok-admin",
        "title": "爆破成功后管理员登录（自定义序列）",
        "module": "windows",
        "attackType": "",
        "killChain": "initial-access",
        "severity": "高危",
        "mitre": "T1078",
        "matcher": r#"{"sequence":[{"ref":"w-logon-fail"},{"ref":"w-net-logon"},{"ref":"w-special-logon"}],"within_min":60,"same_subject":true}"#,
        "enabled": true,
    });
    let id = tracelens_lib::services::trace::rules::create(&rule).unwrap();
    tracelens_lib::services::detect_rules::invalidate();

    let q = TraceQuery { module: Some("windows".into()), batch_id: Some(batch.into()), attack_time: base + 1600, window_hours: 12 };
    let r = engine::analyze(&q).unwrap();

    // 独立定性条目出现（组合规则命中）
    let found = r["types"].as_array().unwrap().iter()
        .any(|t| t["id"].as_str() == Some("custom-e1-fail-ok-admin") && t["confidence"] == "高");
    assert!(found, "自定义序列规则应输出独立定性条目：{}", r["types"]);

    // 种子阈值规则（w-logon-brute-flood，attack_type=T1）作为加分并入 T1 理由
    let t1 = r["types"].as_array().unwrap().iter()
        .find(|t| t["id"].as_str() == Some("T1"))
        .expect("T1 应存在");
    let reasons = t1["reasons"].as_array().unwrap().iter()
        .filter_map(|x| x.as_str()).collect::<String>();
    assert!(reasons.contains("关联规则"), "阈值组合规则应并入 T1 理由：{reasons}");

    // 清理自定义规则（热重载后不再命中）
    tracelens_lib::services::trace::rules::delete(id).unwrap();
    tracelens_lib::services::detect_rules::invalidate();
    let r2 = engine::analyze(&q).unwrap();
    let gone = r2["types"].as_array().unwrap().iter()
        .all(|t| t["id"].as_str() != Some("custom-e1-fail-ok-admin"));
    assert!(gone, "删除规则后热重载生效");
    let _ = std::fs::remove_dir_all(tracelens_lib::data_dir().join("windows").join(batch));
}

#[test]
fn h0_host_registry_and_f1_risk() {
    tracelens_lib::services::note::ensure_db().unwrap();
    tracelens_lib::services::host::ensure_db().unwrap();
    let base = 1760459000;
    let host = format!("ENH-H0-{}", std::process::id());
    let win_batch = "traceenh101";
    let lx_batch = "traceenh102";

    // Windows + Linux 同名主机双批次
    build_windows_batch(win_batch, &host, base);
    let ldir = tracelens_lib::data_dir().join("linux").join(lx_batch);
    let _ = std::fs::remove_dir_all(&ldir);
    std::fs::create_dir_all(&ldir).unwrap();
    std::fs::write(ldir.join("meta.json"), format!(
        r#"{{"id":"{lx_batch}","name":"lx.zip","hostname":"{host}","timeRange":[{base},{base}],"totalEvents":1}}"#
    )).unwrap();
    let _ = wdb::open_readonly(&tracelens_lib::data_dir().join("windows").join(win_batch)); // 确认库可读

    tracelens_lib::services::host::register("windows", win_batch, Some(&host));
    tracelens_lib::services::host::register("linux", lx_batch, Some(&host));
    let overview = tracelens_lib::services::host::overview("").unwrap();
    let row = overview.iter().find(|h| h["name"].as_str() == Some(host.as_str())).expect("主机应聚合为一行");
    assert_eq!(row["batches"].as_array().unwrap().len(), 2, "双模块批次聚合：{}", row["batches"]);

    // F1：风险评分写 meta.risk（合成爆破批次 → 高）
    let risk = tracelens_lib::services::risk::scan("windows", win_batch);
    assert_eq!(risk["level"], "high", "合成 T1 爆破批次应评高风险：{risk}");
    let meta_text = std::fs::read_to_string(
        tracelens_lib::data_dir().join("windows").join(win_batch).join("meta.json"),
    ).unwrap();
    assert!(meta_text.contains("\"risk\""), "risk 应写入 meta.json");
    // 开关读写往返
    tracelens_lib::services::risk::set_enabled(false);
    assert!(!tracelens_lib::services::risk::enabled());
    tracelens_lib::services::risk::set_enabled(true);
    assert!(tracelens_lib::services::risk::enabled());

    // 删除批次 → 引用消失；主机失去全部批次后自动清理
    tracelens_lib::services::host::forget("windows", win_batch);
    let overview = tracelens_lib::services::host::overview("").unwrap();
    let row = overview.iter().find(|h| h["name"].as_str() == Some(host.as_str())).expect("Linux 批次仍在");
    assert_eq!(row["batches"].as_array().unwrap().len(), 1);
    tracelens_lib::services::host::forget("linux", lx_batch);
    let overview = tracelens_lib::services::host::overview("").unwrap();
    assert!(overview.iter().all(|h| h["name"].as_str() != Some(host.as_str())), "主机应被清理");

    let _ = std::fs::remove_dir_all(tracelens_lib::data_dir().join("windows").join(win_batch));
    let _ = std::fs::remove_dir_all(&ldir);
}

/// 二期 F2（聚合）+ 三期 E4（会话还原）：合成扫描洪水 + Webshell 上传会话 + dumpio 证据
#[test]
fn f2_group_and_e4_sessions() {
    let base = 1760463000;
    let dir = tracelens_lib::data_dir().join("web").join("traceenh201");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    use tracelens_lib::services::middleware::{db as mdb, error_scan::ErrorRow, parser, query as mq, session};

    // 1.1.1.1 扫描洪水：同 URI×100 全 404；2.2.2.2 Webshell 链：POST 上传 → 同 URI 多次 200
    let mut logs = Vec::new();
    for i in 0..100 {
        logs.push(mlog(base + i * 5, "1.1.1.1", "GET", "/admin/login", 404));
    }
    logs.push(mlog(base + 200, "2.2.2.2", "POST", "/upload/filemanager.jsp", 200));
    for i in 0..5 {
        logs.push(mlog(base + 300 + i * 10, "2.2.2.2", "POST", "/upload/filemanager.jsp?cmd=whoami", 200));
    }
    let mut conn = mdb::create_for_import(&dir).unwrap();
    mdb::insert_logs(&mut conn, &logs).unwrap();
    mdb::insert_errors(
        &mut conn,
        &[ErrorRow {
            file: "error.log".into(),
            line_no: 1,
            kind: "dumpio",
            ip: Some("2.2.2.2".into()),
            content: "POST /upload/filemanager.jsp body=...".into(),
        }],
    )
    .unwrap();
    mdb::finalize(&conn).unwrap();
    drop(conn);
    std::fs::write(dir.join("meta.json"), format!(r#"{{"id":"traceenh201","name":"mw.zip","timeRange":[{base},{}]}}"#, base + 400)).unwrap();

    let conn = mdb::open_readonly(&dir).unwrap();
    // F2：100 条洪水聚合为 1 组
    let g = mq::group_log(&conn, 1, 50, &mq::LogFilter::default()).unwrap();
    assert_eq!(g["grouped"], serde_json::json!(true));
    let rows = g["data"].as_array().unwrap();
    assert!(rows.len() <= 5, "洪水应聚合为少数几组：{rows:?}");
    assert_eq!(rows[0]["count"].as_i64().unwrap(), 100);

    // E4：会话还原 → 2.2.2.2 可疑会话置顶（POST + 同 URI 重复 + dumpio）
    let s = session::sessions(&conn, None, 300).unwrap();
    let top = &s["sessions"].as_array().unwrap()[0];
    assert_eq!(top["ip"].as_str().unwrap(), "2.2.2.2");
    assert!(top["score"].as_i64().unwrap() >= 6, "Webshell 会话应得高分：{top}");
    assert_eq!(top["dumpio"].as_i64().unwrap(), 1);
    // IP 过滤
    let s2 = session::sessions(&conn, Some("1.1.1.1"), 300).unwrap();
    assert!(s2["sessions"].as_array().unwrap().iter().all(|x| x["ip"] == serde_json::json!("1.1.1.1")));
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
}

fn mlog(time: i64, ip: &str, method: &str, uri: &str, status: i64) -> parser::AccessLog {
    parser::AccessLog {
        time,
        source_ip: ip.into(),
        source_port: None,
        method: method.into(),
        uri: uri.as_bytes().to_vec(),
        status: Some(status),
        request_size: None,
        response_size: None,
        response_time: None,
        refer: None,
        user_agent: Some(b"Mozilla/5.0".to_vec()),
        middleware_type: "nginx".into(), xff: None,
    }
}

/// E3 实体档案：合成批次上的 IP 聚合（Windows 事件 + 触达主机）
#[test]
fn e3_entity_profile_ip() {
    tracelens_lib::services::note::ensure_db().unwrap();
    tracelens_lib::services::host::ensure_db().unwrap();
    let base = 1760468000;
    let host = format!("ENH-E3-{}", std::process::id());
    let batch = "traceenh301";
    build_windows_batch(batch, &host, base);
    tracelens_lib::services::host::register("windows", batch, Some(&host));

    let r = tracelens_lib::services::entity::profile("ip", "203.0.113.77").unwrap();
    assert_eq!(r["found"], serde_json::json!(true));
    assert!(r["total"].as_i64().unwrap() >= 52, "50 失败 + 2 成功/特权：{r}");
    let hosts = r["hosts"].as_array().unwrap();
    assert!(hosts.iter().any(|h| h.as_str() == Some(host.as_str())), "触达主机应含 {host}：{hosts:?}");
    assert!(r["firstSeen"].as_i64().unwrap() <= base);
    assert!(r["lastSeen"].as_i64().unwrap() >= base + 1700);
    // 事件类型 Top 应含 Windows 事件 4625
    let types = r["eventTypes"].as_array().unwrap();
    assert!(types.iter().any(|x| x["key"].as_str().unwrap_or("").contains("4625")));

    let none = tracelens_lib::services::entity::profile("ip", "203.0.113.254").unwrap();
    assert_eq!(none["found"], serde_json::json!(false));
    tracelens_lib::services::host::forget("windows", batch);
    let _ = std::fs::remove_dir_all(tracelens_lib::data_dir().join("windows").join(batch));
}

/// TLSC-03 + TLSC-04 回归：
/// 1) Windows 溯源无时间高危行（WMI 订阅 / 隐藏账户）经 snapshot_anchor 入证且带锚点标注；
/// 2) 实体档案排除 time=0 不进 hour=0 桶、返回 undatedCount，且中间件批次（中文「时间」列）正常聚合。
#[test]
fn tlsc03_win_snapshot_anchor_and_tlsc04_entity_profile() {
    tracelens_lib::services::note::ensure_db().unwrap();
    tracelens_lib::services::host::ensure_db().unwrap();
    tracelens_lib::services::trace::rules::ensure_db().unwrap();
    tracelens_lib::services::detect_rules::invalidate();

    let anchor = 1764000000i64; // 2025-11-24T16:00:00Z
    let win_batch = format!("tlsc03win{}", std::process::id());
    let mw_batch = format!("tlsc04mw{}", std::process::id());
    let win_dir = tracelens_lib::data_dir().join("windows").join(&win_batch);
    let mw_dir = tracelens_lib::web_dir().join(&mw_batch);
    let _g_win = tracelens_core::testutil::TempRoot::adopt(win_dir.clone());
    let _g_mw = tracelens_core::testutil::TempRoot::adopt(mw_dir.clone());
    std::fs::create_dir_all(&win_dir).unwrap();
    std::fs::create_dir_all(&mw_dir).unwrap();

    // 构造 Windows 批次：manifest.json 给定 finished 锚点，含 1 条有效时间事件 + 2 条无时间高危采集行
    {
        let mut conn = tracelens_lib::services::windows::db::create_for_import(&win_dir).unwrap();
        let evs = vec![
            WinEvent {
                source_file: "Security.evtx".into(), record_id: 1, time: anchor - 600, event_id: 4624,
                provider: "Security".into(), channel: "Security".into(), level: 4, computer: "WIN-TLSC".into(),
                login_type: Some(10), user: Some("alice".into()), ip: Some("198.51.100.99".into()),
                data_json: "{}".into(), summary: "登录成功 alice".into(),
            },
            WinEvent {
                source_file: "tlsc:sys_autorun".into(), record_id: 2, time: 0, event_id: 0,
                provider: "Autorun".into(), channel: String::new(), level: 0, computer: String::new(),
                login_type: None, user: Some("alice".into()), ip: Some("198.51.100.99".into()),
                data_json: "{}".into(),
                summary: "⚠ WMI 订阅 __CommandLineEventConsumer：Name=upd CommandLineTemplate=cmd /c evil.exe".into(),
            },
            WinEvent {
                source_file: "tlsc:win_user_check".into(), record_id: 3, time: 0, event_id: 0,
                provider: "UserCheck".into(), channel: String::new(), level: 0, computer: String::new(),
                login_type: None, user: Some("alice".into()), ip: None,
                data_json: "{}".into(),
                summary: "⚠ 隐藏账户痕迹：SID S-1-5-21-999-1001".into(),
            },
        ];
        tracelens_lib::services::windows::db::insert_events(&mut conn, &evs).unwrap();
        tracelens_lib::services::windows::db::finalize(&conn).unwrap();
        let finished = chrono::DateTime::from_timestamp(anchor, 0).unwrap().to_rfc3339();
        std::fs::write(win_dir.join("manifest.json"), serde_json::json!({
            "spec": "tlsc/1", "run": { "finished": finished }
        }).to_string()).unwrap();
        std::fs::write(win_dir.join("meta.json"), serde_json::json!({
            "id": win_batch, "name": "win-tlsc03", "hostname": "WIN-TLSC", "timeRange": [anchor - 600, anchor - 600]
        }).to_string()).unwrap();
    }

    // 构造中间件批次（中文列名「时间」）：1 条命中同 IP 的有效请求
    {
        let mut conn = tracelens_lib::services::middleware::db::create_for_import(&mw_dir).unwrap();
        tracelens_lib::services::middleware::db::insert_logs(&mut conn, &[
            mlog(anchor - 300, "198.51.100.99", "GET", "/probe", 200),
        ]).unwrap();
        tracelens_lib::services::middleware::db::finalize(&conn).unwrap();
        std::fs::write(mw_dir.join("meta.json"), serde_json::json!({
            "id": mw_batch, "name": "mw-tlsc04", "totalLogs": 1
        }).to_string()).unwrap();
    }

    // 1) 溯源锚点在采集时刻窗口内：无时间 WMI 订阅与隐藏账户均应入证并带锚点标注
    let tr = tracelens_lib::services::trace::engine::analyze(&tracelens_lib::services::trace::engine::TraceQuery {
        module: Some("windows".into()),
        batch_id: Some(win_batch.clone()),
        attack_time: anchor,
        window_hours: 1,
    }).unwrap();
    let evs = tr["evidence"].as_array().unwrap();
    assert!(evs.iter().any(|e| e["rule"] == "w-wmi-subscription"
        && e["text"].as_str().unwrap_or("").contains("不代表行为发生时刻")),
        "无时间 WMI 订阅应经 snapshot_anchor 入证：{evs:?}");
    assert!(evs.iter().any(|e| e["rule"] == "w-hidden-acct"
        && e["text"].as_str().unwrap_or("").contains("不代表行为发生时刻")),
        "无时间隐藏账户应经 snapshot_anchor 入证：{evs:?}");

    // 锚点挪到 90 天前：窗口外不应误捞
    let tr_far = tracelens_lib::services::trace::engine::analyze(&tracelens_lib::services::trace::engine::TraceQuery {
        module: Some("windows".into()),
        batch_id: Some(win_batch.clone()),
        attack_time: anchor - 90 * 86400,
        window_hours: 1,
    }).unwrap();
    assert!(tr_far["evidence"].as_array().unwrap().is_empty(), "窗口外不应捞出快照锚定行");

    // 2) 实体档案：Windows 无时间行不落入 hour=0 桶、undatedCount 准确、中间件批次正常聚合
    let prof = tracelens_lib::services::entity::profile("ip", "198.51.100.99").unwrap();
    assert_eq!(prof["found"], true);
    assert_eq!(prof["total"], 3, "Windows 2 条 + 中间件 1 条：{prof}");
    assert_eq!(prof["undatedCount"], 1, "Windows 中 1 条无时间行应计入 undatedCount：{prof}");
    let hist = prof["histogram"].as_array().unwrap();
    assert!(hist.iter().all(|h| h["hour"].as_i64().unwrap_or(0) > 0), "histogram 不得含 hour=0：{hist:?}");
    assert_eq!(hist.iter().map(|h| h["count"].as_i64().unwrap_or(0)).sum::<i64>(), 2, "2 条有效时间行应进直方图：{hist:?}");
    assert!(prof["modules"].as_array().unwrap().iter().any(|m| m["module"] == "middleware" && m["count"] == 1),
        "中间件实体聚合应正常命中：{prof}");
    assert!(!prof["uas"].as_array().unwrap().is_empty(), "中间件 UA 指纹应非空：{prof}");
}
