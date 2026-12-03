//! Q 线 P0 集成测试：Q1 旧批次风险重扫 + heuristic 清标；Q2 批次健康度。

use std::path::PathBuf;

/// 进程内串行锁：四个测试共用 web_dir（before 快照 + 清理会误删并行测试的批次）
static SEQ: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 合成中间件 zip：common 格式访问日志（行可自定义）
fn synth_mw_zip(dir: &std::path::Path, lines: &[String]) -> std::path::PathBuf {
    use std::io::Write;
    let mut z = zip::ZipWriter::new(std::fs::File::create(dir.join("q1.zip")).unwrap());
    z.start_file("a.log", zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(lines.join("\n").as_bytes()).unwrap();
    z.finish().unwrap();
    dir.join("q1.zip")
}

/// Q1：规则更新后旧批次重放——新增高危规则后 rescan 使 meta.risk none→high；heuristic 采纳闭环清标
#[test]
fn q1_risk_rescan_replays_new_rules() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    use tracelens_lib::services::middleware::upload;
    tracelens_lib::services::trace::rules::ensure_db().unwrap();
    let tmp = std::env::temp_dir().join(format!("tlq1_{}", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let before: Vec<String> = std::fs::read_dir(tracelens_lib::web_dir())
        .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();

    // 干净批次：业务行 /healthz 200（不命中任何启用规则）→ 风险 none
    let lines: Vec<String> = vec![
        r#"10.1.1.5 - - [24/Oct/2026:10:00:00 +0800] "GET /healthz HTTP/1.1" 200 64 "-" "Mozilla/5.0""#.into(),
        r#"10.1.1.5 - - [24/Oct/2026:10:05:00 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0""#.into(),
    ];
    let summary = upload::process_with(synth_mw_zip(&tmp, &lines).to_str().unwrap(), |_, _, _| {}).unwrap();
    let id = summary["id"].as_str().unwrap().to_string();
    let batch = tracelens_lib::web_dir().join(&id);
    let meta = |b: &std::path::Path| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(b.join("meta.json")).unwrap()).unwrap()
    };
    assert!(meta(&batch).get("risk").is_none(), "process_with 不跑风险，初始无 risk 字段");

    // 首次重扫：无规则命中 → none
    let out = tracelens_lib::services::risk::rescan("middleware", Some(&id));
    assert_eq!(out.len(), 1);
    assert_eq!(meta(&batch)["risk"]["level"], "none", "干净批次应 none：{}", meta(&batch)["risk"]);

    // 新增高危规则（命中 /healthz）——直接落 config.db trace_rule + 热重载
    {
        let conn = tracelens_lib::services::middleware::config_rules::open().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO trace_rule (name, title, module, attack_type, kill_chain, severity, mitre, matcher, description, enabled, is_system, created_at, updated_at)
             VALUES ('q1-test-rule','Q1 测试高危规则','middleware','T4','initial-access','高危','T1190','{\"text_regex\":\"healthz\"}','',1,0,datetime('now'),datetime('now'))",
            [],
        )
        .unwrap();
    }
    tracelens_lib::services::detect_rules::invalidate();

    // 二次重扫：规则命中 + 200 利用成功（高危规则 → success_critical）→ T4 高 → high
    let out2 = tracelens_lib::services::risk::rescan("middleware", Some(&id));
    assert_eq!(out2.len(), 1);
    let m = meta(&batch);
    assert_eq!(m["risk"]["level"], "high", "新增高危规则重扫后应翻转为 high：{}", m["risk"]);

    // heuristic 清标：手工伪造琥珀标（ruleHint.pattern = 已启用的 Apache Common 规则 pattern）
    let seed_pattern: String = {
        let conn = tracelens_lib::services::middleware::config_rules::open().unwrap();
        conn.query_row("SELECT pattern FROM middleware_rule WHERE name='Apache Common' AND enabled=1", [], |r| r.get(0))
            .unwrap()
    };
    let mut m = meta(&batch);
    m["heuristic"] = serde_json::json!(true);
    m["files"] = serde_json::json!([{ "file": "a.log", "heuristic": true, "ruleHint": { "pattern": seed_pattern } }]);
    std::fs::write(batch.join("meta.json"), serde_json::to_vec_pretty(&m).unwrap()).unwrap();
    tracelens_lib::services::risk::rescan("middleware", Some(&id));
    let m2 = meta(&batch);
    assert_eq!(m2["heuristic"], false, "规则已采纳（pattern 命中启用规则）应清琥珀标：{m2}");

    // 收尾：删批次 + 删测试规则 + 热重载
    let _ = std::fs::remove_dir_all(&batch);
    {
        let conn = tracelens_lib::services::middleware::config_rules::open().unwrap();
        let _ = conn.execute("DELETE FROM trace_rule WHERE name='q1-test-rule'", []);
    }
    tracelens_lib::services::detect_rules::invalidate();
    if let Ok(it) = std::fs::read_dir(tracelens_lib::web_dir()) {
        for e in it.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !before.contains(&n) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Q1 附加：模块枚举语义
#[test]
fn q1_rescan_module_all_scans_three_modules() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    // database/edr 无引擎评估面（SCAN_MODULES 外）；批次过滤未命中返回空
    let out = tracelens_lib::services::risk::rescan("database", None);
    assert!(out.is_empty(), "database 不在扫描模块内：{out:?}");
    let out2 = tracelens_lib::services::risk::rescan("all", Some("nonexistent-batch"));
    assert!(out2.is_empty(), "批次过滤应命中 0 个");
}

/// Q2：真实演练包批次健康度——中间件包内 6 个未认领文件（catalina 系/manager/host-manager）
/// 中 error.log 有错误行抽取不算未认领，access 两份已认领
#[test]
fn q2_health_real_attack_dataset() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    use tracelens_lib::services::middleware::upload;
    let zip = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/materials/日志/模拟攻击_web中间件_apache_tomcat.zip");
    if !zip.exists() {
        eprintln!("skip: 演练包不存在");
        return;
    }
    tracelens_lib::services::trace::rules::ensure_db().unwrap();
    let before: Vec<String> = std::fs::read_dir(tracelens_lib::web_dir())
        .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    let summary = upload::process_with(zip.to_str().unwrap(), |_, _, _| {}).unwrap();
    let id = summary["id"].as_str().unwrap().to_string();
    let h = tracelens_lib::services::health::batch_health("middleware", &id).unwrap();
    assert!(!h["ok"].as_bool().unwrap(), "演练包应产生健康信号：{h}");
    let sigs = h["signals"].as_array().unwrap();
    // 未认领 4 个：catalina 两份 + manager + host-manager
    let unclaimed = sigs.iter().filter(|s| s["kind"] == "unclaimed_file").count();
    assert_eq!(unclaimed, 4, "catalina×2/manager/host-manager 应恰 4 个未认领：{sigs:?}");
    // localhost 日志抽出 9 条 app_error → 不算未认领；error.log 5000 错误行同理
    assert!(!sigs.iter().any(|s| s["file"] == "error.log" && s["kind"] == "unclaimed_file"), "{sigs:?}");
    assert!(!sigs.iter().any(|s| s["file"].as_str().unwrap_or("").contains("localhost.2026") && s["kind"] == "unclaimed_file"), "{sigs:?}");
    // access.log 281/284 行解析（3 行格式不符）→ 真实行解析失败信号
    assert!(sigs.iter().any(|s| s["kind"] == "time_parse_fail" && s["file"] == "access.log" && s["count"] == 3), "{sigs:?}");
    let _ = std::fs::remove_dir_all(tracelens_lib::web_dir().join(&id));
    if let Ok(it) = std::fs::read_dir(tracelens_lib::web_dir()) {
        for e in it.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !before.contains(&n) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
}

/// Q2：GB18030 编码回退信号（合成 GBK 中文 UA 的 combined 行，规则可解析但编码非 UTF-8）
#[test]
fn q2_health_encoding_fallback_signal() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    use tracelens_lib::services::middleware::upload;
    let tmp = std::env::temp_dir().join(format!("tlq2_{}", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let before: Vec<String> = std::fs::read_dir(tracelens_lib::web_dir())
        .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    // GB18030 字节：UA 含中文（"小米浏览器"）
    let line = "10.1.1.5 - - [24/Oct/2026:10:00:00 +0800] \"GET /index.html HTTP/1.1\" 200 64 \"-\" \"小米浏览器/1.0\"\n";
    let raw: Vec<u8> = encoding_rs::GB18030.encode(line).0.into_owned();
    {
        use std::io::Write;
        let mut z = zip::ZipWriter::new(std::fs::File::create(tmp.join("q2.zip")).unwrap());
        z.start_file("gb.log", zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(&raw).unwrap();
        z.finish().unwrap();
    }
    let summary = upload::process_with(tmp.join("q2.zip").to_str().unwrap(), |_, _, _| {}).unwrap();
    let id = summary["id"].as_str().unwrap().to_string();
    assert!(summary["totalLogs"].as_u64().unwrap_or(0) >= 1, "GB18030 行应可解析：{summary}");
    let h = tracelens_lib::services::health::batch_health("middleware", &id).unwrap();
    let sigs = h["signals"].as_array().unwrap();
    assert!(sigs.iter().any(|s| s["kind"] == "encoding_fallback" && s["file"] == "gb.log"), "{sigs:?}");
    let _ = std::fs::remove_dir_all(tracelens_lib::web_dir().join(&id));
    if let Ok(it) = std::fs::read_dir(tracelens_lib::web_dir()) {
        for e in it.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !before.contains(&n) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
