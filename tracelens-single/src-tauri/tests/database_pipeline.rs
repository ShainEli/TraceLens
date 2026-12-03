//! 数据库日志模块集成测试：解析器工厂分派 → 上传入库 → 查询/统计/规则打标；
//! 真实包回归（应急响应_oracle挖矿.zip 存在才跑）验证规划 §4.6 四断言。

use tracelens_lib::services::database::{db, parsers, query, upload};

fn synth_zip(dir: &std::path::Path) -> std::path::PathBuf {
    use std::io::Write;
    let zip_path = dir.join("oracle.zip");
    let listener = concat!(
        "19-OCT-2026 16:57:31 * (CONNECT_DATA=(SERVICE_NAME=orcl)(CID=(PROGRAM=python3)(HOST=atk)(USER=root))) * (ADDRESS=(PROTOCOL=tcp)(HOST=152.237.230.31)(PORT=44312)) * establish * orcl * 0\r\n",
        "19-OCT-2026 16:58:10 * (CONNECT_DATA=(SERVICE_NAME=CLDBExtension)(CID=(PROGRAM=python3)(HOST=atk)(USER=root))) * (ADDRESS=(PROTOCOL=tcp)(HOST=152.237.230.31)(PORT=44320)) * establish * CLDBExtension * 12514\r\n",
        "19-OCT-2026 16:59:00 * <unknown connect data> * (ADDRESS=(PROTOCOL=tcp)(HOST=152.237.230.31)(PORT=44330)) * establish * * 0\r\n",
        "19-OCT-2026 17:00:00 * service_update * orcl * 0\r\n",
    );
    let alert = concat!(
        "2026-10-19T17:01:00.000000+08:00\n",
        "ORA-00600: internal error code, arguments: [kdsgrp1]\n",
        "Errors in file /u01/diag/rdbms/orcl/orcl/trace/orcl_ora_1.trc\n",
    );
    let pwn = "sample of in-db java backdoor:\nRuntime.getRuntime().exec(\"whoami\")\nCREATE OR REPLACE JAVA SOURCE NAMED \"Pwn\" AS ...\n";
    let f = std::fs::File::create(&zip_path).unwrap();
    let mut zip = zip::ZipWriter::new(f);
    let opts = zip::write::SimpleFileOptions::default();
    for (rel, content) in [
        ("listener.log", listener),
        ("alert.log", alert),
        ("02_pwn_source.txt", pwn),
    ] {
        zip.start_file(rel, opts).unwrap();
        zip.write_all(content.as_bytes()).unwrap();
    }
    zip.start_file("noise.bin", opts).unwrap();
    zip.write_all(&[0u8, 1, 0, 2, 3]).unwrap(); // 含 NUL → 二进制证据
    zip.finish().unwrap();
    zip_path
}

fn local_ts(naive_str: &str) -> i64 {
    let naive = chrono::NaiveDateTime::parse_from_str(naive_str, "%Y-%m-%d %H:%M:%S").unwrap();
    naive.and_local_timezone(chrono::Local).single().unwrap().timestamp()
}

#[test]
fn database_pipeline_synthetic() {
    let dir = std::env::temp_dir().join(format!("tracelens_db_{}", std::process::id()));
    let _guard_dir = tracelens_core::testutil::TempRoot::adopt(dir.clone());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 工厂分派
    assert_eq!(parsers::pick("listener.log", "CONNECT_DATA").map(|p| p.source()), Some("oracle_listener"));
    assert!(parsers::pick("noise.bin", "\0\0").is_none());

    let summary = upload::process_with(synth_zip(&dir).to_str().unwrap(), |_, _, _| {}).unwrap();
    let id = summary["id"].as_str().unwrap();
    let batch = upload::database_dir().join(id);
    let conn = db::open_readonly(&batch).unwrap();

    // 事件量与来源分布：listener 3（注册行跳过）+ alert 1 + 证据 2
    assert_eq!(summary["totalEvents"], 6);
    assert_eq!(summary["bySource"]["oracle_listener"], 3);
    assert_eq!(summary["bySource"]["oracle_alert"], 1);
    assert_eq!(summary["bySource"]["evidence"], 2);

    // 首连时间（本机时区语义，期望同规则生成）
    let s = query::stats(&conn).unwrap();
    let first = s["firstSeenByIp"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["ip"] == "152.237.230.31")
        .expect("攻击 IP 应在首连表");
    assert_eq!(first["firstSeen"], local_ts("2026-10-19 16:57:31"));
    // 异常客户端程序
    let py = s["programs"].as_array().unwrap().iter().find(|p| p["value"] == "python3").unwrap();
    assert_eq!(py["suspicious"], true, "python3 客户端应标 ⚠");
    // 失败码与规则命中
    assert!(s["failCodes"].as_array().unwrap().iter().any(|c| c["value"] == "12514"));
    let rules: Vec<String> = s["ruleHits"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect();
    assert!(rules.contains(&"d-java-backdoor".to_string()), "pwn_source 应命中 Java 后门规则：{rules:?}");
    assert!(rules.contains(&"d-shell-program".to_string()), "python3 客户端应命中命令行程序规则：{rules:?}");

    // 证据文件过滤 + 全文可检索
    let ev = query::get_log(
        &conn,
        1,
        10,
        &query::EventFilter { source: Some("evidence".into()), ..Default::default() },
    )
    .unwrap();
    assert_eq!(ev["total"], 2);
    assert!(ev["data"].as_array().unwrap().iter().any(|e| e["content"].as_str().unwrap_or("").contains("Runtime.getRuntime")));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&batch);
}

/// 真实取证包回归：规划 §4.6 四断言（存在才跑）
#[test]
fn database_real_oracle_mining_package() {
    let zip = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(r"..\..\docs\materials\日志\应急响应_oracle挖矿.zip");
    if !zip.exists() {
        eprintln!("skip: oracle 挖矿包不存在");
        return;
    }
    tracelens_lib::services::trace::rules::ensure_db().unwrap();
    let summary = upload::process_with(zip.to_str().unwrap(), |_, _, _| {}).unwrap();
    let id = summary["id"].as_str().unwrap();
    let batch = upload::database_dir().join(id);
    let conn = db::open_readonly(&batch).unwrap();

    // ① 攻击 IP 事件数 > 0
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM database_event WHERE ip='152.237.230.31'", [], |r| r.get(0))
        .unwrap();
    assert!(n > 0, "攻击 IP 应有事件（实际 {n}）");

    // ② 首连时间锚点 2026-10-19 16:57:31（本机时区语义，期望同规则生成）
    let first: i64 = conn
        .query_row(
            "SELECT MIN(time) FROM database_event WHERE ip='152.237.230.31' AND time > 0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(first, local_ts("2026-10-19 16:57:31"), "首连锚点解析应正确");

    // ③ PROGRAM=python3 被异常标记
    let s = query::stats(&conn).unwrap();
    let py = s["programs"].as_array().unwrap().iter().find(|p| p["value"].as_str().unwrap_or("").contains("python"));
    assert!(py.map(|p| p["suspicious"] == true).unwrap_or(false), "python 客户端应标 ⚠：{:?}", s["programs"]);

    // ④ 02_pwn_source 类证据命中 Runtime.getRuntime().exec 规则
    let rules: Vec<String> = s["ruleHits"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect();
    assert!(rules.contains(&"d-java-backdoor".to_string()), "应命中 Java 后门规则：{rules:?}");

    let _ = std::fs::remove_dir_all(&batch);
}
