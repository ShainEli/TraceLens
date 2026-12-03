//! Q6 主机取证模块集成测试：plaso CSV 全链路（解析/入库/查询/统计）+ F5 全局检索命中 +
//! 溯源引擎 forensics 规则族（T5 勒索落地证据）。

use std::io::Write;
use std::path::PathBuf;

/// 进程内串行锁：forensics 目录共享，防并行测试互删批次
static SEQ: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn synth_zip(zip_path: &str, name: &str, content: &str) -> PathBuf {
    let mut z = zip::ZipWriter::new(std::fs::File::create(zip_path).unwrap());
    z.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(content.as_bytes()).unwrap();
    z.finish().unwrap();
    PathBuf::from(zip_path)
}

#[test]
fn q6_forensics_pipeline_f5_and_engine_t5() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    use tracelens_lib::services::forensics::{self, query};
    tracelens_lib::services::trace::rules::ensure_db().unwrap();
    let tmp = std::env::temp_dir().join(format!("tlq6_{}", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // ---- 合成 plaso CSV：勒索落地 + Prefetch 可疑路径执行 + Run 键持久化 + 常规文件事件 ----
    let csv = "datetime,timestamp_desc,source,source_long,message,parser,hostname,username,sha256_hash\n\
2026-10-24T09:00:00+00:00,\"Content Modification Time\",FILE,NTFS FILE,\"File: C:\\\\Users\\\\pub\\\\HOW_TO_DECRYPT.txt [hash]\",\"filestat\",PC-1,user01,aaa\n\
2026-10-24T09:30:00+00:00,Creation Time,LOG,Prefetch,\"Prefetch: C:\\Users\\Public\\ghost.exe was executed - count 3\",PrefetchParser,PC-1,\n\
2026-10-24T09:31:00+00:00,\"Content Modification Time\",REG,WinRegistry,\"Run\\\\StartupApproval: C:\\\\Users\\\\pub\\\\ghost.exe\",\"WinRegistry/UserAssist\",PC-1,user01,\n\
2026-10-24T08:00:00+00:00,\"Content Modification Time\",FILE,NTFS FILE,\"File: C:\\\\Windows\\\\notepad.exe [hash]\",\"filestat\",PC-1,user01,bbb\n";
    let summary = forensics::process_with(
        synth_zip(tmp.join("f.zip").to_str().unwrap(), "out.csv", csv).to_str().unwrap(),
        |_, _, _| {},
    )
    .unwrap();
    let id = summary["id"].as_str().unwrap().to_string();
    assert_eq!(summary["totalEvents"], 4, "{summary}");
    let batch = forensics::forensics_dir().join(&id);
    let conn = forensics::db::open_readonly(&batch).unwrap();

    // 查询：时间语义过滤 + 模糊
    let r = query::get_log(&conn, 1, 50, &query::EventFilter { desc_kind: Some("Creation".into()), ..Default::default() }).unwrap();
    assert_eq!(r["total"], 1, "时间语义 LIKE 过滤：{r}");
    let fz = query::fuzzy_search(&conn, "HOW_TO_DECRYPT", 1, 50).unwrap();
    assert_eq!(fz["total"], 1, "消息模糊命中");
    // 统计：parser/语义分布
    let s = query::stats(&conn).unwrap();
    assert!(s["byParser"].as_array().unwrap().iter().any(|x| x["value"] == "filestat"), "{s}");

    // ---- F5 全局检索命中（forensics 源）----
    let gs = tracelens_lib::services::global_search::search("HOW_TO_DECRYPT", 3, |_, _, _| {}).unwrap();
    let mods = gs["modules"].as_array().unwrap();
    assert!(
        mods.iter().any(|m| m["module"] == "forensics"),
        "全局检索应含 forensics 模块分组：{mods:?}"
    );

    // ---- 溯源引擎：forensics 规则族打标 + T5 勒索落地证据 ----
    let meta: serde_json::Value = serde_json::from_slice(&std::fs::read(batch.join("meta.json")).unwrap()).unwrap();
    let anchor = meta["timeRange"][1].as_i64().unwrap_or(0);
    let result = tracelens_lib::services::trace::engine::analyze(&tracelens_lib::services::trace::engine::TraceQuery {
        module: Some("forensics".into()),
        batch_id: Some(id.clone()),
        attack_time: anchor,
        window_hours: 12,
    })
    .unwrap();
    assert_eq!(result["scanned"]["forensics"], 1, "{}", result["scanned"]);
    // 证据：三类 forensics 规则命中（勒索落地/可疑路径执行/Run 键持久化）
    let evs = result["evidence"].as_array().unwrap();
    for rule in ["f-ransom-file", "f-exec-suspicious-path", "f-persist-registry"] {
        assert!(evs.iter().any(|e| e["rule"] == rule && e["module"] == "forensics"), "{rule} 应命中：{evs:?}");
    }
    // T5 定性：勒索落地痕迹（f-ransom-file attack_type=T5）→ T5 出现且理由含主机取证
    let t5 = result["types"].as_array().unwrap().iter().find(|v| v["id"] == "T5");
    assert!(t5.is_some(), "勒索落地应触发 T5：{}", result["types"]);
    let t5 = t5.unwrap();
    assert!(t5["reasons"].to_string().contains("主机取证"), "T5 理由应含主机取证落地：{t5}");

    // 收尾
    drop(conn);
    let _ = std::fs::remove_dir_all(&batch);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn q6_garbage_rejected() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = std::env::temp_dir().join(format!("tlq6b_{}", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let r = tracelens_lib::services::forensics::process_with(
        synth_zip(tmp.join("bad.zip").to_str().unwrap(), "x.log", "plain text\nno csv header\n").to_str().unwrap(),
        |_, _, _| {},
    );
    assert!(r.is_err(), "非 plaso 内容应报错并清理批次");
    let _ = std::fs::remove_dir_all(&tmp);
}
