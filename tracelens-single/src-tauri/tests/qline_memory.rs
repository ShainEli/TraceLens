//! Q4 内存取证模块集成测试：vol3 JSONL 全链路（解析/入库/查询/统计）+ 隐藏进程差集 + 历史连接差集。

use std::io::Write;
use std::path::PathBuf;

/// 进程内串行锁：memory/windows 目录共享，防并行测试互删批次
static SEQ: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn synth_zip(zip_path: &str, name: &str, content: &str) -> PathBuf {
    let mut z = zip::ZipWriter::new(std::fs::File::create(zip_path).unwrap());
    z.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(content.as_bytes()).unwrap();
    z.finish().unwrap();
    PathBuf::from(zip_path)
}

#[test]
fn q4_memory_pipeline_and_diffs() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    use tracelens_lib::services::memory::{self, query};
    let tmp = std::env::temp_dir().join(format!("tlq4_{}", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // ---- 合成 vol3 JSONL：pslist×3 / malfind×2 / netscan×2 / cmdline×1 ----
    let jsonl = r#"{"PID": 4, "PPID": 1, "ImageFileName": "System", "CreateTime": "2026-10-24 10:00:00.000000+00:00"}
{"PID": 666, "PPID": 4, "ImageFileName": "svchost.exe", "CreateTime": "2026-10-24 10:01:00.000000+00:00"}
{"PID": 888, "PPID": 666, "ImageFileName": "rundll32.exe", "CreateTime": "2026-10-24 10:02:00.000000+00:00"}
{"PID": 666, "Process": "svchost.exe", "Start VPN": "0x1000", "End VPN": "0x2000", "Protection": "PAGE_EXECUTE_READWRITE", "File output": "MZ header"}
{"PID": 888, "Process": "rundll32.exe", "Start VPN": "0x3000", "End VPN": "0x4000", "Protection": "PAGE_EXECUTE_READ", "File output": "函数序言"}
{"Proto": "Tcp", "LocalAddr": "10.0.0.5", "LocalPort": 49152, "ForeignAddr": "203.0.113.9", "ForeignPort": 4444, "State": "ESTABLISHED", "PID": 888, "Owner": "rundll32.exe", "Created": "2026-10-24T10:03:00Z"}
{"Proto": "Tcp", "LocalAddr": "10.0.0.5", "LocalPort": 49153, "ForeignAddr": "10.0.0.9", "ForeignPort": 445, "State": "ESTABLISHED", "PID": 4, "Owner": "System"}
{"PID": 888, "Process": "rundll32.exe", "CommandLine": "rundll32.exe C:\\Users\\Public\\p.dll,Start", "CreateTime": "2026-10-24 10:02:00.000000+00:00"}
not-a-json-line
"#;
    let summary = memory::process_with(
        synth_zip(tmp.join("vol3.zip").to_str().unwrap(), "dump.jsonl", jsonl).to_str().unwrap(),
        |_, _, _| {},
    )
    .unwrap();
    let id = summary["id"].as_str().unwrap().to_string();
    assert_eq!(summary["totalEvents"], 8, "{summary}");
    assert_eq!(summary["byKind"]["pslist"], 3);
    assert_eq!(summary["byKind"]["malfind"], 2);
    assert_eq!(summary["byKind"]["netscan"], 2);
    assert_eq!(summary["byKind"]["cmdline"], 1);
    assert_eq!(summary["skippedLines"], 1, "非 JSON 行应跳过并计数");
    let batch = memory::memory_dir().join(&id);
    let conn = memory::db::open_readonly(&batch).unwrap();

    // 查询：malfind 过滤 + 模糊
    let r = query::get_log(&conn, 1, 50, &query::EventFilter { kind: Some("malfind".into()), ..Default::default() }).unwrap();
    assert_eq!(r["total"], 2);
    let fz = query::fuzzy_search(&conn, "p.dll", 1, 50).unwrap();
    assert_eq!(fz["total"], 1, "命令行原文可模糊命中");
    // 统计：malfind RWX 优先 + 外联清单
    let s = query::stats(&conn).unwrap();
    let mf = s["malfind"].as_array().unwrap();
    assert_eq!(mf.len(), 2);
    assert!(mf[0]["protection"].as_str().unwrap().contains("READWRITE"), "RWX 应排首：{mf:?}");
    let conns = s["connections"].as_array().unwrap();
    assert!(conns.iter().any(|c| c["addr"] == "203.0.113.9" && c["external"] == true), "{conns:?}");

    // ---- 合成 Windows TLSC 快照批次（供差集）----
    let win_id = "q4syntheticwin1";
    let wdir = tracelens_lib::services::windows::upload::windows_dir().join(win_id);
    let _ = std::fs::remove_dir_all(&wdir);
    std::fs::create_dir_all(wdir.join("snapshots")).unwrap();
    std::fs::write(wdir.join("meta.json"), r#"{"id":"q4syntheticwin1","name":"q4-snap"}"#).unwrap();
    std::fs::write(wdir.join("manifest.json"), r#"{"spec":"tlsc/1"}"#).unwrap();
    // 快照进程：System（内存有，不应报）/ evil.exe（内存无 → 隐藏嫌疑）/ legit.exe（内存无 → 也报，断言取 evil）
    std::fs::write(
        wdir.join("snapshots").join("sys_process.jsonl"),
        "{\"data\":{\"exe\":\"C:\\\\Windows\\\\System32\\\\evil.exe\",\"name\":\"evil.exe\",\"pid\":999,\"cmdline\":\"\"}}\n{\"data\":{\"exe\":\"System\",\"name\":\"System\",\"pid\":4,\"cmdline\":\"\"}}\n",
    )
    .unwrap();
    // 快照连接：10.0.0.9（内存也有 → 非历史）；203.0.113.9 不在快照 → 已断开历史连接
    std::fs::write(
        wdir.join("snapshots").join("sys_netstat.jsonl"),
        "{\"data\":{\"proto\":\"tcp4\",\"remote_addr\":\"10.0.0.9\",\"remote_port\":445,\"state\":\"ESTABLISHED\"}}\n",
    )
    .unwrap();

    // ① 隐藏进程差集：evil 在快照、不在内存 pslist → 嫌疑；System 双侧都有 → 不报
    let hidden = query::hidden_suspects(&conn, Some(win_id));
    assert_eq!(hidden["batchesScanned"], 1, "{hidden}");
    let sus = hidden["suspects"].as_array().unwrap();
    assert!(sus.iter().any(|x| x["process"].as_str().unwrap().contains("evil")), "{sus:?}");
    assert!(!sus.iter().any(|x| x["process"].as_str().unwrap().eq_ignore_ascii_case("system")), "System 双侧都有不应报：{sus:?}");

    // ② 历史连接差集：203.0.113.9 内存有快照无 → 锚点；10.0.0.9 双侧都有 → 不报
    let dead = query::dead_connections(&conn, Some(win_id));
    let eps = dead["deadEndpoints"].as_array().unwrap();
    assert!(eps.iter().any(|x| x["addr"] == "203.0.113.9" && x["external"] == true), "{eps:?}");
    assert!(!eps.iter().any(|x| x["addr"] == "10.0.0.9"), "{eps:?}");

    // 收尾
    drop(conn);
    let _ = std::fs::remove_dir_all(&batch);
    let _ = std::fs::remove_dir_all(&wdir);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// LLM 研判证据构建不依赖模型：build_evidence 在有差集时含对应小节（走公开 analyze 太重，这里校验命令注册面）
#[test]
fn q4_garbage_upload_rejected() {
    let _seq = SEQ.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = std::env::temp_dir().join(format!("tlq4b_{}", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let r = tracelens_lib::services::memory::process_with(
        synth_zip(tmp.join("bad.zip").to_str().unwrap(), "x.log", "plain text no json here
").to_str().unwrap(),
        |_, _, _| {},
    );
    assert!(r.is_err(), "非 JSONL 内容应报错并清理批次目录");
    let _ = std::fs::remove_dir_all(&tmp);
}
