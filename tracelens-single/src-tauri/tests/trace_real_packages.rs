//! 溯源真实包验收（溯源 M3）：SHAIN（Windows 采集包）与 k8s-master（Linux 采集包）
//! 引擎全链路跑通 + 取证工具白名单零误报（存在才运行）。

use tracelens_lib::services::trace::engine::{self, TraceQuery};

const FORENSIC_WHITELIST: &[&str] = &[
    "get-logs-tool", "autoruns", "winlog_gui", "everything64", "everything.exe", "procexp",
];

fn assert_no_whitelist_hits(r: &serde_json::Value) {
    let empty: Vec<serde_json::Value> = Vec::new();
    for e in r["evidence"].as_array().unwrap_or(&empty) {
        let text = e["text"].as_str().unwrap_or("").to_lowercase();
        for w in FORENSIC_WHITELIST {
            assert!(!text.contains(w), "取证工具白名单误报（{w}）：{}", text);
        }
    }
}

fn dump_types(tag: &str, r: &serde_json::Value) {
    let types = r["types"].as_array().cloned().unwrap_or_default();
    for ty in &types {
        eprintln!("{tag} 定性：{} {} 置信度 {}", ty["id"], ty["name"], ty["confidence"]);
    }
}

fn materials_zip(rel: &str) -> std::path::PathBuf {
    // 素材两处可能位置：docs/materials/日志/（现行）与旧采集目录（历史路径，存在才跑）
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(r"..\..\docs\materials\日志").join(rel);
    if p.exists() {
        return p;
    }
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(r"..\docs\MXAT离线化日志分析平台\日志采集")
        .join(rel)
}

#[test]
fn trace_real_shain_windows() {
    let zip = materials_zip(r"SHAIN.zip");
    if !zip.exists() {
        eprintln!("skip: SHAIN.zip 不存在");
        return;
    }
    let summary = tracelens_lib::services::windows::upload::process_with(zip.to_str().unwrap(), |_, _, _| {})
        .expect("上传编排失败");
    let id = summary["id"].as_str().unwrap().to_string();
    let dir = tracelens_lib::services::windows::upload::windows_dir().join(&id);
    let conn = tracelens_lib::services::windows::db::open_readonly(&dir).unwrap();
    let anchor: i64 = conn
        .query_row("SELECT MAX(time) FROM windows_event", [], |r| r.get(0))
        .unwrap_or(0);
    drop(conn);

    let r = engine::analyze(&TraceQuery {
        module: Some("windows".into()),
        batch_id: Some(id),
        attack_time: anchor,
        window_hours: 24,
    })
    .unwrap();
    assert_eq!(r["scanned"]["windows"], 1, "应扫描到 1 个 Windows 批次");
    assert_no_whitelist_hits(&r);
    dump_types("SHAIN", &r);
}

#[test]
fn trace_real_k8s_linux() {
    let zip = materials_zip(r"k8s-master_192.168.187.12.zip");
    if !zip.exists() {
        eprintln!("skip: k8s-master zip 不存在");
        return;
    }
    let summary = tracelens_lib::services::linux::upload::process_with(zip.to_str().unwrap(), |_, _, _| {})
        .expect("上传编排失败");
    let id = summary["id"].as_str().unwrap().to_string();
    let dir = tracelens_lib::services::linux::upload::linux_dir().join(&id);
    let conn = tracelens_lib::services::linux::db::open_readonly(&dir).unwrap();
    let anchor: i64 = conn
        .query_row("SELECT MAX(time) FROM linux_event", [], |r| r.get(0))
        .unwrap_or(0);
    drop(conn);

    let r = engine::analyze(&TraceQuery {
        module: Some("linux".into()),
        batch_id: Some(id),
        attack_time: anchor,
        window_hours: 24,
    })
    .unwrap();
    assert_eq!(r["scanned"]["linux"], 1, "应扫描到 1 个 Linux 批次");
    assert_no_whitelist_hits(&r);
    // EVD-01 防回潮：k8s-master 为正常运维主机包，文件扫描行曾被 (?s)^ 全量命中规则
    // 误定性「Webshell 入侵（高）」；/tmp 运维脚本曾误报「挖矿 L4 高」——锚定后干净包应零定性
    let types = r["types"].as_array().cloned().unwrap_or_default();
    assert!(
        types.is_empty(),
        "干净 Linux 包不应有任何定性（EVD-01 锚定后）：{types:?}"
    );
    dump_types("k8s-master", &r);
}
