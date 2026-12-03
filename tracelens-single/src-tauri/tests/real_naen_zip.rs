//! 真实数据集成测试：NAEN-BDC 客户现场包（存在时才运行）
//! 覆盖：legacy 采集器 JSON 上传 → PowerShell -EncodedCommand 密文离线解码 → 事件详情

use tracelens_lib::services::ps_decode;
use tracelens_lib::services::windows::{db, query, upload};

#[test]
fn real_naen_zip_decode_end_to_end() {
    let zip = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(r"..\docs\NAEN-BDC_192.168.5.230.zip");
    if !zip.exists() {
        eprintln!("skip: NAEN-BDC_192.168.5.230.zip 不存在");
        return;
    }

    let summary = upload::process_with(zip.to_str().unwrap(), |_, _, _| {})
        .expect("上传编排失败");
    let batch_dir = upload::windows_dir().join(summary["id"].as_str().unwrap());
    assert!(batch_dir.is_dir(), "批次目录应存在");

    let conn = db::open_readonly(&batch_dir).unwrap();

    // PowerShell.json（经典通道 400/600 转换结果）应入库且带 -encodedcommand 密文
    let ps = query::get_log(
        &conn,
        1,
        500,
        &query::EventFilter { source_file: Some("PowerShell.json".into()), ..Default::default() },
    )
    .unwrap();
    assert!(ps["total"].as_i64().unwrap() > 100, "本包 PowerShell 事件应有数百条");

    // 逐条扫描密文并离线解码：全部应可还原出可读明文
    let pages = (ps["total"].as_i64().unwrap() + 499) / 500;
    let mut unique = std::collections::HashMap::new();
    for p in 1..=pages {
        let page = query::get_log(
            &conn,
            p,
            500,
            &query::EventFilter { source_file: Some("PowerShell.json".into()), ..Default::default() },
        )
        .unwrap();
        for ev in page["data"].as_array().unwrap() {
            let detail = query::event_detail(&conn, ev["id"].as_i64().unwrap()).unwrap();
            let text = serde_json::to_string(&detail["data"]).unwrap_or_default();
            for d in ps_decode::scan(&text) {
                unique.entry(d.encoded).or_insert(d.decoded);
            }
        }
    }
    assert!(
        unique.len() >= 10,
        "真实包应含 ≥10 条唯一加密命令，实际 {}",
        unique.len()
    );
    for (enc, plain) in &unique {
        assert!(!plain.trim().is_empty(), "密文应可解码：{}", &enc[..enc.len().min(24)]);
    }

    // 事件详情命令应有完整 data 字段（前端解码入口依据）
    let first = ps["data"][0].as_object().unwrap();
    let det = query::event_detail(&conn, first["id"].as_i64().unwrap()).unwrap();
    assert!(det["data"].is_object() || det["data"].is_null());

    // 主机信息汇总：legacy 双栈归一化（本包含 Patchlist/DomainName，域为 NetBIOS 短名）
    let hs = tracelens_lib::services::windows::host_summary::summarize(&batch_dir).unwrap();
    assert_eq!(hs["hostname"], "NAEN-BDC");
    assert_eq!(hs["domain"], "NAEN");
    assert_eq!(hs["domainJoined"], true);
    assert!(hs["ips"].is_array());
    assert!(!hs["patches"].as_array().unwrap().is_empty(), "本包 Patchlist 应非空");
    assert!(!hs["users"].as_array().unwrap().is_empty());

    drop(conn);
    std::fs::remove_dir_all(&batch_dir).unwrap();
    println!("NAEN-BDC.zip 实测通过：{} 条 PS 事件，{} 条唯一密文全部解码", ps["total"], unique.len());
}
