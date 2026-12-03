//! 真实数据集成测试：Get-Logs-Tool 采集的 SHAIN.zip（存在时才运行）
//! 覆盖完整上传编排：解压 → 采集器 JSON 解析 → 入库 → 索引 → 查询/统计

use tracelens_lib::services::windows::{artifacts, db, query, upload};

#[test]
fn real_collector_zip_end_to_end() {
    let zip = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(r"..\docs\MXAT离线化日志分析平台\日志采集\Windows日志提取工具\SHAIN.zip");
    if !zip.exists() {
        eprintln!("skip: SHAIN.zip 不存在");
        return;
    }

    let mut progress: Vec<String> = Vec::new();
    let summary = upload::process_with(zip.to_str().unwrap(), |stage, pct, msg| {
        progress.push(format!("{stage}:{pct} {msg}"));
    })
    .expect("上传编排失败");

    let batch_dir = upload::windows_dir().join(summary["id"].as_str().unwrap());
    assert!(batch_dir.is_dir(), "批次目录应存在");

    // 入库总数与 meta 一致
    let conn = db::open_readonly(&batch_dir).unwrap();
    let all = query::get_log(&conn, 1, 10, &Default::default()).unwrap();
    let total = all["total"].as_i64().unwrap();
    assert!(total > 100, "真实采集包应有大量事件，实际 {total}");
    assert_eq!(total, summary["totalEvents"].as_i64().unwrap());

    // RDPClient：138 条 1024 事件（本包已知内容）
    let rc = query::get_log(
        &conn,
        1,
        500,
        &query::EventFilter { source_file: Some("RDPClient.json".into()), ..Default::default() },
    )
    .unwrap();
    assert_eq!(rc["total"], 138);
    assert_eq!(rc["data"][0]["eventId"], 1024);

    // PowerShell 400 事件存在且摘要含命令行
    let ps = query::get_log(
        &conn,
        1,
        500,
        &query::EventFilter { source_file: Some("PowerShell.json".into()), ..Default::default() },
    )
    .unwrap();
    assert!(ps["total"].as_i64().unwrap() > 10);
    assert!(ps["data"][0]["summary"].as_str().unwrap().contains("[PS"));

    // 快照文件被记录为跳过
    let files = summary["files"].as_array().unwrap();
    let snap: Vec<_> = files.iter().filter(|f| f["type"] == "snapshot").collect();
    assert!(!snap.is_empty(), "快照型文件应被记录：{files:?}");
    assert!(snap.iter().all(|f| f["note"].as_str().is_some()));

    // 统计可用
    let stats = query::stats(&conn).unwrap();
    assert_eq!(stats["total"].as_i64().unwrap(), total);
    assert!(!stats["byFile"].as_array().unwrap().is_empty());

    // 进度事件按阶段推进
    assert!(progress.iter().any(|p| p.starts_with("decompress:")));
    assert!(progress.iter().any(|p| p.starts_with("done:100")));

    // 主机工件：浏览器历史分页搜索 + 系统信息
    let bh = artifacts::list(&batch_dir, "browser", 1, 20, "bilibili").unwrap();
    assert!(bh["total"].as_i64().unwrap() > 0, "浏览器历史应能搜到记录");
    assert!(bh["data"].as_array().unwrap().len() <= 20);
    let si = artifacts::list(&batch_dir, "system", 1, 10, "").unwrap();
    assert_eq!(si["total"], 1);

    // 进程链还原：299 个进程全量入树，风险标记数量为非负
    let tree = artifacts::process_tree(&batch_dir).unwrap();
    assert_eq!(tree["total"], 299);
    assert!(tree["roots"].as_i64().unwrap() >= 1);
    let nodes = tree["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 299, "树不应丢节点");
    assert!(nodes.iter().all(|n| n["depth"].is_u64() && n["pid"].is_i64()));
    let risky = nodes.iter().filter(|n| n["risk"].as_u64().unwrap_or(0) > 0).count();
    assert_eq!(risky as i64, tree["risky"].as_i64().unwrap(), "风险数与统计一致");

    drop(conn);
    std::fs::remove_dir_all(&batch_dir).unwrap();
    println!("SHAIN.zip 实测通过：{total} 条事件，{} 个文件报告", files.len());
}
