//! 真实数据集成测试：HW_getlog 采集的 k8s-master_192.168.187.12.zip（存在时才运行）

use tracelens_lib::services::linux::{artifacts, db, query, upload};

#[test]
fn real_linux_collector_zip_end_to_end() {
    let zip = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(r"..\docs\MXAT离线化日志分析平台\日志采集\k8s-master_192.168.187.12.zip");
    if !zip.exists() {
        eprintln!("skip: k8s-master zip 不存在");
        return;
    }

    let mut progress: Vec<String> = Vec::new();
    let summary = upload::process_with(zip.to_str().unwrap(), |stage, pct, msg| {
        progress.push(format!("{stage}:{pct} {msg}"));
    })
    .expect("上传编排失败");

    // 主机名取自 HostInfo.Hostname
    assert_eq!(summary["hostname"], "k8s-master");

    let batch_dir = upload::linux_dir().join(summary["id"].as_str().unwrap());
    let conn = db::open_readonly(&batch_dir).unwrap();

    // 总量与 meta 一致（采集包 81,094 行 JSON → 8,112 条事件）
    let all = query::get_log(&conn, 1, 10, &Default::default()).unwrap();
    let total = all["total"].as_i64().unwrap();
    assert!(total > 8000, "真实采集包应有大量事件，实际 {total}");
    assert_eq!(total, summary["totalEvents"].as_i64().unwrap());

    // SSH：1,150 条（512 公钥成功 + 638 密码中 618 成功 + 20 失败）
    let ssh = query::get_log(
        &conn,
        1,
        10,
        &query::EventFilter { source: Some("UserLoginInfo".into()), ..Default::default() },
    )
    .unwrap();
    assert_eq!(ssh["total"], 1150);
    let ssh_fail = query::get_log(
        &conn,
        1,
        10,
        &query::EventFilter {
            source: Some("UserLoginInfo".into()),
            keyword: Some("失败".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ssh_fail["total"], 20);

    // Webshell 检出：1 条（crash.class）
    let ws = query::get_log(
        &conn,
        1,
        10,
        &query::EventFilter {
            source: Some("LinuxFilesinfo".into()),
            kind: Some("Webshell".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ws["total"], 1);
    assert!(ws["data"][0]["summary"].as_str().unwrap().contains("crash.class"));

    // 统计：SSH 来源排行 + 文件扫描分布
    let stats = query::stats(&conn).unwrap();
    assert_eq!(stats["total"].as_i64().unwrap(), total);
    let ssh_by_ip = stats["sshByIp"].as_array().unwrap();
    assert!(!ssh_by_ip.is_empty());
    assert!(ssh_by_ip.iter().all(|x| x["ok"].is_i64() && x["fail"].is_i64()));
    let kinds = stats["fileScanKinds"].as_array().unwrap();
    assert!(kinds.iter().any(|k| k["value"] == "ELF"));
    assert!(kinds.iter().any(|k| k["value"] == "Script"));

    // 进度阶段完整
    assert!(progress.iter().any(|p| p.starts_with("decompress:")));
    assert!(progress.iter().any(|p| p.starts_with("done:100")));

    // 进程链还原：采集包 ProcessesInfo 为 88 条（containerd 等系统进程）
    let tree = artifacts::process_tree(&batch_dir).unwrap();
    assert_eq!(tree["total"], 88);
    let nodes = tree["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 88, "树不应丢节点");
    // k8s 主机的 containerd 进程链应存在
    assert!(nodes.iter().any(|n| n["label"].as_str().unwrap_or("").contains("containerd")));

    drop(conn);
    std::fs::remove_dir_all(&batch_dir).unwrap();
    println!("k8s-master.zip 实测通过：{total} 条事件");
}
