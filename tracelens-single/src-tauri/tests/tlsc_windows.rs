//! TLSC Windows 全链路测试：
//! 1) 合成 TLSC 包：上传 → 事件入库 → 工件四类视图 + 进程链
//! 2) 真实本机 TLSC 包（docs 下存在时运行）：getlogs 产物端到端回归

use serde_json::{json, Value};
use tracelens_lib::services::windows::{artifacts, db, query, upload};

fn temp_dir(tag: &str) -> tracelens_core::testutil::TempRoot {
    tracelens_core::testutil::TempRoot::new(&format!("tracelens-tlsc-win-{tag}"))
}

fn w(root: &std::path::Path, rel: &str, content: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn line(ts: Option<&str>, typ: &str, data: Value) -> String {
    serde_json::to_string(&json!({ "ts": ts, "type": typ, "data": data })).unwrap()
}

fn manifest(hostname: &str, elevation: &str) -> String {
    serde_json::to_string_pretty(&json!({
        "spec": "tlsc/1",
        "tool": { "name": "tl-collector", "version": "0.1.0" },
        "host": { "hostname": hostname, "ip": ["10.0.0.5"], "os": "Windows 11", "arch": "x86_64", "tz": "China Standard Time" },
        "run": { "started": "2026-10-13T14:00:00.000Z", "finished": "2026-10-13T14:00:01.000Z",
                  "elevation": elevation, "duration_ms": 500, "args": {} },
        "collectors": [
            { "id": "win_user_check", "status": "degraded", "reason": "克隆/隐藏账户检测需 SYSTEM（M3）", "items": 2, "ms": 10 },
            { "id": "sys_process", "status": "ok", "items": 3, "ms": 10 }
        ],
        "files": []
    }))
    .unwrap()
}

fn make_zip(staging: &std::path::Path) -> std::path::PathBuf {
    let zip_path = staging.parent().unwrap().join(format!("{}.tlsc.zip", staging.file_name().unwrap().to_string_lossy()));
    let f = std::fs::File::create(&zip_path).unwrap();
    let mut zip = zip::ZipWriter::new(f);
    let opts: zip::write::SimpleFileOptions = Default::default();
    for entry in walkdir::WalkDir::new(staging).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()) {
        let rel = entry.path().strip_prefix(staging).unwrap().to_string_lossy().replace('\\', "/");
        zip.start_file(rel, opts).unwrap();
        std::io::copy(&mut std::fs::File::open(entry.path()).unwrap(), &mut zip).unwrap();
    }
    zip.finish().unwrap();
    zip_path
}

#[test]
fn tlsc_windows_synthetic_end_to_end() {
    let staging = temp_dir("syn");
    // 事件：用户检查 / 计划任务 / 控制台历史
    w(&staging, "events/win_user_check.jsonl", [
        line(None, "win_user_check.account", json!({ "user": "shain", "enabled": true, "groups": "Administrators", "role": "admin", "comment": "", "last_logon_ts": null })),
        line(None, "win_user_check.account", json!({ "user": "hacker$", "enabled": true, "groups": "Users", "role": "user", "comment": "可疑", "last_logon_ts": 1760366933 })),
    ].join("\n").as_str());
    w(&staging, "events/win_task.jsonl", [
        line(Some("2026-10-13T02:00:00.000Z"), "win_task.definition", json!({ "name": "Microsoft\\Windows\\x\\upd", "path": "C:\\Windows\\System32\\Tasks\\x", "command": "C:\\tmp\\a.exe", "arguments": "-s", "author": "SYSTEM" })),
    ].join("\n").as_str());
    w(&staging, "events/win_console_history.jsonl", [
        line(None, "win_console_history.line", json!({ "user": "shain", "file": "C:\\Users\\shain\\...\\ConsoleHost_history.txt", "line": "net user hacker$ P@ss /add" })),
    ].join("\n").as_str());
    // 快照：进程 / 网络 / 服务 / 浏览器 / 主机信息
    w(&staging, "snapshots/sys_process.jsonl", [
        line(Some("2026-10-13T11:25:19.000Z"), "sys_process.proc", json!({ "pid": 500, "ppid": 4, "name": "smss.exe", "exe": "C:\\Windows\\System32\\smss.exe", "user": "SYSTEM" })),
        line(Some("2026-10-13T11:26:00.000Z"), "sys_process.proc", json!({ "pid": 900, "ppid": 500, "name": "csrss.exe", "exe": "C:\\Windows\\System32\\csrss.exe", "user": "SYSTEM" })),
        line(Some("2026-10-13T11:40:00.000Z"), "sys_process.proc", json!({ "pid": 901, "ppid": 900, "name": "winlogon.exe", "exe": "C:\\Windows\\System32\\winlogon.exe", "user": "SYSTEM" })),
    ].join("\n").as_str());
    w(&staging, "snapshots/sys_netstat.jsonl", [
        line(None, "sys_netstat.conn", json!({ "proto": "tcp4", "local_addr": "0.0.0.0", "local_port": 3389, "remote_addr": "0.0.0.0", "remote_port": 0, "state": "LISTEN", "pid": 1234, "image": "TermService.exe" })),
    ].join("\n").as_str());
    w(&staging, "snapshots/sys_service.jsonl", [
        line(Some("2026-10-01T00:00:00.000Z"), "sys_service.svc", json!({ "name": "EvilSvc", "display": "Evil Service", "service_type": "own_process", "start": "auto", "image_path": "C:\\tmp\\svc.exe", "account": "LocalSystem" })),
    ].join("\n").as_str());
    w(&staging, "snapshots/sys_browser.jsonl", [
        line(Some("2026-10-13T08:00:00.000Z"), "sys_browser.visit", json!({ "browser": "Chrome", "user": "shain", "profile": "Default", "url": "https://example.com/tool", "title": "tool" })),
        line(Some("2026-10-13T09:00:00.000Z"), "sys_browser.download", json!({ "browser": "Chrome", "user": "shain", "url": "https://evil.example/x.exe", "target_path": "C:\\Users\\shain\\Downloads\\x.exe" })),
    ].join("\n").as_str());
    w(&staging, "snapshots/sys_info.jsonl", r#"{"ts":null,"type":"sys_info.report","data":{"hostname":"WIN-TEST","os":"Windows 11 (build 22631)","uptime_s":3600,"adapters":[{"name":"以太网","ips":["10.0.0.5"]}],"software":[{"name":"7-Zip"}]}}"#);
    // EDR 六表快照（一包多库派生源）
    w(&staging, "snapshots/edr.json", r#"{"processes":[{"hash":"abc123","pid":1024,"p_path_hash":"pp1","proc_time":1760000000}],"dns_operator":[{"hDomain":"evil.example","strClientIP":"10.0.0.5"}]}"#);
    // M4 事件类型：UserAssist / WMI 订阅
    w(&staging, "events/win_last_activity.jsonl", [
        line(Some("2026-10-10T09:00:00.000Z"), "win_last_activity.userassist", json!({ "guid": "{CEBU}", "name": "PUEhrZ0ZDUg==", "run_count": 7, "line": "userassist HRue... ×7" })),
    ].join("
").as_str());
    w(&staging, "events/sys_autorun_wmi.jsonl", [
        line(None, "sys_autorun.wmi_subscription", json!({ "class": "__CommandLineEventConsumer", "fields": "Name=upd CommandLineTemplate=cmd /c C:	mp.exe", "line": "WMI 订阅 __CommandLineEventConsumer：Name=upd CommandLineTemplate=cmd /c C:	mp.exe" })),
    ].join("
").as_str());
    w(&staging, "manifest.json", &manifest("WIN-TEST", "administrator"));
    let zip_path = make_zip(&staging);

    let summary = upload::process_with(zip_path.to_str().unwrap(), |_, _, _| {}).expect("上传失败");
    assert_eq!(summary["format"], "tlsc");
    assert_eq!(summary["hostname"], "WIN-TEST");
    // 事件：user 2 + task 1 + console 1 + download 1 = 5
    // 事件：user 2 + task 1 + console 1 + download 1 + userassist 1 + wmi 1 = 7
    assert_eq!(summary["totalEvents"], 7);
    assert_eq!(summary["tlsc"]["elevation"], "administrator");
    // TLSC-01：批次时间范围只计有效时间——ts=null 的账户 / 控制台历史 / WMI 订阅行不得把起点拉成 0
    let earliest = tracelens_lib::services::tlsc::parse_ts_unix("2026-10-10T09:00:00.000Z").unwrap();
    let latest = tracelens_lib::services::tlsc::parse_ts_unix("2026-10-13T09:00:00.000Z").unwrap();
    assert_eq!(summary["timeRange"], json!([earliest, latest]), "元数据时间范围");

    let batch_dir = upload::windows_dir().join(summary["id"].as_str().unwrap());
    let conn = db::open_readonly(&batch_dir).unwrap();
    // 计划任务/控制台历史可按关键词检索
    let hit = query::get_log(&conn, 1, 10, &query::EventFilter { keyword: Some("shain".into()), ..Default::default() }).expect("查询失败");
    assert!(hit["total"].as_i64().unwrap() >= 2);
    // 统计口径的批次时间范围与元数据一致：无时间事件照常计数，但不参与起止
    let stats = query::stats(&conn).unwrap();
    assert_eq!(stats["total"], 7, "无时间事件照常计数");
    assert_eq!(stats["timeRange"], json!([earliest, latest]), "统计时间范围");
    drop(conn);

    // 工件：网络（旧字段名）/ 服务 / 浏览器 / 系统信息
    let net = artifacts::list(&batch_dir, "network", 1, 10, "").unwrap();
    assert_eq!(net["total"], 1);
    assert_eq!(net["data"][0]["Protocol"], "TCPv4");
    assert_eq!(net["data"][0]["LocalPort"], 3389);
    assert_eq!(net["data"][0]["ProcessName"], "TermService.exe");
    let svc = artifacts::list(&batch_dir, "service", 1, 10, "").unwrap();
    assert_eq!(svc["data"][0]["Name"], "EvilSvc");
    assert_eq!(svc["data"][0]["StartType"], "auto");
    assert!(svc["data"][0]["InstallTime"].as_str().unwrap().starts_with("2026-10"));
    let browser = artifacts::list(&batch_dir, "browser", 1, 10, "").unwrap();
    assert_eq!(browser["total"], 1, "下载行不入浏览器历史工件");
    assert_eq!(browser["data"][0]["URL"], "https://example.com/tool");
    let sys = artifacts::list(&batch_dir, "system", 1, 10, "").unwrap();
    assert_eq!(sys["data"][0]["os"], "Windows 11 (build 22631)");
    // 进程链：3 节点单根（4 为孤儿根提升）
    let tree = artifacts::process_tree(&batch_dir).unwrap();
    assert_eq!(tree["total"], 3);
    assert_eq!(tree["roots"], 1);

    // 一包多库：EDR 批次自动派生
    let edr_id = summary["edrBatch"].as_str().expect("edrBatch 应存在").to_string();
    let edr_dir = tracelens_lib::services::edr::import::edr_dir().join(&edr_id);
    assert!(edr_dir.join("edr.db").is_file(), "EDR 派生批次应建库");
    let edr_conn = rusqlite::Connection::open(edr_dir.join("edr.db")).unwrap();
    let n: i64 = edr_conn.query_row("SELECT COUNT(*) FROM processes", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 1, "processes 表应导入 1 行");

    let _ = std::fs::remove_dir_all(&staging);
    let _ = std::fs::remove_file(&zip_path);
}

#[test]
fn tlsc_windows_real_machine_package() {
    let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(r"..\docs\MXAT离线化日志分析平台\日志采集\Windows日志提取工具");
    let Some(zip) = std::fs::read_dir(&docs)
        .ok()
        .and_then(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .find(|p| p.extension().and_then(|x| x.to_str()) == Some("zip")
                    && p.file_name().and_then(|n| n.to_str()).map(|n| n.ends_with(".tlsc.zip")).unwrap_or(false))
        })
    else {
        eprintln!("skip: 本机 TLSC 包不存在");
        return;
    };

    let summary = upload::process_with(zip.to_str().unwrap(), |_, _, _| {}).expect("上传失败");
    assert_eq!(summary["format"], "tlsc");
    let total = summary["totalEvents"].as_i64().unwrap();
    assert!(total > 100, "本机真实包应含大量事件（控制台历史/用户检查等），实际 {total}");

    let batch_dir = upload::windows_dir().join(summary["id"].as_str().unwrap());
    // 真实进程链：本机进程全量入树（数百节点）
    let tree = artifacts::process_tree(&batch_dir).unwrap();
    assert!(tree["total"].as_i64().unwrap() > 100, "进程树应含全量进程，实际 {}", tree["total"]);
    // 真实工件四类可读
    for kind in ["network", "service", "browser", "system"] {
        let v = artifacts::list(&batch_dir, kind, 1, 5, "").unwrap();
        assert!(v["total"].as_i64().unwrap() > 0, "{kind} 工件不应为空");
    }
}
