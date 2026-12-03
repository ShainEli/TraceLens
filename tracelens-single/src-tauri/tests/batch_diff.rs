//! 批次对比（A2）集成测试：合成两个 Windows 批次（快照工件 + 事件）与两个 Linux 批次 → diff 断言。

use tracelens_lib::services::diff;
use tracelens_lib::services::linux::collector::LinuxEvent;
use tracelens_lib::services::linux::{db as ldb};
use tracelens_lib::services::windows::{db as wdb, evtx_service::WinEvent};

fn tmp(tag: &str) -> tracelens_core::testutil::TempRoot {
    tracelens_core::testutil::TempRoot::new(&format!("tracelens-diff-{tag}"))
}

#[test]
fn windows_batch_diff() {
    let a = tmp("wa");
    let b = tmp("wb");
    // 快照工件（legacy 风格：A 有 svchost+old.exe，B 有 svchost+new.exe）
    for (dir, procs, svcs) in [
        (&a, r#"[{"PID":1,"PPID":0,"Name":"svchost.exe","Path":"C:\\Windows\\svchost.exe"},{"PID":2,"PPID":0,"Name":"old.exe","Path":"C:\\temp\\old.exe"}]"#, r#"[{"Name":"W32Time","ImagePath":"svchost.exe"},{"Name":"OldSvc","ImagePath":"old.exe"}]"#),
        (&b, r#"[{"PID":9,"PPID":0,"Name":"svchost.exe","Path":"C:\\Windows\\svchost.exe"},{"PID":3,"PPID":0,"Name":"new.exe","Path":"C:\\temp\\new.exe"}]"#, r#"[{"Name":"W32Time","ImagePath":"svchost.exe"},{"Name":"NewSvc","ImagePath":"\\??\\C:\\temp\\svc.exe"}]"#),
    ] {
        std::fs::write(dir.join("process_info.json"), procs).unwrap();
        std::fs::write(dir.join("Services.json"), svcs).unwrap();
    }
    // 事件（账户/计划任务）
    let ev = |provider: &str, user: Option<&str>, summary: &str| WinEvent {
        source_file: "x.json".into(), record_id: 0, time: 1760000000, event_id: 0,
        provider: provider.into(), channel: String::new(), level: 0, computer: String::new(),
        login_type: None, user: user.map(String::from), ip: None,
        data_json: "{}".into(), summary: summary.into(),
    };
    let mk = |extra_user: Option<&str>, task: &str| {
        vec![
            ev("UserCheck", Some("Administrator"), "账户 Administrator"),
            ev("UserCheck", extra_user, "账户"),
            ev("TaskSchedule", None, task),
        ]
    };
    for (dir, evts) in [(&a, mk(Some("olduser"), "任务 A 定期更新")), (&b, mk(Some("hacker$"), "任务 B 反弹 shell"))] {
        let mut c = wdb::create_for_import(dir).unwrap();
        wdb::insert_events(&mut c, &evts).unwrap();
        wdb::finalize(&c).unwrap();
        std::fs::write(dir.join("meta.json"), format!(r#"{{"id":"x","name":"{}"}}"#, dir.file_name().unwrap().to_string_lossy())).unwrap();
    }

    let r = diff::diff_windows(&a, &b).unwrap();
    let kinds: Vec<&str> = r["kinds"].as_array().unwrap().iter().map(|k| k["kind"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"process") && kinds.contains(&"service") && kinds.contains(&"account") && kinds.contains(&"task"));

    let get = |k: &str| r["kinds"].as_array().unwrap().iter().find(|x| x["kind"] == k).unwrap();
    let proc_d = get("process");
    assert!(proc_d["added"].as_array().unwrap().iter().any(|x| x["key"].as_str().unwrap().contains("new.exe")));
    assert!(proc_d["removed"].as_array().unwrap().iter().any(|x| x["key"].as_str().unwrap().contains("old.exe")));
    assert_eq!(proc_d["unchanged"], 1, "svchost 两批共有");
    let svc = get("service");
    assert!(svc["added"].as_array().unwrap().iter().any(|x| x["key"] == "NewSvc"));
    assert!(svc["removed"].as_array().unwrap().iter().any(|x| x["key"] == "OldSvc"));
    let acct = get("account");
    assert!(acct["added"].as_array().unwrap().iter().any(|x| x["key"] == "hacker$"), "新增隐藏账户应标出");
    assert!(acct["removed"].as_array().unwrap().iter().any(|x| x["key"] == "olduser"));
    assert_eq!(acct["unchanged"], 1);
    assert!(get("task")["added"].as_array().unwrap().iter().any(|x| x["key"].as_str().unwrap().contains("反弹")));

    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}

#[test]
fn linux_batch_diff() {
    let a = tmp("la");
    let b = tmp("lb");
    let lev = |source: &str, key: &str, summary: &str| LinuxEvent {
        source: source.into(), kind: "k".into(), time: 1760000000, hostname: "h".into(),
        user: None, ip: None, path: key.into(), content: key.into(), summary: summary.into(),
    };
    let mk = |extra: &str, startup_extra: &str| {
        vec![
            lev("ProcessesInfo", "/usr/sbin/sshd", "sshd"),
            lev("ProcessesInfo", extra, "extra"),
            lev("AccountAudit", "root", "root"),
            lev("AccountAudit", extra, "账户"),
            lev("StartUpInfo", "/etc/rc.local", "rc.local"),
            lev("StartUpInfo", startup_extra, "启动项"),
        ]
    };
    for (dir, evts) in [(&a, mk("/usr/bin/old_miner", "olduser")), (&b, mk("/tmp/xmr_miner", "backdoor"))] {
        let mut c = ldb::create_for_import(dir).unwrap();
        ldb::insert_events(&mut c, &evts).unwrap();
        ldb::finalize(&c).unwrap();
        std::fs::write(dir.join("meta.json"), format!(r#"{{"id":"x","name":"{}"}}"#, dir.file_name().unwrap().to_string_lossy())).unwrap();
    }

    let r = diff::diff_linux(&a, &b).unwrap();
    let get = |k: &str| r["kinds"].as_array().unwrap().iter().find(|x| x["kind"] == k).unwrap();
    let proc_d = get("process");
    assert!(proc_d["added"].as_array().unwrap().iter().any(|x| x["key"] == "/tmp/xmr_miner"));
    assert!(proc_d["removed"].as_array().unwrap().iter().any(|x| x["key"] == "/usr/bin/old_miner"));
    let acct = get("account");
    assert!(acct["added"].as_array().unwrap().iter().any(|x| x["key"] == "/tmp/xmr_miner"), "B 批新增账户应为 extra 值");
    assert!(acct["removed"].as_array().unwrap().iter().any(|x| x["key"] == "/usr/bin/old_miner"));
    let st = get("startup");
    assert!(st["added"].as_array().unwrap().iter().any(|x| x["key"] == "backdoor"));
    assert!(st["removed"].as_array().unwrap().iter().any(|x| x["key"] == "olduser"));

    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}
