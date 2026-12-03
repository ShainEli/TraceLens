//! 全局检索（A1）集成测试：合成 中间件 + Windows 批次 → global_search 跨模块命中与样例结构断言。

use tracelens_lib::services::global_search;

#[test]
fn global_search_hits_across_modules() {
    use tracelens_lib::services::middleware::{db as mdb, parser};
    use tracelens_lib::services::windows::{db as wdb, evtx_service::WinEvent};

    // 中间件批次（批次目录建在 data_dir 下，服务按目录遍历）
    let mdir = tracelens_lib::web_dir().join("globtest0001");
    let wdir = tracelens_lib::services::windows::upload::windows_dir().join("globtest0001");
    for d in [&mdir, &wdir] {
        let _ = std::fs::remove_dir_all(d);
        std::fs::create_dir_all(d).unwrap();
    }
    let logs = vec![parser::AccessLog {
        time: 1760000000, source_ip: "45.6.7.8".into(), source_port: None,
        method: "GET".into(), uri: b"/cmd.jsp?cmd=whoami".to_vec(), status: Some(500),
        request_size: None, response_size: None, response_time: None,
        refer: None, user_agent: Some(b"Mozilla/5.0".to_vec()), middleware_type: "nginx".into(), xff: None,
    }];
    let mut c = mdb::create_for_import(&mdir).unwrap();
    mdb::insert_logs(&mut c, &logs).unwrap();
    mdb::finalize(&c).unwrap();
    drop(c);
    std::fs::write(mdir.join("meta.json"), r#"{"id":"globtest0001","name":"glob-mw"}"#).unwrap();

    let ev = WinEvent {
        source_file: "Security.evtx".into(), record_id: 0, time: 1760000100, event_id: 4688,
        provider: "Sec".into(), channel: "Security".into(), level: 0, computer: String::new(),
        login_type: None, user: Some("admin".into()), ip: Some("45.6.7.8".into()),
        data_json: "{}".into(), summary: "uniqproc88-run /c whoami 45.6.7.8".into(),
    };
    let mut c = wdb::create_for_import(&wdir).unwrap();
    wdb::insert_events(&mut c, &[ev]).unwrap();
    wdb::finalize(&c).unwrap();
    drop(c);
    std::fs::write(wdir.join("meta.json"), r#"{"id":"globtest0001","name":"glob-win"}"#).unwrap();

    // 命中 IP：跨模块
    let r = global_search::search("45.6.7.8", 5, |_, _, _| {}).unwrap();
    let mods: Vec<&str> = r["modules"].as_array().unwrap().iter().map(|m| m["module"].as_str().unwrap()).collect();
    assert!(mods.contains(&"middleware") && mods.contains(&"windows"), "两模块都应命中：{mods:?}");
    let mw = r["modules"].as_array().unwrap().iter().find(|m| m["module"] == "middleware").unwrap();
    assert_eq!(mw["batches"][0]["total"], 1);
    assert!(mw["batches"][0]["samples"][0]["text"].as_str().unwrap().contains("cmd.jsp"));
    assert_eq!(r["scanned"]["middleware"].as_u64().unwrap() >= 1, true);

    // 关键字只命中 Windows
    let r2 = global_search::search("uniqproc88", 5, |_, _, _| {}).unwrap();
    let mods2: Vec<&str> = r2["modules"].as_array().unwrap().iter().map(|m| m["module"].as_str().unwrap()).collect();
    assert!(mods2.contains(&"windows") && !mods2.contains(&"middleware"), "{mods2:?}");

    // 不命中
    let r3 = global_search::search("zzz-not-exist-qqq", 5, |_, _, _| {}).unwrap();
    assert_eq!(r3["modules"].as_array().unwrap().len(), 0);

    // 空关键字报错
    assert!(global_search::search("  ", 5, |_, _, _| {}).is_err());

    let _ = std::fs::remove_dir_all(&mdir);
    let _ = std::fs::remove_dir_all(&wdir);
}
