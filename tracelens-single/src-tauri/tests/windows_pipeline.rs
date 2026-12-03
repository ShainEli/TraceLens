//! Windows 事件链路集成测试：事件构造 → 入库 → 索引 → 查询/统计

use tracelens_lib::services::windows::{db, query};
use tracelens_lib::services::windows::evtx_service::WinEvent;

fn ev(event_id: i64, time: i64, ip: Option<&str>, user: Option<&str>, summary: &str) -> WinEvent {
    WinEvent {
        source_file: "Security.evtx".into(),
        record_id: 0,
        time,
        event_id,
        provider: "Microsoft-Windows-Security-Auditing".into(),
        channel: "Security".into(),
        level: 0,
        computer: String::new(),
        login_type: Some(3),
        user: user.map(String::from),
        ip: ip.map(String::from),
        data_json: "{}".into(),
        summary: summary.into(),
    }
}

#[test]
fn pipeline_insert_query_stats() {
    let tmp = std::env::temp_dir().join(format!("tracelens_win_test_{}", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let events = vec![
        ev(4624, 1760369000, Some("10.0.0.5"), Some("admin"), "登录成功 admin(type=3) ip=10.0.0.5"),
        ev(4625, 1760369100, Some("203.0.113.9"), Some("admin"), "登录失败 admin(type=3) ip=203.0.113.9"),
        ev(4625, 1760369200, Some("203.0.113.9"), Some("root"), "登录失败 root(type=3) ip=203.0.113.9"),
        ev(7045, 1760369300, None, None, "安装新服务 svc=SneakySvc bin=C:\\x\\svc.exe"),
    ];

    let mut conn = db::create_for_import(&tmp).unwrap();
    db::insert_events(&mut conn, &events).unwrap();
    db::finalize(&conn).unwrap();
    drop(conn);

    let conn = db::open_readonly(&tmp).unwrap();

    let all = query::get_log(&conn, 1, 50, &Default::default()).unwrap();
    assert_eq!(all["total"], 4);

    let f = query::EventFilter { event_id: Some(4625), ..Default::default() };
    let failed = query::get_log(&conn, 1, 50, &f).unwrap();
    assert_eq!(failed["total"], 2);

    let fz = query::fuzzy_search(&conn, "SneakySvc", 1, 50).unwrap();
    assert_eq!(fz["total"], 1);

    let s = query::stats(&conn).unwrap();
    assert_eq!(s["total"], 4);
    let fail_ips = s["failedLogonIps"].as_array().unwrap();
    assert_eq!(fail_ips[0]["value"], "203.0.113.9");
    assert_eq!(fail_ips[0]["count"], 2);
    assert_eq!(s["serviceInstalls"].as_array().unwrap().len(), 1);

    drop(conn);
    std::fs::remove_dir_all(&tmp).unwrap();
}
