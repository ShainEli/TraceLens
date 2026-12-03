//! C1 FTS5 模糊搜索语义测试：三模块 finalize 建虚表后，fuzzy 命中与 LIKE 等价
//! （子串/大小写不敏感/中文 3 字），短词（<3 字符）自动回退 LIKE，可空列不拖垮整行。

use tracelens_lib::services::linux::{db as ldb, query as lq};
use tracelens_lib::services::middleware::{db as mdb, parser, query as mq};
use tracelens_lib::services::windows::{db as wdb, evtx_service::WinEvent, query as wq};

fn tmp(tag: &str) -> tracelens_core::testutil::TempRoot {
    tracelens_core::testutil::TempRoot::new(&format!("tracelens-fts-{tag}"))
}

#[test]
fn middleware_fts_semantics() {
    let dir = tmp("mw");
    let logs = vec![
        parser::AccessLog { time: 1760000000, source_ip: "10.1.1.5".into(), source_port: None,
            method: "GET".into(), uri: b"/admin/login.php?id=1".to_vec(), status: Some(200),
            request_size: None, response_size: None, response_time: None,
            refer: Some(b"-".to_vec()), user_agent: Some(b"sqlmap/1.7".to_vec()), middleware_type: "nginx".into(), xff: None },
        parser::AccessLog { time: 1760000100, source_ip: "10.1.1.6".into(), source_port: None,
            method: "POST".into(), uri: b"/upload/\xe6\x94\xbb\xe5\x87\xbb\xe6\x97\xa5\xe5\xbf\x97.jsp".to_vec(), status: Some(500),
            request_size: None, response_size: None, response_time: None, refer: None, user_agent: None, middleware_type: "nginx".into(), xff: None },
    ];
    let mut conn = mdb::create_for_import(&dir).unwrap();
    mdb::insert_logs(&mut conn, &logs).unwrap();
    mdb::finalize(&conn).unwrap();
    drop(conn);
    let conn = mdb::open_readonly(&dir).unwrap();
    // 英文子串（大小写不敏感）走 FTS
    let r = mq::fuzzy_search(&conn, "SQLMAP", 1, 10).unwrap();
    assert_eq!(r["total"], 1);
    // 中文 3 字子串（URI 中文文件名）
    let r = mq::fuzzy_search(&conn, "攻击日", 1, 10).unwrap();
    assert_eq!(r["total"], 1, "中文 3 字子串应命中");
    // 短词回退 LIKE：仍可命中（admin）
    let r = mq::fuzzy_search(&conn, "adm", 1, 10).unwrap();
    assert_eq!(r["total"], 1);
    // 不命中
    assert_eq!(mq::fuzzy_search(&conn, "notexist", 1, 10).unwrap()["total"], 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn windows_fts_semantics() {
    let dir = tmp("win");
    let ev = |time: i64, ip: Option<&str>, user: Option<&str>, summary: &str| WinEvent {
        source_file: "Security.evtx".into(), record_id: 0, time, event_id: 7045,
        provider: "Service Control Manager".into(), channel: "System".into(), level: 0,
        computer: String::new(), login_type: None, user: user.map(String::from),
        ip: ip.map(String::from), data_json: "{}".into(), summary: summary.into(),
    };
    // ip/user 为 NULL 的行（曾导致 body=NULL 整行丢失索引）
    let events = vec![
        ev(1760000000, None, None, "安装新服务 SneakySvc bin=C:\\x\\svc.exe"),
        ev(1760000100, Some("10.0.0.5"), Some("admin"), "登录成功 admin ip=10.0.0.5"),
    ];
    let mut conn = wdb::create_for_import(&dir).unwrap();
    wdb::insert_events(&mut conn, &events).unwrap();
    wdb::finalize(&conn).unwrap();
    drop(conn);
    let conn = wdb::open_readonly(&dir).unwrap();
    let r = wq::fuzzy_search(&conn, "SneakySvc", 1, 10).unwrap();
    assert_eq!(r["total"], 1, "NULL 列行也应入索引：{r}");
    let r = wq::fuzzy_search(&conn, "10.0.0.5", 1, 10).unwrap();
    assert_eq!(r["total"], 1);
    // 事件 ID 数字检索（body 含 CAST(event_id)）
    let r = wq::fuzzy_search(&conn, "7045", 1, 10).unwrap();
    assert_eq!(r["total"], 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn linux_fts_semantics() {
    use tracelens_lib::services::linux::collector::LinuxEvent;
    let dir = tmp("lnx");
    let lev = |content: &str, summary: &str, ip: Option<&str>| LinuxEvent {
        source: "UserLoginInfo".into(), kind: "ssh".into(), time: 1760000000,
        hostname: "h".into(), user: None, ip: ip.map(String::from), path: content.into(),
        content: content.into(), summary: summary.into(),
    };
    let events = vec![
        lev("Failed password for root from 1.2.3.4", "SSH 登录失败", Some("1.2.3.4")),
        lev("Accepted password for u", "登录成功", None),
    ];
    let mut conn = ldb::create_for_import(&dir).unwrap();
    ldb::insert_events(&mut conn, &events).unwrap();
    ldb::finalize(&conn).unwrap();
    drop(conn);
    let conn = ldb::open_readonly(&dir).unwrap();
    let r = lq::fuzzy_search(&conn, "Failed password", 1, 10).unwrap();
    assert_eq!(r["total"], 1);
    // 中文 3 字
    let r = lq::fuzzy_search(&conn, "登录失败", 1, 10).unwrap();
    assert_eq!(r["total"], 1);
    let _ = std::fs::remove_dir_all(&dir);
}
