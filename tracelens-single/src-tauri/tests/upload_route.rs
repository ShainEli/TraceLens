//! 跨模块智能路由集成测试：误传到 Windows/Linux 页的中间件日志自动转中间件管线；
//! 误传到中间件页的 evtx 转 Windows 管线；数据库日志（oracle/mysql/mongo…）在三个页面
//! 均转数据库管线；垃圾内容维持原报错。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

fn materials(p: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/materials/日志").join(p)
}

/// 共享 data/web、data/db 的测试须串行（快照-清理模式防并行互删批次）
static DIR_LOCK: Mutex<()> = Mutex::new(());

fn snapshot(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default()
}

/// 清理本次运行新增的批次目录（只删 before 快照里没有的）
fn cleanup_new(dir: &Path, before: &[String]) {
    if let Ok(it) = std::fs::read_dir(dir) {
        for e in it.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !before.contains(&n) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
}

fn zip_of(path: &Path, entries: &[(&str, &str)]) {
    let f = std::fs::File::create(path).unwrap();
    let mut z = zip::ZipWriter::new(std::io::BufWriter::new(f));
    for (name, data) in entries {
        z.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(data.as_bytes()).unwrap();
    }
    z.finish().unwrap();
}

/// 主验收：nginx1.zip（纯中间件日志）上传到 Windows 管线 → routedTo=middleware 且批次落在 data/web
#[test]
fn windows_upload_routes_middleware_logs() {
    let _g = DIR_LOCK.lock().unwrap();
    let zip = materials("nginx1.zip");
    if !zip.is_file() {
        return; // 素材缺失时跳过（CI 有素材）
    }
    let before: Vec<String> = std::fs::read_dir(tracelens_lib::web_dir())
        .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();

    let summary = tracelens_lib::services::windows::upload::process_with(
        zip.to_str().unwrap(),
        |_, _, _| {},
    )
    .expect("应路由到中间件管线并成功");

    assert_eq!(summary["routedTo"], serde_json::json!("middleware"));
    assert!(summary["totalLogs"].as_u64().unwrap() > 0, "中间件批次应有入库行：{summary}");
    let id = summary["id"].as_str().unwrap();
    let mw_dir = tracelens_lib::web_dir().join(id);
    assert!(mw_dir.join("meta.json").is_file(), "批次应落在 data/web");
    // Windows 侧不留残留批次
    assert!(!tracelens_lib::data_dir().join("windows").join(id).exists());
    // 真实包验收（利用成功定性）：cmd=id 探测 404→200 → T4 高置信、F1 风险 high（不再结构性判低）
    let meta: serde_json::Value = serde_json::from_slice(&std::fs::read(mw_dir.join("meta.json")).unwrap()).unwrap();
    let anchor = meta["timeRange"][1].as_i64().unwrap_or(0);
    let r = tracelens_lib::services::trace::engine::analyze(&tracelens_lib::services::trace::engine::TraceQuery {
        module: Some("middleware".into()),
        batch_id: Some(id.into()),
        attack_time: anchor,
        window_hours: 12,
    })
    .unwrap();
    let t4 = r["types"].as_array().unwrap().iter().find(|v| v["id"] == "T4").expect("真实 nginx1 包应定性 T4");
    assert_eq!(t4["confidence"], "高", "cmd=id 返回 200 → 利用成功强加分：{t4}");
    let risk = tracelens_lib::services::risk::summarize(&r);
    assert_eq!(risk["level"], "high", "F1 风险应随引擎置信度升为 high：{risk}");
    let _ = std::fs::remove_dir_all(&mw_dir);
    // 清理本次运行新增的其它 web 批次，避免污染其它测试（只删 before 里没有的）
    if let Ok(it) = std::fs::read_dir(tracelens_lib::web_dir()) {
        for e in it.filter_map(|e| e.ok()) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !before.contains(&n) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
}

/// 反向：zip 内含伪 evtx 上传中间件管线 → 路由到 Windows 管线（伪 evtx 解析失败，
/// 报错来自 Windows 解析器即证明路由发生）
#[test]
fn middleware_upload_routes_evtx_to_windows() {
    let tmp = std::env::temp_dir().join(format!("tl_route_{}.zip", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    {
        let f = std::fs::File::create(&tmp).unwrap();
        let mut z = zip::ZipWriter::new(std::io::BufWriter::new(f));
        z.start_file("fake.evtx", zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut z, b"not-a-real-evtx-file-0123456789").unwrap();
        z.finish().unwrap();
    }
    let r = tracelens_lib::services::middleware::upload::process_with(tmp.to_str().unwrap(), |_, _, _| {});
    match r {
        Err(e) => {
            let msg = format!("{e:#}");
            assert!(msg.contains("解析"), "应转发到 Windows 解析器并失败：{msg}");
        }
        Ok(s) => panic!("伪 evtx 不应成功：{s}"),
    }
    let _ = std::fs::remove_file(&tmp);
}

/// 负向：垃圾 zip 上传 Windows 管线仍报「未找到」
#[test]
fn garbage_zip_keeps_original_error() {
    let tmp = std::env::temp_dir().join(format!("tl_garbage_{}.zip", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    {
        let f = std::fs::File::create(&tmp).unwrap();
        let mut z = zip::ZipWriter::new(std::io::BufWriter::new(f));
        z.start_file("random.bin", zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut z, b"\x00\x01\x02garbage-not-any-log-format").unwrap();
        z.finish().unwrap();
    }
    let r = tracelens_lib::services::windows::upload::process_with(tmp.to_str().unwrap(), |_, _, _| {});
    assert!(r.is_err());
    assert!(format!("{}", r.unwrap_err()).contains("未找到"));
    let _ = std::fs::remove_file(&tmp);
}

/// 数据库日志（oracle）误传 Windows 页 → 转数据库管线（原现场问题：报「未找到 .evtx 或采集器
/// .json 文件」）。有真实演练包用真实包，缺失时用合成 oracle listener 行兜底。
#[test]
fn windows_upload_routes_database_logs() {
    let _g = DIR_LOCK.lock().unwrap();
    let db_root = tracelens_lib::services::database::upload::database_dir();
    let before = snapshot(&db_root);

    let real = materials("模拟攻击_oracle.zip");
    let tmp;
    let src: &Path = if real.is_file() {
        real.as_path()
    } else {
        tmp = std::env::temp_dir().join(format!("tl_route_oracle_{}.zip", std::process::id()));
        zip_of(
            &tmp,
            &[(
                "listener.log",
                "19-OCT-2026 16:57:31 * (CONNECT_DATA=(SERVICE_NAME=orcl)(CID=(PROGRAM=torch))) * (ADDRESS=(PROTOCOL=tcp)(HOST=172.20.0.66)) * establish * orcl * 0\n",
            )],
        );
        &tmp
    };

    let summary = tracelens_lib::services::windows::upload::process_with(src.to_str().unwrap(), |_, _, _| {})
        .expect("应路由到数据库管线并成功");
    assert_eq!(summary["routedTo"], serde_json::json!("database"));
    assert!(summary["totalEvents"].as_u64().unwrap_or(0) > 0, "数据库批次应有事件：{summary}");
    let id = summary["id"].as_str().unwrap();
    assert!(db_root.join(id).join("meta.json").is_file(), "批次应落在 data/db");
    assert!(!tracelens_lib::data_dir().join("windows").join(id).exists(), "Windows 侧不留残留批次");
    let _ = std::fs::remove_file(std::env::temp_dir().join(format!("tl_route_oracle_{}.zip", std::process::id())));
    cleanup_new(&db_root, &before);
}

/// 数据库日志（mysql general）误传 Linux 页 → 转数据库管线（原现场问题：被宽松中间件规则
/// 误抢整包转中间件）。Connect 行建会话映射，Query 归因攻击机入库。
#[test]
fn linux_upload_routes_database_logs() {
    let _g = DIR_LOCK.lock().unwrap();
    let db_root = tracelens_lib::services::database::upload::database_dir();
    let before = snapshot(&db_root);

    let tmp = std::env::temp_dir().join(format!("tl_route_mysql_{}.zip", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    zip_of(
        &tmp,
        &[(
            "general.log",
            "Time  Id Command\n2026-01-01T00:00:00Z\t  1 Connect\tattacker@172.20.0.66 on db\n2026-01-01T00:00:01Z\t  1 Query\tSELECT 1\n",
        )],
    );
    let summary = tracelens_lib::services::linux::upload::process_with(tmp.to_str().unwrap(), |_, _, _| {})
        .expect("应路由到数据库管线并成功");
    assert_eq!(summary["routedTo"], serde_json::json!("database"));
    assert!(summary["totalEvents"].as_u64().unwrap_or(0) > 0, "mysql 会话语句应入库：{summary}");
    let id = summary["id"].as_str().unwrap();
    assert!(db_root.join(id).join("meta.json").is_file(), "批次应落在 data/db");
    assert!(!tracelens_lib::data_dir().join("linux").join(id).exists(), "Linux 侧不留残留批次");
    let _ = std::fs::remove_file(&tmp);
    cleanup_new(&db_root, &before);
}

/// 数据库日志（mongod JSON）误传中间件页 → 零解析 + 数据库签名认领 → 转数据库管线
#[test]
fn middleware_upload_routes_database_logs() {
    let _g = DIR_LOCK.lock().unwrap();
    let db_root = tracelens_lib::services::database::upload::database_dir();
    let before_db = snapshot(&db_root);
    let web_root = tracelens_lib::web_dir();
    let before_web = snapshot(&web_root);

    let tmp = std::env::temp_dir().join(format!("tl_route_mongo_{}.txt", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    std::fs::write(
        &tmp,
        concat!(
            r#"{"t":{"$date":"2026-10-25T02:00:00.123+00:00"},"s":"I","c":"NETWORK","id":22943,"ctx":"listener","msg":"connection accepted","attr":{"remote":"172.20.0.68:5","connectionId":7}}"#,
            "\n",
            r#"{"t":{"$date":"2026-10-25T02:00:01.123+00:00"},"s":"I","c":"NETWORK","id":22944,"ctx":"conn","msg":"connection ended","attr":{"remote":"172.20.0.68:5","connectionId":7}}"#,
            "\n",
        ),
    )
    .unwrap();
    let summary = tracelens_lib::services::middleware::upload::process_with(tmp.to_str().unwrap(), |_, _, _| {})
        .expect("应路由到数据库管线并成功");
    assert_eq!(summary["routedTo"], serde_json::json!("database"));
    assert!(summary["totalEvents"].as_u64().unwrap_or(0) > 0, "mongod 事件应入库：{summary}");
    let id = summary["id"].as_str().unwrap();
    assert!(db_root.join(id).join("meta.json").is_file(), "批次应落在 data/db");
    assert!(!web_root.join(id).exists(), "中间件侧不留残留批次");
    let _ = std::fs::remove_file(&tmp);
    cleanup_new(&db_root, &before_db);
    cleanup_new(&web_root, &before_web);
}
