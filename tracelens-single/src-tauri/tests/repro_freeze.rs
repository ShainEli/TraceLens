//! 复现「上传完成后应用未响应」：并发执行 风险扫描线程（risk::scan）与
//! 前端完成后的同步命令序列（读批次列表 + 分页查询 + 统计），任一线程卡死即复现死锁。
//! 数据源：真实 nginx1 上传批次（116MB log.db，380k 行）——由测试自行拷入。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BATCH: &str = "reprofreeze01";

fn copy_batch_from(src: &PathBuf) -> bool {
    let dst = tracelens_lib::data_dir().join("web").join(BATCH);
    let _ = std::fs::remove_dir_all(&dst);
    std::fs::create_dir_all(&dst).unwrap();
    if src.join("log.db").exists() {
        // 复用用户冻结现场的真实批次（380k 行）
        std::fs::copy(src.join("log.db"), dst.join("log.db")).unwrap();
        let meta = std::fs::read_to_string(src.join("meta.json"))
            .unwrap()
            .replace("e7ac4a922c37411aa9bdcbd6bf24370a", BATCH);
        std::fs::write(dst.join("meta.json"), meta).unwrap();
        return true;
    }
    // 回退：合成批次（CI/他机无真实样本时保持并发冒烟语义）
    use tracelens_lib::services::middleware::{db as mdb, parser};
    let base = 1760463000i64;
    let mut logs = Vec::new();
    for i in 0..2000 {
        logs.push(parser::AccessLog {
            time: base + i, source_ip: "1.1.1.1".into(), source_port: None,
            method: if i % 7 == 0 { "POST" } else { "GET" }.into(),
            uri: b"/upload/filemanager.jsp".to_vec(), status: Some(if i % 5 == 0 { 404 } else { 200 }),
            request_size: None, response_size: None, response_time: None,
            refer: None, user_agent: Some(b"Mozilla/5.0".to_vec()), middleware_type: "nginx".into(), xff: None,
        });
    }
    let mut c = mdb::create_for_import(&dst).unwrap();
    mdb::insert_logs(&mut c, &logs).unwrap();
    mdb::finalize(&c).unwrap();
    drop(c);
    std::fs::write(dst.join("meta.json"), format!(r#"{{"id":"{BATCH}","name":"repro.zip","timeRange":[{base},{}]}}"#, base + 2000)).unwrap();
    true
}

#[test]
fn repro_upload_completion_deadlock() {
    // 数据源：用户实际冻结的那次上传批次（复刻真实规模）
    let src = PathBuf::from(r"E:\Project\TraceLens\src-tauri\target\debug\data\web\e7ac4a922c37411aa9bdcbd6bf24370a");
    copy_batch_from(&src); // 真实样本缺失时内部回退合成批次

    // 扫描线程 ×2（模拟连传两个包 + risk-scan-done 触发的重扫竞争）
    let scan_id = BATCH.to_string();
    let scan = std::thread::spawn(move || {
        for _ in 0..2 {
            let _ = tracelens_lib::services::risk::scan("middleware", &scan_id);
        }
    });

    // “主线程”模拟：上传完成后的同步命令序列（loadBatches → selectBatch → query / 统计 / 会话）
    let ui = std::thread::spawn(|| {
        let dir = tracelens_lib::data_dir().join("web").join(BATCH);
        for i in 0..10 {
            // middleware_get_file_list：遍历批次 meta
            let _ = std::fs::read_to_string(dir.join("meta.json"));
            // middleware_get_log：分页查询
            if let Ok(conn) = tracelens_lib::services::middleware::db::open_readonly(&dir) {
                let _ = tracelens_lib::services::middleware::query::get_log(
                    &conn, i + 1, 50,
                    &tracelens_lib::services::middleware::query::LogFilter::default(),
                );
                // 统计 / 时间范围（若用户点开）
                if i == 0 {
                    let _ = tracelens_lib::services::middleware::query::dashboard_stats(&conn);
                    let _ = tracelens_lib::services::middleware::query::time_range_analysis(&conn);
                }
                // E4 会话（间隔阈值）
                let _ = tracelens_lib::services::middleware::session::sessions(&conn, None, 300);
            }
            // note.db 打开（host 注册表 overview 等）
            let _ = tracelens_lib::services::host::ensure_db();
            let _ = tracelens_lib::services::host::overview("");
        }
    });

    let deadline = Duration::from_secs(120);
    let start = Instant::now();
    let mut finished = false;
    while start.elapsed() < deadline {
        if scan.is_finished() && ui.is_finished() {
            finished = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(finished, "复现死锁：扫描/UI 线程 {} 秒未完成", deadline.as_secs());
    let _ = Arc::new(()); // 保留 Arc 引用避免 unused import（线程自身不用）
}
