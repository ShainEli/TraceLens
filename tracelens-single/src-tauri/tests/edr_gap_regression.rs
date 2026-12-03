//! E 线回归（2026-10-28）：
//! 真实 APT 数据集 GBG030211332.zip（第三方采集包内嵌深信服 datasrvnew.db，
//! 含假联想 LenovoAICCLoader 计划任务木马的 45.151.74.183 C2 裸 IP 外联）。
//! 验收为**通用行为断言**（外网裸 IP 外联检出带进程归因 / 用户目录进程判据 /
//! 全局检索 EDR 组命中 / 时间线与画像可见），不绑定特定 hash/IP 的检测逻辑；
//! 素材缺失自动跳过（CI 有素材即跑）。

use std::path::{Path, PathBuf};
use std::sync::Mutex;

fn materials(p: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/materials/日志").join(p)
}

/// 共享 data/windows、data/edr 的测试须串行（快照-清理模式防并行互删批次）
static DIR_LOCK: Mutex<()> = Mutex::new(());

fn snapshot(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|it| it.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default()
}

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

/// 主验收：GBG 原包上传 Windows 页 → Windows 批次 + 自动派生 EDR 批次（E1+E2）；
/// 全局检索按 IP 命中 EDR 组带进程归因（E3）；本地证据检出裸 IP 外联与用户目录进程（E5）；
/// 超级时间线 EDR 行可见（E7）；溯源画像出现外联主体（E6）。
#[test]
fn gbg_full_pipeline_edr_visibility() {
    let _g = DIR_LOCK.lock().unwrap();
    let zip = materials("GBG030211332.zip");
    if !zip.is_file() {
        eprintln!("skip: GBG030211332.zip 素材不存在");
        return;
    }
    let edr_root = tracelens_lib::services::edr::import::edr_dir();
    let win_root = tracelens_lib::data_dir().join("windows");
    let before_edr = snapshot(&edr_root);
    let before_win = snapshot(&win_root);

    // E2：Windows 页上传 → 派生 EDR 批次（event log 全空也能靠行为库闭环）
    let summary = tracelens_lib::services::windows::upload::process_with(zip.to_str().unwrap(), |_, _, _| {})
        .expect("GBG 包应按 Windows 采集包成功导入");
    assert!(summary["routedTo"].is_null(), "不应跨模块路由：{}", summary["routedTo"]);
    let edr_id = summary["edrBatch"].as_str().expect("应自动派生 EDR 批次（meta.edrBatch）").to_string();
    let files = summary["files"].as_array().unwrap();
    assert!(files.iter().any(|f| f["type"] == "edr-derived"), "file_reports 应含 edr-derived 条目：{files:?}");

    let edr_dir = edr_root.join(&edr_id);
    assert!(edr_dir.join("edr.db").is_file(), "派生批次应有 edr.db");

    // E1：已知表 + 扩展列 + 行为表族入库；按 IP 直查命中（此前完全不可见的数据面）
    let conn = tracelens_lib::services::edr::query::open_readonly(&edr_dir).unwrap();
    let n_net: i64 = conn
        .query_row("SELECT COUNT(*) FROM net_connect_operator", [], |r| r.get(0))
        .unwrap_or(0);
    assert!(n_net > 0, "net_connect_operator 应有数据");
    let (n_ip, has_md5_col): (i64, i64) = conn
        .query_row(
            "SELECT (SELECT COUNT(*) FROM net_connect_operator WHERE dst_ip = '45.151.74.183'),
                    (SELECT COUNT(*) FROM pragma_table_info('processes') WHERE name='md5')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(n_ip >= 1, "目标 IP 外联行应入库");
    assert_eq!(has_md5_col, 1, "processes 扩展列 md5 应存在（旧版无）");
    let has_behavior: i64 = conn
        .query_row("SELECT COUNT(*) FROM sqlite_master WHERE name='processes_create'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(has_behavior, 1, "行为表族 processes_create 应入库");
    drop(conn);

    // E3：全局检索按 IP 命中 EDR 组，样例带进程路径归因
    let gs = tracelens_lib::services::global_search::search("45.151.74.183", 5, |_, _, _| {}).unwrap();
    let edr_mod = gs["modules"].as_array().unwrap().iter().find(|m| m["module"] == "edr")
        .expect("全局检索应命中 EDR 模块（此前只扫 cmds 必 miss）");
    assert!(edr_mod["batches"].as_array().unwrap().iter().any(|b| b["id"].as_str() == Some(edr_id.as_str())));
    let sample_hit = edr_mod["batches"].as_array().unwrap()
        .iter().flat_map(|b| b["samples"].as_array().cloned().unwrap_or_default())
        .any(|s| s["text"].as_str().map(|t| t.contains("45.151.74.183")).unwrap_or(false));
    assert!(sample_hit, "样例应含 IP 命中行：{edr_mod}");

    // E5：本地证据——裸 IP 外联（无 DNS 解析）+ 用户目录可疑进程（通用判据）
    let conn = tracelens_lib::services::edr::query::open_readonly(&edr_dir).unwrap();
    let ev = tracelens_lib::services::edr::analysis::build_local_evidence(&conn).unwrap();
    drop(conn);
    let ext = ev["externals"].as_array().unwrap();
    assert!(ext.iter().any(|x| x["ip"] == "45.151.74.183" && x["bareIp"].as_bool().unwrap_or(false)),
            "C2 裸 IP 外联应标 ⚠：{ext:?}");
    let sus = ev["suspicious"].as_array().unwrap();
    assert!(!sus.is_empty(), "用户目录/计划任务判据应检出可疑进程（通用断言，不点名样本）");
    let text = tracelens_lib::services::edr::analysis::render_local_summary(&ev);
    assert!(text.contains("45.151.74.183") && text.contains("裸IP直连"), "摘要应含关键证据行");

    // E7：超级时间线 EDR 模块行可见（按 IP 过滤断言，避免整轴翻页被 DNS/进程创建噪声占满）
    let tl = tracelens_lib::services::timeline::unified(
        &tracelens_lib::services::timeline::TimelineQuery {
            modules: vec!["edr".into()],
            batch_ids: vec![edr_id.clone()],
            q: Some("45.151.74.183".into()),
            ..Default::default()
        },
        1, 50,
    );
    assert!(tl["total"].as_i64().unwrap_or(0) > 0, "EDR 行应入时间线");
    assert!(tl["data"].as_array().unwrap().iter().any(|r| r["kind"] == "网络外联"), "{tl}");

    // E6：溯源引擎——scanned.edr ≥1、coverage.edr_log、外联主体入画像
    // 2026-10-28 15:30:49 本地 ≈ 1793172649（epoch 秒，秒级断言窗口足够宽）
    let tr = tracelens_lib::services::trace::engine::analyze(&tracelens_lib::services::trace::engine::TraceQuery {
        module: None,
        batch_id: Some(edr_id.clone()),
        attack_time: 1793172649,
        window_hours: 12,
    })
    .unwrap();
    assert!(tr["scanned"]["edr"].as_u64().unwrap_or(0) >= 1, "{}", tr["scanned"]);
    assert!(tr["coverage"]["edr_log"].as_bool().unwrap_or(false));
    assert!(
        tr["actors"].as_array().unwrap().iter().any(|a| a["actor"].as_str() == Some("45.151.74.183")),
        "外联主体应入攻击者画像：{}", tr["actors"]
    );
    assert!(
        tr["evidence"].as_array().unwrap().iter().any(|e| e["module"] == "edr" && e["severity"] == "high"),
        "用户目录进程外网外联应为高严重度证据：{}", tr["evidence"]
    );

    // E8：统一规则库 Scope::Edr 打标驱动 F1 风险评估（真实包：e-appdata-c2ip/e-masquerade-flag 应命中定级 high）
    let risk = tracelens_lib::services::risk::scan("edr", &edr_id);
    assert_eq!(risk["level"], "high", "EDR 批次规则驱动评估应定级 high：{risk}");
    assert!(
        risk["types"].as_array().unwrap().iter().any(|t| t["id"] == "e-appdata-c2ip"),
        "e-appdata-c2ip 应命中（通用判据断言）：{risk}"
    );

    // E10：Windows 批次落地时间线并入派生 EDR 批次进程路径首见（首见=proc_file_ctime 2026-09-15）
    let win_id = summary["id"].as_str().unwrap().to_string();
    let fl = tracelens_lib::services::fileline::windows_timeline(&win_id).unwrap();
    let edr_items: Vec<_> = fl["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|it| it["sources"].as_array().map(|a| a.iter().any(|s| s.as_str() == Some("EDR 进程首见"))).unwrap_or(false))
        .collect();
    assert!(!edr_items.is_empty(), "落地时间线应含 EDR 进程首见来源：{}", fl["items"]);
    assert!(
        edr_items.iter().any(|it| it["path"].as_str().unwrap_or("").to_ascii_lowercase().contains("appdata")),
        "EDR 首见路径应含用户目录程序（通用判据断言）：{edr_items:?}"
    );

    cleanup_new(&win_root, &before_win);
    cleanup_new(&edr_root, &before_edr);
}

/// 白名单防线：干净 EDR 批次（系统进程+域名外联+内网连接）本地证据零 ⚠ 零可疑（防规则泛化误报）
#[test]
fn clean_edr_batch_no_false_positive() {
    let _g = DIR_LOCK.lock().unwrap();
    use rusqlite::Connection;
    let dir = std::env::temp_dir().join(format!("tracelens_edr_clean_{}", std::process::id()));
    let _guard_dir = tracelens_core::testutil::TempRoot::adopt(dir.clone());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let conn = Connection::open(dir.join("edr.db")).unwrap();
    conn.execute_batch(
        "CREATE TABLE processes (hash TEXT, pid TEXT, p_path_hash TEXT, md5 TEXT, signature TEXT, sign_status TEXT, icon_spoof_flag TEXT, proc_time TEXT, cmd_hash TEXT);
         CREATE TABLE cmds (hash TEXT, cmd_line TEXT);
         CREATE TABLE files (hash TEXT, file TEXT, file_name TEXT);
         CREATE TABLE dns_operator (src_hash TEXT, name TEXT, results TEXT, c_time TEXT);
         CREATE TABLE net_connect_operator (src_hash TEXT, dst_ip TEXT, dst_port TEXT, src_ip TEXT, c_time TEXT);
         INSERT INTO files VALUES ('1', 'C:/Program Files/Google/Chrome/chrome.exe', 'chrome.exe');
         INSERT INTO processes VALUES ('p1', '100', '1', 'aaa', 'Google LLC', '1', '0', '1793000000000', '');
         INSERT INTO dns_operator VALUES ('p1', 'www.google.com', '142.250.66.4', '1793000001000');
         INSERT INTO net_connect_operator VALUES ('p1', '142.250.66.4', '443', '172.20.10.2', '1793000002000'),
                                                 ('p1', '192.168.1.1', '53', '172.20.10.2', '1793000003000');",
    )
    .unwrap();
    let ev = tracelens_lib::services::edr::analysis::build_local_evidence(&conn).unwrap();
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
    // 域名解析过的外网外联可入画像（正常软件通道）但不标裸 IP ⚠；可疑进程必须为零
    assert!(ev["suspicious"].as_array().unwrap().is_empty(), "系统目录+合法签名+无伪装标志不应误报：{ev}");
    let ext = ev["externals"].as_array().unwrap();
    assert!(ext.iter().all(|x| !x["bareIp"].as_bool().unwrap_or(true)), "有 DNS 解析的外联不标裸 IP：{ext:?}");
}
