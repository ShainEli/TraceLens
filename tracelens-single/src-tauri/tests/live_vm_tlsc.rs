//! B5 实机验收：演练 VM（192.168.187.134）真实 TLSC 采集包全链路。
//! 素材：现场_VM_TLSC.tlsc.zip（getlogs musl 静态 + sudo 全量采集，含 GA-G6 getcap 修复后的证据）；
//! 覆盖：上传→TLSC 解析→完整性校验（GA-G2）→shadow 脱敏（SEC-05）→健康度信号；
//! 另构造篡改副本验证 hash_mismatch 检测。素材缺失自动跳过。

use std::path::Path;
use std::sync::Mutex;

/// 共享 data/linux 的测试须串行（与 qline/attack_sim 同防并行互删批次）
static DIR_LOCK: Mutex<()> = Mutex::new(());

fn zip_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(r"..\..\docs\materials\日志\现场_VM_TLSC.tlsc.zip")
}

use std::path::PathBuf;

fn batch_dir(id: &str) -> PathBuf {
    tracelens_lib::data_dir().join("linux").join(id)
}

fn read_meta(id: &str) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(batch_dir(id).join("meta.json")).unwrap()).unwrap()
}

#[test]
fn live_vm_tlsc_roundtrip() {
    let _g = DIR_LOCK.lock().unwrap();
    let zip = zip_path();
    if !zip.is_file() {
        eprintln!("skip: 现场包不存在 {}", zip.display());
        return;
    }
    let summary = tracelens_lib::services::linux::upload::process_with(zip.to_str().unwrap(), |_, _, _| {})
        .expect("上传失败");
    let id = summary["id"].as_str().unwrap().to_string();
    assert_eq!(summary["format"], "tlsc", "{summary}");
    assert!(summary["totalEvents"].as_i64().unwrap_or(0) > 500, "真实包事件量：{summary}");

    // GA-G2：完整性校验——manifest sha256 与解压产物一致（checked ≥ 20、零 mismatch）
    let integrity = &summary["integrity"];
    assert!(integrity["checked"].as_u64().unwrap_or(0) >= 20, "{integrity}");
    assert_eq!(integrity["mismatched"].as_array().map(Vec::len).unwrap_or(0), 0, "{integrity}");

    // 健康度：有 degraded（宿主无 sqlplus/iptables 规则为空），但不应有 hash_mismatch/unclaimed
    let health = tracelens_lib::services::health::batch_health("linux", &id).unwrap();
    let sigs: Vec<String> = health["signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["kind"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(!sigs.iter().any(|k| k == "hash_mismatch"), "干净包不应有完整性信号：{health}");
    eprintln!("健康信号：{:?}", health["signals"]);

    // SEC-05：shadow 事件不含真实 crypt 哈希（算法标识 $id$ 允许）
    let dir = batch_dir(&id);
    let conn = tracelens_lib::services::linux::db::open_readonly(&dir).unwrap();
    let rows: Vec<(String, String)> = conn
        .prepare("SELECT summary, content FROM linux_event WHERE source='AccountAudit' AND kind='ShadowMap'")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(!rows.is_empty(), "应有 ShadowMap 事件");
    for (summary, content) in &rows {
        let text = format!("{summary}\n{content}");
        // 宽松判据：真实哈希是「$id$salt$hash」长串——统计 $ 出现次数，脱敏输出每账户至多 2 个
        assert!(text.matches('$').count() <= 4, "疑似哈希泄漏：{text}");
    }
    eprintln!("shadow 脱敏行数：{}", rows.len());

    // GA-G6：getcap 证据入库（修复前恒缺失）
    let gc: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM linux_event WHERE source='LnPersist' AND content LIKE '%cap_%'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    assert!(gc > 0, "getcap capabilities 证据应入库");
    drop(conn);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn live_vm_tlsc_tamper_detected() {
    let _g = DIR_LOCK.lock().unwrap();
    let zip = zip_path();
    if !zip.is_file() {
        eprintln!("skip: 现场包不存在");
        return;
    }
    // 篡改副本：替换 events/ln_cron.jsonl 内容（manifest sha256 不再匹配）
    let tmp = std::env::temp_dir().join(format!("tlsc_tamper_{}.zip", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    {
        let src = std::fs::File::open(&zip).unwrap();
        let mut reader = zip::ZipArchive::new(src).unwrap();
        let out = std::fs::File::create(&tmp).unwrap();
        let mut w = zip::ZipWriter::new(std::io::BufWriter::new(out));
        for i in 0..reader.len() {
            let mut entry = reader.by_index(i).unwrap();
            let name = entry.name().to_string();
            w.start_file(&name, zip::write::SimpleFileOptions::default()).unwrap();
            if name == "events/ln_cron.jsonl" {
                std::io::Write::write_all(&mut w, b"{\"type\":\"ln_cron.entry\",\"ts\":\"\",\"data\":{\"path\":\"/etc/crontab\",\"line\":\"TAMPERED\"}}\n").unwrap();
            } else {
                std::io::copy(&mut entry, &mut w).unwrap();
            }
        }
        w.finish().unwrap();
    }
    let summary = tracelens_lib::services::linux::upload::process_with(tmp.to_str().unwrap(), |_, _, _| {})
        .expect("篡改包也应能上传（校验结果呈现而非拒绝）");
    let id = summary["id"].as_str().unwrap().to_string();
    let integrity = &summary["integrity"];
    let mismatched = integrity["mismatched"].as_array().unwrap();
    assert!(!mismatched.is_empty(), "篡改包必须检测出 mismatch：{integrity}");
    assert!(
        mismatched.iter().any(|m| m["path"].as_str().unwrap_or("").contains("cron")),
        "被篡改的 cron 分片应点名：{integrity}"
    );
    // 健康度：hash_mismatch 信号出现
    let health = tracelens_lib::services::health::batch_health("linux", &id).unwrap();
    assert!(
        health["signals"].as_array().unwrap().iter().any(|s| s["kind"] == "hash_mismatch"),
        "篡改包健康度应有 hash_mismatch：{health}"
    );
    eprintln!("篡改检测：{integrity}");
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_dir_all(batch_dir(&id));
}
