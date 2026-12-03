//! S7 永久回归（真实 APT 包 GBG030211332.zip，内嵌深信服 datasrvnew.db）：
//! 分级研判融合证据面（deep_analysis::build_fused / render_fused）必须看得见 EDR 行为库，
//! 且 E 线规则在 EDR 打标行上仍然命中——防「键空间错位 → 派生成功但证据面空」这类静默回归。
//! 素材缺失自动跳过（CI 有素材即跑）。批次落在测试二进制的 data_dir（target/…/deps/data），
//! 结束后删除本次新建的任何批次目录，不写仓库 data/。
//!
//! 覆盖 S7 六条断言：
//! a) 导入后 meta.edrBatch 非空（EDR 派生成功）
//! b) render_fused 文本含 C2 裸 IP 45.151.74.183 ≥1 次
//! c) render_fused 文本含时间锚点 2026-09-15 ≥3 次
//! d) 派生成功时不得出现「EDR 行为库未派生」
//! e) e-task-appdata 在 EDR 打标行上 ≥1 次命中（打标走 detect_rules::tag_edr → trace::rules 载库）
//! f) 反向断言：无 edrBatch 的合成批次必须显式出现「EDR 行为库未派生」

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tracelens_lib::services::deep_analysis::{build_fused, render_fused};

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

#[test]
fn gbg_fused_edr_evidence_regression() {
    let _g = DIR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let zip = materials("GBG030211332.zip");
    if !zip.is_file() {
        eprintln!("skip: GBG030211332.zip 素材不存在");
        return;
    }
    let edr_root = tracelens_lib::services::edr::import::edr_dir();
    let win_root = tracelens_lib::data_dir().join("windows");
    let before_edr = snapshot(&edr_root);
    let before_win = snapshot(&win_root);

    // 上传服务导入（Windows 页 → 自动派生 EDR 批次）
    let summary = tracelens_lib::services::windows::upload::process_with(zip.to_str().unwrap(), |_, _, _| {})
        .expect("GBG 包应按 Windows 采集包成功导入");
    let win_id = summary["id"].as_str().expect("批次摘要应含 id").to_string();
    // a) EDR 派生成功
    let edr_id = summary["edrBatch"]
        .as_str()
        .filter(|s| !s.is_empty())
        .expect("导入后 meta.edrBatch 应非空（EDR 派生成功）")
        .to_string();
    eprintln!("[a] 派生 EDR 批次 = {edr_id}（Windows 批次 {win_id}）");

    let fused = build_fused(&win_root.join(&win_id), &win_id).expect("build_fused 失败");
    let text = render_fused(&fused);
    let ip_hits = text.matches("45.151.74.183").count();
    let day_hits = text.matches("2026-09-15").count();
    eprintln!("[b] 45.151.74.183 出现 {ip_hits} 次；[c] 2026-09-15 出现 {day_hits} 次（融合文本 {} 字节）", text.len());
    // b) C2 裸 IP 进入证据面
    assert!(ip_hits >= 1, "融合证据文本应含 C2 裸 IP 45.151.74.183，实际 {ip_hits} 次：{}", head(&text));
    // c) 时间锚点（强断言）：木马进程文件创建时刻 proc_file_ctime=1789462945936 → 2026-09-15 17:02:25 本地。
    //    真实库 3487 行进程里仅此 1 行 ctime 落在该日，其余锚点来自 win.db 同日用户活动——由
    //    build_fused 的「EDR 可疑进程时间锚点关联用户活动」强制纳入（S5b）。因此感染日必须出现 ≥3 次
    //    （锚点行 + 关联活动行）；只可达 1 次说明联动取证失效。
    assert!(
        day_hits >= 3,
        "感染日 2026-09-15 应在证据面出现 ≥3 次（锚点 + 关联用户活动），实际 {day_hits} 次：{}",
        head(&text)
    );
    // 锚点行按结构定位，不依赖 edrEvidence.suspicious 的先后顺序（避免脆弱断言）
    let anchor_line = text
        .lines()
        .find(|l| {
            l.contains("锚点：")
                && l.contains("文件创建")
                && l.to_ascii_lowercase().contains("lenovoaiccloader")
        })
        .unwrap_or_else(|| panic!("应存在 EDR 木马「文件创建」锚点行：{}", head(&text)));
    eprintln!("[c] 锚点行 = {}", anchor_line.trim());
    // A5：投毒下载 URL（LinkedIn 视频消息接口）——基准报告的攻击入口证据
    assert!(
        text.contains("linkedin.com/dms/prv/vid"),
        "证据面应含投毒下载 URL（A5）：{}",
        head(&text)
    );
    // A6：被打开的伪 PDF（西里尔文件名——同时验证 fileline 非 ASCII 路径不被截断）
    assert!(
        text.contains("(3) (1).pdf"),
        "证据面应含被打开的伪 PDF 文件名（A6）：{}",
        head(&text)
    );
    // A6：用户改用 7-Zip 手动打开（原判据排除 Program Files 时该行必被切）
    assert!(
        text.to_ascii_uppercase().contains("7ZFM"),
        "证据面应含 7-Zip 运行行（A6）：{}",
        head(&text)
    );
    // c2) 证据编号契约（B 批）：每条可引用明细行带 [E###]，编号自 E001 起连续、无重复、无跳号
    //     —— 单测只在合成证据面上验过连续性，这里在 59KB 真实证据面上验。
    let eids: Vec<String> = text
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("- [E"))
        .filter_map(|rest| rest.find(']').map(|end| format!("E{}", &rest[..end])))
        .collect();
    assert!(!eids.is_empty(), "融合证据面应含带 [E###] 编号的明细行：{}", head(&text));
    let expected: Vec<String> = (1..=eids.len()).map(|i| format!("E{i:03}")).collect();
    assert_eq!(eids, expected, "证据编号应从 E001 起连续且无重复（共 {} 条）", eids.len());
    eprintln!("[c2] 证据编号 E001..={}（{} 条，连续无重复）", expected.last().unwrap(), eids.len());

    // d) 派生成功 ⇒ 不得出现缺失告警
    assert!(
        !text.contains("EDR 行为库未派生"),
        "本包应派生成功，融合文本不应出现「EDR 行为库未派生」：{}",
        head(&text)
    );
    assert!(text.contains("EDR 行为库证据"), "融合文本应含 EDR 证据段：{}", head(&text));

    // e) 规则命中：打标流转 local_evidence_full（内部 = build_tag_rows → detect_rules::tag_edr，
    //    规则集经 trace::rules 载库），命中计数 ≥1
    let (ev, _) = tracelens_lib::services::edr::analysis::local_evidence_full(&edr_root.join(&edr_id))
        .expect("EDR 本地证据构建失败");
    let hits = ev["ruleHits"].as_array().cloned().unwrap_or_default();
    let task_hit = hits
        .iter()
        .find(|r| r["id"] == "e-task-appdata")
        .unwrap_or_else(|| panic!("e-task-appdata 应在 EDR 打标行上命中，实际命中规则：{}", ids(&hits)));
    let n = task_hit["count"].as_u64().unwrap_or(0);
    eprintln!("[e] e-task-appdata 命中 {n} 次");
    assert!(n >= 1, "e-task-appdata 命中数应 ≥1：{task_hit}");
    // 同一打标行直连规则入口复核（证明是规则命中，而非缓存计数）
    let sample = task_hit["samples"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .expect("命中的规则应带样例行");
    assert!(
        tracelens_lib::services::detect_rules::tag_edr(sample).iter().any(|r| r.id == "e-task-appdata"),
        "样例行应被 e-task-appdata 命中：{sample}"
    );

    cleanup_new(&win_root, &before_win);
    cleanup_new(&edr_root, &before_edr);
}

/// f) 反向断言：无 edrBatch 的合成批次 → 显式告警（弱否定不得当定论）
#[test]
fn synthetic_batch_without_edr_reports_missing() {
    let _g = DIR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("tracelens_synth_no_edr_{}", std::process::id()));
    let _guard_dir = tracelens_core::testutil::TempRoot::adopt(dir.clone());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("meta.json"), r#"{"hostname": "synthetic", "edrBatch": null}"#).unwrap();

    let fused = build_fused(&dir, "synthetic-no-edr-batch").expect("build_fused 失败");
    let text = render_fused(&fused);
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        text.contains("EDR 行为库未派生"),
        "无 edrBatch 的批次必须显式报「EDR 行为库未派生」：{}",
        head(&text)
    );
}

fn head(text: &str) -> String {
    let s: String = text.chars().take(300).collect();
    format!("{s}…")
}

fn ids(hits: &[serde_json::Value]) -> String {
    hits.iter().map(|r| r["id"].as_str().unwrap_or("?").to_string()).collect::<Vec<_>>().join(",")
}
