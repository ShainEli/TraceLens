//! 溯源智能定位真实包回归（M1 修复）：apache1/nginx 两包各建独立批次，
//! 断言按批次过滤的 smart_locate 各自返回本批次自己的异常密度锚点。
//! 修复前 smart_locate 不接收批次、恒扫全部批次：切换批次后拿到的仍是两包合并的锚点。

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

use tracelens_lib::services::middleware::{archive, config_rules, db as mdb, detector, parser as mw_parser};
use tracelens_lib::services::trace::engine;

fn materials(p: &str) -> PathBuf {
    // CARGO_MANIFEST_DIR = src-tauri/，项目根只差一级（此前 ../../ 多一级导致真实包测试静默跳过）
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/materials/日志").join(p)
}

/// 复刻生产探测口径（同 middleware_pipeline）：前 64KB 样本 → 解码 → detect
fn detect_file<'r>(f: &std::path::Path, rules: &'r [mw_parser::MatchedRule]) -> Option<&'r mw_parser::MatchedRule> {
    let mut sample = Vec::new();
    std::fs::File::open(f)
        .unwrap()
        .by_ref()
        .take(64 * 1024)
        .read_to_end(&mut sample)
        .unwrap();
    let decoded = detector::decode_bytes(&sample);
    detector::detect(rules, &decoded)
}

/// 解析一个真实包为 data/web/<batch_id>/ 批次；返回期望异常密度小时桶（状态码 ≥400）与总行数。
/// 复刻生产行解析口径（普通正则 + W3C 动态列两路）。样本不存在返回 None。
fn build_batch(zip: &str, batch_id: &str) -> Option<(PathBuf, BTreeMap<i64, u64>, u64)> {
    let src = materials(zip);
    if !src.exists() {
        return None;
    }
    let dir = tracelens_lib::data_dir().join("web").join(batch_id);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let tmp = std::env::temp_dir().join(format!("tracelens_sl_{batch_id}_{}", std::process::id()));
    let _guard_tmp = tracelens_core::testutil::TempRoot::adopt(tmp.clone());
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let files = archive::extract(&src, &tmp).unwrap();
    config_rules::ensure_db().unwrap();
    let rules = detector::load_enabled_rules().unwrap();

    let mut logs = Vec::new();
    let mut expect: BTreeMap<i64, u64> = BTreeMap::new();
    for f in &files {
        let Some(rule) = detect_file(f, &rules) else { continue };
        let file = std::fs::File::open(f).unwrap();
        let mut reader = mw_parser::UniversalLines::new(std::io::BufReader::new(file));
        let mut columns: Vec<String> = Vec::new();
        while let Some(raw) = reader.next_line().unwrap() {
            let line = detector::decode_bytes(&raw);
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            let log = if rule.time_format == "iis_w3c" {
                if t.starts_with('#') {
                    if let Some(rest) = t.strip_prefix("#Fields:") {
                        columns = rest.split_whitespace().map(str::to_string).collect();
                    }
                    continue;
                }
                let values: Vec<&str> = t.split_whitespace().collect();
                mw_parser::parse_w3c(&columns, &values, &rule.middleware_type)
            } else {
                mw_parser::parse_line(rule, &line)
            };
            if let Some(l) = log {
                if l.status.unwrap_or(0) >= 400 {
                    *expect.entry(l.time / 3600 * 3600).or_insert(0) += 1;
                }
                logs.push(l);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    let total = logs.len() as u64;
    let mut conn = mdb::create_for_import(&dir).unwrap();
    mdb::insert_logs(&mut conn, &logs).unwrap();
    mdb::finalize(&conn).unwrap();
    drop(conn);
    std::fs::write(dir.join("meta.json"), format!(r#"{{"id":"{batch_id}","name":"{zip}"}}"#)).unwrap();
    Some((dir, expect, total))
}

fn top_bucket(exp: &BTreeMap<i64, u64>) -> (i64, u64) {
    exp.iter().max_by_key(|(_, c)| **c).map(|(h, c)| (*h, *c)).expect("批次应至少有一个异常桶")
}

#[test]
fn trace_smart_locate_real_batches_switch() {
    let Some((dir_a, exp_a, total_a)) = build_batch("apache1.zip", "tracetestslapa1") else { return };
    let Some((dir_n, exp_n, total_n)) = build_batch("nginx.zip", "tracetestslngx") else {
        let _ = std::fs::remove_dir_all(&dir_a);
        return;
    };
    assert!(total_a > 0, "apache1.zip 应解析出非零行");
    assert!(total_n > 0, "nginx.zip 应解析出非零行");
    assert!(!exp_a.is_empty() && !exp_n.is_empty(), "两包均应存在 ≥400 状态码的小时桶");

    let top = |module: Option<&str>, batch: Option<&str>| {
        let r = engine::smart_locate(module.map(String::from), batch.map(String::from)).unwrap();
        let c = r["candidates"].as_array().unwrap();
        assert!(!c.is_empty(), "候选不应为空：module={module:?} batch={batch:?}");
        (c[0]["ts"].as_i64().unwrap(), c[0]["count"].as_i64().unwrap())
    };

    // 选 apache 批次 → 候选应等于 apache 自己的密度 Top 桶（修复前为两包合并桶）
    let (ts, cnt) = top(Some("middleware"), Some("tracetestslapa1"));
    let (e_ts, e_cnt) = top_bucket(&exp_a);
    assert_eq!((ts, cnt), (e_ts, e_cnt as i64), "apache 批次候选应等于其自身密度 Top 桶");

    // 切到 nginx 批次 → 候选应等于 nginx 自己的密度 Top 桶
    let (ts2, cnt2) = top(Some("middleware"), Some("tracetestslngx"));
    let (e2_ts, e2_cnt) = top_bucket(&exp_n);
    assert_eq!((ts2, cnt2), (e2_ts, e2_cnt as i64), "nginx 批次候选应等于其自身密度 Top 桶");

    // module 不选（全部）+ 指定批次：批次过滤跨模块目录仍生效
    let (ts3, cnt3) = top(None, Some("tracetestslngx"));
    assert_eq!((ts3, cnt3), (e2_ts, e2_cnt as i64), "全部模块+批次过滤应与 nginx 单模块同结果");

    // 不带批次：应等于两包合并后的密度 Top 桶（与单批次结果可区分）。
    // 共享 data 目录存在其它中间件批次残留（cargo test 二进制执行顺序不定）时跳过该断言。
    let world_dirty = {
        let root = tracelens_lib::web_dir();
        std::fs::read_dir(&root)
            .map(|it| it.filter_map(|e| e.ok()).any(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                e.path().is_dir() && n != "tracetestslapa1" && n != "tracetestslngx"
            }))
            .unwrap_or(false)
    };
    if world_dirty {
        println!("检测到其它中间件批次残留，跳过合并桶断言");
    } else {
        let mut merged = exp_a.clone();
        for (h, c) in &exp_n {
            *merged.entry(*h).or_insert(0) += c;
        }
        let (m_ts, m_cnt) = top(Some("middleware"), None);
        let (em_ts, em_cnt) = top_bucket(&merged);
        assert_eq!((m_ts, m_cnt), (em_ts, em_cnt as i64), "不带批次应为合并密度 Top 桶");
    }

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_n);
}
