//! 上传自动溯源 + 批次风险评分（F1）：上传收尾登记主机（H0）后，
//! 异步以 smart_locate Top1 为锚点跑一次本地溯源引擎，摘要写批次 meta.json `risk` 字段
//! （{level: high|mid|low|none, types[], reason}）。异步执行不阻塞上传完成提示；
//! 完成后发 `risk-scan-done` 事件 {module, batchId, risk}，前端批次行即时更新。
//! 全局开关存 model.db llm_config KV（auto_risk_scan，默认开）。

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

/// 引擎支持自动评估的模块（E8：EDR 由统一规则库打标驱动评估——纯行为批次无事件流，
/// 走 try_scan_edr 而非引擎定性；database 事件面仍未接入，不评估）
const SCAN_MODULES: &[&str] = &["windows", "middleware", "linux", "edr", "database"];

fn meta_path(module: &str, batch_id: &str) -> Option<std::path::PathBuf> {
    let sub = match module {
        "middleware" => "web",
        "windows" => "windows",
        "linux" => "linux",
        "edr" => "edr",
        "database" => "db",
        _ => return None,
    };
    Some(crate::data_dir().join(sub).join(batch_id).join("meta.json"))
}

/// 读开关（默认开）
pub fn enabled() -> bool {
    crate::services::llm::service::open_model_db()
        .ok()
        .and_then(|conn| {
            conn.query_row("SELECT value FROM llm_config WHERE key='auto_risk_scan'", [], |r| {
                r.get::<_, String>(0)
            })
            .ok()
        })
        .map(|v| v != "0")
        .unwrap_or(true)
}

pub fn set_enabled(on: bool) {
    if let Ok(conn) = crate::services::llm::service::open_model_db() {
        let _ = conn.execute(
            "INSERT INTO llm_config (key, value) VALUES ('auto_risk_scan', ?1)
             ON CONFLICT(key) DO UPDATE SET value=?1, updated_at=CURRENT_TIMESTAMP",
            [if on { "1" } else { "0" }],
        );
    }
}

/// 上传命令收尾统一入口：H0 主机登记（同步）+ F1 风险评估（异步线程，完成发事件）
pub fn after_upload(sink: &crate::services::EventSink, module: &str, summary: &Value) {
    let batch_id = summary.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
    if batch_id.is_empty() {
        return;
    }
    // H0：登记主机（无 hostname 的模块内部自动跳过）
    crate::services::host::register(module, &batch_id, summary.get("hostname").and_then(Value::as_str));
    // F1：异步风险评估
    if !SCAN_MODULES.contains(&module) || !enabled() {
        return;
    }
    let module = module.to_string();
    let sink = std::sync::Arc::clone(sink);
    std::thread::spawn(move || {
        // TRC-01 兜底：评估线程 panic 不再静默死亡（风险徽章永不出现、risk-scan-done 永不发出），
        // 捕获后写 level=none 仍发完成事件
        let risk = std::panic::catch_unwind(|| scan(&module, &batch_id)).unwrap_or_else(|_| {
            log::error!("批次风险评估线程 panic：{module}/{batch_id}");
            json!({ "level": "none", "reason": "评估线程异常" })
        });
        sink("risk-scan-done", json!({ "module": module, "batchId": batch_id, "risk": risk }));
    });
}

/// 评估单批次并写 meta.risk；任何失败写 level=none 不报错（纯提示层）
pub fn scan(module: &str, batch_id: &str) -> Value {
    let risk = try_scan(module, batch_id).unwrap_or_else(|e| {
        log::warn!("批次风险评估失败 {module}/{batch_id}：{e}");
        json!({ "level": "none" })
    });
    // 写回 meta（批次可能已被删除，忽略）；GA-C1：走 meta_update 统一入口（串行+原子落盘）
    let risk_for_meta = risk.clone();
    let _ = crate::services::batch_meta::meta_update(module, batch_id, move |meta| {
        meta["risk"] = risk_for_meta;
    });
    risk
}

/// Q1 规则更新后旧批次重放（plaso AddOrUpdateEventTag 重跑模式）：
/// 重写 meta.risk（引擎路径与 after_upload 同源，H0 登记 UNIQUE 天然幂等无需重跑）+
/// heuristic 琥珀标在 ruleHint.pattern 已被启用规则收录（采纳闭环完成）时摘除。
/// 规则打标证据本身研判时动态执行（detect_rules 热重载），无需落库重放。
/// module="all" 逐批重扫全部支持模块；返回 [{module, batchId, risk}]。
pub fn rescan(module: &str, batch_id: Option<&str>) -> Vec<Value> {
    let mut out = Vec::new();
    let mods: Vec<&str> = if module == "all" {
        SCAN_MODULES.to_vec()
    } else if SCAN_MODULES.contains(&module) {
        vec![module]
    } else {
        return out;
    };
    for m in mods {
        let sub = match m {
            "middleware" => "web",
            "windows" => "windows",
            "linux" => "linux",
            _ => continue,
        };
        let Ok(entries) = std::fs::read_dir(crate::data_dir().join(sub)) else {
            continue;
        };
        for e in entries.filter_map(|e| e.ok()) {
            let id = e.file_name().to_string_lossy().into_owned();
            if !e.path().is_dir() || !e.path().join("meta.json").is_file() {
                continue;
            }
            if let Some(want) = batch_id {
                if id != want {
                    continue;
                }
            }
            let risk = scan(m, &id);
            if clear_stale_heuristic(m, &id) {
                log::info!("heuristic 琥珀标已清（规则采纳闭环）：{m}/{id}");
            }
            out.push(json!({ "module": m, "batchId": id, "risk": risk }));
        }
    }
    out
}

/// heuristic 清标：批次任一 ruleHint.pattern 命中启用中的中间件规则 → 摘除批次与文件级琥珀标。
/// 返回是否发生了清除。
fn clear_stale_heuristic(module: &str, batch_id: &str) -> bool {
    if module != "middleware" {
        return false; // 仅中间件有 M23 启发式标
    }
    let Some(p) = meta_path(module, batch_id) else { return false };
    let Ok(bytes) = std::fs::read(&p) else { return false };
    let Ok(mut meta) = serde_json::from_slice::<Value>(&bytes) else { return false };
    if !meta.get("heuristic").and_then(Value::as_bool).unwrap_or(false) {
        return false;
    }
    let hints: Vec<String> = meta
        .get("files")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|f| f["ruleHint"]["pattern"].as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if hints.is_empty() {
        return false;
    }
    let adopted = hints.iter().any(|pat| rule_enabled_by_pattern(pat));
    if !adopted {
        return false;
    }
    meta["heuristic"] = json!(false);
    if let Some(files) = meta.get_mut("files").and_then(Value::as_array_mut) {
        for f in files.iter_mut() {
            f["heuristic"] = json!(false);
        }
    }
    std::fs::write(&p, serde_json::to_vec_pretty(&meta).unwrap_or_default()).is_ok()
}

/// ruleHint.pattern 是否已被启用中的规则收录（用户「采纳为规则」落库后 pattern 逐字一致）
fn rule_enabled_by_pattern(pattern: &str) -> bool {
    let Ok(conn) = crate::services::middleware::config_rules::open() else {
        return false;
    };
    conn.query_row(
        "SELECT 1 FROM middleware_rule WHERE pattern = ?1 AND enabled = 1 LIMIT 1",
        [pattern],
        |_| Ok(1),
    )
    .is_ok()
}

fn try_scan(module: &str, batch_id: &str) -> anyhow::Result<Value> {
    // E8：EDR 批次无事件流，引擎 T 定性结构性缺失（BUG-006 同类问题）——
    // 由统一规则库 Scope::Edr 打标驱动风险评估（规则可 CRUD，Q1 重扫即规则重放）
    if module == "edr" {
        return try_scan_edr(batch_id);
    }
    let meta = std::fs::read(meta_path(module, batch_id).ok_or_else(|| anyhow::anyhow!("未知模块"))?)?;
    let meta: Value = serde_json::from_slice(&meta)?;
    let fallback = last_event_time(&meta);
    // 锚点：smart_locate Top1（异常密度最高小时）→ 无候选退整批末事件时间
    let anchor = crate::services::trace::engine::smart_locate(Some(module.into()), Some(batch_id.into()))
        .ok()
        .and_then(|v| {
            v["candidates"]
                .as_array()
                .and_then(|c| c.first())
                .and_then(|c| c["ts"].as_i64())
        })
        .filter(|t| *t > 0)
        .unwrap_or(fallback);
    let q = crate::services::trace::engine::TraceQuery {
        module: Some(module.into()),
        batch_id: Some(batch_id.into()),
        attack_time: anchor,
        window_hours: 12,
    };
    let result = crate::services::trace::engine::analyze(&q)?;
    Ok(summarize_trace(module, &result))
}

fn last_event_time(meta: &Value) -> i64 {
    meta["timeRange"][1].as_i64().filter(|t| *t > 0)
        .or_else(|| meta["timeRange"][0].as_i64()).unwrap_or(0)
}

fn summarize_trace(module: &str, result: &Value) -> Value {
    let mut summary = summarize(result);
    // P0-4：database 无 T 定性（引擎只对 windows/middleware/linux 做 T1~T6），
    // 但证据里已有命中规则（注入/后门账号/FLUSHALL 等）。types 空时按证据最高严重度兜底定级，
    // 使数据库攻击能反映到风险徽章（与 EDR 规则驱动定级同理）。
    if module == "database" && summary["level"] == "none" {
        summary = summarize_from_evidence(result);
    }
    summary
}

/// Read one already-authorized batch supplied by the governance worker. The worker can provide
/// a legacy directory or a private PG projection. Neither rules nor evidence are changed.
pub fn calculate_batch(
    module: &str,
    batch_id: &str,
    batch: &Path,
    meta: &Value,
    config_db: Option<&Path>,
    adopted_patterns: &[String],
) -> anyhow::Result<Value> {
    use crate::services::trace::{engine, rules};
    let (sub, db, schema) = match module {
        "windows" => ("windows", "win.db", "SELECT time,event_id,provider,source_file,login_type,ip,user,summary,data_json FROM windows_event LIMIT 0"),
        "linux" => ("linux", "linux.db", "SELECT time,source,kind,ip,user,path,content,summary FROM linux_event LIMIT 0"),
        "middleware" => ("web", "log.db", "SELECT id,时间,源IP,方法,URI,状态码,UserAgent FROM MiddlewareAccessLog LIMIT 0"),
        "database" => ("db", "db.db", "SELECT time,ip,user,source,kind,summary,content FROM database_event LIMIT 0"),
        "edr" => ("edr", "edr.db", "SELECT name FROM sqlite_schema LIMIT 0"),
        _ => anyhow::bail!("未知批次治理模块"),
    };
    let conn = rusqlite::Connection::open_with_flags(
        batch.join(db), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    conn.execute_batch("PRAGMA query_only=ON; BEGIN")?;
    let integrity: String = conn.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
    anyhow::ensure!(integrity == "ok", "批次证据库校验失败");
    conn.prepare(schema)?;
    let enabled = rules::governance_snapshot(config_db)?;
    let patterns = adopted_patterns.iter().collect::<std::collections::BTreeSet<_>>();
    let rule_sha = format!("{:x}", Sha256::digest(serde_json::to_vec(&(&enabled, &patterns))?));
    let risk = crate::services::detect_rules::with_scoped_rules(&enabled, || {
        rules::with_scoped_rules(enabled.clone(), || -> anyhow::Result<Value> {
            if module == "edr" {
                return Ok(scan_edr_connection(&conn));
            }
            let input = engine::TraceBatch {
                sub, id: batch_id, dir: batch, name: meta["name"].as_str().unwrap_or(batch_id),
                connection: &conn,
            };
            let mut anchor = engine::smart_locate_from(module, &input)?
                .pointer("/candidates/0/ts").and_then(Value::as_i64).filter(|t| *t > 0)
                .unwrap_or_else(|| last_event_time(meta));
            if anchor <= 0 {
                let range_sql = match module {
                    "windows" => "SELECT MAX(time) FROM windows_event",
                    "linux" => "SELECT MAX(time) FROM linux_event",
                    "middleware" => "SELECT MAX(时间) FROM MiddlewareAccessLog",
                    "database" => "SELECT MAX(time) FROM database_event",
                    _ => unreachable!(),
                };
                anchor = conn.query_row(range_sql, [], |r| r.get::<_, Option<i64>>(0))?.unwrap_or(0);
            }
            anyhow::ensure!((0..=4_102_444_800).contains(&anchor), "批次风险分析时间超出范围");
            let query = engine::TraceQuery {
                module: Some(module.to_owned()), batch_id: Some(batch_id.to_owned()),
                attack_time: anchor, window_hours: 12,
            };
            let result = engine::analyze_batch_from(&query, &input)?;
            anyhow::ensure!(result["scanned"][module].as_u64() == Some(1), "批次证据未扫描");
            Ok(summarize_trace(module, &result))
        })
    })?;
    let clear_heuristic = module == "middleware"
        && meta["heuristic"].as_bool() == Some(true)
        && meta["files"].as_array().is_some_and(|files| files.iter().any(|file| {
            file.pointer("/ruleHint/pattern").and_then(Value::as_str)
                .is_some_and(|pattern| adopted_patterns.iter().any(|adopted| adopted == pattern))
        }));
    Ok(json!({"risk": risk, "ruleSha256": rule_sha, "clearHeuristic": clear_heuristic}))
}

/// P0-4：从引擎证据（带 severity/ruleTitle）兜底定级——用于无 T 定性的模块（database）。
/// 按最高严重度定 level，types 取严重度最高的前三条规则（去重，带首见时间与命中数）。
fn summarize_from_evidence(result: &Value) -> Value {
    let sev_of = |s: &str| match s {
        "严重" | "高危" => 3,
        "中危" => 2,
        "低危" => 1,
        _ => 0,
    };
    let Some(evs) = result["evidence"].as_array() else {
        return json!({ "level": "none", "types": [], "reason": "" });
    };
    // rule_id → (title, sev, count, first_time)
    let mut agg: std::collections::HashMap<String, (String, i64, u64, i64)> = Default::default();
    for e in evs {
        let rule = e["rule"].as_str().unwrap_or("");
        if rule.is_empty() {
            continue;
        }
        let sev = sev_of(e["severity"].as_str().unwrap_or(""));
        let title = e["ruleTitle"].as_str().unwrap_or(rule).to_string();
        let t = e["time"].as_i64().unwrap_or(0);
        let ent = agg.entry(rule.to_string()).or_insert((title, sev, 0, i64::MAX));
        ent.2 += 1;
        if t > 0 {
            ent.3 = ent.3.min(t);
        }
    }
    if agg.is_empty() {
        return json!({ "level": "none", "types": [], "reason": "" });
    }
    let mut ordered: Vec<(String, (String, i64, u64, i64))> = agg.into_iter().collect();
    ordered.sort_by(|a, b| b.1 .1.cmp(&a.1 .1).then(b.1 .2.cmp(&a.1 .2)));
    let best = ordered.first().map(|r| r.1 .1).unwrap_or(0);
    let reason = ordered
        .first()
        .map(|(_, (t, _, c, _))| format!("数据库日志命中高危规则：{t}（{c} 次）"))
        .unwrap_or_default();
    let types: Vec<Value> = ordered
        .iter()
        .take(3)
        .map(|(id, (title, sev, count, first))| {
            json!({
                "id": id, "name": title,
                "confidence": if *sev >= 3 { "高" } else if *sev == 2 { "中" } else { "低" },
                "firstSeen": if *first > 0 && *first < 4102444800 { *first } else { 0 },
                "count": count,
            })
        })
        .collect();
    json!({
        "level": if best >= 3 { "high" } else if best == 2 { "mid" } else { "low" },
        "types": types, "reason": reason, "anchorTime": 0,
    })
}

/// E8：EDR 批次规则驱动风险评估——build_tag_rows 合成行为行 → Scope::Edr 打标 →
/// 严重度最高者定级（严重/高危→high 中危→mid 低危→low），types 取前三规则。
fn try_scan_edr(batch_id: &str) -> anyhow::Result<Value> {
    let dir = crate::services::edr::import::edr_dir().join(batch_id);
    let conn = crate::services::edr::query::open_readonly(&dir)?;
    Ok(scan_edr_connection(&conn))
}

fn scan_edr_connection(conn: &rusqlite::Connection) -> Value {
    let rows = crate::services::edr::analysis::build_tag_rows(conn);
    let sev_of = |label: &str| match label {
        "严重" => 3,
        "高危" => 3,
        "中危" => 2,
        "低危" => 1,
        _ => 0,
    };
    let mut best = 0;
    let mut types: Vec<Value> = Vec::new();
    let mut reason = String::new();
    let mut hits: std::collections::BTreeMap<String, (String, u64, String, i64)> = Default::default();
    for row in &rows {
        for r in crate::services::detect_rules::tag_edr(row) {
            let e = hits.entry(r.id.to_string()).or_insert((r.title.to_string(), 0, String::new(), sev_of(r.severity.label())));
            e.1 += 1;
            if e.2.is_empty() {
                e.2 = row.clone();
            }
        }
    }
    let mut ordered: Vec<(String, (String, u64, String, i64))> = hits.into_iter().collect();
    ordered.sort_by(|a, b| b.1 .3.cmp(&a.1 .3).then(b.1 .1.cmp(&a.1 .1)));
    for (id, (title, count, sample, sev)) in ordered {
        best = best.max(sev);
        if types.len() < 3 {
            types.push(json!({
                "id": id, "name": title,
                "confidence": if sev >= 3 { "高" } else if sev == 2 { "中" } else { "低" },
                "firstSeen": 0, "count": count,
            }));
        }
        if reason.is_empty() {
            reason = format!("[{title}] {sample}");
        }
    }
    if best == 0 {
        return json!({ "level": "none", "types": [], "reason": "" });
    }
    json!({
        "level": if best >= 3 { "high" } else if best == 2 { "mid" } else { "low" },
        "types": types, "reason": reason, "anchorTime": 0,
    })
}

/// 纯函数：引擎结果 → 批次风险摘要（置信度取最高：高→high 中→mid 低→low；类型取前三）
pub fn summarize(result: &Value) -> Value {
    let level_of = |c: &str| match c {
        "高" => 3,
        "中" => 2,
        "低" => 1,
        _ => 0,
    };
    let mut best = 0;
    let mut types = Vec::new();
    let mut reason = String::new();
    // firstSeen 夹取：定性未取到首见时间（如 T4 仅中间件证据）时引擎会给 i64::MAX，落库前归零
    let sane_time = |v: &serde_json::Value| -> serde_json::Value {
        match v.as_i64() {
            Some(t) if t > 0 && t < 4102444800 => json!(t),
            _ => json!(0),
        }
    };
    if let Some(arr) = result["types"].as_array() {
        for v in arr {
            let conf = v["confidence"].as_str().unwrap_or("");
            best = best.max(level_of(conf));
            if types.len() < 3 {
                types.push(json!({
                    "id": v["id"], "name": v["name"], "confidence": conf, "firstSeen": sane_time(&v["firstSeen"]),
                }));
            }
            if reason.is_empty() {
                if let Some(r) = v["reasons"].as_array().and_then(|a| a.first()) {
                    reason = r.as_str().unwrap_or_default().to_string();
                }
            }
        }
    }
    if best == 0 {
        return json!({ "level": "none", "types": [], "reason": "" });
    }
    json!({
        "level": if best >= 3 { "high" } else if best == 2 { "mid" } else { "low" },
        "types": types,
        "reason": reason,
        "anchorTime": result["attackTime"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_levels() {
        let none = json!({ "types": [] });
        assert_eq!(summarize(&none)["level"], "none");

        let mid = json!({ "attackTime": 100, "types": [
            { "id": "T4", "name": "Web 入口攻击", "confidence": "低", "firstSeen": 90, "reasons": ["中间件命中 1 个来源 IP"] },
        ]});
        assert_eq!(summarize(&mid)["level"], "low");
        assert_eq!(summarize(&mid)["types"].as_array().unwrap().len(), 1);

        let high = json!({ "attackTime": 100, "types": [
            { "id": "L1", "name": "SSH 爆破入侵", "confidence": "高", "firstSeen": 10, "reasons": ["1.2.3.4 SSH 失败 50 次后成功登录"] },
            { "id": "L3", "name": "持久化后门", "confidence": "中", "firstSeen": 20, "reasons": ["持久化痕迹 2 条"] },
            { "id": "X1", "name": "三", "confidence": "低", "firstSeen": 30, "reasons": [] },
        ]});
        let s = summarize(&high);
        assert_eq!(s["level"], "high");
        assert_eq!(s["types"].as_array().unwrap().len(), 3);
        assert!(s["reason"].as_str().unwrap().contains("1.2.3.4"));

        // firstSeen=i64::MAX（定性未取到首见，如 T4 仅中间件证据）落库前归零
        let dirty = json!({ "attackTime": 100, "types": [
            { "id": "T4", "name": "Web 入口攻击", "confidence": "低", "firstSeen": i64::MAX, "reasons": ["中间件命中"] },
        ]});
        let d = summarize(&dirty);
        assert_eq!(d["types"][0]["firstSeen"], 0, "i64::MAX 不应落库");
    }

    /// E8：EDR 批次规则驱动风险评估（build_tag_rows → Scope::Edr 打标 → 严重度定级）
    #[test]
    fn edr_risk_rule_driven_scan() {
        use rusqlite::Connection;
        let id = format!("e8risk{}", std::process::id());
        let dir = crate::services::edr::import::edr_dir().join(&id);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        {
            let conn = Connection::open(dir.join("edr.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE processes (hash TEXT, p_path_hash TEXT, md5 TEXT, signature TEXT, icon_spoof_flag TEXT, file_hide_flag TEXT, proc_time TEXT, proc_file_ctime TEXT);
                 CREATE TABLE files (hash TEXT, file TEXT);
                 CREATE TABLE net_connect_operator (src_hash TEXT, dst_ip TEXT, dst_port TEXT, c_time TEXT);
                 INSERT INTO files VALUES ('-200', 'C:\\Users\\admin\\AppData\\Roaming\\Lenovo\\LenovoAICCLoader.exe');
                 INSERT INTO processes VALUES ('h2', '-200', '6a00', 'Lenovo', '12', '1', '1793172649076', '1789462945936');
                 INSERT INTO net_connect_operator VALUES ('h2', '45.151.74.183', '443', '1793172649986');",
            )
            .unwrap();
        }
        std::fs::write(dir.join("meta.json"), format!(r#"{{"id":"{id}","name":"e8"}}"#)).unwrap();
        let risk = scan("edr", &id);
        // 定级语义既定：严重/高危同权重 3 → high（e-appdata-c2ip 实跑校准已降为高危，本断言不变）
        assert_eq!(risk["level"], "high", "e-appdata-c2ip（高危/严重均权重 3）应定级 high：{risk}");
        let types = risk["types"].as_array().unwrap();
        assert!(types.iter().any(|t| t["id"] == "e-appdata-c2ip"), "{risk}");
        assert!(types.iter().any(|t| t["id"] == "e-masquerade-flag"), "{risk}");
        // 干净批次（系统目录 + 域名外联）零风险
        let id2 = format!("e8clean{}", std::process::id());
        let dir2 = crate::services::edr::import::edr_dir().join(&id2);
        let _ = std::fs::remove_dir_all(&dir2);
        std::fs::create_dir_all(&dir2).unwrap();
        {
            let conn = Connection::open(dir2.join("edr.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE processes (hash TEXT, p_path_hash TEXT);
                 CREATE TABLE files (hash TEXT, file TEXT);
                 CREATE TABLE net_connect_operator (src_hash TEXT, dst_ip TEXT, dst_port TEXT, c_time TEXT);
                 INSERT INTO files VALUES ('1', 'C:\\Windows\\System32\\svchost.exe');
                 INSERT INTO processes VALUES ('p1', '1');
                 INSERT INTO net_connect_operator VALUES ('p1', '93.184.216.34', '443', '1793170000000');",
            )
            .unwrap();
        }
        std::fs::write(dir2.join("meta.json"), format!(r#"{{"id":"{id2}","name":"clean"}}"#)).unwrap();
        let risk2 = scan("edr", &id2);
        assert_eq!(risk2["level"], "none", "系统目录进程外联不应误报：{risk2}");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }
}
