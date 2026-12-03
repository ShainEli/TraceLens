//! 溯源命令层：一键溯源 / 智能时间定位 / 统一规则 CRUD（A4，与中间件规则同交互模式）
//! W1-c：ti_says_malicious / check_batch_id / validate_matcher(含 check_refs) 下沉 core——桌面与 Web server 单源

use serde_json::json;
use tracelens_core::services::threat::ti_says_malicious;
use tracelens_core::services::trace::rules::{check_batch_id, validate_matcher};

/// 一键溯源（本地引擎为第一级；带 modelType 时叠加 LLM 深度研判五段式，失败不阻断本地结论）
#[tauri::command]
pub async fn trace_analyze(
    module: Option<String>,
    batch_id: Option<String>,
    attack_time: i64,
    window_hours: Option<i64>,
    model_type: Option<String>,
) -> Result<serde_json::Value, String> {
    if let Some(id) = &batch_id {
        check_batch_id(id).map_err(|e| e.to_string())?;
    }
    let q = crate::services::trace::engine::TraceQuery {
        module: module.clone(),
        batch_id: batch_id.clone(),
        attack_time,
        window_hours: window_hours.unwrap_or(12),
    };
    let mut result = tauri::async_runtime::spawn_blocking(move || crate::services::trace::engine::analyze(&q))
        .await
        .map_err(|e| format!("溯源任务失败：{e}"))?
        .map_err(|e| e.to_string())?;

    // E6②：TI 回填——已配置 TI 时对定性主体 IP 查情报；命中恶意作为评分硬加分写入定性理由
    let actor_ips: Vec<String> = result["types"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .flat_map(|t| {
            t["actors"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|a| a["actor"].as_str().map(String::from))
        })
        .collect();
    let mut unique_ips: Vec<String> = Vec::new();
    for ip in actor_ips {
        if !unique_ips.contains(&ip) && unique_ips.len() < 5 {
            unique_ips.push(ip);
        }
    }
    if !unique_ips.is_empty() && crate::services::threat::ti_config().map(|c| c.is_some()).unwrap_or(false) {
        let mut bad: Vec<String> = Vec::new();
        for ip in &unique_ips {
            if let Ok(Some(ti)) = crate::services::threat::query_ti(ip).await {
                if ti_says_malicious(&ti) {
                    bad.push(ip.clone());
                }
            }
        }
        if !bad.is_empty() {
            if let Some(types) = result["types"].as_array_mut() {
                for t in types.iter_mut() {
                    let hit: Vec<String> = t["actors"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|a| a["actor"].as_str().map(String::from))
                        .filter(|a| bad.contains(a))
                        .collect();
                    if !hit.is_empty() {
                        let score = t["score"].as_i64().unwrap_or(0) + 2;
                        t["score"] = json!(score);
                        if let Some(arr) = t["reasons"].as_array_mut() {
                            arr.push(json!(format!("TI 判定恶意的来源 IP：{}（硬加分）", hit.join("、"))));
                        }
                    }
                }
            }
            result["tiActors"] = json!(bad);
        }
    }

    // E7：低/中置信定性附证据缺口 + 采集建议
    {
        let coverage = result["coverage"].clone();
        let types = result["types"].as_array().cloned().unwrap_or_default();
        let mut gaps = serde_json::Map::new();
        for t in &types {
            let conf = t["confidence"].as_str().unwrap_or("");
            if conf == "低" || conf == "中" {
                let g = crate::services::trace::gaps::gaps_for(t["id"].as_str().unwrap_or(""), &coverage);
                if !g.is_empty() {
                    gaps.insert(t["id"].as_str().unwrap_or("").to_string(), json!(g));
                }
            }
        }
        result["gaps"] = serde_json::Value::Object(gaps);
    }

    if let Some(model) = model_type.as_deref().filter(|m| !m.is_empty()) {
        match crate::services::trace::analysis::analyze(model, &result).await {
            Ok(conclusion) => {
                let scope = batch_id.clone().unwrap_or_else(|| module.clone().unwrap_or_else(|| "全部".into()));
                let batch_name = format!("溯源 {scope} @ {}", chrono::Local::now().format("%m-%d %H:%M"));
                crate::commands::note::record_analysis("trace", &scope, &batch_name, model, &conclusion);
                result["llm"] = serde_json::json!(conclusion);
            }
            Err(e) => {
                result["llmError"] = serde_json::json!(e.to_string());
            }
        }
    }
    Ok(result)
}

/// 智能攻击时间定位：异常事件密度候选锚点（module/batch_id 过滤与一键溯源同口径）
#[tauri::command]
pub fn trace_smart_locate(module: Option<String>, batch_id: Option<String>) -> Result<serde_json::Value, String> {
    if let Some(id) = &batch_id {
        check_batch_id(id).map_err(|e| e.to_string())?;
    }
    crate::services::trace::engine::smart_locate(module, batch_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn trace_list_rules(q: String) -> Result<serde_json::Value, String> {
    crate::services::trace::rules::list(&q).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn trace_create_rule(rule: serde_json::Value) -> Result<i64, String> {
    let id = crate::services::trace::rules::create(&rule).map_err(|e| e.to_string())?;
    crate::services::detect_rules::invalidate();
    Ok(id)
}

#[tauri::command]
pub fn trace_edit_rule(id: i64, rule: serde_json::Value) -> Result<(), String> {
    crate::services::trace::rules::edit(id, &rule).map_err(|e| e.to_string())?;
    crate::services::detect_rules::invalidate();
    Ok(())
}

#[tauri::command]
pub fn trace_delete_rule(id: i64) -> Result<(), String> {
    crate::services::trace::rules::delete(id).map_err(|e| e.to_string())?;
    crate::services::detect_rules::invalidate();
    Ok(())
}

#[tauri::command]
pub fn trace_toggle_rule(id: i64, enabled: bool) -> Result<(), String> {
    crate::services::trace::rules::toggle(id, enabled).map_err(|e| e.to_string())?;
    crate::services::detect_rules::invalidate();
    Ok(())
}

/// matcher JSON 校验：模块相关字段合法 + 正则可编译（不阻断保存的前端提示用）；
/// E1 组合谓词校验引用存在性与环引用（threshold/sequence 的 ref 必须指向同模块已存在规则）
#[tauri::command]
pub fn trace_validate_rule(module: String, matcher: String) -> Result<serde_json::Value, String> {
    Ok(validate_matcher(&module, &matcher))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// EVD-10：TI 判定按字段语义取值，键名子串/低分/良性结论不再误加分
    #[test]
    fn ti_verdict_field_semantics() {
        assert!(!ti_says_malicious(&json!({ "malicious_score": 0 })), "低分不算恶意");
        assert!(!ti_says_malicious(&json!({ "malicious_score": 40, "verdict": "clean" })));
        assert!(ti_says_malicious(&json!({ "malicious_score": 85 })), "高分≥70 判恶意");
        assert!(ti_says_malicious(&json!({ "verdict": "malicious" })));
        assert!(ti_says_malicious(&json!({ "data": { "label": "恶意" } })), "嵌套中文判定命中");
        assert!(ti_says_malicious(&json!({ "is_malicious": true })));
        assert!(!ti_says_malicious(&json!({ "is_malicious": false, "verdict": "benign" })));
        // 整段 raw 回退（非结构化响应）不加分
        assert!(!ti_says_malicious(&json!({ "raw": "some gateway says malicious maybe" })));
        // 键名含 malicious 但值为字符串叙述，不满足枚举语义 → 不加分
        assert!(!ti_says_malicious(&json!({ "malicious_note": "previously reported malicious then cleaned" })));
    }
}
