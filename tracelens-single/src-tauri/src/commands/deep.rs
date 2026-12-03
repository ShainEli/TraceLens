//! 分级研判命令层：Tier 1 全源融合单轮 / Tier 2 智能体工具循环。
//! 线索（IP/域名/哈希/进程/时间）为可选注入——待验证假设，核查表输出、可被否定。

use crate::services::deep_analysis as deep;

fn batch_dir(file: &str) -> anyhow::Result<std::path::PathBuf> {
    // P2-4：与 commands/windows.rs 同口径——批次 ID 只允许字母数字与连字符，防路径穿越
    if !crate::services::safety::valid_batch_id(file) {
        anyhow::bail!("非法批次 ID");
    }
    let dir = crate::data_dir().join("windows").join(file);
    if !dir.is_dir() {
        anyhow::bail!("批次不存在：{file}");
    }
    Ok(dir)
}

/// 结论 + 调查轨迹表（R3a：turn log 随历史落库可审计；200K 截断由历史写入层兜底）
fn conclusion_with_trace(result: &serde_json::Value) -> String {
    let mut out = result["conclusion"].as_str().unwrap_or("").to_string();
    if let Some(turns) = result["turns"].as_array().filter(|a| !a.is_empty()) {
        out.push_str(&format!(
            "\n\n---\n\n### 调查轨迹（{} 次工具调用，可审计可回放）\n\n| 轮 | 工具 | 参数 | 结果头 |\n|---|---|---|---|\n",
            turns.len()
        ));
        for t in turns.iter().take(80) {
            let args = serde_json::to_string(&t["args"]).unwrap_or_default();
            out.push_str(&format!(
                "| {} | {} | `{}` | `{}` |\n",
                t["round"].as_i64().unwrap_or(0),
                t["tool"].as_str().unwrap_or("-"),
                args.chars().take(120).collect::<String>(),
                t["resultHead"].as_str().unwrap_or("").replace('|', "\\|").chars().take(120).collect::<String>(),
            ));
        }
    }
    out
}

/// P2-5：LLM 失败降级结果（llmError=true）的 conclusion 是「（LLM 研判失败：…）」+ 整份融合证据，
/// 不是研判结论，不写 analysis_history（agent 模式无该字段：失败走 Err，本就不会落库）。
fn should_record(result: &serde_json::Value) -> bool {
    result.get("llmError").and_then(serde_json::Value::as_bool) != Some(true)
}

#[tauri::command]
pub fn customer_deep_session_get(customer_id: i64) -> Result<serde_json::Value, String> {
    crate::services::deep_session::load(customer_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn customer_deep_session(
    app: tauri::AppHandle, customer_id: i64, leads: String, model_type: String, mode: String,
) -> Result<serde_json::Value, String> {
    static RUNNING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = RUNNING.try_lock().map_err(|_| "已有多主机会话正在研判，请等待完成或停止后重试".to_string())?;
    if !["fusion", "agent"].contains(&mode.as_str()) { return Err("非法研判模式".into()); }
    let (mut fused, scope) = tauri::async_runtime::spawn_blocking(move || crate::services::deep_session::build(customer_id))
        .await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())?;
    let members = scope.clone();
    let previous = crate::services::deep_session::load(customer_id).map_err(|e|e.to_string())?;
    let round = previous["sessionRound"].as_u64().unwrap_or(0).saturating_add(1);
    if previous["members"] == serde_json::json!(members) && previous["llmError"] != true {
        if let Some(text) = previous["conclusion"].as_str().filter(|s| !s.is_empty()) {
            let refs = regex::Regex::new(r"\[E\d+\]").unwrap();
            fused["sessionContext"] = serde_json::json!(refs.replace_all(text, "").chars().take(6000).collect::<String>());
        }
    }
    let mut result = if mode == "agent" {
        deep::run_session_agent(fused, &leads, &model_type, scope, move |mut turn| {
            turn["customerId"] = serde_json::json!(customer_id);
            crate::services::emit::emit_safe(&app, "deep-agent-turn", turn);
        }).await
    } else { deep::run_tier1_fused(fused, &leads, &model_type).await }.map_err(|e| e.to_string())?;
    result["leads"] = serde_json::json!(leads);
    result["members"] = serde_json::json!(members);
    result["mode"] = serde_json::json!(mode);
    result["sessionRound"] = serde_json::json!(round);
    result["updatedAt"] = serde_json::json!(chrono::Local::now().to_rfc3339());
    crate::services::deep_session::save(customer_id, &result).map_err(|e| e.to_string())?;
    if should_record(&result) {
        crate::commands::note::record_analysis("correlate", &customer_id.to_string(), "多主机分级研判会话", &model_type, &conclusion_with_trace(&result));
    }
    Ok(result)
}

/// mode: "fusion"（Tier 1 单轮）| "agent"（Tier 2 工具循环；deep-agent-turn 事件推轨迹）
#[tauri::command]
pub async fn windows_deep_analysis(
    app: tauri::AppHandle,
    file: String,
    leads: Option<String>,
    model_type: String,
    mode: String,
) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let label = crate::commands::note::batch_label(&dir);
    let result = if mode == "agent" {
        let app2 = app.clone();
        deep::run_tier2(&dir, &file, leads.as_deref().unwrap_or(""), &model_type, move |turn| {
            crate::services::emit::emit_safe(&app2, "deep-agent-turn", turn);
        })
        .await
    } else {
        deep::run_tier1(&dir, &file, leads.as_deref().unwrap_or(""), &model_type).await
    }
    .map_err(|e| e.to_string())?;
    if should_record(&result) {
        crate::commands::note::record_analysis("deep", &file, &label, &model_type, &conclusion_with_trace(&result));
    } else {
        log::warn!("分级研判 LLM 失败（deep/{file}），跳过研判历史落库：结论为失败降级文案");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P2-5：失败降级结果不落库；正常结论落库（缺字段视为成功——保持既有行为）
    #[test]
    fn llm_error_result_is_not_recorded() {
        assert!(!should_record(&serde_json::json!({ "conclusion": "（LLM 研判失败：连接超时——以下为本地融合证据摘要）两行文本", "llmError": true })));
        assert!(should_record(&serde_json::json!({ "conclusion": "研判结论：T4 Web 入口高危", "turns": [] })));
        assert!(should_record(&serde_json::json!({ "conclusion": "结论", "llmError": false })), "显式 false 应落库");
    }
}
