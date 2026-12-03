//! 主机注册表命令层（H0）：每主机聚合 / 重命名 / 合并

#[tauri::command]
pub async fn hosts_overview(q: Option<String>) -> Result<serde_json::Value, String> {
    // R3：每主机聚合读全部批次 meta 为重 IO，进 blocking 线程
    let rows = tauri::async_runtime::spawn_blocking(move || crate::services::host::overview(q.as_deref().unwrap_or("")))
        .await
        .map_err(|e| format!("主机清单查询异常：{e}"))?
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "data": rows }))
}

#[tauri::command]
pub fn host_rename(old: String, new: String) -> Result<(), String> {
    crate::services::host::rename(&old, &new).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn host_merge(id1: i64, id2: i64) -> Result<(), String> {
    crate::services::host::merge(id1, id2).map_err(|e| e.to_string())
}

/// F1：风险评估全局开关
#[tauri::command]
pub fn get_risk_scan_setting() -> Result<bool, String> {
    Ok(crate::services::risk::enabled())
}

#[tauri::command]
pub fn set_risk_scan_setting(enabled: bool) -> Result<(), String> {
    crate::services::risk::set_enabled(enabled);
    Ok(())
}

/// Q1：规则更新后旧批次重放（风险重扫 + heuristic 清标）。
/// module ∈ windows/middleware/linux/all；batchId 缺省扫该模块全部批次。
#[tauri::command]
pub async fn risk_rescan(module: String, batch_id: Option<String>) -> Result<serde_json::Value, String> {
    // R3：重放跑溯源引擎为重计算，进 blocking 线程（module=all 时逐批跑，秒级）
    let batches = tauri::async_runtime::spawn_blocking(move || crate::services::risk::rescan(&module, batch_id.as_deref()))
        .await
        .map_err(|e| format!("重扫任务异常：{e}"))?;
    Ok(serde_json::json!({ "rescanned": batches.len(), "batches": batches }))
}

/// Q2：批次健康度（导入质量信号：未认领/行解析失败/编码回退/跳过行/启发式/空采集器）
#[tauri::command]
pub async fn batch_health(module: String, batch_id: String) -> Result<serde_json::Value, String> {
    // R3：健康度按需读批次 meta/样本为重 IO，进 blocking 线程
    tauri::async_runtime::spawn_blocking(move || crate::services::health::batch_health(&module, &batch_id))
        .await
        .map_err(|e| format!("健康度查询异常：{e}"))?
        .map_err(|e| e.to_string())
}
