//! LLM 平台命令层 —— model.db 的 llm_platform/llm_config 表

/// 掩码形态（SEC-03）：完整密钥只留在后端/DB，前端仅见掩码与是否已配置；
/// 保存约定「apiKey 留空 = 保持原值不变」
fn mask_key(k: &str) -> String {
    if k.len() > 8 {
        format!("{}…{}", &k[..4], &k[k.len() - 4..])
    } else if !k.is_empty() {
        "…".to_string()
    } else {
        String::new()
    }
}

#[tauri::command]
pub fn get_all_platforms() -> Result<Vec<serde_json::Value>, String> {
    let list = crate::services::llm::service::all_platforms()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "platformName": p.platform_name,
                "apiKeyMasked": mask_key(&p.api_key),
                "hasKey": !p.api_key.is_empty(),
                "baseUrl": p.base_url,
                "model": p.model,
            })
        })
        .collect();
    Ok(list)
}

#[tauri::command]
pub fn save_model_config(config: serde_json::Value) -> Result<(), String> {
    crate::services::llm::service::save_config(&config).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn load_model_config() -> Result<serde_json::Value, String> {
    crate::services::llm::service::load_config().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_platform(platform_name: String) -> Result<(), String> {
    crate::services::llm::service::delete_platform(&platform_name).map_err(|e| e.to_string())
}

/// U4：取消当前全部在途 LLM 研判（返回取消数量）
#[tauri::command]
pub fn llm_cancel_all() -> Result<usize, String> {
    Ok(crate::services::llm::client::cancel_all())
}
