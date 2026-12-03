//! IOC 命令层：研判 + 历史 CRUD

use serde_json::json;

#[tauri::command]
pub async fn analyze_ioc(ioc: String, model_type: String) -> Result<serde_json::Value, String> {
    crate::services::ioc::analyze(&ioc, &model_type).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_ioc_history(page: i64, per_page: i64) -> Result<serde_json::Value, String> {
    crate::services::note::ioc_list(page.max(1), per_page.clamp(1, 200)).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_ioc_history_detail(id: i64) -> Result<serde_json::Value, String> {
    crate::services::note::ioc_detail(id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_ioc_history(id: i64) -> Result<(), String> {
    crate::services::note::ioc_delete(id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn clear_ioc_history() -> Result<(), String> {
    crate::services::note::ioc_clear().map_err(|e| e.to_string())
}

// ---------- 威胁情报平台配置（存 model.db llm_config KV） ----------

#[tauri::command]
pub fn get_ti_config() -> Result<serde_json::Value, String> {
    let cfg = crate::services::threat::ti_config().map_err(|e| e.to_string())?;
    Ok(match cfg {
        // SEC-03：TI 密钥同样只回掩码与是否已配置；保存约定「留空 = 保持原值」
        Some((base, key, insecure)) => {
            let masked = if key.len() > 8 { format!("{}…{}", &key[..4], &key[key.len() - 4..]) } else if !key.is_empty() { "…".into() } else { String::new() };
            json!({ "baseUrl": base, "apiKeyMasked": masked, "hasKey": !key.is_empty(), "insecure": insecure })
        }
        None => json!({ "baseUrl": "", "apiKeyMasked": "", "hasKey": false, "insecure": false }),
    })
}

#[tauri::command]
pub fn save_ti_config(base_url: String, api_key: String, insecure: bool) -> Result<(), String> {
    // SEC-03：留空保持原值（读旧值再写回）
    let key = if api_key.is_empty() {
        crate::services::threat::ti_config()
            .ok()
            .flatten()
            .map(|(_, k, _)| k)
            .unwrap_or_default()
    } else {
        api_key
    };
    crate::services::threat::save_ti_config(&base_url, &key, insecure).map_err(|e| e.to_string())
}

/// E6①：IOC 批量研判（去重 ≤50，并发 3；进度事件 ioc-batch-progress）
#[tauri::command]
pub async fn analyze_ioc_batch(
    app: tauri::AppHandle,
    iocs: Vec<String>,
    model_type: String,
) -> Result<serde_json::Value, String> {
    crate::services::ioc::analyze_batch(&iocs, &model_type, &crate::services::emit::sink(&app))
        .await
        .map_err(|e| e.to_string())
}
