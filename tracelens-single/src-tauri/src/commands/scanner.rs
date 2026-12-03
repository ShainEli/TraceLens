//! fscan 报告命令层

#[tauri::command]
pub fn scanner_submit(task_name: String, text_content: String) -> Result<serde_json::Value, String> {
    crate::services::scanner::submit(&task_name, &text_content).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn scanner_list_tasks(page: i64, per_page: i64, q: Option<String>) -> Result<serde_json::Value, String> {
    crate::services::scanner::list_tasks(page.max(1), per_page.clamp(1, 200), q.as_deref().unwrap_or(""))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn scanner_get_task_detail(task_id: i64, page: i64, per_page: i64, q: Option<String>) -> Result<serde_json::Value, String> {
    crate::services::scanner::task_detail(task_id, page.max(1), per_page.clamp(1, 500), q.as_deref().unwrap_or(""))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn scanner_list_rules(q: Option<String>) -> Result<Vec<serde_json::Value>, String> {
    crate::services::scanner::list_rules(q.as_deref().unwrap_or("")).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn scanner_create_rule(rule: serde_json::Value) -> Result<i64, String> {
    crate::services::scanner::create_rule(&rule).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn scanner_edit_rule(id: i64, rule: serde_json::Value) -> Result<(), String> {
    crate::services::scanner::edit_rule(id, &rule).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn scanner_delete_rule(id: i64) -> Result<(), String> {
    crate::services::scanner::delete_rule(id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn scanner_toggle_rule(id: i64, enabled: bool) -> Result<(), String> {
    crate::services::scanner::toggle_rule(id, enabled).map_err(|e| e.to_string())
}

/// E6①：提取任务命中明细中的 IP 候选（按命中次数降序）
#[tauri::command]
pub fn scanner_extract_iocs(task_id: i64, limit: Option<i64>) -> Result<serde_json::Value, String> {
    crate::services::scanner::extract_iocs(task_id, limit.unwrap_or(30))
        .map_err(|e| e.to_string())
}
