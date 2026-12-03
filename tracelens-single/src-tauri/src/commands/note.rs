//! note 命令层 —— 应急记录 CRUD

// W0：Note 结构与 batch_label 下沉 core（services/note），此处再导出保持命令层调用方零改动
pub use crate::services::note::{batch_label, Note};

#[tauri::command]
pub fn add_note(data: Note) -> Result<i64, String> {
    crate::services::note::insert(&data).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn update_note(id: i64, data: Note) -> Result<(), String> {
    crate::services::note::update(id, &data).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_note(id: i64) -> Result<(), String> {
    crate::services::note::delete(id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_notes() -> Result<Vec<Note>, String> {
    crate::services::note::list().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_note_count() -> Result<i64, String> {
    crate::services::note::count().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_notes_by_time() -> Result<Vec<Note>, String> {
    crate::services::note::list_by_time().map_err(|e| e.to_string())
}

// ---------- AI 研判历史（analysis_history） ----------

/// 研判成功后写历史；失败仅记日志，不影响研判结果返回
pub fn record_analysis(module: &str, batch_id: &str, batch_name: &str, model_type: &str, conclusion: &str) {
    if let Err(e) = crate::services::note::analysis_save(module, batch_id, batch_name, model_type, conclusion) {
        log::warn!("研判历史写入失败（{module}/{batch_id}）：{e}");
    }
}

#[tauri::command]
pub fn get_analysis_history(module: Option<String>, page: i64, per_page: i64) -> Result<serde_json::Value, String> {
    crate::services::note::analysis_list(module.as_deref(), page.max(1), per_page.clamp(1, 200))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_analysis_history_detail(id: i64) -> Result<serde_json::Value, String> {
    crate::services::note::analysis_detail(id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_analysis_history(id: i64) -> Result<(), String> {
    crate::services::note::analysis_delete(id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn clear_analysis_history(module: Option<String>) -> Result<(), String> {
    crate::services::note::analysis_clear(module.as_deref()).map_err(|e| e.to_string())
}
