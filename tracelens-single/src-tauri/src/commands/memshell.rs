//! 内存马命令层：按路径上传 / 批次列表 / LLM 研判

#[tauri::command]
pub fn upload_memshell_file(path: String) -> Result<serde_json::Value, String> {
    let (id, name) = crate::services::memshell::import_file(&path).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "id": id, "name": name }))
}

#[tauri::command]
pub fn get_memshell_file_list() -> Result<Vec<serde_json::Value>, String> {
    Ok(crate::services::memshell::list())
}

#[tauri::command]
pub async fn analyze_memshell(file_dir: String, model_type: String) -> Result<serde_json::Value, String> {
    let r = crate::services::memshell::analyze(file_dir.clone(), &model_type)
        .await
        .map_err(|e| e.to_string())?;
    // 批次展示名：取该批次首个文件名，找不到回退批次 ID
    let name = crate::services::memshell::list()
        .into_iter()
        .find(|b| b["id"].as_str() == Some(file_dir.as_str()))
        .and_then(|b| b["files"].as_array().and_then(|a| a.first()).cloned())
        .and_then(|f| f["name"].as_str().map(String::from))
        .unwrap_or_else(|| file_dir.clone());
    if let Some(c) = r["conclusion"].as_str().filter(|c| !c.is_empty()) {
        crate::commands::note::record_analysis("memshell", &file_dir, &name, &model_type, c);
    }
    Ok(r)
}

/// 删除批次
#[tauri::command]
pub fn memshell_delete_batch(file_dir: String) -> Result<(), String> {
    crate::services::memshell::delete_batch(&file_dir).map_err(|e| e.to_string())
}
