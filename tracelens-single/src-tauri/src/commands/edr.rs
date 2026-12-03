//! EDR 命令层：上传 / 批次列表 / 表清单 / 通用查询 / DNS / 网络连接 / 进程链

use anyhow::Result;
use serde_json::json;

use crate::services::edr::{analysis, import, query};

fn emit_progress(app: &tauri::AppHandle, stage: &str, percent: u32, msg: &str) {
    crate::services::emit::emit_safe(app, "edr-upload-progress", json!({ "stage": stage, "percent": percent, "message": msg }));
}

#[tauri::command]
pub async fn edr_upload_zip(app: tauri::AppHandle, path: String) -> Result<serde_json::Value, String> {
    let sink = crate::services::emit::sink(&app);
    let r = tauri::async_runtime::spawn_blocking(move || import::process(&path, |s, p, m| emit_progress(&app, s, p, m)))
        .await
        .map_err(|e| format!("上传任务失败：{e}"))?
        .map_err(|e| e.to_string())?;
    // E8：F1 规则驱动风险评估（完成发 risk-scan-done 事件）
    crate::services::risk::after_upload(&sink, "edr", &r);
    Ok(r)
}

#[tauri::command]
pub fn edr_get_file_list() -> Result<Vec<serde_json::Value>, String> {
    Ok(crate::services::batch_list::edr_list())
}

#[tauri::command]
pub fn edr_get_tables(file: String) -> Result<serde_json::Value, String> {
    let dir = query::batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = query::open_readonly(&dir).map_err(|e| e.to_string())?;
    let tables = query::tables(&conn).map_err(|e| e.to_string())?;
    Ok(json!({ "tables": tables }))
}

#[tauri::command]
pub fn edr_get_log(file: String, table: String, page: i64, per_page: i64, q: Option<String>) -> Result<serde_json::Value, String> {
    let dir = query::batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = query::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::get_log(&conn, &table, page.max(1), per_page.clamp(1, 500), q.as_deref().unwrap_or(""))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn edr_dns_records(file: String, page: i64, per_page: i64, q: Option<String>) -> Result<serde_json::Value, String> {
    let dir = query::batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = query::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::dns_records(&conn, page.max(1), per_page.clamp(1, 500), q.as_deref().unwrap_or(""))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn edr_net_connections(file: String, page: i64, per_page: i64, q: Option<String>) -> Result<serde_json::Value, String> {
    let dir = query::batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = query::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::net_connections(&conn, page.max(1), per_page.clamp(1, 500), q.as_deref().unwrap_or(""))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn edr_get_process_tree(file: String) -> Result<serde_json::Value, String> {
    let dir = query::batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = query::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::process_tree(&conn).map_err(|e| e.to_string())
}

/// 删除批次
#[tauri::command]
pub fn edr_delete_batch(file: String) -> Result<(), String> {
    let dir = query::batch_dir(&file).map_err(|e| e.to_string())?;
    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    crate::services::host::forget("edr", &file); // GA-C3：同时清客户归属引用
    Ok(())
}

/// E5：EDR 行为库研判（module='edr'）——本地证据四段（外联画像/可疑进程/进程链/DNS）+ LLM 五段式；
/// LLM 失败降级返回本地摘要（llmError 标记），结论仍入研判历史
#[tauri::command]
pub async fn edr_auto_analysis(file: String, model_type: String) -> Result<serde_json::Value, String> {
    let dir = query::batch_dir(&file).map_err(|e| e.to_string())?;
    let conclusion = analysis::analyze(&dir, &model_type)
        .await
        .map_err(|e| e.to_string())?;
    crate::commands::note::record_analysis(
        "edr",
        &file,
        &crate::commands::note::batch_label(&dir),
        &model_type,
        conclusion["conclusion"].as_str().unwrap_or(""),
    );
    Ok(conclusion)
}
