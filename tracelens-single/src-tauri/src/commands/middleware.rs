//! 中间件命令层：上传 / 批次列表 / 分页查询 / 模糊 / 时间范围 / dashboard / 自动研判

use anyhow::{anyhow, Result};
use serde_json::json;

use crate::services::middleware::{auto_analysis, db, query, upload};

/// 批次 ID 只允许 UUID 简单十六进制，防止路径穿越
pub(crate) fn batch_dir(id: &str) -> Result<std::path::PathBuf> {
    if !crate::services::safety::valid_batch_id(id) {
        return Err(anyhow!("非法批次 ID"));
    }
    let dir = crate::web_dir().join(id);
    if !dir.is_dir() {
        return Err(anyhow!("批次不存在：{id}"));
    }
    Ok(dir)
}

#[tauri::command]
pub async fn middleware_upload_by_path(
    app: tauri::AppHandle,
    path: String,
) -> Result<serde_json::Value, String> {
    let sink = crate::services::emit::sink(&app);
    let task_sink = std::sync::Arc::clone(&sink);
    let r = tauri::async_runtime::spawn_blocking(move || upload::process(&task_sink, &path))
    .await
    .map_err(|e| format!("上传任务失败：{e}"))?
    .map_err(|e| e.to_string())?;
    // H0 主机登记（中间件批次通常无 hostname，内部自动跳过）+ F1 异步风险评估
    crate::services::risk::after_upload(&sink, "middleware", &r);
    Ok(r)
}

#[tauri::command]
pub fn middleware_get_file_list() -> Result<Vec<serde_json::Value>, String> {
    Ok(crate::services::batch_list::middleware_list())
}

#[tauri::command]
pub fn middleware_get_log(
    file: String,
    page: i64,
    per_page: i64,
    source_ip: Option<String>,
    method: Option<String>,
    status: Option<i64>,
    time_start: Option<i64>,
    time_end: Option<i64>,
    keyword: Option<String>,
    group: Option<bool>,
) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    let f = query::LogFilter {
        source_ip,
        method,
        status,
        time_start,
        time_end,
        keyword,
        fuzzy: None,
    };
    // F2：聚合视图（按源IP/方法/状态/URI 前缀 GROUP BY）
    let per_page = per_page.clamp(1, 500);
    let page = page.max(1);
    if group.unwrap_or(false) {
        return query::group_log(&conn, page, per_page, &f).map_err(|e| e.to_string());
    }
    query::get_log(&conn, page, per_page, &f).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn middleware_fuzzy_search(file: String, q: String, page: i64, per_page: i64) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    let per_page = per_page.clamp(1, 500);
    query::fuzzy_search(&conn, &q, page.max(1), per_page).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn middleware_time_range_analysis(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::time_range_analysis(&conn).map_err(|e| e.to_string())
}

/// E4：中间件会话还原（按 源IP+UA 相邻间隔聚合；Webshell 行为打分排序，dumpio 关联）
#[tauri::command]
pub fn middleware_sessions(
    file: String,
    ip: Option<String>,
    gap_sec: Option<i64>,
) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    crate::services::middleware::session::sessions(&conn, ip.as_deref(), gap_sec.unwrap_or(300))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn middleware_dashboard_stats(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::dashboard_stats(&conn).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn middleware_auto_analysis(file: String, model_type: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conclusion = auto_analysis::analyze(dir.clone(), &model_type)
        .await
        .map_err(|e| e.to_string())?;
    crate::commands::note::record_analysis("middleware", &file, &crate::commands::note::batch_label(&dir), &model_type, &conclusion);
    Ok(json!({ "conclusion": conclusion }))
}

/// 删除批次（连同样本文件与库一并移除）
#[tauri::command]
pub fn middleware_delete_batch(file: String) -> Result<(), String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    crate::services::host::forget("middleware", &file); // GA-C3：同时清客户归属引用
    Ok(())
}

/// 错误日志事件分页查询（M18：[client ip]/dumpio/应用异常栈抽取行）
#[tauri::command]
pub fn middleware_get_errors(
    file: String,
    page: i64,
    per_page: i64,
    kind: Option<String>,
    ip: Option<String>,
    q: Option<String>,
) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    let per_page = per_page.clamp(1, 500);
    db::query_errors(&conn, page.max(1), per_page, kind.as_deref(), ip.as_deref(), q.as_deref())
        .map_err(|e| e.to_string())
}
