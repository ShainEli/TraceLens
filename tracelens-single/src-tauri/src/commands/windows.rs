//! Windows 日志命令层：上传 / 批次列表 / 分页查询 / 模糊 / 统计 / 自动研判

use anyhow::{anyhow, Result};
use serde_json::json;

use crate::services::windows::{analysis, artifacts, db, host_summary, query, upload};

/// 批次 ID 只允许字母数字与连字符，防止路径穿越
pub(crate) fn batch_dir(id: &str) -> Result<std::path::PathBuf> {
    if !crate::services::safety::valid_batch_id(id) {
        return Err(anyhow!("非法批次 ID"));
    }
    let dir = upload::windows_dir().join(id);
    if !dir.is_dir() {
        return Err(anyhow!("批次不存在：{id}"));
    }
    Ok(dir)
}

#[tauri::command]
pub async fn windows_upload_zip(app: tauri::AppHandle, path: String) -> Result<serde_json::Value, String> {
    let sink = crate::services::emit::sink(&app);
    let task_sink = std::sync::Arc::clone(&sink);
    let r = tauri::async_runtime::spawn_blocking(move || upload::process(&task_sink, &path))
        .await
        .map_err(|e| format!("上传任务失败：{e}"))?
        .map_err(|e| e.to_string())?;
    // H0 主机登记 + F1 异步风险评估（完成发 risk-scan-done 事件）
    crate::services::risk::after_upload(&sink, "windows", &r);
    // E2/E8：一包多库派生的 EDR 批次同样触发风险评估
    if let Some(edr_id) = r.get("edrBatch").and_then(serde_json::Value::as_str) {
        crate::services::risk::after_upload(&sink, "edr", &serde_json::json!({ "id": edr_id }));
    }
    for (key, module) in [("middlewareBatch", "middleware"), ("dbBatch", "database")] {
        if let Some(id) = r.get(key).and_then(serde_json::Value::as_str) {
            crate::services::risk::after_upload(&sink, module, &serde_json::json!({ "id": id }));
        }
    }
    Ok(r)
}

#[tauri::command]
pub fn windows_get_file_list() -> Result<Vec<serde_json::Value>, String> {
    Ok(crate::services::batch_list::windows_list())
}

#[tauri::command]
pub fn windows_get_log(
    file: String,
    page: i64,
    per_page: i64,
    source_file: Option<String>,
    event_id: Option<i64>,
    ip: Option<String>,
    user: Option<String>,
    time_start: Option<i64>,
    time_end: Option<i64>,
    time_mode: Option<String>,
    keyword: Option<String>,
    group: Option<bool>,
) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    let f = query::EventFilter {
        source_file,
        event_id,
        ip,
        user,
        time_start,
        time_end,
        time_mode,
        keyword,
        fuzzy: None,
    };
    // F2：聚合视图（按事件 ID/IP/摘要前缀 GROUP BY，×N 压洪水噪声）
    if group.unwrap_or(false) {
        return query::group_log(&conn, page.max(1), per_page.clamp(1, 500), &f).map_err(|e| e.to_string());
    }
    query::get_log(&conn, page.max(1), per_page.clamp(1, 500), &f).map_err(|e| e.to_string())
}

/// 单条事件详情（data_json 完整字段）：命令解码 / 取证展开用
#[tauri::command]
pub fn windows_get_event_detail(file: String, id: i64) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::event_detail(&conn, id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn windows_fuzzy_search(file: String, q: String, page: i64, per_page: i64) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::fuzzy_search(&conn, &q, page.max(1), per_page.clamp(1, 500)).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn windows_stats(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::stats(&conn).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn windows_auto_analysis(file: String, model_type: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conclusion = analysis::analyze(dir.clone(), &model_type).await.map_err(|e| e.to_string())?;
    crate::commands::note::record_analysis("windows", &file, &crate::commands::note::batch_label(&dir), &model_type, &conclusion);
    Ok(json!({ "conclusion": conclusion }))
}

/// 主机工件：process/network/service/browser/system（批次目录内快照按需读取）
#[tauri::command]
pub fn windows_get_artifact(
    file: String,
    kind: String,
    page: i64,
    per_page: i64,
    q: Option<String>,
) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    artifacts::list(&dir, &kind, page.max(1), per_page.clamp(1, 500), q.as_deref().unwrap_or(""))
        .map_err(|e| e.to_string())
}

/// 进程链还原（含风险标记）
#[tauri::command]
pub fn windows_get_process_tree(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    artifacts::process_tree(&dir).map_err(|e| e.to_string())
}

/// 主机信息汇总（TLSC/legacy 双栈归一化：主机名/OS/IP/加域/补丁/用户/管理员）
#[tauri::command]
pub fn windows_host_summary(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    host_summary::summarize(&dir).map_err(|e| e.to_string())
}

/// 删除批次
#[tauri::command]
pub fn windows_delete_batch(file: String) -> Result<(), String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    crate::services::host::forget("windows", &file); // GA-C3：同时清客户归属引用
    Ok(())
}

/// 批次对比（A2）：同主机两个 Windows 批次的工件快照 diff（进程/服务/账户/计划任务）
#[tauri::command]
pub fn windows_diff_batches(a: String, b: String) -> Result<serde_json::Value, String> {
    let dir_a = batch_dir(&a).map_err(|e| e.to_string())?;
    let dir_b = batch_dir(&b).map_err(|e| e.to_string())?;
    crate::services::diff::diff_windows(&dir_a, &dir_b).map_err(|e| e.to_string())
}
