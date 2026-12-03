//! Linux 日志命令层：上传 / 批次列表 / 分页查询 / 模糊 / 统计 / 自动研判

use anyhow::{anyhow, Result};
use serde_json::json;

use crate::services::linux::{analysis, artifacts, db, host_summary, query, upload};

/// 批次 ID 只允许字母数字与连字符，防止路径穿越
pub(crate) fn batch_dir(id: &str) -> Result<std::path::PathBuf> {
    if !crate::services::safety::valid_batch_id(id) {
        return Err(anyhow!("非法批次 ID"));
    }
    let dir = upload::linux_dir().join(id);
    if !dir.is_dir() {
        return Err(anyhow!("批次不存在：{id}"));
    }
    Ok(dir)
}

#[tauri::command]
pub async fn linux_upload_zip(app: tauri::AppHandle, path: String) -> Result<serde_json::Value, String> {
    let sink = crate::services::emit::sink(&app);
    let task_sink = std::sync::Arc::clone(&sink);
    let r = tauri::async_runtime::spawn_blocking(move || upload::process(&task_sink, &path))
        .await
        .map_err(|e| format!("上传任务失败：{e}"))?
        .map_err(|e| e.to_string())?;
    // H0 主机登记 + F1 异步风险评估（完成发 risk-scan-done 事件）
    crate::services::risk::after_upload(&sink, "linux", &r);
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
pub fn linux_get_file_list() -> Result<Vec<serde_json::Value>, String> {
    Ok(crate::services::batch_list::linux_list())
}

#[tauri::command]
pub fn linux_get_log(
    file: String,
    page: i64,
    per_page: i64,
    source: Option<String>,
    kind: Option<String>,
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
        source,
        kind,
        ip,
        user,
        time_start,
        time_end,
        time_mode,
        keyword,
        fuzzy: None,
    };
    // F2：聚合视图（按来源/IP/摘要前缀 GROUP BY）
    if group.unwrap_or(false) {
        return query::group_log(&conn, page.max(1), per_page.clamp(1, 500), &f).map_err(|e| e.to_string());
    }
    query::get_log(&conn, page.max(1), per_page.clamp(1, 500), &f).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn linux_fuzzy_search(file: String, q: String, page: i64, per_page: i64) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::fuzzy_search(&conn, &q, page.max(1), per_page.clamp(1, 500)).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn linux_stats(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::stats(&conn).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn linux_auto_analysis(file: String, model_type: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conclusion = analysis::analyze(dir.clone(), &model_type).await.map_err(|e| e.to_string())?;
    crate::commands::note::record_analysis("linux", &file, &crate::commands::note::batch_label(&dir), &model_type, &conclusion);
    Ok(json!({ "conclusion": conclusion }))
}

/// Linux 进程链还原（含风险标记）
#[tauri::command]
pub fn linux_get_process_tree(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    artifacts::process_tree(&dir).map_err(|e| e.to_string())
}

/// Linux 勒索信清单（TLSC 包 snapshots/ln_ransom.jsonl）
#[tauri::command]
pub fn linux_get_ransom_notes(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    artifacts::ransom_notes(&dir).map_err(|e| e.to_string())
}

/// Linux 主机信息汇总（主机名/OS/运行时长/IP/用户/监听）
#[tauri::command]
pub fn linux_host_summary(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    host_summary::summarize(&dir).map_err(|e| e.to_string())
}

/// 删除批次
#[tauri::command]
pub fn linux_delete_batch(file: String) -> Result<(), String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    crate::services::host::forget("linux", &file); // GA-C3：同时清客户归属引用
    Ok(())
}

/// 批次对比（A2）：同主机两个 Linux 批次的 diff（进程/账户/启动项）
#[tauri::command]
pub fn linux_diff_batches(a: String, b: String) -> Result<serde_json::Value, String> {
    let dir_a = batch_dir(&a).map_err(|e| e.to_string())?;
    let dir_b = batch_dir(&b).map_err(|e| e.to_string())?;
    crate::services::diff::diff_linux(&dir_a, &dir_b).map_err(|e| e.to_string())
}
