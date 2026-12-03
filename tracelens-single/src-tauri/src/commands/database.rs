//! 数据库日志命令层：上传 / 批次列表 / 查询 / 模糊 / 统计 / LLM 研判 / 删除 / Excel 导出

use anyhow::{anyhow, Result};
use serde_json::json;

use crate::services::database::{analysis, db, query, upload};

/// 批次 ID 白名单校验（防路径穿越，与其余模块同款）
pub(crate) fn batch_dir(id: &str) -> Result<std::path::PathBuf> {
    if !crate::services::safety::valid_batch_id(id) {
        return Err(anyhow!("非法批次 ID"));
    }
    let dir = upload::database_dir().join(id);
    if !dir.is_dir() {
        return Err(anyhow!("批次不存在：{id}"));
    }
    Ok(dir)
}

#[tauri::command]
pub async fn database_upload_zip(
    app: tauri::AppHandle,
    path: String,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let r = upload::process_with(&path, |stage, pct, msg| {
            crate::services::emit::emit_safe(
                &app,
                "database-upload-progress",
                json!({ "stage": stage, "percent": pct, "message": msg }),
            );
        });
        match r {
            Ok(v) => Ok(v),
            Err(e) => {
                crate::services::emit::emit_safe(
                    &app,
                    "database-upload-progress",
                    json!({ "stage": "error", "percent": 100, "message": e.to_string() }),
                );
                Err(e.to_string())
            }
        }
    })
    .await
    .map_err(|e| format!("上传任务失败：{e}"))?
}

#[tauri::command]
pub fn database_get_file_list() -> Result<Vec<serde_json::Value>, String> {
    Ok(crate::services::batch_list::database_list())
}

#[tauri::command]
pub fn database_get_log(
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
    };
    let per_page = per_page.clamp(1, 500);
    query::get_log(&conn, page.max(1), per_page, &f).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn database_fuzzy_search(file: String, q: String, page: i64, per_page: i64) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    let per_page = per_page.clamp(1, 500);
    query::fuzzy_search(&conn, &q, page.max(1), per_page).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn database_stats(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::stats(&conn).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn database_auto_analysis(file: String, model_type: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let conclusion = analysis::analyze(&dir, &model_type)
        .await
        .map_err(|e| e.to_string())?;
    crate::commands::note::record_analysis("database", &file, &crate::commands::note::batch_label(&dir), &model_type, &conclusion);
    Ok(json!({ "conclusion": conclusion }))
}

/// 删除批次（连同样本文件与库一并移除）
#[tauri::command]
pub fn database_delete_batch(file: String) -> Result<(), String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
    crate::services::host::forget("database", &file); // GA-C3：同时清客户归属引用
    Ok(())
}

/// Excel 导出（服务端分页拉全量，20 万行上限与其余模块一致）
#[tauri::command]
pub async fn database_export_excel(file: String, q: Option<String>, open: bool) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file).map_err(|e| e.to_string())?;
    let out = tauri::async_runtime::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let conn = db::open_readonly(&dir).map_err(|e| e.to_string())?;
        let mut rows: Vec<serde_json::Value> = Vec::new();
        let page_size = 5000i64;
        let mut page = 1i64;
        loop {
            let r = if let Some(q) = &q {
                query::fuzzy_search(&conn, q, page, page_size).map_err(|e| e.to_string())?
            } else {
                query::get_log(&conn, page, page_size, &Default::default()).map_err(|e| e.to_string())?
            };
            let total = r["total"].as_i64().unwrap_or(0);
            rows.extend(r["data"].as_array().cloned().unwrap_or_default());
            if rows.len() as i64 >= total || page > 200 {
                break;
            }
            page += 1;
        }
        let rows = &rows[..rows.len().min(200_000)];
        let data: Vec<serde_json::Value> = rows
            .iter()
            .map(|e| {
                json!({
                    "time": e["time"], "source": e["source"], "kind": e["kind"], "ip": e["ip"],
                    "user": e["user"], "program": e["program"], "service": e["service"],
                    "summary": e["summary"],
                })
            })
            .collect();
        let path = crate::services::export_excel::export(
            "数据库日志",
            &["时间", "来源", "类别", "IP", "用户", "程序", "服务", "摘要"],
            &["time", "source", "kind", "ip", "user", "program", "service", "summary"],
            &data,
        )
        .map_err(|e| e.to_string())?;
        Ok(json!({ "path": path.to_string_lossy() }))
    })
    .await
    .map_err(|e| format!("导出任务失败：{e}"))??;
    if open {
        let p = std::path::PathBuf::from(out["path"].as_str().unwrap_or_default());
        let _ = tauri_plugin_opener::open_path(&p, None::<&str>);
    }
    Ok(out)
}
