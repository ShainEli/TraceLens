//! 主机取证命令层（Q6）：plaso CSV/JSONL 上传 / 批次列表 / 时间线查询 / 统计 / LLM 研判 / 删除 / Excel 导出

use crate::services::forensics::{self, query};

fn batch_dir(id: &str) -> Result<std::path::PathBuf, String> {
    if !crate::services::safety::valid_batch_id(id) {
        return Err("非法批次 ID".into());
    }
    let dir = forensics::forensics_dir().join(id);
    if !dir.is_dir() {
        return Err(format!("批次不存在：{id}"));
    }
    Ok(dir)
}

#[tauri::command]
pub async fn forensics_upload_zip(app: tauri::AppHandle, path: String) -> Result<serde_json::Value, String> {
    let app2 = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        forensics::process_with(&path, |stage, pct, msg| {
            crate::services::emit::emit_safe(&app2, "forensics-upload-progress", serde_json::json!({ "stage": stage, "percent": pct, "message": msg }));
        })
    })
    .await
    .map_err(|e| format!("上传任务失败：{e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn forensics_get_file_list() -> Result<Vec<serde_json::Value>, String> {
    let root = forensics::forensics_dir();
    let mut list = Vec::new();
    let Ok(entries) = std::fs::read_dir(&root) else {
        return Ok(list);
    };
    for e in entries.filter_map(|e| e.ok()) {
        let dir = e.path();
        if !dir.is_dir() {
            continue;
        }
        let id = e.file_name().to_string_lossy().into_owned();
        match std::fs::read(dir.join("meta.json")) {
            Ok(b) => {
                if let Ok(m) = serde_json::from_slice::<serde_json::Value>(&b) {
                    list.push(m);
                }
            }
            Err(_) => list.push(serde_json::json!({ "id": id, "name": id, "totalEvents": 0 })),
        }
    }
    list.sort_by(|a, b| b["uploadedAt"].as_str().unwrap_or("").cmp(a["uploadedAt"].as_str().unwrap_or("")));
    Ok(list)
}

#[tauri::command]
pub fn forensics_get_log(
    file: String,
    page: i64,
    per_page: i64,
    desc_kind: Option<String>,
    parser: Option<String>,
    hostname: Option<String>,
    keyword: Option<String>,
    time_start: Option<i64>,
    time_end: Option<i64>,
) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file)?;
    let conn = forensics::db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::get_log(&conn, page.max(1), per_page.clamp(1, 500), &query::EventFilter {
        desc_kind, parser, hostname, keyword, time_start, time_end,
    })
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn forensics_fuzzy_search(file: String, q: String, page: i64, per_page: i64) -> Result<serde_json::Value, String> {
    if q.trim().is_empty() {
        return Err("检索关键字不能为空".into());
    }
    let dir = batch_dir(&file)?;
    let conn = forensics::db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::fuzzy_search(&conn, &q, page.max(1), per_page.clamp(1, 500)).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn forensics_stats(file: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file)?;
    let conn = forensics::db::open_readonly(&dir).map_err(|e| e.to_string())?;
    query::stats(&conn).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn forensics_auto_analysis(file: String, model_type: String) -> Result<serde_json::Value, String> {
    let dir = batch_dir(&file)?;
    let dir2 = dir.clone();
    let conclusion = forensics::analysis::analyze(&dir2, &model_type)
        .await
        .map_err(|e| e.to_string())?;
    let name = std::fs::read(dir.join("meta.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|m| m["name"].as_str().map(String::from))
        .unwrap_or_else(|| file.clone());
    crate::commands::note::record_analysis("forensics", &file, &name, &model_type, &conclusion);
    Ok(serde_json::json!({ "batchId": file, "conclusion": conclusion }))
}

#[tauri::command]
pub fn forensics_delete_batch(file: String) -> Result<(), String> {
    let dir = batch_dir(&file)?;
    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn forensics_export_excel(file: String, q: Option<String>, open: Option<bool>) -> Result<serde_json::Value, String> {
    let open = open.unwrap_or(true);
    let out = tauri::async_runtime::spawn_blocking(move || {
        let dir = batch_dir(&file)?;
        let conn = forensics::db::open_readonly(&dir).map_err(|e| e.to_string())?;
        let page_size = 20_000i64;
        let mut rows: Vec<serde_json::Value> = Vec::new();
        let mut page = 1i64;
        loop {
            let r = if let Some(q) = q.as_deref().filter(|q| !q.trim().is_empty()) {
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
                serde_json::json!({
                    "time": e["time"], "descKind": e["descKind"], "parser": e["parser"],
                    "hostname": e["hostname"], "username": e["username"], "message": e["message"],
                })
            })
            .collect();
        let name = std::fs::read(dir.join("meta.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|m| m["name"].as_str().map(String::from))
            .unwrap_or_else(|| "主机取证".into());
        let path = crate::services::export_excel::export(
            &name,
            &["时间", "时间语义", "parser", "主机", "用户", "消息"],
            &["time", "descKind", "parser", "hostname", "username", "message"],
            &data,
        )
        .map_err(|e| e.to_string())?;
        Ok::<serde_json::Value, String>(serde_json::json!({ "path": path.to_string_lossy() }))
    })
    .await
    .map_err(|e| format!("导出任务失败：{e}"))??;
    if open {
        let p = std::path::PathBuf::from(out["path"].as_str().unwrap_or_default());
        let _ = tauri_plugin_opener::open_path(&p, None::<&str>);
    }
    Ok(out)
}
