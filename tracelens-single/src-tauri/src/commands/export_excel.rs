//! 各模块 Excel 导出命令：拉全量（服务端分页循环，上限 20 万行）→ rust_xlsxwriter 落盘。
//! R3：全量拉取 + xlsx 写盘为重 IO，一律 async + spawn_blocking（同步跑会冻结 UI；
//! 与 database/memory/forensics 导出的既有模式一致）

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

const PAGE: i64 = 5000;

fn finish(path: std::path::PathBuf, open: bool) -> Result<Value> {
    if open {
        let _ = tauri_plugin_opener::open_path(&path, None::<&str>);
    }
    Ok(json!({ "path": path.to_string_lossy() }))
}

/// spawn_blocking 统一收尾：join 异常（任务 panic/取消）与业务错误分层报错
async fn run_blocking<F>(f: F) -> Result<Value, String>
where
    F: FnOnce() -> Result<Value> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| format!("导出任务异常：{e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn middleware_export_excel(file: String, q: Option<String>, open: bool) -> Result<Value, String> {
    let dir = crate::commands::middleware::batch_dir(&file).map_err(|e| e.to_string())?;
    run_blocking(move || {
        let conn = crate::services::middleware::db::open_readonly(&dir)?;
        let filter = crate::services::middleware::query::LogFilter {
            fuzzy: q.clone(),
            ..Default::default()
        };
        let rows = fetch_all(|p, n| {
            crate::services::middleware::query::get_log(&conn, p, n, &filter)
                .map_err(|e| anyhow!("{e}"))
        })?;
        let path = crate::services::export_excel::export(
            "中间件访问日志",
            &["时间", "源IP", "源端口", "方法", "URI", "状态码", "请求大小", "响应大小", "Referer", "UserAgent", "中间件类型"],
            &["time", "sourceIp", "sourcePort", "method", "uri", "status", "requestSize", "responseSize", "referer", "userAgent", "middlewareType"],
            &rows,
        )?;
        finish(path, open)
    })
    .await
}

#[tauri::command]
pub async fn windows_export_excel(file: String, q: Option<String>, open: bool) -> Result<Value, String> {
    let dir = crate::commands::windows::batch_dir(&file).map_err(|e| e.to_string())?;
    run_blocking(move || {
        let conn = crate::services::windows::db::open_readonly(&dir)?;
        let rows = if q.as_deref().map(|v| !v.is_empty()).unwrap_or(false) {
            fetch_all(|p, n| crate::services::windows::query::fuzzy_search(&conn, q.as_deref().unwrap_or(""), p, n).map_err(|e| anyhow!("{e}")))
        } else {
            fetch_all(|p, n| {
                crate::services::windows::query::get_log(&conn, p, n, &Default::default()).map_err(|e| anyhow!("{e}"))
            })
        }?;
        let path = crate::services::export_excel::export(
            "Windows事件",
            &["时间", "文件", "事件ID", "摘要", "用户", "源IP", "登录类型"],
            &["time", "sourceFile", "eventId", "summary", "user", "ip", "loginType"],
            &rows,
        )?;
        finish(path, open)
    })
    .await
}

#[tauri::command]
pub async fn linux_export_excel(file: String, q: Option<String>, open: bool) -> Result<Value, String> {
    let dir = crate::commands::linux::batch_dir(&file).map_err(|e| e.to_string())?;
    run_blocking(move || {
        let conn = crate::services::linux::db::open_readonly(&dir)?;
        let q0 = q.unwrap_or_default();
        let rows = fetch_all(|p, n| {
            if q0.is_empty() {
                crate::services::linux::query::get_log(&conn, p, n, &Default::default()).map_err(|e| anyhow!("{e}"))
            } else {
                crate::services::linux::query::fuzzy_search(&conn, &q0, p, n).map_err(|e| anyhow!("{e}"))
            }
        })?;
        let path = crate::services::export_excel::export(
            "Linux事件",
            &["时间", "类别", "类型", "摘要", "用户", "IP", "路径"],
            &["time", "source", "kind", "summary", "user", "ip", "path"],
            &rows,
        )?;
        finish(path, open)
    })
    .await
}

#[tauri::command]
pub async fn scanner_export_excel(task_id: i64, open: bool) -> Result<Value, String> {
    run_blocking(move || {
        let rows = fetch_all(|p, n| crate::services::scanner::task_detail(task_id, p, n, "").map_err(|e| anyhow!("{e}")))?;
        let path = crate::services::export_excel::export(
            "fscan命中明细",
            &["行号", "命中规则", "内容", "抽取路径"],
            &["lineNo", "ruleName", "content", "path"],
            &rows,
        )?;
        finish(path, open)
    })
    .await
}

/// 分页拉全量
fn fetch_all<F>(mut fetch: F) -> Result<Vec<Value>>
where
    F: FnMut(i64, i64) -> Result<Value>,
{
    let mut all: Vec<Value> = Vec::new();
    let mut page = 1i64;
    loop {
        let r = fetch(page, PAGE)?;
        let total = r["total"].as_i64().unwrap_or(0);
        let batch = r["data"].as_array().cloned().unwrap_or_default();
        let got = batch.len();
        all.extend(batch);
        if (page * PAGE) >= total || got == 0 {
            break;
        }
        page += 1;
    }
    Ok(all)
}
