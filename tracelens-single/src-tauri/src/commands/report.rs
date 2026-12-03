//! 应急报告命令层：导出 HTML 并用系统默认程序打开

#[tauri::command]
pub async fn export_incident_report(open: bool, customer_id: Option<i64>) -> Result<serde_json::Value, String> {
    // R3：报告聚合全部批次统计为重 IO，进 blocking 线程（同步跑会冻结 UI）
    let path = tauri::async_runtime::spawn_blocking(move || crate::services::report::export(customer_id))
        .await
        .map_err(|e| format!("报告任务异常：{e}"))?
        .map_err(|e| e.to_string())?;
    if open {
        let _ = tauri_plugin_opener::open_path(&path, None::<&str>);
    }
    Ok(serde_json::json!({ "path": path.to_string_lossy() }))
}
