//! 通用工具命令：PowerShell 解码 / Markdown 等文本导出

use serde_json::json;

/// 解码 PowerShell -EncodedCommand（Base64 → UTF-16LE，离线）；未命中返回 null
#[tauri::command]
pub fn decode_powershell(command: String) -> serde_json::Value {
    match crate::services::ps_decode::decode_first(&command) {
        Some(d) => json!({ "encoded": d.encoded, "decoded": d.decoded }),
        None => serde_json::Value::Null,
    }
}

/// 导出文本到 reports/<名>_<时间戳>.md，可选调系统程序打开
#[tauri::command]
pub fn export_text_file(
    default_name: String,
    content: String,
    open: bool,
) -> Result<serde_json::Value, String> {
    // 名称清洗：仅保留字母数字（含中文）与 -_.
    let safe: String = default_name
        .chars()
        .map(|c| if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' })
        .collect();
    let safe: String = safe.chars().take(48).collect();
    let name = format!(
        "{}_{}.md",
        if safe.is_empty() { "导出" } else { &safe },
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    );
    let dir = crate::app_dir().join("reports");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(name);
    std::fs::write(&path, content).map_err(|e| e.to_string())?;
    if open {
        let _ = tauri_plugin_opener::open_path(&path, None::<&str>);
    }
    Ok(json!({ "path": path.to_string_lossy() }))
}

/// E5：文件落地时间线（module=windows|linux；按路径基名合并多来源，first-seen 升序）
#[tauri::command]
pub fn file_first_seen(module: String, batch_id: String) -> Result<serde_json::Value, String> {
    let r = match module.as_str() {
        "windows" => crate::services::fileline::windows_timeline(&batch_id),
        "linux" => crate::services::fileline::linux_timeline(&batch_id),
        _ => Err(anyhow::anyhow!("未知模块：{module}")),
    };
    r.map_err(|e| e.to_string())
}

/// 全局检索（A1）：一个关键字/IP/域名/hash 扫全部批次，进度经 `global-search-progress`
#[tauri::command]
pub async fn global_search(
    app: tauri::AppHandle,
    q: String,
    sample_per_batch: Option<i64>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        crate::services::global_search::search(&q, sample_per_batch.unwrap_or(5), |stage, pct, msg| {
            crate::services::emit::emit_safe(
                &app,
                "global-search-progress",
                json!({ "stage": stage, "percent": pct, "message": msg }),
            );
        })
    })
    .await
    .map_err(|e| format!("检索任务失败：{e}"))?
    .map_err(|e| e.to_string())
}

// ---------- A6：批次备注 + 数据目录备份/还原 ----------

/// A6.1：批次备注（写批次 meta.json remark；列表接口读 meta 自动带出）
#[tauri::command]
pub fn batch_set_remark(module: String, batch_id: String, remark: String) -> Result<(), String> {
    crate::services::batch_meta::set_remark(&module, &batch_id, &remark).map_err(|e| e.to_string())
}

/// A6.2：备份 db/ + data/ → backups/数据备份_<时间戳>.zip
#[tauri::command]
pub async fn backup_data(open: Option<bool>) -> Result<serde_json::Value, String> {
    // R3：备份扫 db/+data/ 全量打包为重 IO，进 blocking 线程（同步跑会冻结 UI）
    let r = tauri::async_runtime::spawn_blocking(crate::services::batch_meta::backup)
        .await
        .map_err(|e| format!("备份任务异常：{e}"))?
        .map_err(|e| e.to_string())?;
    if open.unwrap_or(false) {
        let _ = tauri_plugin_opener::open_path(r["path"].as_str().unwrap_or(""), None::<&str>);
    }
    Ok(r)
}

/// A6.2：从备份 zip 还原（旧目录改名保全；还原后需重启应用）
#[tauri::command]
pub async fn restore_data(path: String) -> Result<serde_json::Value, String> {
    // R3：还原解包整个数据目录为重 IO，进 blocking 线程
    tauri::async_runtime::spawn_blocking(move || crate::services::batch_meta::restore(&path))
        .await
        .map_err(|e| format!("还原任务异常：{e}"))?
        .map_err(|e| e.to_string())
}

/// Q7：全局超级时间线（跨模块查询期归并；EDR 表结构随导出浮动无统一时间列，不并入）
#[tauri::command]
pub async fn unified_timeline(
    time_start: Option<i64>,
    time_end: Option<i64>,
    modules: Option<Vec<String>>,
    batch_ids: Option<Vec<String>>,
    ip: Option<String>,
    user: Option<String>,
    q: Option<String>,
    page: i64,
    per_page: i64,
) -> Result<serde_json::Value, String> {
    let tq = crate::services::timeline::TimelineQuery {
        time_start,
        time_end,
        modules: modules.unwrap_or_default(),
        batch_ids: batch_ids.unwrap_or_default(),
        ip: ip.filter(|s| !s.trim().is_empty()),
        user: user.filter(|s| !s.trim().is_empty()),
        q: q.filter(|s| !s.trim().is_empty()),
    };
    // R3：六模块跨批次查询归并为重 IO，进 blocking 线程
    tauri::async_runtime::spawn_blocking(move || crate::services::timeline::unified(&tq, page, per_page.clamp(1, 500)))
        .await
        .map_err(|e| format!("时间线查询异常：{e}"))
}
