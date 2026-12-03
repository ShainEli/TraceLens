//! Windows 日志上传编排：校验 → 解压 → 收集 .evtx → 逐文件解析入库 → 建索引
//! 进度事件 `windows-upload-progress`（stage: decompress/parse/index/done）

use anyhow::{anyhow, Result};
use serde_json::json;
use std::path::PathBuf;

use super::{db, normalize};
use crate::services::middleware::detector;

const INSERT_CHUNK: usize = 5000;

fn emit_progress(sink: &crate::services::EventSink, stage: &str, percent: u32, msg: &str) {
    sink("windows-upload-progress", json!({ "stage": stage, "percent": percent, "message": msg }));
}

pub fn windows_dir() -> PathBuf {
    crate::data_dir().join("windows")
}

pub fn process(sink: &crate::services::EventSink, src_path: &str) -> Result<serde_json::Value> {
    process_with(src_path, |stage, percent, msg| emit_progress(sink, stage, percent, msg))
}

/// dyn 回调入口（跨模块路由转发用：具体回调类型断开泛型单态化递归）
pub fn process_dyn(src_path: &str, emit: &mut dyn FnMut(&str, u32, &str)) -> Result<serde_json::Value> {
    process_with(src_path, |s, p, m| emit(s, p, m))
}

/// 与 process 相同的编排，但进度走回调（供测试复用）
pub fn process_with<F: FnMut(&str, u32, &str)>(src_path: &str, mut emit: F) -> Result<serde_json::Value> {
    normalize::validate_source(src_path)?;
    let batch_id = uuid::Uuid::new_v4().simple().to_string();
    let batch_dir = windows_dir().join(&batch_id);
    std::fs::create_dir_all(&batch_dir)?;

    // GA-D4：失败清理守卫——任何 ? 提前返回/panic 时整体删除批次目录（不留幽灵批次；连接在守卫后声明，先于守卫释放）
    let batch_guard = crate::services::BatchDirGuard::new(batch_dir.clone());

    let source = normalize::WindowsSource::extract(src_path, &batch_dir, &mut emit)?;
    if !source.is_windows() {
        // 跨模块智能路由：数据库解析器认领优先于中间件（签名更具体，防数据库日志被宽松中间件规则误抢）
        if crate::services::database::parsers::database_claim(&batch_dir) {
            let _ = std::fs::remove_dir_all(&batch_dir);
            emit("route", 8, "检测到数据库日志格式，转入数据库日志模块解析");
            let mut summary =
                crate::services::database::upload::process_dyn(src_path, &mut |s, p, m| emit(s, p, m))?;
            summary["routedTo"] = json!("database");
            return Ok(summary);
        }
        // 跨模块智能路由：内容被中间件规则认领 → 误传到 Windows 页的中间件日志，转中间件管线
        if detector::middleware_claim(&batch_dir) {
            let _ = std::fs::remove_dir_all(&batch_dir);
            emit("route", 8, "检测到中间件格式日志，转入中间件模块解析");
            let mut summary =
                crate::services::middleware::upload::process_dyn(src_path, &mut |s, p, m| emit(s, p, m))?;
            summary["routedTo"] = json!("middleware");
            return Ok(summary);
        }
        let _ = std::fs::remove_dir_all(&batch_dir);
        return Err(anyhow!("未找到 .evtx 或采集器 .json 文件"));
    }

    let mut conn = db::create_for_import(&batch_dir)?;
    let mut chunk = Vec::with_capacity(INSERT_CHUNK);
    let mut summary = source.parse(&batch_dir, &mut emit, |_, event| {
        chunk.push(event);
        if chunk.len() == INSERT_CHUNK {
            db::insert_events(&mut conn, &chunk)?;
            chunk.clear();
        }
        Ok(())
    })?;
    if !chunk.is_empty() {
        db::insert_events(&mut conn, &chunk)?;
    }
    let mut file_reports = summary["files"].as_array().cloned().unwrap_or_default();
    let mut edr_batch = None;
    if source.tlsc_manifest.is_some() {
        // 一包多库：包内 snapshots/edr.json 自动派生 EDR 批次（格式与 edr 导入一致）
        let edr_json = batch_dir.join("snapshots/edr.json");
        if edr_json.is_file() {
            match crate::services::edr::import::process(edr_json.to_string_lossy().as_ref(), |_, _, _| {}) {
                Ok(edr_summary) => {
                    if let Some(id) = edr_summary.get("id").and_then(serde_json::Value::as_str) {
                        let index = file_reports.iter().position(|r| r["type"] == "tlsc").unwrap_or(file_reports.len());
                        file_reports.insert(index, json!({
                            "file": "snapshots/edr.json", "type": "edr-derived",
                            "events": edr_summary.get("totalRows").cloned().unwrap_or(json!(0)),
                        }));
                        edr_batch = Some(id.to_string());
                    }
                }
                Err(e) => log::warn!("TLSC 包内 edr.json 派生失败：{e:#}"),
            }
        }
    }

    // E2 一包多库 v2：包内嵌 EDR SQLite 原库（表结构签名认领，不靠文件名）→ 自动派生 EDR 批次。
    // 第三方采集包（Get-Logs-Tool 等）常把 datasrvnew.db 与采集器 JSON 混打包内，此前完全不可见。
    if edr_batch.is_none() {
        edr_batch = crate::services::edr::import::derive_from_embedded_db(
            &source.files,
            &mut file_reports,
            |s, p, m| emit(s, p, m),
        );
    }

    let (middleware_batch, db_batch) = crate::services::derived_logs::derive(&source.files, &source.name, &mut file_reports, vec![]);

    // 4) 索引收尾
    emit("index", 92, "正在建立索引");
    db::finalize(&conn)?;
    drop(conn);

    summary["id"] = json!(batch_id);
    summary["uploadedAt"] = json!(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
    summary["files"] = json!(file_reports);
    summary["edrBatch"] = json!(edr_batch);
    summary["dbBatch"] = json!(db_batch);
    summary["middlewareBatch"] = json!(middleware_batch);
    let total_events = summary["totalEvents"].as_u64().unwrap_or_default();
    let total_skipped = summary["totalSkipped"].as_u64().unwrap_or_default();
    let orig_name = &source.name;
    std::fs::write(batch_dir.join("meta.json"), serde_json::to_vec_pretty(&summary)?)?;

    emit("done", 100, &format!("完成：入库 {total_events} 条事件"));
    log::info!("Windows 上传完成：{orig_name} → 批次 {batch_id}（{total_events} 条，跳过 {total_skipped}）");
    batch_guard.commit();
    Ok(summary)
}
