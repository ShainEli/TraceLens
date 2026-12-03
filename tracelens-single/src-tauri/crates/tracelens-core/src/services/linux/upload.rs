//! Linux 日志上传编排：校验 → 解压 → 解析 result.linux/JSON → 入库 → 建索引
//! 进度事件 `linux-upload-progress`（stage: decompress/parse/index/done）

use super::{db, normalize};
use anyhow::{anyhow, Context, Result};
use serde_json::json;
use std::path::PathBuf;

pub fn linux_dir() -> PathBuf {
    crate::data_dir().join("linux")
}

fn emit_progress(sink: &crate::services::EventSink, stage: &str, percent: u32, msg: &str) {
    sink(
        "linux-upload-progress",
        json!({ "stage": stage, "percent": percent, "message": msg }),
    );
}

pub fn process(sink: &crate::services::EventSink, src_path: &str) -> Result<serde_json::Value> {
    process_with(src_path, |stage, percent, msg| {
        emit_progress(sink, stage, percent, msg)
    })
}

/// 与 process 相同的编排，进度走回调（供测试复用）
pub fn process_with<F: FnMut(&str, u32, &str)>(
    src_path: &str,
    mut emit: F,
) -> Result<serde_json::Value> {
    normalize::validate_source(src_path)?;

    let batch_id = uuid::Uuid::new_v4().simple().to_string();
    let batch_dir = linux_dir().join(&batch_id);
    std::fs::create_dir_all(&batch_dir)?;

    // GA-D4：失败清理守卫——任何 ? 提前返回/panic 时整体删除批次目录（不留幽灵批次；连接在守卫后声明，先于守卫释放）
    let batch_guard = crate::services::BatchDirGuard::new(batch_dir.clone());

    let source = normalize::LinuxSource::extract(src_path, &batch_dir, &mut emit)?;
    if !source.is_linux() {
        // 跨模块智能路由：数据库日志 → 数据库管线；中间件格式日志 → 中间件管线；.evtx → Windows 管线
        let has_evtx = source.files.iter().any(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("evtx"))
                .unwrap_or(false)
        });
        // 数据库解析器认领优先于中间件（签名更具体，防数据库日志被宽松中间件规则误抢）
        if crate::services::database::parsers::database_claim(&batch_dir) {
            let _ = std::fs::remove_dir_all(&batch_dir);
            emit("route", 8, "检测到数据库日志格式，转入数据库日志模块解析");
            let mut summary =
                crate::services::database::upload::process_dyn(src_path, &mut |s, p, m| {
                    emit(s, p, m)
                })?;
            summary["routedTo"] = json!("database");
            return Ok(summary);
        }
        if crate::services::middleware::detector::middleware_claim(&batch_dir) {
            let _ = std::fs::remove_dir_all(&batch_dir);
            emit("route", 8, "检测到中间件格式日志，转入中间件模块解析");
            let mut summary =
                crate::services::middleware::upload::process_dyn(src_path, &mut |s, p, m| {
                    emit(s, p, m)
                })?;
            summary["routedTo"] = json!("middleware");
            return Ok(summary);
        }
        if has_evtx {
            let _ = std::fs::remove_dir_all(&batch_dir);
            emit(
                "route",
                8,
                "检测到 Windows 事件日志（evtx），转入 Windows 模块解析",
            );
            let mut summary =
                crate::services::windows::upload::process_dyn(src_path, &mut |s, p, m| {
                    emit(s, p, m)
                })?;
            summary["routedTo"] = json!("windows");
            return Ok(summary);
        }
        let _ = std::fs::remove_dir_all(&batch_dir);
        return Err(anyhow!("未找到采集数据文件（result.linux / *.json）"));
    }

    let mut conn = db::create_for_import(&batch_dir)?;
    const CHUNK: usize = 5000;
    let mut chunk = Vec::with_capacity(CHUNK);
    let mut summary = source.parse(&batch_dir, &mut emit, |_, event| {
        chunk.push(event);
        if chunk.len() >= CHUNK {
            db::insert_events(&mut conn, &chunk)?;
            chunk.clear();
        }
        Ok(())
    })?;
    if !chunk.is_empty() {
        db::insert_events(&mut conn, &chunk)?;
    }

    emit("index", 92, "正在建立索引");
    db::finalize(&conn)?;
    drop(conn);

    let file_reports = summary["files"]
        .as_array_mut()
        .context("缺少文件解析报告")?;
    let edr_batch = crate::services::edr::import::derive_from_embedded_db(
        &source.files,
        file_reports,
        |s, p, m| emit(s, p, m),
    );
    // 结构化 Oracle 分片和其他数据库日志一起派生。
    let (middleware_batch, db_batch) = crate::services::derived_logs::derive(
        &source.files,
        &source.name,
        file_reports,
        source.oracle_events(&batch_dir),
    );
    summary["id"] = json!(batch_id);
    summary["uploadedAt"] = json!(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
    summary["dbBatch"] = json!(db_batch);
    summary["middlewareBatch"] = json!(middleware_batch);
    summary["edrBatch"] = json!(edr_batch);

    std::fs::write(
        batch_dir.join("meta.json"),
        serde_json::to_vec_pretty(&summary)?,
    )?;

    let total_events = &summary["totalEvents"];
    let orig_name = &source.name;
    emit("done", 100, &format!("完成：入库 {total_events} 条事件"));
    log::info!("Linux 上传完成：{orig_name} → 批次 {batch_id}（{total_events} 条）");
    batch_guard.commit();
    Ok(summary)
}
