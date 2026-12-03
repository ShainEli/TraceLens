//! 上传编排：校验 → 解压 → 规则探测 → 逐行解析入库 → 建索引
//! 通过事件 `middleware-upload-progress` 向前端汇报进度（stage: decompress/parse/index/done/error）

use anyhow::{anyhow, Context, Result};
use serde_json::json;
use std::path::{Path, PathBuf};

use super::{archive, db, detector, normalize};

/// 单事务批量插入条数
const INSERT_CHUNK: usize = 5000;

fn emit_progress(sink: &crate::services::EventSink, stage: &str, percent: u32, msg: &str) {
    sink(
        "middleware-upload-progress",
        json!({ "stage": stage, "percent": percent, "message": msg }),
    );
}

/// 处理一次中间件日志上传，返回批次摘要
pub fn process(sink: &crate::services::EventSink, src_path: &str) -> Result<serde_json::Value> {
    process_with(src_path, |stage, percent, msg| {
        emit_progress(sink, stage, percent, msg)
    })
}

/// dyn 回调入口（跨模块路由转发用：具体回调类型断开泛型单态化递归）
pub fn process_dyn(
    src_path: &str,
    emit: &mut dyn FnMut(&str, u32, &str),
) -> Result<serde_json::Value> {
    process_with(src_path, |s, p, m| emit(s, p, m))
}

/// 与 process 相同的编排，但进度走回调（供测试复用与跨模块路由转发）
pub fn process_with<F: FnMut(&str, u32, &str)>(
    src_path: &str,
    mut emit: F,
) -> Result<serde_json::Value> {
    process_inputs(src_path, None, &mut emit)
}

/// 已解压主机包的日志子集；不再解析整个主机包，也不触发跨模块回路。
pub fn derive_batch(files: &[PathBuf], name: &str) -> Result<serde_json::Value> {
    process_inputs(name, Some(files), &mut |_, _, _| {})
}

fn process_inputs(
    src_path: &str,
    inputs: Option<&[PathBuf]>,
    emit: &mut dyn FnMut(&str, u32, &str),
) -> Result<serde_json::Value> {
    let src = Path::new(src_path);
    if inputs.is_none() {
        normalize::validate_source(src)?;
    }
    let orig_name = normalize::file_name(src, "upload");

    // 批次目录
    let batch_id = uuid::Uuid::new_v4().simple().to_string();
    let batch_dir = crate::web_dir().join(&batch_id);
    std::fs::create_dir_all(&batch_dir)?;

    // GA-D4：失败清理守卫——任何 ? 提前返回/panic 时整体删除批次目录（不留幽灵批次；连接在守卫后声明，先于守卫释放）
    let batch_guard = crate::services::BatchDirGuard::new(batch_dir.clone());

    // 1) 解压 / 复制
    emit("decompress", 5, &format!("正在处理 {orig_name}"));
    let files: Vec<PathBuf> = if let Some(inputs) = inputs {
        let mut files = Vec::new();
        for (i, file) in inputs.iter().enumerate() {
            let dir = batch_dir.join("inputs").join(i.to_string());
            std::fs::create_dir_all(&dir)?;
            files.push(archive::copy_plain(file, &dir)?);
        }
        files
    } else {
        normalize::extract(src, &batch_dir)?
    };
    if files.is_empty() {
        return Err(anyhow!("压缩包内没有文件"));
    }

    // 2) 规则探测 + 解析入库
    let rules = detector::load_enabled_rules().context("读取解析规则失败")?;
    if rules.is_empty() {
        return Err(anyhow!("没有启用的解析规则，请先到“设置”启用规则"));
    }
    let mut conn = db::create_for_import(&batch_dir)?;
    let mut chunk = Vec::with_capacity(INSERT_CHUNK);
    let mut error_rows = Vec::new();
    let normalized = normalize::parse(
        &files,
        &rules,
        emit,
        |_, row| {
            chunk.push(row);
            if chunk.len() >= INSERT_CHUNK {
                db::insert_logs(&mut conn, &chunk)?;
                chunk.clear();
            }
            Ok(())
        },
        |_, rows| {
            error_rows.extend(rows);
            Ok(())
        },
    )?;
    if !chunk.is_empty() {
        db::insert_logs(&mut conn, &chunk)?;
    }
    let total_parsed = normalized.total_logs;
    let total_lines = normalized.total_lines;

    // 跨模块智能路由：一个文件都没解析且包内含 .evtx → 误传到中间件页的 Windows 日志，转 Windows 管线
    let has_evtx = files.iter().any(|f| {
        f.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("evtx"))
            .unwrap_or(false)
    });
    if inputs.is_none() && total_parsed == 0 && error_rows.is_empty() && has_evtx {
        drop(conn); // 先关库连接再清目录（Windows 下打开中的文件不可删）
        let _ = std::fs::remove_dir_all(&batch_dir);
        emit(
            "route",
            8,
            "检测到 Windows 事件日志（evtx），转入 Windows 模块解析",
        );
        let mut summary =
            crate::services::windows::upload::process_dyn(src_path, &mut |s, p, m| emit(s, p, m))?;
        summary["routedTo"] = json!("windows");
        return Ok(summary);
    }

    // 跨模块智能路由：零解析且数据库解析器认领 → 误传到中间件页的数据库日志，转数据库管线
    // （不放 error_rows 条件：mysql 错误日志的 ERROR 字样会被错误行抽取弱信号截留，数据库签名才是强证据）
    if inputs.is_none()
        && total_parsed == 0
        && crate::services::database::parsers::database_claim(&batch_dir)
    {
        drop(conn);
        let _ = std::fs::remove_dir_all(&batch_dir);
        emit("route", 8, "检测到数据库日志格式，转入数据库日志模块解析");
        let mut summary =
            crate::services::database::upload::process_dyn(src_path, &mut |s, p, m| emit(s, p, m))?;
        summary["routedTo"] = json!("database");
        return Ok(summary);
    }

    // 3) 索引 + 收尾
    emit("index", 92, "正在建立索引");
    db::insert_errors(&mut conn, &error_rows)?;
    db::finalize(&conn)?;
    drop(conn);

    // 4) 批次 meta 落盘
    let mut summary = serde_json::to_value(normalized)?;
    summary["id"] = json!(batch_id);
    summary["name"] = json!(orig_name);
    summary["uploadedAt"] = json!(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
    std::fs::write(
        batch_dir.join("meta.json"),
        serde_json::to_vec_pretty(&summary)?,
    )?;

    emit("done", 100, &format!("完成：入库 {total_parsed} 条"));
    log::info!(
        "中间件上传完成：{orig_name} → 批次 {batch_id}（{total_parsed}/{total_lines} 行入库）"
    );
    batch_guard.commit();
    Ok(summary)
}
