//! Classic SQLite import and TLSC derivation for database logs.

use anyhow::Result;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use super::{db, normalize, parsers::DatabaseEvent};
use crate::services::BatchDirGuard;

pub fn database_dir() -> PathBuf {
    crate::data_dir().join("db")
}

pub fn process_with<F: FnMut(&str, u32, &str)>(src_path: &str, mut emit: F) -> Result<Value> {
    let src = Path::new(src_path);
    let ext = normalize::validate_source(src)?;
    let name = normalize::file_name(src, "upload");
    let batch_id = uuid::Uuid::new_v4().simple().to_string();
    let batch_dir = database_dir().join(&batch_id);
    std::fs::create_dir_all(&batch_dir)?;
    let guard = BatchDirGuard::new(batch_dir.clone());

    emit("decompress", 5, &format!("正在处理 {name}"));
    let files = normalize::extract(src, &ext, &batch_dir)?;
    let summary = import_batch(&batch_dir, &batch_id, name, &files, [], |pct, msg| {
        emit("parse", pct, msg)
    })?;
    guard.commit();
    emit(
        "done",
        100,
        &format!(
            "完成：入库 {} 条",
            summary["totalEvents"].as_u64().unwrap_or(0)
        ),
    );
    Ok(summary)
}

/// dyn 回调入口（跨模块路由转发用：具体回调类型断开泛型单态化递归）
pub fn process_dyn(src_path: &str, emit: &mut dyn FnMut(&str, u32, &str)) -> Result<Value> {
    process_with(src_path, emit)
}

/// TLSC 派生入口（M17，一包多库）：ln_oracle 原件（raw/oracle/*）走工厂解析，
/// 另附加采集器结构化库内事件（tlsc::oracle_db_event 的产出）。
pub fn derive_batch(files: &[PathBuf], extra: Vec<DatabaseEvent>, name: &str) -> Result<Value> {
    let batch_id = uuid::Uuid::new_v4().simple().to_string();
    let batch_dir = database_dir().join(&batch_id);
    std::fs::create_dir_all(&batch_dir)?;
    let guard = BatchDirGuard::new(batch_dir.clone());
    let result = import_batch(&batch_dir, &batch_id, name, files, extra, |_, _| {})?;
    guard.commit();
    Ok(result)
}

fn import_batch(
    batch_dir: &Path,
    batch_id: &str,
    name: &str,
    files: &[PathBuf],
    extra: impl IntoIterator<Item = DatabaseEvent>,
    on_file: impl FnMut(u32, &str),
) -> Result<Value> {
    const CHUNK: usize = 5000;
    let mut conn = db::create_for_import(batch_dir)?;
    let mut chunk = Vec::with_capacity(CHUNK);
    let mut write_event = |event| {
        chunk.push(event);
        if chunk.len() >= CHUNK {
            db::insert_events(&mut conn, &chunk)?;
            chunk.clear();
        }
        Ok::<_, anyhow::Error>(())
    };
    let mut report = normalize::parse(files, on_file, |_, event| write_event(event))?;
    for event in extra {
        report.observe(&event);
        write_event(event)?;
    }
    if !chunk.is_empty() {
        db::insert_events(&mut conn, &chunk)?;
    }

    db::finalize(&conn)?;
    drop(conn);
    let mut summary = report.metadata(name)?;
    summary["id"] = json!(batch_id);
    summary["uploadedAt"] = json!(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
    std::fs::write(
        batch_dir.join("meta.json"),
        serde_json::to_vec_pretty(&summary)?,
    )?;
    log::info!(
        "数据库日志批次完成：{name} → {batch_id}（{} 条）",
        report.total_events
    );
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 上传失败不留批次目录（批次表不显示失败批次，与 Windows 模块行为一致）：
    /// 不支持的扩展名不建目录即报错；损坏 zip 在建目录后失败须清理
    #[test]
    fn failed_upload_leaves_no_batch_dir() {
        let before: Vec<String> = std::fs::read_dir(database_dir())
            .map(|it| {
                it.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();

        let tmp = std::env::temp_dir().join(format!("tl_db_fail_{}.xyz", std::process::id()));
        let _guard_tmp = crate::testutil::TempRoot::adopt(tmp.clone());
        std::fs::write(&tmp, b"data").unwrap();
        let r = process_with(tmp.to_str().unwrap(), |_, _, _| {});
        assert!(r.is_err(), "不支持的扩展名应报错");

        let bad_zip = std::env::temp_dir().join(format!("tl_db_fail_{}.zip", std::process::id()));
        let _guard_bad_zip = crate::testutil::TempRoot::adopt(bad_zip.clone());
        std::fs::write(&bad_zip, b"this is not a zip archive at all").unwrap();
        let r2 = process_with(bad_zip.to_str().unwrap(), |_, _, _| {});
        assert!(r2.is_err(), "损坏 zip 应报错");

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&bad_zip);
        let after: Vec<String> = std::fs::read_dir(database_dir())
            .map(|it| {
                it.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        let intruders: Vec<&String> = after.iter().filter(|n| !before.contains(n)).collect();
        assert!(
            intruders.is_empty(),
            "失败上传不应残留批次目录：{intruders:?}"
        );
    }
}
