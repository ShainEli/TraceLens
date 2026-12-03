//! Export the same normalized tables as a classic EDR import.

use std::collections::HashMap;
use std::io::{BufWriter, Write};
use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{types::ValueRef, Connection};
use serde_json::{json, Value};

use super::import;
use crate::services::BatchDirGuard;

struct Origin {
    first: i64,
    last: i64,
    path: String,
}

pub fn export(src_path: &str, out: &Path, mut emit: impl FnMut(&str, u32, &str)) -> Result<()> {
    let src = Path::new(src_path);
    let ext = import::validate_source(src)?;
    let name = import::source_name(src);
    std::fs::create_dir(out).with_context(|| format!("创建输出目录失败 {}", out.display()))?;
    let guard = BatchDirGuard::new(out.to_path_buf());

    emit("decompress", 5, &format!("正在处理 {name}"));
    let files = import::extract(src, &ext, &out.join("evidence"))?;
    let evidence_files = files
        .iter()
        .map(|path| relative_path(out, path))
        .collect::<Result<Vec<_>>>()?;

    // Use SQLite's actual classic storage affinities without creating an app batch.
    let staging = out.join(".normalize");
    std::fs::create_dir(&staging)?;
    let mut conn = import::create_for_import(&staging)?;
    let mut origins: HashMap<String, Vec<Origin>> = HashMap::new();
    let (reports, total_rows) = import::import_files(
        &mut conn,
        &files,
        &mut emit,
        Some(import::ExportInput {
            staging: &staging,
            track_rows: &mut |conn, path, table, count| {
                if count > 0 {
                    let last: i64 = conn.query_row(
                        "SELECT seq FROM sqlite_sequence WHERE name=?1 COLLATE NOCASE",
                        [table],
                        |row| row.get(0),
                    )?;
                    let first = last - i64::try_from(count)? + 1;
                    origins
                        .entry(table.to_ascii_lowercase())
                        .or_default()
                        .push(Origin {
                            first,
                            last,
                            path: relative_path(out, path)?,
                        });
                }
                Ok(())
            },
        }),
    )?;
    let reports = reports
        .into_iter()
        .map(|(path, mut report)| {
            report["source_path"] = json!(relative_path(out, &path)?);
            Ok(report)
        })
        .collect::<Result<Vec<_>>>()?;

    const EVENTS_FILE: &str = "edr.ndjson";
    emit("export", 92, "正在输出 EDR 表");
    let mut output = BufWriter::new(std::fs::File::create(out.join(EVENTS_FILE))?);
    let tables = export_rows(&conn, &origins, &mut output)?;
    output.flush()?;
    drop(output);
    let exported_rows: u64 = tables
        .iter()
        .filter_map(|table| table["rows"].as_u64())
        .sum();
    anyhow::ensure!(exported_rows == total_rows, "EDR 导入行数与导出行数不一致");
    let time_range = import::time_range(&conn);
    drop(conn);
    std::fs::remove_file(staging.join("edr.db"))?;
    std::fs::remove_dir(staging)?;

    let manifest = json!({
        "schemaVersion": 1,
        "module": "edr",
        "name": name,
        "eventsFile": EVENTS_FILE,
        "evidenceFiles": evidence_files,
        "files": reports,
        "tables": tables,
        "totalRows": total_rows,
        "timeRange": time_range,
    });
    let pending = out.join("manifest.tmp");
    std::fs::write(&pending, serde_json::to_vec_pretty(&manifest)?)?;
    std::fs::rename(pending, out.join("manifest.json"))?;
    guard.commit();
    Ok(())
}

fn relative_path(root: &Path, path: &Path) -> Result<String> {
    Ok(path
        .strip_prefix(root)?
        .components()
        .map(|part| part.as_os_str().to_str().context("证据路径不是 UTF-8"))
        .collect::<Result<Vec<_>>>()?
        .join("/"))
}

fn export_rows(
    conn: &Connection,
    origins: &HashMap<String, Vec<Origin>>,
    output: &mut impl Write,
) -> Result<Vec<Value>> {
    let mut names = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let names = names
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut tables = Vec::with_capacity(names.len());
    for table in names {
        let quoted = import::quote_ident(&table);
        let mut info = conn.prepare(&format!("PRAGMA table_info({quoted})"))?;
        let columns = info
            .query_map([], |row| {
                Ok(json!({ "name": row.get::<_, String>(1)?, "type": row.get::<_, String>(2)? }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let ranges = origins
            .get(&table.to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or_default();
        let mut ranges = ranges.iter().peekable();
        let mut stmt = conn.prepare(&format!("SELECT * FROM {quoted} ORDER BY id"))?;
        let mut rows = stmt.query([])?;
        let mut count = 0u64;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            while ranges.peek().is_some_and(|range| id > range.last) {
                ranges.next();
            }
            let source = ranges
                .peek()
                .filter(|range| id >= range.first)
                .context("EDR 行缺少来源记录")?;
            let values = (0..columns.len())
                .map(|i| cell(row.get_ref(i)?))
                .collect::<Result<Vec<_>>>()?;
            serde_json::to_writer(
                &mut *output,
                &json!({
                    "table": table,
                    "values": values,
                    "source_path": source.path,
                }),
            )?;
            output.write_all(b"\n")?;
            count += 1;
        }
        tables.push(json!({ "table": table, "columns": columns, "rows": count }));
    }
    Ok(tables)
}

fn cell(value: ValueRef<'_>) -> Result<Value> {
    Ok(match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(x) => json!(x),
        ValueRef::Real(x) => {
            Value::Number(serde_json::Number::from_f64(x).context("EDR 数值无法写为 JSON")?)
        }
        ValueRef::Text(x) => json!(std::str::from_utf8(x)?),
        ValueRef::Blob(x) => json!({ "type": "blob", "bytes": x }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_source_is_read_without_changing_evidence() -> Result<()> {
        let root = std::env::temp_dir().join(format!("tl-edr-wal-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root)?;
        let _guard = BatchDirGuard::new(root.clone());
        let source = root.join("edr.db");
        let conn = Connection::open(&source)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
             CREATE TABLE cmds (hash TEXT, cmd_line TEXT);
             INSERT INTO cmds VALUES ('fixture', 'sample');",
        )?;
        let snapshot = root.join("input.zip");
        let mut archive = zip::ZipWriter::new(std::fs::File::create(&snapshot)?);
        let mut evidence = Vec::new();
        for name in ["edr.db", "edr.db-wal", "edr.db-shm"] {
            let bytes = std::fs::read(root.join(name))?;
            archive.start_file(name, zip::write::SimpleFileOptions::default())?;
            archive.write_all(&bytes)?;
            evidence.push((name, bytes));
        }
        drop(archive.finish()?);
        drop(conn);

        let output = root.join("export");
        export(
            snapshot.to_str().context("输入路径")?,
            &output,
            |_, _, _| {},
        )?;
        let row: Value = serde_json::from_reader(std::fs::File::open(output.join("edr.ndjson"))?)?;
        assert_eq!(row["values"], json!([1, "fixture", "sample"]));
        assert_eq!(row["source_path"], "evidence/edr.db");
        for (name, bytes) in evidence {
            assert_eq!(std::fs::read(output.join("evidence").join(name))?, bytes);
        }
        assert!(!output.join(".normalize").exists());

        let plain = root.join("plain");
        export(source.to_str().context("输入路径")?, &plain, |_, _, _| {})?;
        assert_eq!(std::fs::read_dir(plain.join("evidence"))?.count(), 1);
        Ok(())
    }
}
