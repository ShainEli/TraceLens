//! Locate an original snapshot without inferring a path from displayed data.

use anyhow::{Context, Result};
use serde_json::Value;
use std::{
    borrow::Cow,
    io::ErrorKind,
    path::{Path, PathBuf},
};

pub enum Source {
    Present(PathBuf),
    Empty,
    Unavailable,
    Missing,
}

#[derive(Debug)]
pub struct Empty(pub &'static str);

impl std::fmt::Display for Empty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Empty {}

pub(super) fn parser_evidence_root<'a>(
    batch: &'a Path,
    module: &str,
    events: &str,
) -> Cow<'a, Path> {
    if super::tlsc::manifest_of(batch).is_some_and(|manifest| {
        manifest["schemaVersion"] == 1
            && manifest["module"] == module
            && manifest["eventsFile"] == events
    }) {
        Cow::Owned(batch.join("evidence"))
    } else {
        Cow::Borrowed(batch)
    }
}

pub(super) fn tls_source(root: &Path, collector: &str, relative: &str) -> Result<Source> {
    let path = root.join(relative);
    match std::fs::metadata(&path) {
        Ok(metadata) if metadata.is_file() => return Ok(Source::Present(path)),
        Ok(_) => anyhow::bail!("快照路径不是文件"),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("读取快照路径失败"),
    }
    let manifest = super::tlsc::manifest_of(root).unwrap_or_default();
    if manifest["files"]
        .as_array()
        .is_some_and(|files| files.iter().any(|file| file["path"] == relative))
    {
        return Ok(Source::Missing);
    }
    if manifest["collectors"].as_array().is_some_and(|collectors| {
        collectors.iter().any(|entry| {
            entry["id"] == collector && entry["status"] == "empty" && entry["items"] == 0
        })
    }) {
        return Ok(Source::Empty);
    }
    Ok(Source::Unavailable)
}

pub(super) fn ransom_rows(path: &Path) -> Result<Vec<Value>> {
    let text = std::fs::read_to_string(path)?;
    let rows: Vec<Value> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|row| {
            row["data"]["path"]
                .as_str()
                .is_some_and(|path| !path.is_empty())
        })
        .collect();
    if rows.is_empty() && !text.trim().is_empty() {
        anyhow::bail!("解析勒索信快照失败");
    }
    Ok(rows)
}

pub(super) fn ransom_time(row: &Value) -> Option<i64> {
    let data = &row["data"];
    data["mtime_ts"]
        .as_i64()
        .filter(|time| *time > 0)
        .or_else(|| data["mtime"].as_str().and_then(super::tlsc::parse_ts_unix))
        .or_else(|| row["ts"].as_str().and_then(super::tlsc::parse_ts_unix))
        .or_else(|| {
            row["ts"].as_i64().map(|time| {
                if time >= 100_000_000_000 {
                    time / 1000
                } else {
                    time
                }
            })
        })
        .filter(|time| *time > 0)
}
