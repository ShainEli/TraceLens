//! Shared Linux event normalization for uploads and the parser CLI.

use std::collections::HashMap;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};

use super::collector::{self, LinuxEvent};
use super::raw_logs;
use crate::services::middleware::{archive, detector};
use crate::services::tlsc;

const MAX_UPLOAD: u64 = 4 * 1024 * 1024 * 1024;
const ORACLE_SNAPSHOT: &str = "snapshots/ln_oracle.jsonl";

pub(super) fn validate_source(src_path: &str) -> Result<()> {
    let meta =
        std::fs::metadata(src_path).with_context(|| format!("读取上传文件失败 {src_path}"))?;
    if !meta.is_file() {
        return Err(anyhow!("不是普通文件：{src_path}"));
    }
    if meta.len() > MAX_UPLOAD {
        return Err(anyhow!("文件超过 4GB 上限（当前 {} 字节）", meta.len()));
    }
    Ok(())
}

pub(super) struct LinuxSource {
    pub name: String,
    pub files: Vec<PathBuf>,
    tlsc_manifest: Option<Value>,
    data_files: Vec<PathBuf>,
}

impl LinuxSource {
    pub(super) fn extract(
        src_path: &str,
        batch_dir: &Path,
        emit: &mut impl FnMut(&str, u32, &str),
    ) -> Result<Self> {
        let src = Path::new(src_path);
        let ext = src
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("upload")
            .to_owned();
        emit("decompress", 5, &format!("正在处理 {name}"));
        let files = match ext.as_str() {
            "zip" | "gz" => archive::extract(src, batch_dir)?,
            "linux" | "json" => vec![archive::copy_plain(src, batch_dir)?],
            _ => {
                return Err(anyhow!(
                    "不支持的文件类型 .{ext}（支持 zip/gz/json/.linux）"
                ))
            }
        };
        let tlsc_manifest = tlsc::manifest_of(batch_dir)
            .filter(|manifest| manifest["spec"].as_str() == Some(tl_core::schema::SPEC));
        let data_files = if tlsc_manifest.is_some() {
            Vec::new()
        } else {
            files
                .iter()
                .filter(|path| has_extension(path, &["linux", "json"]))
                .cloned()
                .collect()
        };
        Ok(Self {
            name,
            files,
            tlsc_manifest,
            data_files,
        })
    }

    pub(super) fn is_linux(&self) -> bool {
        self.tlsc_manifest.is_some() || !self.data_files.is_empty()
    }

    pub(super) fn oracle_events(
        &self,
        batch_dir: &Path,
    ) -> Vec<crate::services::database::parsers::DatabaseEvent> {
        if self.tlsc_manifest.is_none() {
            return Vec::new();
        }
        let Ok(text) = std::fs::read_to_string(batch_dir.join(ORACLE_SNAPSHOT)) else {
            return Vec::new();
        };
        text.lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter_map(|value| tlsc::oracle_db_event(&value))
            .collect()
    }

    pub(super) fn parse(
        &self,
        batch_dir: &Path,
        emit: &mut impl FnMut(&str, u32, &str),
        mut sink: impl FnMut(&Path, LinuxEvent) -> Result<()>,
    ) -> Result<Value> {
        let mut reports = Vec::new();
        let mut hostname = String::new();
        let mut total_events = 0u64;
        let mut time_range: Option<(i64, i64)> = None;
        let mut counts = HashMap::new();
        let mut accept = |path: &Path, event: LinuxEvent| -> Result<()> {
            let time = event.time;
            // TLSC-01：批次时间范围只计有效时间（与 Windows 同口径）——time=0 的事件照常入库计数，不参与起止
            if time > 0 {
                let (min, max) = time_range.unwrap_or((time, time));
                time_range = Some((min.min(time), max.max(time)));
            }
            *counts.entry(event.source.clone()).or_insert(0u64) += 1;
            total_events += 1;
            sink(path, event)
        };

        let mut unknown_codes = Vec::new();
        let mut total_skipped = 0;
        if let Some(manifest) = &self.tlsc_manifest {
            emit("parse", 20, "正在解析 TLSC 采集包");
            (hostname, unknown_codes, total_skipped) =
                tlsc::parse_linux_with_source_into(batch_dir, &mut accept)?;
            if let Some(collectors) = manifest["collectors"].as_array() {
                reports.extend(collectors.iter().map(|c| {
                    json!({
                        "file": c.get("id").cloned().unwrap_or(json!("?")),
                        "events": c.get("items").cloned().unwrap_or(json!(0)),
                    })
                }));
            }
        } else {
            for (i, f) in self.data_files.iter().enumerate() {
                let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("?");
                let percent = 10 + (80 * i as u32) / self.data_files.len() as u32;
                emit("parse", percent, &format!("正在解析 {name}"));
                // Loose JSON remains compatible with legacy packages that include unrelated files.
                let value = match serde_json::from_reader(BufReader::new(
                    std::fs::File::open(f).with_context(|| format!("读取 {name} 失败"))?,
                )) {
                    Ok(value) => Some(value),
                    Err(_) => {
                        let bytes =
                            std::fs::read(f).with_context(|| format!("读取 {name} 失败"))?;
                        serde_json::from_str(&detector::decode_bytes(&bytes)).ok()
                    }
                };
                let (events, host) = collector::parse_value(value);
                if hostname.is_empty() {
                    hostname = host.hostname;
                }
                let count = events.len();
                for event in events {
                    accept(f, event)?;
                }
                reports.push(json!({ "file": name, "events": count }));
            }
        }
        reports.extend(raw_logs::parse_into(&self.files, &hostname, accept)?);

        let mut by_source: Vec<_> = counts.into_iter().collect();
        // Match the existing SQLite GROUP BY order for equal counts.
        by_source.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut summary = json!({
            "name": self.name,
            "hostname": hostname,
            "format": if self.tlsc_manifest.is_some() { "tlsc" } else { "legacy" },
            "tlsc": self.tlsc_manifest.as_ref().map(|m| json!({
                "elevation": m.pointer("/run/elevation").cloned().unwrap_or(json!("")),
                "tool": m.pointer("/tool/version").cloned().unwrap_or(json!("")),
                "degraded": m["collectors"].as_array().map(|cs| {
                    cs.iter().filter(|c| c["status"] == "degraded" || c["status"] == "failed")
                        .map(|c| json!({ "id": c.get("id"), "status": c.get("status"), "reason": c.get("reason") }))
                        .collect::<Vec<_>>()
                }).unwrap_or_default(),
            })),
            "files": reports,
            "totalEvents": total_events,
            "totalSkipped": total_skipped,
            "timeRange": time_range.unwrap_or((0, 0)),
            "bySource": by_source.iter().map(|(s, n)| json!({ "source": s, "count": n })).collect::<Vec<_>>(),
        });
        if !unknown_codes.is_empty() {
            summary["unknownCodes"] = json!(unknown_codes
                .iter()
                .map(|(code, count)| json!({ "code": code, "count": count }))
                .collect::<Vec<_>>());
        }
        if self.tlsc_manifest.is_some() {
            summary["integrity"] = tlsc::verify_integrity(batch_dir);
        }
        Ok(summary)
    }
}

fn has_extension(path: &Path, extensions: &[&str]) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| extensions.iter().any(|want| ext.eq_ignore_ascii_case(want)))
}

/// Write a versioned Linux normalization result and evidence into a new directory.
pub fn export(src_path: &str, out: &Path, mut emit: impl FnMut(&str, u32, &str)) -> Result<()> {
    validate_source(src_path)?;
    std::fs::create_dir(out).with_context(|| format!("创建输出目录失败 {}", out.display()))?;
    let guard = crate::services::BatchDirGuard::new(out.to_path_buf());
    let evidence = out.join("evidence");
    std::fs::create_dir(&evidence)?;
    let source = LinuxSource::extract(src_path, &evidence, &mut emit)?;
    let is_windows = source
        .tlsc_manifest
        .as_ref()
        .and_then(|manifest| manifest.pointer("/host/os"))
        .and_then(Value::as_str)
        .is_some_and(|os| os.starts_with("Windows"));
    if !source.is_linux() || is_windows {
        return Err(anyhow!(
            "未找到 Linux 采集数据文件（Linux TLSC / result.linux / *.json）"
        ));
    }

    let relative_path = |path: &Path| -> Result<String> {
        Ok(path
            .strip_prefix(out)?
            .components()
            .map(|part| part.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"))
    };
    #[derive(serde::Serialize)]
    struct EventRow<'a> {
        #[serde(flatten)]
        event: LinuxEvent,
        source_path: &'a str,
    }
    let mut events = BufWriter::new(std::fs::File::create(out.join("linux.ndjson"))?);
    let mut summary = source.parse(&evidence, &mut emit, |path, event| {
        let source_path = relative_path(path)?;
        serde_json::to_writer(
            &mut events,
            &EventRow {
                event,
                source_path: &source_path,
            },
        )?;
        events.write_all(b"\n")?;
        Ok(())
    })?;
    events.flush()?;

    let (web, mut db) = crate::services::derived_logs::classify(
        &source.files,
        &crate::services::middleware::config_rules::builtin_rules(),
    );
    if !source.oracle_events(&evidence).is_empty() {
        db.push(evidence.join(ORACLE_SNAPSHOT));
    }
    let edr = source
        .files
        .iter()
        .filter(|path| {
            has_extension(path, &["db", "sqlite", "db3"])
                && crate::services::edr::import::db_claim(path)
        })
        .cloned()
        .collect();
    let mut derived = Vec::new();
    for (module, files) in [("middleware", web), ("database", db), ("edr", edr)] {
        if !files.is_empty() {
            derived.push(json!({
                "module": module,
                "sources": files.iter().map(|path| relative_path(path)).collect::<Result<Vec<_>>>()?,
            }));
        }
    }
    summary["schemaVersion"] = json!(1);
    summary["module"] = json!("linux");
    summary["eventsFile"] = json!("linux.ndjson");
    summary["evidenceFiles"] = json!(source
        .files
        .iter()
        .map(|path| relative_path(path))
        .collect::<Result<Vec<_>>>()?);
    summary["derivedSources"] = json!(derived);
    // Publish the completion marker only after the event stream is flushed.
    std::fs::write(
        out.join("manifest.tmp"),
        serde_json::to_vec_pretty(&summary)?,
    )?;
    std::fs::rename(out.join("manifest.tmp"), out.join("manifest.json"))?;
    guard.commit();
    Ok(())
}
