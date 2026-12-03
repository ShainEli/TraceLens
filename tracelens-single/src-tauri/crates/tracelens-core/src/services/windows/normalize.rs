//! Shared Windows event normalization for desktop uploads and the parser CLI.

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use super::{collector_json, evtx_service};
use crate::services::middleware::{archive, detector};

const MAX_UPLOAD: u64 = 4 * 1024 * 1024 * 1024;

fn extract_host_info(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let keys = [
        "ComputerName",
        "Computer",
        "HostName",
        "Hostname",
        "MachineName",
    ];
    let mut root = &v;
    // 兼容 {"SystemInformation": {...}} 或 {"HostInfo": {...}} 包一层的情况
    if let Some(inner) = v.as_object().and_then(|o| {
        o.values().find(|x| {
            x.as_object()
                .map(|io| io.values().any(|iv| iv.is_string()))
                .unwrap_or(false)
        })
    }) {
        if v.as_object().map(|o| o.len() == 1).unwrap_or(false) {
            root = inner;
        }
    }
    let obj = root.as_object()?;
    for k in keys {
        if let Some(s) = obj.get(k).and_then(|x| x.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

pub(super) fn validate_source(src_path: &str) -> Result<()> {
    let src = Path::new(src_path);
    let meta = std::fs::metadata(src).with_context(|| format!("读取上传文件失败 {src_path}"))?;
    if !meta.is_file() {
        return Err(anyhow!("不是普通文件：{src_path}"));
    }
    if meta.len() > MAX_UPLOAD {
        return Err(anyhow!("文件超过 4GB 上限（当前 {} 字节）", meta.len()));
    }
    Ok(())
}

pub(super) struct WindowsSource {
    pub name: String,
    pub files: Vec<PathBuf>,
    pub tlsc_manifest: Option<Value>,
    evtx_files: Vec<PathBuf>,
    json_files: Vec<PathBuf>,
}

impl WindowsSource {
    pub(super) fn extract(
        src_path: &str,
        batch_dir: &Path,
        emit: &mut impl FnMut(&str, u32, &str),
    ) -> Result<Self> {
        let src = Path::new(src_path);
        let ext = src
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        let orig_name = src
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("upload")
            .to_string();

        // 1) 解压 / 复制
        emit("decompress", 5, &format!("正在处理 {orig_name}"));
        let all_files: Vec<PathBuf> = match ext.as_str() {
            "zip" | "gz" => archive::extract(src, batch_dir)?,
            "evtx" | "json" => vec![archive::copy_plain(src, batch_dir)?],
            _ => return Err(anyhow!("不支持的文件类型 .{ext}（支持 zip/gz/evtx/json）")),
        };

        // 2) TLSC 探测（自研采集器 tlsc/1 包：raw/evtx 走既有 evtx 解析，events 分片走映射）
        let tlsc_manifest: Option<serde_json::Value> = if crate::services::tlsc::is_tlsc(batch_dir)
        {
            crate::services::tlsc::manifest_of(batch_dir)
        } else {
            None
        };

        // 3) 收集 evtx 与采集器 JSON 文件（TLSC 包排除 manifest 与 snapshots/raw 保留目录）
        let by_ext = |want: &str| -> Vec<PathBuf> {
            all_files
                .iter()
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case(want))
                        .unwrap_or(false)
                })
                .filter(|p| {
                    if tlsc_manifest.is_none() {
                        return true;
                    }
                    let rel = p.strip_prefix(batch_dir).unwrap_or(p);
                    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                    name != "manifest.json"
                        && rel.parent().and_then(|d| d.to_str()) != Some("snapshots")
                })
                .cloned()
                .collect()
        };
        let evtx_files = by_ext("evtx");
        let json_files = by_ext("json");
        Ok(Self {
            name: orig_name,
            files: all_files,
            tlsc_manifest,
            evtx_files,
            json_files,
        })
    }

    pub(super) fn is_windows(&self) -> bool {
        self.tlsc_manifest.is_some() || !self.evtx_files.is_empty() || !self.json_files.is_empty()
    }

    pub(super) fn parse(
        &self,
        batch_dir: &Path,
        emit: &mut impl FnMut(&str, u32, &str),
        mut sink: impl FnMut(&Path, evtx_service::WinEvent) -> Result<()>,
    ) -> Result<Value> {
        let mut file_reports = Vec::new();
        let mut total_events = 0;
        let mut total_skipped = 0;
        let mut hostname = None;
        let mut time_range: Option<(i64, i64)> = None;
        let mut sink = |path: &Path, ev: evtx_service::WinEvent| {
            let time = ev.time;
            sink(path, ev)?;
            // TLSC-01：批次时间范围只计有效时间——采集器未给出时间的事件（time=0）入库照常，
            // 但不得把起点拉成 0（整批都没有有效时间时保持 (0, 0)，下游据此判定无有效时间）
            if time > 0 {
                let (first, last) = time_range.unwrap_or((time, time));
                time_range = Some((first.min(time), last.max(time)));
            }
            Ok(())
        };
        for (i, f) in self.evtx_files.iter().enumerate() {
            let fname = f
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("?")
                .to_string();
            let percent_base = 10 + (80 * i as u32) / self.evtx_files.len().max(1) as u32;
            emit("parse", percent_base, &format!("正在解析 {fname}"));

            let (ok, skipped) = evtx_service::parse_evtx_file_into(f, |mut ev| {
                ev.source_file.clone_from(&fname);
                if hostname.is_none() && !ev.computer.is_empty() {
                    hostname = Some(ev.computer.clone());
                }
                sink(f, ev)
            })
            .with_context(|| format!("解析 {fname} 失败"))?;
            file_reports
                .push(json!({ "file": fname, "type": "evtx", "events": ok, "skipped": skipped }));
            total_events += ok;
            total_skipped += skipped;
        }

        // 采集器 JSON：事件型入库，快照型记录跳过（主机信息快照顺带提取 hostname）
        for f in self.json_files.iter() {
            let fname = f
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("?")
                .to_string();
            emit("parse", 90, &format!("正在解析 {fname}"));
            // GA-D1：快照型除「主机信息」外不读取内容（大快照免整读）；kind 按文件名判定无需内容
            if let Some(kind) = collector_json::snapshot_kind(&fname) {
                if hostname.is_none() && kind == "主机信息" {
                    let text = detector::decode_bytes(&std::fs::read(f)?);
                    hostname = extract_host_info(&text);
                }
                file_reports
                    .push(json!({ "file": fname, "type": "snapshot", "events": 0, "note": kind }));
                continue;
            }
            // GA-D1：from_reader 免整文本缓冲；非 UTF-8（GB18030 兼容旧路径）回退整读+解码重试
            let v = match serde_json::from_reader::<_, serde_json::Value>(std::io::BufReader::new(
                std::fs::File::open(f)?,
            )) {
                Ok(v) => Some(v),
                Err(_) => {
                    let text = detector::decode_bytes(&std::fs::read(f)?);
                    serde_json::from_str(&text).ok()
                }
            };
            let events = collector_json::parse_value(&fname, v);
            let n = events.len() as u64;
            for event in events {
                sink(f, event)?;
            }
            file_reports.push(
                json!({ "file": fname, "type": "collector-json", "events": n, "skipped": 0 }),
            );
            total_events += n;
        }

        // TLSC：events 分片（含浏览器下载行）映射入库；hostname 取 manifest
        let mut unknown_codes: Vec<(String, u64)> = Vec::new();
        if let Some(manifest) = &self.tlsc_manifest {
            emit("parse", 90, "正在解析 TLSC 事件分片");
            if hostname.is_none() {
                hostname = manifest
                    .pointer("/host/hostname")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string);
            }
            let mut n = 0;
            unknown_codes = crate::services::tlsc::parse_windows_events_with_source_into(
                batch_dir,
                |path, ev| {
                    sink(path, ev)?;
                    n += 1;
                    Ok(())
                },
            )?;
            total_events += n;
            if let Some(cs) = manifest
                .get("collectors")
                .and_then(serde_json::Value::as_array)
            {
                for c in cs {
                    let id = c
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("?");
                    if id == "raw_evtx" {
                        continue; // evtx 报告已由上面的 evtx 循环生成
                    }
                    file_reports.push(json!({
                        "file": format!("tlsc:{id}"),
                        "type": "tlsc",
                        "events": c.get("items").cloned().unwrap_or(json!(0)),
                    }));
                }
            }
        }

        let mut summary = json!({
            "name": self.name,
            "hostname": hostname,
        "format": if self.tlsc_manifest.is_some() { "tlsc" } else { "legacy" },
        "tlsc": self.tlsc_manifest.as_ref().map(|m| json!({
            "elevation": m.pointer("/run/elevation").cloned().unwrap_or(json!("")),
            "tool": m.pointer("/tool/version").cloned().unwrap_or(json!("")),
            "degraded": m.get("collectors").and_then(serde_json::Value::as_array).map(|cs| {
                cs.iter().filter(|c| c.get("status") == Some(&json!("degraded")) || c.get("status") == Some(&json!("failed")))
                    .map(|c| json!({ "id": c.get("id"), "status": c.get("status"), "reason": c.get("reason") }))
                    .collect::<Vec<_>>()
            }).unwrap_or_default(),
        })),
        "files": file_reports,
        "totalEvents": total_events,
        "totalSkipped": total_skipped,
        "timeRange": time_range.unwrap_or((0, 0)),
        });
        // Q9：未知类型码上报（采集器版本较新）——健康度 unknown_code 信号消费
        if !unknown_codes.is_empty() {
            summary["unknownCodes"] = json!(unknown_codes
                .iter()
                .map(|(c, n)| json!({ "code": c, "count": n }))
                .collect::<Vec<_>>());
        }
        // GA-G2：TLSC 包完整性校验（与 linux 同口径；host 包装批次非 TLSC 不校验）
        if self.tlsc_manifest.is_some() {
            summary["integrity"] = crate::services::tlsc::verify_integrity(batch_dir);
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_info_variants() {
        assert_eq!(
            extract_host_info(r#"{"ComputerName":"SHAIN","Domain":"corp"}"#),
            Some("SHAIN".into())
        );
        assert_eq!(
            extract_host_info(r#"{"HostInfo":{"HostName":"web-01"}}"#),
            Some("web-01".into())
        );
        assert_eq!(extract_host_info(r#"{"foo":1}"#), None);
        assert_eq!(extract_host_info("not json"), None);
    }
}

/// Write a Windows parser result into a new output directory. Evidence paths in
/// the manifest are relative to that directory. The caller owns result ingestion.
pub fn export(src_path: &str, out: &Path, mut emit: impl FnMut(&str, u32, &str)) -> Result<()> {
    use std::io::{BufWriter, Write};

    validate_source(src_path)?;
    std::fs::create_dir(out).with_context(|| format!("创建输出目录失败 {}", out.display()))?;
    let guard = crate::services::BatchDirGuard::new(out.to_path_buf());
    let evidence = out.join("evidence");
    std::fs::create_dir(&evidence)?;
    let source = WindowsSource::extract(src_path, &evidence, &mut emit)?;
    if !source.is_windows() {
        return Err(anyhow!("未找到 Windows .evtx 或采集器 .json 文件"));
    }

    let relative_path = |path: &Path| -> Result<String> {
        let relative = path.strip_prefix(out)?;
        Ok(relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"))
    };
    #[derive(serde::Serialize)]
    struct EventRow<'a> {
        #[serde(flatten)]
        event: evtx_service::WinEvent,
        source_path: &'a str,
    }

    let mut events = BufWriter::new(std::fs::File::create(out.join("windows.ndjson"))?);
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

    let (web, db) = crate::services::derived_logs::classify(
        &source.files,
        &crate::services::middleware::config_rules::builtin_rules(),
    );
    let mut derived = Vec::new();
    for (module, files) in [("middleware", web), ("database", db)] {
        if !files.is_empty() {
            derived.push(json!({
                "module": module,
                "sources": files.iter().map(|path| relative_path(path)).collect::<Result<Vec<_>>>()?,
            }));
        }
    }
    let edr_json = evidence.join("snapshots/edr.json");
    let mut edr = Vec::new();
    if source.tlsc_manifest.is_some() && edr_json.is_file() {
        edr.push(relative_path(&edr_json)?);
    }
    for path in &source.files {
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                ["db", "sqlite", "db3"]
                    .iter()
                    .any(|want| ext.eq_ignore_ascii_case(want))
            })
            && crate::services::edr::import::db_claim(path)
        {
            edr.push(relative_path(path)?);
        }
    }
    if !edr.is_empty() {
        derived.push(json!({"module": "edr", "sources": edr}));
    }
    summary["schemaVersion"] = json!(1);
    summary["module"] = json!("windows");
    summary["eventsFile"] = json!("windows.ndjson");
    summary["evidenceFiles"] = json!(source
        .files
        .iter()
        .map(|path| relative_path(path))
        .collect::<Result<Vec<_>>>()?);
    summary["derivedSources"] = json!(derived);
    // The manifest is the completion marker. Keep it out of sight until complete.
    std::fs::write(
        out.join("manifest.tmp"),
        serde_json::to_vec_pretty(&summary)?,
    )?;
    std::fs::rename(out.join("manifest.tmp"), out.join("manifest.json"))?;
    guard.commit();
    Ok(())
}
