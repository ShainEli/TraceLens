//! Shared database log normalization for classic imports and the parser CLI.

use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use super::parsers::{self, DatabaseEvent};
use crate::services::{middleware::archive, BatchDirGuard};

const MAX_UPLOAD: u64 = 4 * 1024 * 1024 * 1024;
const EVIDENCE_TEXT_CAP: usize = 64 * 1024;
const SAMPLE_BYTES: u64 = 256 * 1024;

pub(super) fn validate_source(src: &Path) -> Result<String> {
    let meta =
        std::fs::metadata(src).with_context(|| format!("读取上传文件失败 {}", src.display()))?;
    if !meta.is_file() {
        return Err(anyhow!("不是普通文件：{}", src.display()));
    }
    if meta.len() > MAX_UPLOAD {
        return Err(anyhow!("文件超过 4GB 上限（当前 {} 字节）", meta.len()));
    }
    let ext = src
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    // Top-level files require a recognized extension. ZIP entries may omit one.
    match ext.as_str() {
        "zip" | "gz" | "txt" | "log" | "json" | "csv" | "sql" | "aud" | "trc" | "out" | "isf"
        | "dmp" => Ok(ext),
        _ => Err(anyhow!(
            "不支持的文件类型 .{ext}（支持 zip/gz/txt/log/json/csv/sql/aud/trc）"
        )),
    }
}

pub(super) fn extract(src: &Path, ext: &str, dest: &Path) -> Result<Vec<PathBuf>> {
    let files = match ext {
        "zip" | "gz" => archive::extract(src, dest)?,
        _ => vec![archive::copy_plain(src, dest)?],
    };
    if files.is_empty() {
        return Err(anyhow!("压缩包内没有文件"));
    }
    Ok(files)
}

pub(super) fn file_name<'a>(path: &'a Path, fallback: &'static str) -> &'a str {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(fallback)
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Summary {
    files: Vec<Value>,
    pub total_events: u64,
    by_source: BTreeMap<String, u64>,
    time_range: (i64, i64),
}

impl Summary {
    pub(super) fn observe(&mut self, event: &DatabaseEvent) {
        self.total_events += 1;
        *self.by_source.entry(event.source.clone()).or_default() += 1;
        if event.time > 0 {
            let (min, max) = &mut self.time_range;
            *min = if *min == 0 {
                event.time
            } else {
                (*min).min(event.time)
            };
            *max = (*max).max(event.time);
        }
    }

    pub(super) fn metadata(&self, name: &str) -> Result<Value> {
        let mut metadata = serde_json::to_value(self)?;
        metadata["name"] = json!(name);
        metadata["parsers"] = json!(parsers::names()
            .into_iter()
            .map(|(source, name)| json!({"source": source, "name": name}))
            .collect::<Vec<_>>());
        Ok(metadata)
    }
}

/// Parse each file with its registered parser, carrying its index to the output sink.
pub(super) fn parse(
    files: &[PathBuf],
    mut on_file: impl FnMut(u32, &str),
    mut emit: impl FnMut(usize, DatabaseEvent) -> Result<()>,
) -> Result<Summary> {
    let mut summary = Summary::default();
    for (index, path) in files.iter().enumerate() {
        let name = file_name(path, "?");
        let percent = 10 + (75 * index as u32) / files.len() as u32;
        on_file(percent, &format!("正在解析 {name}"));

        let (size, sample_bytes, read_ok) = file_sample(path);
        if !read_ok {
            // Keep a visible diagnostic if permissions or endpoint protection block a read.
            summary
                .files
                .push(json!({ "file": name, "parser": "读取失败", "parsed": 0 }));
            continue;
        }
        let sample = crate::services::middleware::detector::decode_bytes(&sample_bytes);
        let is_binary = sample_bytes.iter().take(4096).any(|&b| b == 0);
        let mut accept = |event| {
            summary.observe(&event);
            emit(index, event)
        };
        let report = if let Some(parser) = parsers::pick(name, &sample) {
            let events = parser.parse(name, &mut line_iter(path, is_binary));
            let count = events.len();
            for event in events {
                accept(event)?;
            }
            json!({ "file": name, "parser": parser.name(), "parsed": count })
        } else {
            let hint =
                crate::services::source_diag::closest(name, if is_binary { "" } else { &sample })
                    .map(|diagnosis| diagnosis.hint());
            accept(evidence_event(name, path, size, is_binary, hint.as_deref()))?;
            let mut report = json!({ "file": name, "parser": "证据文件", "parsed": 1 });
            if let Some(hint) = hint {
                report["hint"] = json!(hint);
            }
            report
        };
        summary.files.push(report);
    }
    Ok(summary)
}

/// Write versioned NDJSON and extracted evidence into a new directory.
pub fn export(src_path: &str, out: &Path, mut emit: impl FnMut(&str, u32, &str)) -> Result<()> {
    const EVENTS_FILE: &str = "database.ndjson";
    let src = Path::new(src_path);
    let ext = validate_source(src)?;
    std::fs::create_dir(out).with_context(|| format!("创建输出目录失败 {}", out.display()))?;
    let guard = BatchDirGuard::new(out.to_path_buf());

    let name = file_name(src, "upload");
    emit("decompress", 5, &format!("正在处理 {name}"));
    let files = extract(src, &ext, &out.join("evidence"))?;
    let evidence_files = files
        .iter()
        .map(|path| {
            path.strip_prefix(out)?
                .components()
                .map(|part| part.as_os_str().to_str().context("证据路径不是 UTF-8"))
                .collect::<Result<Vec<_>>>()
                .map(|parts| parts.join("/"))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut output = BufWriter::new(std::fs::File::create(out.join(EVENTS_FILE))?);
    let mut summary = parse(
        &files,
        |percent, message| emit("parse", percent, message),
        |index, event| {
            serde_json::to_writer(
                &mut output,
                &EventRow {
                    event,
                    source_path: &evidence_files[index],
                },
            )?;
            output.write_all(b"\n")?;
            Ok(())
        },
    )?;
    output.flush()?;
    drop(output);

    for (report, path) in summary.files.iter_mut().zip(&evidence_files) {
        report["source_path"] = json!(path);
    }
    let mut manifest = summary.metadata(name)?;
    manifest["schemaVersion"] = json!(1);
    manifest["module"] = json!("database");
    manifest["eventsFile"] = json!(EVENTS_FILE);
    manifest["evidenceFiles"] = json!(evidence_files);
    std::fs::write(
        out.join("manifest.tmp"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    std::fs::rename(out.join("manifest.tmp"), out.join("manifest.json"))?;
    guard.commit();
    Ok(())
}

#[derive(Serialize)]
struct EventRow<'a> {
    #[serde(flatten)]
    event: DatabaseEvent,
    source_path: &'a str,
}

/// 证据文件类型启发（文件名后缀 → 展示类型）
fn evidence_kind(fname: &str) -> &'static str {
    let f = fname.to_ascii_lowercase();
    if f.ends_with(".sql") {
        "SQL 脚本"
    } else if f.ends_with(".aud") {
        "Oracle 审计文件"
    } else if f.ends_with(".trc") {
        "Trace 文件"
    } else if f.ends_with(".csv") {
        "CSV 数据"
    } else if f.ends_with(".json") {
        "JSON 数据"
    } else if f.ends_with(".txt") || f.ends_with(".log") || f.ends_with(".out") {
        "文本"
    } else if f.ends_with(".gz")
        || f.ends_with(".isf")
        || f.ends_with(".dmp")
        || f.ends_with(".zip")
    {
        "二进制（未解包取证件）"
    } else {
        "其他"
    }
}

/// 未被解析器认领的文件 → 证据文件事件（文本截断保全；二进制仅登记类型与大小，不引 hash 依赖）；
/// hint=Q8 诊断提示（疑似源 + 缺失特征），并入 summary 供查询页/健康度直接可读
fn evidence_event(
    fname: &str,
    path: &Path,
    size: u64,
    is_binary: bool,
    hint: Option<&str>,
) -> parsers::DatabaseEvent {
    let content = if is_binary {
        String::new()
    } else {
        read_text(path).unwrap_or_default()
    };
    let mut summary = if is_binary {
        format!("二进制证据（{}，{} 字节）", evidence_kind(fname), size)
    } else {
        format!("{}证据（{}，{} 字节）", evidence_kind(fname), fname, size)
    };
    if let Some(h) = hint {
        summary.push_str("｜");
        summary.push_str(h);
    }
    parsers::DatabaseEvent {
        source: "evidence".into(),
        kind: "evidence_file".into(),
        time: 0,
        ip: None,
        hostname: None,
        user: None,
        program: None,
        service: None,
        content: content.chars().take(EVIDENCE_TEXT_CAP).collect(),
        summary,
    }
}

fn read_text(path: &Path) -> Option<String> {
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(SAMPLE_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    Some(crate::services::middleware::detector::decode_bytes(&buf))
}

/// 文件大小与前 256KB 原始字节（二进制判定 + 解码样本）。
/// read_ok=false：文件打开/读取失败（安全软件拦截、权限）——调用方须显式上报，禁止静默空样本
fn file_sample(f: &Path) -> (u64, Vec<u8>, bool) {
    let size = std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
    let mut buf = Vec::new();
    let read_ok = match std::fs::File::open(f) {
        Ok(file) => file.take(SAMPLE_BYTES).read_to_end(&mut buf).is_ok(),
        Err(_) => false,
    };
    (size, buf, read_ok)
}

/// 逐行迭代（\n/\r/\r\n 三态断行；R2/GA-D1 流式——免单文件行集整集驻留；
/// 行级 decode_bytes 与整文件解码同义：UTF-8/GB18030 续字节均不含换行符）
fn line_iter(f: &Path, is_binary: bool) -> Box<dyn Iterator<Item = String>> {
    if is_binary {
        return Box::new(std::iter::empty());
    }
    match std::fs::File::open(f) {
        Ok(file) => {
            let mut reader = crate::services::middleware::parser::UniversalLines::new(
                std::io::BufReader::new(file),
            );
            Box::new(
                std::iter::from_fn(move || reader.next_line().ok().flatten())
                    .map(|raw| crate::services::middleware::detector::decode_bytes(&raw)),
            )
        }
        Err(_) => Box::new(std::iter::empty()),
    }
}

#[cfg(test)]
fn parse_files(
    files: &[PathBuf],
    on_file: impl FnMut(u32, &str),
) -> (Vec<DatabaseEvent>, Vec<Value>) {
    let mut events = Vec::new();
    let summary = parse(files, on_file, |_, event| {
        events.push(event);
        Ok(())
    })
    .expect("Vec sink 不会失败");
    (events, summary.files)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Q8：未认领文件 → 证据登记携带「疑似源 + 缺失特征」提示（走样 mongod JSON：有 $date/msg 无 s，
    /// detect 不认领但诊断命中）；正常认领文件零提示、纯噪声文件不瞎猜
    #[test]
    fn unclaimed_evidence_carries_diagnosis_hint() {
        let dir = std::env::temp_dir().join(format!("tl_q8_hint_{}", std::process::id()));
        let _guard_dir = crate::testutil::TempRoot::adopt(dir.clone());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // 走样 mongod 行（缺 "s" 字段 → 不被认领）
        std::fs::write(
            dir.join("partial.log"),
            r#"{"t":{"$date":"2026-10-25T02:00:00Z"},"msg":"connection accepted"}"#,
        )
        .unwrap();
        // 纯噪声（低于诊断阈值 → 无提示）
        std::fs::write(dir.join("noise.log"), "hello world nothing special here").unwrap();
        let files = vec![dir.join("partial.log"), dir.join("noise.log")];
        let (events, reports) = parse_files(&files, |_, _| {});
        assert_eq!(events.len(), 2); // 均走证据登记
        let hint_report = reports
            .iter()
            .find(|r| r["file"].as_str() == Some("partial.log"))
            .unwrap();
        let hint = hint_report["hint"].as_str().unwrap_or_default();
        assert!(
            hint.contains("MongoDB mongod.log"),
            "应有疑似提示：{reports:?}"
        );
        assert!(hint.contains("未达认领门槛"));
        let ev = events.iter().find(|e| e.content.contains("$date")).unwrap();
        assert!(
            ev.summary.contains("｜疑似数据库：MongoDB mongod.log"),
            "summary：{}",
            ev.summary
        );
        let noise_report = reports
            .iter()
            .find(|r| r["file"].as_str() == Some("noise.log"))
            .unwrap();
        assert!(
            noise_report.get("hint").is_none(),
            "无特征不瞎猜：{reports:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 读取失败（EDR/AV 拦截、权限）显式上报，不降级为空证据（Defender 拦 AOF 真实事故）
    #[test]
    fn unreadable_file_reports_error() {
        let dir = std::env::temp_dir().join(format!("tl_q8_read_{}", std::process::id()));
        let _guard_dir = crate::testutil::TempRoot::adopt(dir.clone());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("subdir")).unwrap(); // 目录路径 → File::open 失败
        let (events, reports) = parse_files(&[dir.join("subdir")], |_, _| {});
        assert!(events.is_empty(), "不可读文件不应产事件");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0]["parser"].as_str(), Some("读取失败"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
