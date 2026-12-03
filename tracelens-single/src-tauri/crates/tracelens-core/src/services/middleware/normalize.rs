//! Shared middleware log normalization for classic imports and the parser CLI.

use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};

use super::{archive, config_rules, detector, error_scan, heuristic, parser};

const MAX_UPLOAD: u64 = 4 * 1024 * 1024 * 1024;
const SAMPLE_BYTES: u64 = 64 * 1024;

pub(super) fn validate_source(src: &Path) -> Result<()> {
    let meta =
        std::fs::metadata(src).with_context(|| format!("读取上传文件失败 {}", src.display()))?;
    if !meta.is_file() {
        return Err(anyhow!("不是普通文件：{}", src.display()));
    }
    if meta.len() > MAX_UPLOAD {
        return Err(anyhow!("文件超过 4GB 上限（当前 {} 字节）", meta.len()));
    }
    Ok(())
}

pub(super) fn extract(src: &Path, dest: &Path) -> Result<Vec<PathBuf>> {
    let ext = src
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "zip" | "gz" => archive::extract(src, dest),
        "log" | "txt" | "out" | "" => Ok(vec![archive::copy_plain(src, dest)?]),
        _ => Err(anyhow!("不支持的文件类型 .{ext}（支持 zip/gz/log/txt）")),
    }
}

pub(super) fn file_name<'a>(path: &'a Path, fallback: &'static str) -> &'a str {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(fallback)
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Summary {
    pub files: Vec<Value>,
    pub total_lines: u64,
    pub total_logs: u64,
    pub total_errors: u64,
    pub time_range: (i64, i64),
    pub heuristic: bool,
}

pub(super) fn parse(
    files: &[PathBuf],
    rules: &[parser::MatchedRule],
    emit: &mut dyn FnMut(&str, u32, &str),
    mut access: impl FnMut(usize, parser::AccessLog) -> Result<()>,
    mut errors: impl FnMut(usize, Vec<error_scan::ErrorRow>) -> Result<()>,
) -> Result<Summary> {
    let mut summary = Summary::default();
    let mut time_range: Option<(i64, i64)> = None;
    for (i, path) in files.iter().enumerate() {
        let name = file_name(path, "?");
        let percent = 10 + (80 * i as u32) / files.len() as u32;
        emit("parse", percent, &format!("正在解析 {name}"));

        let mut sample = Vec::with_capacity(SAMPLE_BYTES as usize);
        std::fs::File::open(path)?
            .take(SAMPLE_BYTES)
            .read_to_end(&mut sample)?;
        let decoded = detector::decode_bytes(&sample);
        let encoding = detector::detect_encoding(&sample);
        let mut accept = |log: parser::AccessLog| {
            let (min, max) = time_range.unwrap_or((log.time, log.time));
            time_range = Some((min.min(log.time), max.max(log.time)));
            access(i, log)
        };
        let report = if let Some(rule) = detector::detect(rules, &decoded) {
            let (lines, parsed) = parse_file_into(path, rule, &mut accept)?;
            summary.total_lines += lines;
            summary.total_logs += parsed;
            json!({
                "file": name,
                "rule": { "id": rule.id, "name": rule.name, "middlewareType": rule.middleware_type },
                "lines": lines, "parsed": parsed, "encoding": encoding,
            })
        } else {
            let sample_lines = decoded
                .split(['\r', '\n'])
                .map(str::to_string)
                .collect::<Vec<_>>();
            if let Some(plan) = heuristic::try_plan(&sample_lines) {
                let rule = parser::MatchedRule {
                    id: 0,
                    name: "启发式解析".into(),
                    middleware_type: plan.middleware_type,
                    pattern: plan.pattern,
                    field_map: "{}".into(),
                    time_format: plan.time_format,
                    detect_keyword: None,
                    priority: 100,
                    enabled: true,
                };
                let (lines, parsed) = parse_file_into(path, &rule, &mut accept)?;
                summary.total_lines += lines;
                summary.total_logs += parsed;
                summary.heuristic = true;
                json!({
                    "file": name,
                    "rule": { "id": 0, "name": "启发式解析（请人工抽检）", "middlewareType": "heuristic" },
                    "lines": lines, "parsed": parsed,
                    "note": "启发式解析（请人工抽检）",
                    "encoding": encoding,
                    "heuristic": true,
                    "ruleHint": { "pattern": rule.pattern, "timeFormat": rule.time_format, "middlewareType": "heuristic" },
                })
            } else {
                let rows = error_scan::scan(path, name);
                if rows.is_empty() {
                    json!({
                        "file": name, "rule": null,
                        "lines": 0, "parsed": 0, "note": "无匹配规则（已跳过）",
                        "encoding": encoding,
                    })
                } else {
                    let client = rows.iter().filter(|r| r.kind == "client_error").count();
                    let dumpio = rows.iter().filter(|r| r.kind == "dumpio").count();
                    let app = rows.iter().filter(|r| r.kind == "app_error").count();
                    let count = rows.len();
                    summary.total_errors += count as u64;
                    errors(i, rows)?;
                    json!({
                        "file": name, "rule": null, "lines": 0, "parsed": 0,
                        "note": format!("错误日志 {count} 行（client {client} / dumpio {dumpio} / 应用 {app}）"),
                        "errors": count, "encoding": encoding,
                    })
                }
            }
        };
        summary.files.push(report);
    }
    summary.time_range = time_range.unwrap_or_default();
    Ok(summary)
}

fn parse_file_into(
    path: &Path,
    rule: &parser::MatchedRule,
    mut accept: impl FnMut(parser::AccessLog) -> Result<()>,
) -> Result<(u64, u64)> {
    let file = std::fs::File::open(path)?;
    let mut reader = parser::UniversalLines::new(BufReader::with_capacity(1024 * 1024, file));
    if rule.time_format == "iis_w3c" {
        return parse_w3c_into(reader, rule, file_name(path, "?"), accept);
    }
    let mut lines = 0;
    let mut parsed = 0;
    while let Some(raw) = reader.next_line()? {
        let line = detector::decode_bytes(&raw);
        let log = match rule.time_format.as_str() {
            "json_access" | "kv_access" if line.trim().is_empty() => continue,
            "json_access" => parser::parse_json_line(&line, &rule.middleware_type),
            "kv_access" => parser::parse_kv_line(&line, &rule.middleware_type),
            _ => {
                let line = parser::normalize_ws(&line);
                if line.trim().is_empty() {
                    None
                } else {
                    parser::parse_line(rule, &line)
                }
            }
        };
        lines += 1;
        if let Some(log) = log {
            accept(log)?;
            parsed += 1;
        }
    }
    Ok((lines, parsed))
}

/// IIS W3C 动态列专用路径：跟踪最近一条 `#Fields:` 指令建列名表（支持文件中途变化），
/// 数据行按空白切分逐位映射，列数不齐行跳过并计数
fn parse_w3c_into<R: std::io::BufRead>(
    mut reader: parser::UniversalLines<R>,
    rule: &parser::MatchedRule,
    fname: &str,
    mut accept: impl FnMut(parser::AccessLog) -> Result<()>,
) -> Result<(u64, u64)> {
    let mut columns: Vec<String> = Vec::new();
    let mut lines = 0u64;
    let mut parsed = 0u64;
    let mut mismatched = 0u64;
    while let Some(raw) = reader.next_line()? {
        let line = detector::decode_bytes(&raw);
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('#') {
            if let Some(rest) = t.strip_prefix("#Fields:") {
                columns = rest.split_whitespace().map(str::to_string).collect();
            }
            continue; // #Software:/#Version:/#Date: 等头行不计行数
        }
        lines += 1;
        if columns.is_empty() {
            mismatched += 1;
            continue;
        }
        let values: Vec<&str> = t.split_whitespace().collect();
        let log = match parser::parse_w3c(&columns, &values, &rule.middleware_type) {
            Some(l) => l,
            None => {
                mismatched += 1;
                continue;
            }
        };
        accept(log)?;
        parsed += 1;
    }
    if mismatched > 0 {
        log::warn!("W3C 解析：{fname} 有 {mismatched} 行列数不齐或缺列已跳过");
    }
    Ok((lines, parsed))
}

/// Write a versioned middleware normalization result and evidence into a new directory.
pub fn export(src_path: &str, out: &Path, mut emit: impl FnMut(&str, u32, &str)) -> Result<()> {
    export_with_rules(
        src_path,
        out,
        config_rules::builtin_rules(),
        None,
        &mut emit,
    )
}

pub fn export_snapshot(
    src_path: &str,
    out: &Path,
    snapshot: &Path,
    mut emit: impl FnMut(&str, u32, &str),
) -> Result<()> {
    use serde::Deserialize;
    use sha2::{Digest, Sha256};
    use std::{collections::HashSet, io::Read};

    #[derive(Deserialize)]
    struct Snapshot {
        version: String,
        rules: Vec<CustomRule>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CustomRule {
        id: i64,
        pattern: String,
        time_format: String,
        middleware_type: String,
        enabled: bool,
    }

    const MAX_BYTES: u64 = 8 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(snapshot)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(anyhow!("规则快照过大"));
    }
    let Snapshot { version, mut rules } =
        serde_json::from_slice(&bytes).context("无效的规则快照")?;
    if version.trim().is_empty() || version.len() > 128 || rules.len() > 512 {
        return Err(anyhow!("无效的规则快照版本或数量"));
    }
    rules.sort_by_key(|rule| rule.id);
    let mut seen = HashSet::new();
    let mut active = config_rules::builtin_rules();
    let mut custom_enabled = false;
    for rule in rules {
        if rule.id <= 0
            || !seen.insert(rule.id)
            || rule.pattern.is_empty()
            || rule.pattern.len() > 65536
            || rule.time_format.trim().is_empty()
            || rule.time_format.len() > 128
            || rule.middleware_type.trim().is_empty()
            || rule.middleware_type.len() > 128
        {
            return Err(anyhow!("无效的自定义规则定义"));
        }
        if !rule.enabled {
            continue;
        }
        if parser::cached_regex(&rule.pattern).is_none() {
            return Err(anyhow!("自定义规则正则无效：{}", rule.id));
        }
        custom_enabled = true;
        active.push(parser::MatchedRule {
            // The parser reports this marker separately from the built-in ID namespace.
            id: -rule.id,
            name: format!("自定义规则 #{}", rule.id),
            middleware_type: rule.middleware_type,
            pattern: rule.pattern,
            field_map: "{}".into(),
            time_format: rule.time_format,
            detect_keyword: None,
            priority: 100,
            enabled: true,
        });
    }
    let hash = format!("{:x}", Sha256::digest(&bytes));
    export_with_rules(
        src_path,
        out,
        active,
        Some((version, hash, custom_enabled)),
        &mut emit,
    )
}

fn export_with_rules(
    src_path: &str,
    out: &Path,
    rules: Vec<parser::MatchedRule>,
    snapshot: Option<(String, String, bool)>,
    emit: &mut impl FnMut(&str, u32, &str),
) -> Result<()> {
    let src = Path::new(src_path);
    validate_source(src)?;
    std::fs::create_dir(out).with_context(|| format!("创建输出目录失败 {}", out.display()))?;
    let guard = crate::services::BatchDirGuard::new(out.to_path_buf());
    let evidence = out.join("evidence");
    let name = file_name(src, "upload");
    emit("decompress", 5, &format!("正在处理 {name}"));
    let files = extract(src, &evidence)?;
    if files.is_empty() {
        return Err(anyhow!("压缩包内没有文件"));
    }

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
    const ACCESS_FILE: &str = "access.ndjson";
    const ERRORS_FILE: &str = "errors.ndjson";
    let mut access = BufWriter::new(std::fs::File::create(out.join(ACCESS_FILE))?);
    let mut errors = BufWriter::new(std::fs::File::create(out.join(ERRORS_FILE))?);
    let mut summary = parse(
        &files,
        &rules,
        emit,
        |index, row| write_row(&mut access, AccessRow::new(&row, &evidence_files[index])?),
        |index, rows| {
            #[derive(Serialize)]
            struct ErrorEvent<'a> {
                #[serde(flatten)]
                row: error_scan::ErrorRow,
                source_path: &'a str,
            }
            for row in rows {
                write_row(
                    &mut errors,
                    ErrorEvent {
                        row,
                        source_path: &evidence_files[index],
                    },
                )?;
            }
            Ok(())
        },
    )?;
    access.flush()?;
    errors.flush()?;

    for (report, path) in summary.files.iter_mut().zip(&evidence_files) {
        report["source_path"] = json!(path);
        if let Some(id) = report["rule"]["id"].as_i64().filter(|id| *id < 0) {
            report["customRuleId"] = json!(-id);
            report["rule"]["id"] = json!(-id);
        }
    }
    let mut manifest = serde_json::to_value(summary)?;
    manifest["name"] = json!(name);
    manifest["schemaVersion"] = json!(1);
    manifest["module"] = json!("middleware");
    manifest["ruleset"] = json!("builtin-v1");
    if let Some((version, hash, custom_enabled)) = snapshot {
        if custom_enabled {
            manifest["ruleset"] = json!("snapshot-v1");
        }
        manifest["ruleVersion"] = json!(version);
        manifest["ruleSha256"] = json!(hash);
    }
    manifest["accessFile"] = json!(ACCESS_FILE);
    manifest["errorsFile"] = json!(ERRORS_FILE);
    manifest["evidenceFiles"] = json!(evidence_files);
    std::fs::write(
        out.join("manifest.tmp"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    std::fs::rename(out.join("manifest.tmp"), out.join("manifest.json"))?;
    guard.commit();
    Ok(())
}

fn write_row(output: &mut impl Write, row: impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *output, &row)?;
    output.write_all(b"\n")?;
    Ok(())
}

#[derive(Serialize)]
struct AccessRow<'a> {
    time: i64,
    source_ip: &'a str,
    source_port: Option<i64>,
    method: &'a str,
    uri: &'a str,
    status: Option<i64>,
    request_size: Option<i64>,
    response_size: Option<i64>,
    response_time: Option<i64>,
    refer: Option<&'a str>,
    user_agent: Option<&'a str>,
    middleware_type: &'a str,
    xff: Option<&'a str>,
    source_path: &'a str,
}

impl<'a> AccessRow<'a> {
    fn new(row: &'a parser::AccessLog, source_path: &'a str) -> Result<Self> {
        let text = std::str::from_utf8;
        Ok(Self {
            time: row.time,
            source_ip: &row.source_ip,
            source_port: row.source_port,
            method: &row.method,
            uri: text(&row.uri)?,
            status: row.status,
            request_size: row.request_size,
            response_size: row.response_size,
            response_time: row.response_time,
            refer: row.refer.as_deref().map(text).transpose()?,
            user_agent: row.user_agent.as_deref().map(text).transpose()?,
            middleware_type: &row.middleware_type,
            xff: row.xff.as_deref().map(text).transpose()?,
            source_path,
        })
    }
}

#[cfg(test)]
mod w3c_tests {
    use super::*;
    use crate::services::middleware::db;

    fn w3c_rule() -> parser::MatchedRule {
        parser::MatchedRule {
            id: 1,
            name: "IIS W3C（动态列）".into(),
            middleware_type: "iis".into(),
            pattern: r#"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} "#.into(),
            field_map: "{}".into(),
            time_format: "iis_w3c".into(),
            detect_keyword: Some("#Fields:".into()),
            priority: 4,
            enabled: true,
        }
    }

    /// IIS 真实形态：CRLF + #Software/#Fields 头 + #Fields 中途变化 + 列数不齐行
    #[test]
    fn w3c_fields_directive_midstream_and_column_mismatch() {
        let content = concat!(
            "#Software: Microsoft Internet Information Services 8.5\r\n",
            "#Fields: date time c-ip cs-method cs-uri-stem sc-status\r\n",
            "2026-10-13 10:00:01 1.2.3.4 GET /a.aspx 200\r\n",
            "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status sc-bytes\r\n",
            "2026-10-13 10:00:02 5.6.7.8 POST /b.aspx x=1 500 1024\r\n",
            "2026-10-13 10:00:03 short line\r\n",
        );
        let tmp = std::env::temp_dir().join(format!("tracelens_w3c_{}", std::process::id()));
        let _guard_tmp = crate::testutil::TempRoot::adopt(tmp.clone());
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let mut conn = db::create_for_import(&tmp).unwrap();
        let reader = parser::UniversalLines::new(std::io::Cursor::new(content.as_bytes()));
        let (lines, parsed) = parse_w3c_into(reader, &w3c_rule(), "t.log", |row| {
            db::insert_logs(&mut conn, &[row])?;
            Ok(())
        })
        .unwrap();
        assert_eq!(lines, 3, "3 条数据行（头行不计）");
        assert_eq!(parsed, 2, "列数不齐行跳过");

        let (ip, uri): (String, Vec<u8>) = conn
            .query_row(
                "SELECT 源IP, URI FROM MiddlewareAccessLog WHERE 状态码=500",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(ip, "5.6.7.8");
        assert_eq!(
            String::from_utf8_lossy(&uri),
            "/b.aspx?x=1",
            "uri_query≠- 应拼接"
        );
        drop(conn);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
