//! 内存取证模块（Q4，vol3 JSONL 接入）：volatility3 `-r jsonl` 输出（pslist/netscan/malfind/
//! dlllist/cmdline 等）→ 批次 data/memory/<uuid>/mem.db（memory_event 表）。
//! 解析按「字段签名」判定 kind，未知列宽容保留原文；与 Windows 快照工件做两类差集分析
//! （pslist×sys_process 隐藏进程嫌疑 / netscan×sys_netstat 历史连接锚点）。

pub mod analysis;
pub mod db;
pub mod query;

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::io::BufRead as _;
use std::path::PathBuf;

pub fn memory_dir() -> PathBuf {
    crate::data_dir().join("memory")
}

const MAX_UPLOAD: u64 = 4 * 1024 * 1024 * 1024;

/// 统一事件模型（vol3 各插件字段归一）
#[derive(Debug, Clone, serde::Serialize)]
pub struct MemoryEvent {
    /// pslist / netscan / malfind / dlllist / cmdline / other
    pub kind: String,
    /// unix 秒（CreateTime/Created 解析，缺失为 0——内存态常无时间线索）
    pub time: i64,
    pub pid: Option<i64>,
    pub ppid: Option<i64>,
    pub process: Option<String>,
    pub proto: Option<String>,
    pub local_addr: Option<String>,
    pub local_port: Option<i64>,
    pub foreign_addr: Option<String>,
    pub foreign_port: Option<i64>,
    pub state: Option<String>,
    /// malfind：保护属性（RWX/PAGE_EXECUTE_READ 等）
    pub protection: Option<String>,
    /// malfind：特征标注（MZ 头/PE 头/函数序言等）
    pub notes: Option<String>,
    /// 原始 JSON 行（证据保全，截断）
    pub content: String,
    /// 人读摘要
    pub summary: String,
}

/// vol3 jsonl 行 → 事件（字段签名判定 kind；未识别但有 PID 的行按 other 保全）
pub fn parse_line(line: &str) -> Option<MemoryEvent> {
    let obj: Value = serde_json::from_str(line.trim_end_matches(['\r'])).ok()?;
    if !obj.is_object() {
        return None;
    }
    let s = |k: &str| obj.get(k).and_then(Value::as_str).map(String::from);
    let n = |k: &str| {
        obj.get(k).and_then(|v| {
            v.as_i64().or_else(|| v.as_str().and_then(|x| x.parse().ok()))
        })
    };
    let time = parse_vol3_time(s("CreateTime").or_else(|| s("Created")).or_else(|| s("ExitTime")).as_deref());
    let content: String = line.chars().take(4000).collect();
    // 字段签名（vol3 PascalCase 列名，随版本浮动按特征组合判定）
    let (kind, ev) = if obj.get("Start VPN").is_some() && obj.get("Protection").is_some() {
        let notes = s("File output").or_else(|| s("Notes")).unwrap_or_default();
        (
            "malfind",
            MemoryEvent {
                kind: "malfind".into(),
                time,
                pid: n("PID"),
                ppid: None,
                process: s("Process"),
                proto: None, local_addr: None, local_port: None,
                foreign_addr: None, foreign_port: None, state: None,
                protection: s("Protection"),
                notes: if notes.is_empty() { None } else { Some(notes.clone()) },
                content,
                summary: format!(
                    "注入嫌疑 {}({}) {} {}",
                    s("Process").unwrap_or_default(),
                    n("PID").unwrap_or(0),
                    s("Protection").unwrap_or_default(),
                    notes
                ),
            },
        )
    } else if obj.get("Proto").is_some() && obj.get("LocalAddr").is_some() {
        (
            "netscan",
            MemoryEvent {
                kind: "netscan".into(),
                time,
                pid: n("PID"),
                ppid: None,
                process: s("Owner").or_else(|| s("Process")),
                proto: s("Proto"),
                local_addr: s("LocalAddr"),
                local_port: n("LocalPort"),
                foreign_addr: s("ForeignAddr"),
                foreign_port: n("ForeignPort"),
                state: s("State"),
                protection: None, notes: None,
                content,
                summary: format!(
                    "{} {}:{} → {}:{} {}",
                    s("Proto").unwrap_or_default(),
                    s("LocalAddr").unwrap_or_default(),
                    n("LocalPort").unwrap_or(0),
                    s("ForeignAddr").unwrap_or_default(),
                    n("ForeignPort").unwrap_or(0),
                    s("State").unwrap_or_default()
                ),
            },
        )
    } else if obj.get("ImageFileName").is_some() || (obj.get("PID").is_some() && obj.get("PPID").is_some()) {
        (
            "pslist",
            MemoryEvent {
                kind: "pslist".into(),
                time,
                pid: n("PID"),
                ppid: n("PPID"),
                process: s("ImageFileName"),
                proto: None, local_addr: None, local_port: None,
                foreign_addr: None, foreign_port: None, state: None,
                protection: None, notes: None,
                content,
                summary: format!(
                    "进程 {} pid={} ppid={}",
                    s("ImageFileName").unwrap_or_default(),
                    n("PID").unwrap_or(0),
                    n("PPID").unwrap_or(0)
                ),
            },
        )
    } else if obj.get("CommandLine").is_some() || obj.get("Args").is_some() {
        let cmd = s("CommandLine").or_else(|| s("Args")).unwrap_or_default();
        let cmd_disp: String = cmd.chars().take(120).collect();
        (
            "cmdline",
            MemoryEvent {
                kind: "cmdline".into(),
                time,
                pid: n("PID"),
                ppid: None,
                process: s("Process").or_else(|| s("ImageFileName")),
                proto: None, local_addr: None, local_port: None,
                foreign_addr: None, foreign_port: None, state: None,
                protection: None, notes: None,
                content,
                summary: format!("命令行 {}({})：{}", s("Process").or_else(|| s("ImageFileName")).unwrap_or_default(), n("PID").unwrap_or(0), cmd_disp),
            },
        )
    } else if obj.get("PID").is_some() {
        // dlllist 及未知插件：保全原文，按 other 归档（可按 content 检索）
        (
            "other",
            MemoryEvent {
                kind: "other".into(),
                time,
                pid: n("PID"),
                ppid: None,
                process: s("Name").or_else(|| s("Process")),
                proto: None, local_addr: None, local_port: None,
                foreign_addr: None, foreign_port: None, state: None,
                protection: None, notes: None,
                content,
                summary: s("Name").or_else(|| s("Process")).unwrap_or_else(|| format!("pid={}（未知插件行）", n("PID").unwrap_or(0))),
            },
        )
    } else {
        return None;
    };
    Some(ev).filter(|_| !kind.is_empty()).map(|mut e| {
        e.kind = kind.to_string();
        e
    })
}

/// vol3 时间串解析：RFC3339（2024-05-01T12:00:00.000000+00:00）或
/// 空格变体（"2024-05-01 12:00:00.000000+00:00" / 无时区按 UTC——vol3 输出即 UTC）
fn parse_vol3_time(t: Option<&str>) -> i64 {
    let Some(t) = t.filter(|x| !x.is_empty() && *x != "N/A") else {
        return 0;
    };
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(t) {
        return dt.timestamp();
    }
    let with_tz = t.replacen(' ', "T", 1);
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&with_tz) {
        return dt.timestamp();
    }
    // 无时区：按 UTC 解释（vol3 内部一律 UTC 渲染）
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(n) = chrono::NaiveDateTime::parse_from_str(t, fmt) {
            return n.and_utc().timestamp();
        }
    }
    0
}

/// 上传编排：解压（复用中间件 archive）→ 逐文件逐行 JSONL 解析 → 入库 → meta
pub fn process_with<F: FnMut(&str, u32, &str)>(src_path: &str, mut emit: F) -> Result<Value> {
    let src = std::path::Path::new(src_path);
    let meta = std::fs::metadata(src).with_context(|| format!("读取上传文件失败 {src_path}"))?;
    if !meta.is_file() {
        return Err(anyhow!("不是普通文件：{src_path}"));
    }
    if meta.len() > MAX_UPLOAD {
        return Err(anyhow!("文件超过 4GB 上限"));
    }
    let ext = src
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let orig_name = src.file_name().and_then(|n| n.to_str()).unwrap_or("upload").to_string();
    let batch_id = uuid::Uuid::new_v4().simple().to_string();
    let batch_dir = memory_dir().join(&batch_id);
    std::fs::create_dir_all(&batch_dir)?;

    // GA-D4：失败清理守卫——任何 ? 提前返回/panic 时整体删除批次目录（不留幽灵批次；连接在守卫后声明，先于守卫释放）
    let batch_guard = crate::services::BatchDirGuard::new(batch_dir.clone());

    emit("decompress", 5, &format!("正在处理 {orig_name}"));
    let files: Vec<PathBuf> = match ext.as_str() {
        "zip" | "gz" => crate::services::middleware::archive::extract(src, &batch_dir)?,
        "txt" | "log" | "json" | "jsonl" | "" => {
            vec![crate::services::middleware::archive::copy_plain(src, &batch_dir)?]
        }
        _ => return Err(anyhow!("不支持的文件类型 .{ext}（支持 zip/gz/txt/log/json/jsonl）")),
    };
    if files.is_empty() {
        return Err(anyhow!("压缩包内没有文件"));
    }

    // 解析：逐文件逐行流式（GA-D1：整文件读 → BufReader 行流式 + 分块落库——
    // 单条目解压上限 8GB，整文件读入在 GB 级 JSONL 上直接 OOM）
    const CHUNK: usize = 5000;
    let mut conn = db::create_for_import(&batch_dir)?;
    let mut chunk: Vec<MemoryEvent> = Vec::with_capacity(CHUNK);
    let mut file_reports = Vec::new();
    let mut total: u64 = 0;
    let mut skipped_lines: u64 = 0;
    let mut by_kind = std::collections::BTreeMap::new();
    for (i, f) in files.iter().enumerate() {
        let fname = f.file_name().and_then(|n| n.to_str()).unwrap_or("?").to_string();
        emit("parse", 10 + (75 * i as u32) / files.len() as u32, &format!("正在解析 {fname}"));
        let file = std::fs::File::open(f).with_context(|| format!("读取 {fname} 失败"))?;
        let mut n = 0u64;
        let mut bad = 0u64;
        // 行级 decode_bytes 与整文件解码同义：UTF-8/GB18030 续字节均不含 \n，按字节断行不截多字节字符
        for line in std::io::BufReader::new(file).split(b'\n') {
            let raw = line.with_context(|| format!("读取 {fname} 失败"))?;
            let text = crate::services::middleware::detector::decode_bytes(&raw);
            let text = text.trim_end_matches('\r');
            if text.trim().is_empty() {
                continue;
            }
            match parse_line(text) {
                Some(ev) => {
                    n += 1;
                    *by_kind.entry(ev.kind.clone()).or_insert(0u64) += 1;
                    chunk.push(ev);
                    if chunk.len() >= CHUNK {
                        db::insert_events(&mut conn, &chunk)?;
                        chunk.clear();
                    }
                }
                None => bad += 1,
            }
        }
        skipped_lines += bad;
        total += n;
        file_reports.push(json!({ "file": fname, "events": n, "skippedLines": bad }));
    }
    if !chunk.is_empty() {
        db::insert_events(&mut conn, &chunk)?;
    }
    if total == 0 {
        return Err(anyhow!("未解析出任何 vol3 JSONL 事件（行需为 JSON 且含 PID 等特征字段；采集命令示例：vol.py -f mem.raw pslist -r jsonl）"));
    }
    db::finalize(&conn)?;
    drop(conn);
    let (min_t, max_t) = {
        let conn = db::open_readonly(&batch_dir)?;
        conn.query_row(
            "SELECT MIN(time), MAX(time) FROM memory_event WHERE time > 0",
            [],
            |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
        )
        .unwrap_or((0, 0))
    };
    let summary = json!({
        "id": batch_id,
        "name": orig_name,
        "uploadedAt": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "files": file_reports,
        "totalEvents": total,
        "byKind": by_kind,
        "skippedLines": skipped_lines,
        "timeRange": [min_t, max_t],
    });
    std::fs::write(batch_dir.join("meta.json"), serde_json::to_vec_pretty(&summary)?)?;
    log::info!("内存取证批次完成：{orig_name} → {batch_id}（{total} 条）");
    emit("done", 100, &format!("完成：入库 {total} 条"));
    batch_guard.commit();
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_kinds_and_time() {
        let ps = parse_line(r#"{"PID": 4, "PPID": 1, "ImageFileName": "System", "CreateTime": "2026-10-24 10:00:00.000000+00:00"}"#).unwrap();
        assert_eq!(ps.kind, "pslist");
        assert_eq!(ps.process.as_deref(), Some("System"));
        assert!(ps.time > 0, "CreateTime 应解析（实际 {}）", ps.time);
        let mf = parse_line(r#"{"PID": 1234, "Process": "svchost.exe", "Start VPN": "0x7ff000", "End VPN": "0x7ff100", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 1, "File output": "MZ header", "Hexdump": "4d5a"}"#).unwrap();
        assert_eq!(mf.kind, "malfind");
        assert!(mf.summary.contains("注入嫌疑"));
        assert!(mf.notes.as_deref().unwrap().contains("MZ"));
        let ns = parse_line(r#"{"Proto": "Tcp", "LocalAddr": "10.0.0.5", "LocalPort": 49152, "ForeignAddr": "203.0.113.9", "ForeignPort": 4444, "State": "ESTABLISHED", "PID": 1234, "Owner": "evil.exe", "Created": "2026-10-24T10:05:00.000000+00:00"}"#).unwrap();
        assert_eq!(ns.kind, "netscan");
        assert_eq!(ns.foreign_addr.as_deref(), Some("203.0.113.9"));
        assert_eq!(ns.process.as_deref(), Some("evil.exe"));
        assert!(ns.time > 0);
        let dl = parse_line(r#"{"PID": 1234, "Base": "0x7ff...", "Size": 4096, "Name": "ws2_32.dll"}"#).unwrap();
        assert_eq!(dl.kind, "other");
        // 非 JSON / 无 PID 行跳过
        assert!(parse_line("hello world").is_none());
        assert!(parse_line(r#"{"foo": 1}"#).is_none());
    }

    #[test]
    fn time_variants() {
        assert_eq!(parse_vol3_time(None), 0);
        assert_eq!(parse_vol3_time(Some("N/A")), 0);
        assert!(parse_vol3_time(Some("2026-10-24 10:00:00.000000+00:00")) > 0);
        assert!(parse_vol3_time(Some("2026-10-24T10:00:00Z")) > 0);
        assert!(parse_vol3_time(Some("2026-10-24 10:00:00")) > 0, "无时区按 UTC");
    }
}
