//! Windows 主机工件：批次目录内快照 JSON 的按需读取（无需重新上传）
//! 进程链还原（process_info.json）+ 网络连接/服务/浏览器历史/系统信息

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::services::middleware::detector;
use crate::services::proc_tree::{self, Node};
use crate::services::snapshot::{self, Source};

/// 工件类别 → 批次内文件名
fn artifact_file(kind: &str) -> Option<&'static str> {
    match kind {
        "process" => Some("process_info.json"),
        "network" => Some("network_connections.json"),
        "service" => Some("Services.json"),
        "browser" => Some("BrowseHistory.json"),
        "system" => Some("SystemInformation.json"),
        _ => None,
    }
}

fn item_path(batch_dir: &Path, file_name: &str) -> Option<PathBuf> {
    // 批次内文件在子目录时按文件名搜一遍（zip 可能带目录结构）
    let mut path: Option<PathBuf> = None;
    if batch_dir.join(file_name).is_file() {
        path = Some(batch_dir.join(file_name));
    } else {
        for e in walkdir::WalkDir::new(batch_dir).max_depth(3).into_iter().filter_map(|e| e.ok()) {
            if e.file_name().to_string_lossy().eq_ignore_ascii_case(file_name) {
                path = Some(e.path().to_path_buf());
                break;
            }
        }
    }
    path
}

pub(crate) fn read_items(batch_dir: &Path, file_name: &str) -> Result<Vec<Value>> {
    let p = item_path(batch_dir, file_name)
        .ok_or_else(|| anyhow!("批次内未找到 {file_name}（该上传包可能不含此快照）"))?;
    let text = detector::decode_bytes(&std::fs::read(&p).with_context(|| format!("读取 {file_name} 失败"))?);
    let v: Value = serde_json::from_str(&text).with_context(|| format!("解析 {file_name} 失败"))?;
    Ok(v
        .as_object()
        .and_then(|o| o.values().find(|x| x.is_array()))
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default())
}

pub fn snapshot_source(batch_dir: &Path, kind: &str) -> Result<Source> {
    let evidence = super::evidence_root(batch_dir);
    if crate::services::tlsc::is_tlsc(&evidence) {
        let (collector, rel) = tls_shard(kind).ok_or_else(|| anyhow!("未知工件类别：{kind}"))?;
        return snapshot::tls_source(&evidence, collector, rel);
    }
    if kind == "ransom" {
        return Ok(Source::Unavailable);
    }
    let file = artifact_file(kind).ok_or_else(|| anyhow!("未知工件类别：{kind}"))?;
    Ok(item_path(&evidence, file).map(Source::Present).unwrap_or(Source::Unavailable))
}

/// 通用工件列表：任意字段包含 q 即命中，服务端分页（浏览器历史 4 万+ 条）
pub fn list(batch_dir: &Path, kind: &str, page: i64, per_page: i64, q: &str) -> Result<Value> {
    let evidence = super::evidence_root(batch_dir);
    let batch_dir = evidence.as_ref();
    if crate::services::tlsc::is_tlsc(batch_dir) {
        return tlsc_list(batch_dir, kind, page, per_page, q);
    }
    if kind == "ransom" {
        // 勒索信仅 TLSC 新采集器采集；legacy 包恒为空
        return Ok(json!({ "total": 0, "data": [], "file": "-", "available": false }));
    }
    let file = artifact_file(kind).ok_or_else(|| anyhow!("未知工件类别：{kind}"))?;
    let items = read_items(batch_dir, file)?;
    let q_lower = q.to_lowercase();
    let hit: Vec<&Value> = items
        .iter()
        .filter(|it| {
            q_lower.is_empty()
                || it
                    .as_object()
                    .map(|o| {
                        o.values().any(|v| {
                            v.as_str().map(|s| s.to_lowercase().contains(&q_lower)).unwrap_or(false)
                        })
                    })
                    .unwrap_or(false)
        })
        .collect();
    let total = hit.len() as i64;
    let start = ((page - 1) * per_page).max(0) as usize;
    let data: Vec<Value> = hit.into_iter().skip(start).take(per_page as usize).cloned().collect();
    Ok(json!({ "total": total, "data": data, "file": file }))
}

/// 进程链还原：process_info.json → 风险标记森林
pub fn process_tree(batch_dir: &Path) -> Result<Value> {
    let evidence = super::evidence_root(batch_dir);
    let batch_dir = evidence.as_ref();
    if crate::services::tlsc::is_tlsc(batch_dir) {
        return tlsc_process_tree(batch_dir);
    }
    let items = read_items(batch_dir, "process_info.json")?;
    let mut nodes: Vec<Node> = items
        .iter()
        .filter_map(|it| {
            let g = |k: &str| it.get(k);
            let pid = g("PID").and_then(Value::as_i64)?;
            let ppid = g("PPID").and_then(Value::as_i64).unwrap_or(0);
            let path = g("Path").and_then(Value::as_str).unwrap_or_default();
            let name = g("Name").and_then(Value::as_str).unwrap_or("");
            let label = if path.is_empty() { name.to_string() } else { path.to_string() };
            if label.is_empty() {
                return None;
            }
            Some(Node {
                pid,
                ppid,
                label,
                meta: it.clone(),
                risk: 0,
                risk_note: String::new(),
                children: Vec::new(),
            })
        })
        .collect();
    if nodes.is_empty() {
        if items.is_empty() {
            return Err(snapshot::Empty("进程快照为空").into());
        }
        return Err(anyhow!("进程快照为空"));
    }
    let (forest, total) = proc_tree::build(std::mem::take(&mut nodes));
    let mut flat = Vec::with_capacity(total);
    for r in &forest {
        proc_tree::flatten(r, 0, &mut flat);
    }
    let risky = flat.iter().filter(|n| n["risk"].as_u64().unwrap_or(0) > 0).count();
    Ok(json!({ "total": total, "roots": forest.len(), "risky": risky, "nodes": flat }))
}

// ---------- TLSC（tlsc/1）包适配：snapshots 分片 → 旧工件字段名（前端零改动） ----------

/// None means the manifest explicitly recorded a successful empty collection.
pub(super) fn read_tlsc_snapshot(batch_dir: &Path, collector: &str, rel: &str) -> Result<Option<String>> {
    match std::fs::read_to_string(batch_dir.join(rel)) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let manifest = crate::services::tlsc::manifest_of(batch_dir).unwrap_or_default();
            if manifest["files"].as_array().is_some_and(|files| {
                files.iter().any(|file| file["path"] == rel)
            }) {
                return Err(anyhow!("采集清单中的快照缺失：{rel}"));
            }
            if manifest["collectors"].as_array().is_some_and(|collectors| {
                collectors.iter().any(|entry| {
                    entry["id"] == collector && entry["status"] == "empty" && entry["items"] == 0
                })
            }) {
                return Ok(None);
            }
            Err(anyhow!("读取 {rel} 失败（该采集包可能不含此快照）"))
        }
        Err(error) => Err(error).with_context(|| format!("读取 {rel} 失败")),
    }
}

fn tlsc_rows(text: &str, rel: &str) -> Result<Vec<Value>> {
    let rows: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    if rows.is_empty() && !text.trim().is_empty() {
        return Err(anyhow!("解析 {rel} 失败"));
    }
    Ok(rows)
}

fn fmt_local(unix: Option<i64>) -> String {
    use chrono::TimeZone;
    unix
        .and_then(|t| chrono::Local.timestamp_opt(t, 0).single())
        .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

/// 快照行 → 旧工件字段名映射
fn tlsc_map_row(kind: &str, row: &Value) -> Option<Value> {
    let d = row.get("data")?;
    let s = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or_default();
    let n = |k: &str| d.get(k).and_then(Value::as_i64);
    let ts = row.get("ts").and_then(Value::as_str).and_then(crate::services::tlsc::parse_ts_unix);
    match kind {
        "network" => Some(json!({
            "Protocol": match s("proto") { "tcp4" => "TCPv4", "tcp6" => "TCPv6", "udp4" => "UDPv4", "udp6" => "UDPv6", p => p },
            "LocalAddress": s("local_addr"), "LocalPort": n("local_port"),
            "RemoteAddress": s("remote_addr"), "RemotePort": n("remote_port"),
            "State": s("state"), "ProcessName": s("image"), "ImagePath": s("image"), "PID": n("pid"),
        })),
        "service" => Some(json!({
            "Name": s("name"), "DisplayName": s("display"),
            "ServiceType": s("service_type"), "StartType": s("start"),
            "ImagePath": s("image_path"), "InstallTime": fmt_local(ts),
        })),
        "browser" => (row.get("type").and_then(Value::as_str) == Some("sys_browser.visit")).then(|| json!({
            "Time": fmt_local(ts), "AccessBrowserName": s("browser"),
            "User": s("user"), "URL": s("url"), "Title": s("title"),
        })),
        _ => None,
    }
}

fn tls_shard(kind: &str) -> Option<(&'static str, &'static str)> {
    Some(match kind {
        "network" => ("sys_netstat", "snapshots/sys_netstat.jsonl"),
        "service" => ("sys_service", "snapshots/sys_service.jsonl"),
        "browser" => ("sys_browser", "snapshots/sys_browser.jsonl"),
        "system" => ("sys_info", "snapshots/sys_info.jsonl"),
        "ransom" => ("win_ransom", "snapshots/win_ransom.jsonl"),
        "process" => ("sys_process", "snapshots/sys_process.jsonl"),
        _ => return None,
    })
}

fn tlsc_list(batch_dir: &Path, kind: &str, page: i64, per_page: i64, q: &str) -> Result<Value> {
    let (collector, rel) = tls_shard(kind).filter(|_| kind != "process")
        .ok_or_else(|| anyhow!("未知工件类别：{kind}"))?;
    let Some(text) = read_tlsc_snapshot(batch_dir, collector, rel)? else {
        return Ok(json!({ "total": 0, "data": [], "file": rel }));
    };
    // 勒索信：envelope data → 旧工件风格字段（Path/Size/Time/Sha256/Content）
    if kind == "ransom" {
        let items: Vec<Value> = tlsc_rows(&text, rel)?
            .iter()
            .map(|r| {
                let d = r.get("data").cloned().unwrap_or(Value::Null);
                json!({
                    "Path": d.get("path"),
                    "Size": d.get("size"),
                    "Time": d.get("mtime"),
                    "MtimeTs": d.get("mtime_ts"),
                    "Sha256": d.get("sha256"),
                    "Content": d.get("content"),
                })
            })
            .collect();
        let q_lower = q.to_lowercase();
        let hit: Vec<&Value> = items
            .iter()
            .filter(|it| {
                q_lower.is_empty()
                    || [it["Path"].as_str(), it["Sha256"].as_str(), it["Content"].as_str()]
                        .iter()
                        .any(|v| v.map(|s| s.to_lowercase().contains(&q_lower)).unwrap_or(false))
            })
            .collect();
        let total = hit.len() as i64;
        let start = ((page - 1) * per_page).max(0) as usize;
        let data: Vec<Value> = hit.into_iter().skip(start).take(per_page as usize).cloned().collect();
        return Ok(json!({ "total": total, "data": data, "file": rel }));
    }
    // 系统信息为单行 envelope 快照（sys_info.jsonl），直接整包展示
    if kind == "system" {
        let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        if line.is_empty() {
            return Err(snapshot::Empty("解析 sys_info.jsonl 失败").into());
        }
        let v: Value = serde_json::from_str(line).with_context(|| "解析 sys_info.jsonl 失败")?;
        let data = v.get("data").cloned().unwrap_or(v);
        return Ok(json!({ "total": 1, "data": [data], "file": rel }));
    }
    let items: Vec<Value> = tlsc_rows(&text, rel)?
        .iter()
        .filter_map(|r| tlsc_map_row(kind, r))
        .collect();
    let q_lower = q.to_lowercase();
    let hit: Vec<&Value> = items
        .iter()
        .filter(|it| {
            q_lower.is_empty()
                || it.as_object().map(|o| o.values().any(|v| v.as_str().map(|s| s.to_lowercase().contains(&q_lower)).unwrap_or(false) || v.as_i64().map(|n| n.to_string().contains(&q_lower)).unwrap_or(false))).unwrap_or(false)
        })
        .collect();
    let total = hit.len() as i64;
    let start = ((page - 1) * per_page).max(0) as usize;
    let data: Vec<Value> = hit.into_iter().skip(start).take(per_page as usize).cloned().collect();
    Ok(json!({ "total": total, "data": data, "file": rel }))
}

/// TLSC 进程链：snapshots/sys_process.jsonl
fn tlsc_process_tree(batch_dir: &Path) -> Result<Value> {
    let (collector, rel) = tls_shard("process").expect("registered process snapshot");
    let Some(text) = read_tlsc_snapshot(batch_dir, collector, rel)? else {
        return Ok(json!({ "total": 0, "roots": 0, "risky": 0, "nodes": [] }));
    };
    let rows = tlsc_rows(&text, rel)?;
    let mut nodes: Vec<Node> = Vec::new();
    for row in &rows {
        let Some(d) = row.get("data") else { continue };
        let num = |k: &str| d.get(k).and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())));
        let Some(pid) = num("pid") else { continue };
        if pid <= 0 {
            continue;
        }
        let ppid = num("ppid").unwrap_or(0);
        let s = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or_default();
        let exe = s("exe");
        let name = s("name");
        let label = if exe.is_empty() { name.to_string() } else { exe.to_string() };
        if label.is_empty() {
            continue;
        }
        nodes.push(Node {
            pid,
            ppid,
            label: label.clone(),
            meta: json!({
                "PID": pid, "PPID": ppid, "Name": name, "Path": exe, "CommandLine": s("cmdline"),
                "User": s("user"),
                "Time": fmt_local(row.get("ts").and_then(Value::as_str).and_then(crate::services::tlsc::parse_ts_unix)),
            }),
            risk: 0,
            risk_note: String::new(),
            children: Vec::new(),
        });
    }
    if nodes.is_empty() {
        if rows.is_empty() {
            return Err(snapshot::Empty("进程快照为空").into());
        }
        return Err(anyhow!("进程快照为空"));
    }
    let (forest, total) = proc_tree::build(std::mem::take(&mut nodes));
    let mut flat = Vec::with_capacity(total);
    for r in &forest {
        proc_tree::flatten(r, 0, &mut flat);
    }
    let risky = flat.iter().filter(|n| n["risk"].as_u64().unwrap_or(0) > 0).count();
    Ok(json!({ "total": total, "roots": forest.len(), "risky": risky, "nodes": flat }))
}

#[cfg(test)]
mod ransom_tests {
    use super::*;

    #[test]
    fn ransom_artifact_tlsc_and_legacy() {
        let dir = std::env::temp_dir().join(format!("tl-ransom-art-{}", std::process::id()));
        let _guard_dir = crate::testutil::TempRoot::adopt(dir.clone());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("snapshots")).unwrap();
        std::fs::write(dir.join("manifest.json"), r#"{"spec":"tlsc/1"}"#).unwrap();
        std::fs::write(
            dir.join("snapshots/win_ransom.jsonl"),
            concat!(
                r#"{"ts":"2026-10-14T01:02:03.000Z","type":"win_ransom.note","data":{"path":"C:/x/HOW_TO_DECRYPT.txt","size":40,"mtime":"2026-10-14 01:02:03","mtime_ts":1760401323,"sha256":"ab12","content":"ENCRYPTED pay btc"}}"#,
                "\n",
            ),
        )
        .unwrap();

        let r = list(&dir, "ransom", 1, 50, "").unwrap();
        assert_eq!(r["total"], 1);
        assert_eq!(r["data"][0]["Path"], "C:/x/HOW_TO_DECRYPT.txt");
        assert_eq!(r["data"][0]["Time"], "2026-10-14 01:02:03");

        // 内容命中搜索
        let hit = list(&dir, "ransom", 1, 50, "pay btc").unwrap();
        assert_eq!(hit["total"], 1);
        let miss = list(&dir, "ransom", 1, 50, "nothit").unwrap();
        assert_eq!(miss["total"], 0);

        // legacy 包（无 manifest）→ 恒空不报错
        std::fs::remove_file(dir.join("manifest.json")).unwrap();
        let legacy = list(&dir, "ransom", 1, 50, "").unwrap();
        assert_eq!(legacy["total"], 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
