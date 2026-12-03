//! Linux 主机工件：批次目录内 result.linux 的按需读取（进程链还原）

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::services::middleware::detector;
use crate::services::proc_tree::{self, Node};
use crate::services::snapshot::{self, Source};

const PROCESS_SHARD: &str = "events/ln_process.jsonl";
const HOST_SHARD: &str = "events/ln_host.jsonl";
const RANSOM_SHARD: &str = "snapshots/ln_ransom.jsonl";

/// 找到批次内的采集数据文件（*.linux / *.json，含 ProcessesInfo 类别的第一个）
/// 注意排除 meta.json（其 bySource 里也含 "ProcessesInfo" 字面量）
fn find_data_file(batch_dir: &Path, category: &str) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for e in walkdir::WalkDir::new(batch_dir)
        .max_depth(3)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !e.file_type().is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if name == "meta.json" {
            continue;
        }
        if name.ends_with(".linux") || name.ends_with(".json") {
            candidates.push(e.path().to_path_buf());
        }
    }
    // .linux 采集文件优先
    candidates.sort_by_key(|c| !c.extension().map(|e| e == "linux").unwrap_or(false));
    let token = format!("\"{category}\"");
    for c in candidates {
        if std::fs::metadata(&c)
            .map(|m| m.len() > 128 * 1024 * 1024)
            .unwrap_or(false)
        {
            continue; // 超大文件跳过（防御）
        }
        let text = detector::decode_bytes(&std::fs::read(&c).unwrap_or_default());
        if text.contains(&token) {
            // Host provenance requires the category itself, not a matching string in another record.
            if category == "HostInfo" && !serde_json::from_str::<Value>(&text)
                .is_ok_and(|value| value[category].is_array()) {
                continue;
            }
            return Some(c);
        }
    }
    None
}

pub fn inspection_root(batch_dir: &Path) -> std::borrow::Cow<'_, Path> {
    snapshot::parser_evidence_root(batch_dir, "linux", "linux.ndjson")
}

pub fn snapshot_source(batch_dir: &Path, kind: &str) -> Result<Source> {
    let root = inspection_root(batch_dir);
    let (collector, shard, category) = match kind {
        "process" => ("ln_process", PROCESS_SHARD, "ProcessesInfo"),
        "system" => ("ln_host", HOST_SHARD, "HostInfo"),
        "ransom" => ("ln_ransom", RANSOM_SHARD, ""),
        _ => return Err(anyhow!("未知工件类别：{kind}")),
    };
    if crate::services::tlsc::is_tlsc(&root) {
        return snapshot::tls_source(&root, collector, shard);
    }
    if kind == "ransom" {
        return Ok(Source::Unavailable);
    }
    Ok(find_data_file(&root, category).map(Source::Present).unwrap_or(Source::Unavailable))
}

/// Linux 进程链还原：ProcessesInfo（pid/ppid 在字段、content 为可执行路径）
/// TLSC 包（tlsc/1）走 ln_process 分片；旧 result.linux 走 ProcessesInfo 类别。
pub fn process_tree(batch_dir: &Path) -> Result<Value> {
    if crate::services::tlsc::is_tlsc(batch_dir) {
        return tlsc_process_tree(batch_dir);
    }
    let p = find_data_file(batch_dir, "ProcessesInfo")
        .ok_or_else(|| anyhow!("批次内未找到含 ProcessesInfo 的采集数据文件"))?;
    let text = detector::decode_bytes(&std::fs::read(&p).with_context(|| "读取采集数据失败")?);
    let v: Value = serde_json::from_str(&text).context("解析采集数据失败")?;
    let items = v
        .get("ProcessesInfo")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| anyhow!("ProcessesInfo 类别不存在"))?;

    let nodes: Vec<Node> = items
        .iter()
        .filter_map(|it| {
            let pid = it
                .get("pid")
                .and_then(Value::as_str)?
                .trim()
                .parse::<i64>()
                .ok()?;
            if pid <= 0 {
                return None;
            }
            let ppid: i64 = it
                .get("ppid")
                .and_then(Value::as_str)
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0);
            let path = it
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_string();
            if path.is_empty() {
                return None;
            }
            Some(Node {
                pid,
                ppid,
                label: path.clone(),
                meta: it.clone(),
                risk: 0,
                risk_note: String::new(),
                children: Vec::new(),
            })
        })
        .collect();
    if nodes.is_empty() && !items.is_empty() {
        return Err(anyhow!("解析进程快照失败：没有有效的进程行"));
    }
    Ok(render_process_tree(nodes))
}

fn render_process_tree(nodes: Vec<Node>) -> Value {
    let (forest, total) = proc_tree::build(nodes);
    let mut flat = Vec::with_capacity(total);
    for r in &forest {
        proc_tree::flatten(r, 0, &mut flat);
    }
    let risky = flat
        .iter()
        .filter(|n| n["risk"].as_u64().unwrap_or(0) > 0)
        .count();
    json!({ "total": total, "roots": forest.len(), "risky": risky, "nodes": flat })
}

/// TLSC 包进程链：events/ln_process.jsonl（data.pid/ppid/exe||cmdline）
fn tlsc_process_tree(batch_dir: &Path) -> Result<Value> {
    let text = match std::fs::read_to_string(batch_dir.join(PROCESS_SHARD)) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let manifest = crate::services::tlsc::manifest_of(batch_dir).unwrap_or_default();
            if manifest["files"]
                .as_array()
                .is_some_and(|files| files.iter().any(|file| file["path"] == PROCESS_SHARD))
            {
                return Err(anyhow!("采集清单中的进程快照缺失"));
            }
            if manifest["collectors"].as_array().is_some_and(|collectors| {
                collectors.iter().any(|entry| {
                    entry["id"] == "ln_process" && entry["status"] == "empty" && entry["items"] == 0
                })
            }) {
                return Ok(render_process_tree(Vec::new()));
            }
            return Err(anyhow!("该采集包未提供进程快照"));
        }
        Err(error) => return Err(error).context("读取进程快照失败"),
    };
    let mut nodes: Vec<Node> = Vec::new();
    let num = |v: Option<&Value>| -> Option<i64> {
        v.and_then(|x| {
            x.as_i64()
                .or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))
        })
    };
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(data) = v.get("data") else { continue };
        let Some(pid) = num(data.get("pid")) else {
            continue;
        };
        if pid <= 0 {
            continue;
        }
        let ppid = num(data.get("ppid")).unwrap_or(0);
        let label = ["exe", "cmdline", "name"]
            .iter()
            .find_map(|k| {
                data.get(k)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default()
            .to_string();
        if label.is_empty() {
            continue;
        }
        nodes.push(Node {
            pid,
            ppid,
            label: label.clone(),
            meta: data.clone(),
            risk: 0,
            risk_note: String::new(),
            children: Vec::new(),
        });
    }
    if nodes.is_empty() && !text.trim().is_empty() {
        return Err(anyhow!("解析进程快照失败：没有有效的进程行"));
    }
    Ok(render_process_tree(nodes))
}

/// 勒索信清单：TLSC 包读 snapshots/ln_ransom.jsonl（legacy 包无此采集，返回空）
pub fn ransom_notes(batch_dir: &Path) -> Result<Value> {
    let text =
        std::fs::read_to_string(batch_dir.join("snapshots/ln_ransom.jsonl")).unwrap_or_default();
    let mut data: Vec<Value> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let d = v.get("data").cloned().unwrap_or(Value::Null);
        data.push(json!({
            "path": d.get("path"),
            "size": d.get("size"),
            "mtime": d.get("mtime"),
            "sha256": d.get("sha256"),
            "content": d.get("content"),
            // U3：envelope ts（毫秒）→ 秒，溯源锚点按钮用
            "ts": v.get("ts").and_then(Value::as_i64).map(|t| t / 1000),
        }));
    }
    let total = data.len() as i64;
    Ok(json!({ "total": total, "data": data }))
}

pub fn ransom_notes_from(path: Option<&Path>) -> Result<Value> {
    let rows = path.map(snapshot::ransom_rows).transpose()?.unwrap_or_default();
    let data: Vec<Value> = rows.iter().map(|row| {
        let evidence = &row["data"];
        json!({"path": evidence["path"], "size": evidence["size"], "mtime": evidence["mtime"],
            "sha256": evidence["sha256"], "content": evidence["content"], "ts": snapshot::ransom_time(row)})
    }).collect();
    Ok(json!({"total": data.len(), "data": data}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlsc_process_snapshot_distinguishes_unavailable_empty_and_invalid() {
        let root = std::env::temp_dir().join(format!("tl-linux-process-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("events")).unwrap();
        let _guard = crate::services::BatchDirGuard::new(root.clone());
        let manifest = root.join("manifest.json");
        let shard = root.join("events/ln_process.jsonl");

        std::fs::write(&manifest, r#"{"spec":"tlsc/1"}"#).unwrap();
        assert_eq!(
            process_tree(&root).unwrap_err().to_string(),
            "该采集包未提供进程快照"
        );

        std::fs::write(
            &manifest,
            r#"{"spec":"tlsc/1","collectors":[{"id":"ln_process","status":"empty","items":0}]}"#,
        )
        .unwrap();
        assert_eq!(process_tree(&root).unwrap()["total"], 0);

        std::fs::write(
            &manifest,
            r#"{"spec":"tlsc/1","files":[{"path":"events/ln_process.jsonl"}]}"#,
        )
        .unwrap();
        assert_eq!(
            process_tree(&root).unwrap_err().to_string(),
            "采集清单中的进程快照缺失"
        );
        std::fs::write(&shard, "\n").unwrap();
        assert_eq!(process_tree(&root).unwrap()["total"], 0);
        std::fs::write(&shard, "{invalid JSON}").unwrap();
        assert!(process_tree(&root)
            .unwrap_err()
            .to_string()
            .contains("解析进程快照失败"));
    }

    #[test]
    fn tlsc_process_tree_uses_nonempty_fallback_labels() {
        let root = std::env::temp_dir().join(format!("tl-linux-process-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("events")).unwrap();
        let _guard = crate::services::BatchDirGuard::new(root.clone());
        std::fs::write(root.join("manifest.json"), r#"{"spec":"tlsc/1"}"#).unwrap();
        std::fs::write(
            root.join("events/ln_process.jsonl"),
            concat!(
                r#"{"data":{"pid":1,"exe":"/sbin/init"}}"#,
                "\n",
                r#"{"data":{"pid":4,"ppid":1,"exe":"","cmdline":"","name":"worker"}}"#,
            ),
        )
        .unwrap();

        let tree = process_tree(&root).unwrap();
        assert_eq!(tree["total"], 2);
        assert_eq!(tree["roots"], 1);
        assert_eq!(tree["nodes"][1]["ppid"], 1);
        assert_eq!(tree["nodes"][1]["label"], "worker");
    }
}
