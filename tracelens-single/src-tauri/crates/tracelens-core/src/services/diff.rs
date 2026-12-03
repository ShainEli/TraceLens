//! 批次对比（A2）：同主机两次采集的"新增了什么"异常判据。
//! 按工件快照做名称键 diff（纯函数 `diff_sets` 可单测）：
//! Windows——进程/服务（快照工件，TLSC 与 legacy 双栈归一）、账户/计划任务（win.db 事件）；
//! Linux——进程/账户/服务（linux_event，TLSC 已归一旧 source）。

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// 名称键集合 diff：added = B 有 A 无（后采新增），removed = A 有 B 无（消失）
pub fn diff_sets(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Value {
    let added: Vec<Value> = b
        .iter()
        .filter(|(k, _)| !a.contains_key(*k))
        .map(|(k, v)| json!({ "key": k, "detail": v }))
        .collect();
    let removed: Vec<Value> = a
        .iter()
        .filter(|(k, _)| !b.contains_key(*k))
        .map(|(k, v)| json!({ "key": k, "detail": v }))
        .collect();
    let unchanged = a.keys().filter(|k| b.contains_key(*k)).count();
    json!({
        "added": added,
        "addedCount": 0, // 占位，调用方填充
        "removed": removed,
        "removedCount": 0,
        "unchanged": unchanged,
        "totalA": a.len(),
        "totalB": b.len(),
    })
}

fn finish_kinds(kinds: Vec<(&str, BTreeMap<String, String>, BTreeMap<String, String>)>) -> Value {
    let out: Vec<Value> = kinds
        .into_iter()
        .map(|(kind, a, b)| {
            let mut d = diff_sets(&a, &b);
            d["addedCount"] = json!(d["added"].as_array().map(|x| x.len()).unwrap_or(0));
            d["removedCount"] = json!(d["removed"].as_array().map(|x| x.len()).unwrap_or(0));
            let mut v = json!({ "kind": kind });
            if let (Some(obj), Some(payload)) = (v.as_object_mut(), d.as_object()) {
                for (k, val) in payload {
                    obj.insert(k.clone(), val.clone());
                }
            }
            v
        })
        .collect();
    json!({ "kinds": out })
}

// ---------- Windows ----------

fn read_items(batch_dir: &Path, file: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(batch_dir.join(file)).unwrap_or_default();
    serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|x| x.as_array().cloned())
        .unwrap_or_default()
}

fn tlsc_rows(batch_dir: &Path, rel: &str) -> Vec<Value> {
    std::fs::read_to_string(batch_dir.join(rel))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// 进程集合（key=映像路径/名称；value=pid 与命令行摘要）
/// pub 供 Q4 内存模块做 pslist×快照差集（隐藏进程嫌疑）复用
pub fn win_processes(batch_dir: &Path) -> BTreeMap<String, String> {
    let tlsc = crate::services::tlsc::is_tlsc(batch_dir);
    let items: Vec<Value> = if tlsc {
        tlsc_rows(batch_dir, "snapshots/sys_process.jsonl")
            .iter()
            .map(|r| r.get("data").cloned().unwrap_or(Value::Null))
            .collect()
    } else {
        read_items(batch_dir, "process_info.json")
    };
    win_process_items(items, tlsc)
}

fn win_process_items(items: Vec<Value>, tlsc: bool) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for it in items {
        let s = |k: &str| it.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        let n = |k: &str| it.get(k).and_then(Value::as_i64).map(|v| v.to_string()).unwrap_or_default();
        let (path, name, pid, cmd) = if tlsc { (s("exe"), s("name"), n("pid"), s("cmdline")) } else { (s("Path"), s("Name"), n("PID"), String::new()) };
        let key = if path.is_empty() { name.clone() } else { path };
        if key.is_empty() {
            continue;
        }
        let detail = if cmd.is_empty() { format!("pid={pid}") } else { format!("pid={pid} {cmd}") };
        m.insert(key, detail);
    }
    m
}

/// 服务集合（key=服务名）
fn win_services(batch_dir: &Path) -> BTreeMap<String, String> {
    let tlsc = crate::services::tlsc::is_tlsc(batch_dir);
    let items: Vec<Value> = if tlsc {
        tlsc_rows(batch_dir, "snapshots/sys_service.jsonl")
            .iter()
            .map(|r| r.get("data").cloned().unwrap_or(Value::Null))
            .collect()
    } else {
        read_items(batch_dir, "Services.json")
    };
    win_service_items(items, tlsc)
}

fn win_service_items(items: Vec<Value>, tlsc: bool) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for it in items {
        let s = |k: &str| it.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
        let (name, path) = if tlsc { (s("name"), s("image_path")) } else { (s("Name"), s("ImagePath")) };
        if name.is_empty() {
            continue;
        }
        m.insert(name, path);
    }
    m
}

/// 账户集合（win.db：UserCheck / TLSC win_user_check.account 事件行，均已入 windows_event.user）
fn users_from(conn: &rusqlite::Connection, provider_pat: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let sql = format!(
        "SELECT user, summary FROM windows_event WHERE provider LIKE '{provider_pat}' AND user IS NOT NULL AND user != ''"
    );
    if let Ok(mut stmt) = conn.prepare(&sql) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))) {
            for (u, s) in rows.flatten() {
                m.entry(u).or_insert_with(|| s.unwrap_or_default());
            }
        }
    }
    m
}

/// 计划任务集合（win.db：TaskSchedule / win_task.definition 行）
fn win_tasks(conn: &rusqlite::Connection) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT summary FROM windows_event WHERE (provider LIKE '%TaskSchedule%' OR provider LIKE '%win_task%') AND summary IS NOT NULL",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
            for s in rows.flatten() {
                // summary 形如 "任务 <名> 命令 <cmd>" 或含任务名的摘要——整行作键去重
                let key = s.split_whitespace().take(12).collect::<Vec<_>>().join(" ");
                m.entry(key).or_insert_with(|| s.clone());
            }
        }
    }
    m
}

/// GA-D10：快照缺失探测——diff 的文件型工件缺失时集合为空，曾被误读成「对侧全部新增」
/// （误导处置方向）；显式列出缺失来源供 UI 提示
fn missing_artifacts(dir: &Path) -> Vec<String> {
    let tlsc = crate::services::tlsc::is_tlsc(dir);
    let mut miss = Vec::new();
    if tlsc {
        for rel in ["snapshots/sys_process.jsonl", "snapshots/sys_service.jsonl"] {
            if !dir.join(rel).is_file() {
                miss.push(rel.to_string());
            }
        }
    } else {
        for f in ["process_info.json", "Services.json"] {
            if !dir.join(f).is_file() {
                miss.push(f.to_string());
            }
        }
    }
    miss
}

pub fn diff_windows(dir_a: &Path, dir_b: &Path) -> Result<Value> {
    let conn_a = crate::services::windows::db::open_readonly(dir_a).context("批次 A 打开失败")?;
    let conn_b = crate::services::windows::db::open_readonly(dir_b).context("批次 B 打开失败")?;
    let kinds = vec![
        ("process", win_processes(dir_a), win_processes(dir_b)),
        ("service", win_services(dir_a), win_services(dir_b)),
        ("account", users_from(&conn_a, "%UserCheck%"), users_from(&conn_b, "%UserCheck%")),
        ("task", win_tasks(&conn_a), win_tasks(&conn_b)),
    ];
    drop(conn_a);
    drop(conn_b);
    let names = batch_names(dir_a, dir_b)?;
    let mut out = finish_kinds(kinds);
    out["batchA"] = json!(names.0);
    out["batchB"] = json!(names.1);
    out["missingA"] = json!(missing_artifacts(dir_a));
    out["missingB"] = json!(missing_artifacts(dir_b));
    Ok(out)
}

fn batch_names(dir_a: &Path, dir_b: &Path) -> Result<(String, String)> {
    let name = |d: &Path| -> Result<String> {
        let m: Value = serde_json::from_slice(
            &std::fs::read(d.join("meta.json")).with_context(|| format!("读取 {} meta 失败", d.display()))?,
        )
        .map_err(|e| anyhow!("meta 解析失败：{e}"))?;
        Ok(m["name"].as_str().unwrap_or("?").to_string())
    };
    Ok((name(dir_a)?, name(dir_b)?))
}

// ---------- Linux ----------

/// linux_event 事件集合（key=首列值，value=summary）
fn linux_events(conn: &rusqlite::Connection, source: &str, key_col: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let sql = format!(
        "SELECT {key_col}, summary FROM linux_event WHERE source = '{source}' AND {key_col} IS NOT NULL AND {key_col} != ''"
    );
    if let Ok(mut stmt) = conn.prepare(&sql) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))) {
            for (k, s) in rows.flatten() {
                m.entry(k).or_insert_with(|| s.unwrap_or_default());
            }
        }
    }
    m
}

pub fn diff_linux(dir_a: &Path, dir_b: &Path) -> Result<Value> {
    let conn_a = crate::services::linux::db::open_readonly(dir_a).context("批次 A 打开失败")?;
    let conn_b = crate::services::linux::db::open_readonly(dir_b).context("批次 B 打开失败")?;
    // TLSC 与 legacy 双栈均已归一 source：ProcessesInfo（TLSC ln_process）/ AccountAudit / StartUpInfo（持久化对比）
    let kinds = vec![
        ("process", linux_events(&conn_a, "ProcessesInfo", "path"), linux_events(&conn_b, "ProcessesInfo", "path")),
        ("account", linux_events(&conn_a, "AccountAudit", "content"), linux_events(&conn_b, "AccountAudit", "content")),
        ("startup", linux_events(&conn_a, "StartUpInfo", "content"), linux_events(&conn_b, "StartUpInfo", "content")),
    ];
    drop(conn_a);
    drop(conn_b);
    let names = batch_names(dir_a, dir_b)?;
    let mut out = finish_kinds(kinds);
    out["batchA"] = json!(names.0);
    out["batchB"] = json!(names.1);
    Ok(out)
}

pub struct InspectionSnapshot {
    pub status: &'static str,
    pub path: Option<std::path::PathBuf>,
    pub relative: Option<String>,
}

pub struct InspectionSide<'a> {
    pub dir: &'a Path,
    pub events: Option<&'a rusqlite::Connection>,
    pub event_status: &'static str,
    pub snapshots: BTreeMap<&'static str, InspectionSnapshot>,
}

#[derive(Default)]
struct InspectionItems {
    status: &'static str,
    details: BTreeMap<String, String>,
    provenance: BTreeMap<String, Value>,
}

impl InspectionItems {
    fn status(status: &'static str) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }

    fn comparable(&self) -> bool {
        matches!(self.status, "ready" | "empty")
    }
}

pub fn inspection_diff(
    module: &str,
    a: &InspectionSide<'_>,
    b: &InspectionSide<'_>,
) -> Result<Value> {
    let kinds: &[&str] = match module {
        "windows" => &["process", "service", "account", "task"],
        "linux" => &["process", "account", "startup"],
        _ => return Err(anyhow!("不支持的批次对比模块")),
    };
    let (batch_a, batch_b) = batch_names(a.dir, b.dir)?;
    let mut missing_a = Vec::new();
    let mut missing_b = Vec::new();
    let mut output = Vec::with_capacity(kinds.len());
    for &kind in kinds {
        let left = inspection_items(module, kind, a);
        let right = inspection_items(module, kind, b);
        if !left.comparable() {
            missing_a.push(missing_label(module, kind, a.dir));
        }
        if !right.comparable() {
            missing_b.push(missing_label(module, kind, b.dir));
        }
        let mut compared = if left.comparable() && right.comparable() {
            diff_sets(&left.details, &right.details)
        } else {
            json!({"added":[], "removed":[], "unchanged":0, "totalA":left.details.len(), "totalB":right.details.len()})
        };
        for (key, count, source) in [
            ("added", "addedCount", &right.provenance),
            ("removed", "removedCount", &left.provenance),
        ] {
            let items = compared[key].as_array_mut().expect("diff item array");
            for item in items.iter_mut() {
                if let Some(reference) = item["key"].as_str().and_then(|name| source.get(name)) {
                    item["provenance"] = reference.clone();
                }
            }
            compared[count] = json!(items.len());
        }
        compared["kind"] = json!(kind);
        compared["statusA"] = json!(left.status);
        compared["statusB"] = json!(right.status);
        output.push(compared);
    }
    Ok(
        json!({"batchA":batch_a, "batchB":batch_b, "kinds":output, "missingA":missing_a, "missingB":missing_b}),
    )
}

fn missing_label(module: &str, kind: &str, root: &Path) -> String {
    let tls = super::tlsc::is_tlsc(&super::snapshot::parser_evidence_root(
        root,
        "windows",
        "windows.ndjson",
    ));
    match (module, kind, tls) {
        ("windows", "process", true) => "snapshots/sys_process.jsonl",
        ("windows", "service", true) => "snapshots/sys_service.jsonl",
        ("windows", "process", false) => "process_info.json",
        ("windows", "service", false) => "Services.json",
        _ => kind,
    }
    .to_owned()
}

fn inspection_items(module: &str, kind: &str, side: &InspectionSide<'_>) -> InspectionItems {
    if module == "windows" && matches!(kind, "process" | "service") {
        return side
            .snapshots
            .get(kind)
            .map(|snapshot| inspection_snapshot(kind, snapshot))
            .unwrap_or_else(|| InspectionItems::status("unavailable"));
    }
    let (filter, key, collector, shard) = match (module, kind) {
        ("windows", "account") => (
            "provider LIKE '%UserCheck%'",
            "user",
            "win_user_check",
            "events/win_user_check.jsonl",
        ),
        ("windows", "task") => (
            "(provider LIKE '%TaskSchedule%' OR provider LIKE '%win_task%')",
            "summary",
            "win_task",
            "events/win_task.jsonl",
        ),
        ("linux", "process") => (
            "source='ProcessesInfo'",
            "path",
            "ln_process",
            "events/ln_process.jsonl",
        ),
        ("linux", "account") => (
            "source='AccountAudit'",
            "content",
            "ln_account",
            "events/ln_account.jsonl",
        ),
        ("linux", "startup") => (
            "source='StartUpInfo'",
            "content",
            "ln_startup",
            "events/ln_startup.jsonl",
        ),
        _ => unreachable!("inspection kind"),
    };
    if let Some(conn) = side.events {
        let table = if module == "windows" {
            "windows_event"
        } else {
            "linux_event"
        };
        match inspection_events(conn, table, filter, key, kind == "task") {
            Ok(items) if !items.details.is_empty() => return items,
            Ok(_) => {}
            Err(_) => return InspectionItems::status("corrupt"),
        }
    } else if side.event_status == "corrupt" {
        return InspectionItems::status("corrupt");
    }
    let evidence = super::snapshot::parser_evidence_root(
        side.dir,
        module,
        if module == "windows" {
            "windows.ndjson"
        } else {
            "linux.ndjson"
        },
    );
    let status = if super::tlsc::is_tlsc(&evidence) {
        match super::snapshot::tls_source(&evidence, collector, shard) {
            Ok(super::snapshot::Source::Empty) => "empty",
            Ok(super::snapshot::Source::Missing | super::snapshot::Source::Present(_)) => "missing",
            Ok(super::snapshot::Source::Unavailable) => "unavailable",
            Err(_) => "corrupt",
        }
    } else {
        "unavailable"
    };
    InspectionItems::status(status)
}

fn inspection_snapshot(kind: &str, snapshot: &InspectionSnapshot) -> InspectionItems {
    let (Some(path), Some(relative)) = (&snapshot.path, &snapshot.relative) else {
        return InspectionItems::status(snapshot.status);
    };
    let Some((items, tls)) = read_inspection_snapshot(path) else {
        return InspectionItems::status("corrupt");
    };
    let empty = items.is_empty();
    let details = if kind == "process" {
        win_process_items(items, tls)
    } else {
        win_service_items(items, tls)
    };
    let status = if empty {
        "empty"
    } else if details.is_empty() {
        "corrupt"
    } else {
        "ready"
    };
    let provenance = details
        .keys()
        .map(|key| {
            (
                key.clone(),
                json!({"kind":"artifact","artifactKind":kind,"sourcePath":relative}),
            )
        })
        .collect();
    InspectionItems {
        status,
        details,
        provenance,
    }
}

fn read_inspection_snapshot(path: &Path) -> Option<(Vec<Value>, bool)> {
    let bytes = std::fs::read(path).ok()?;
    let text = super::middleware::detector::decode_bytes(&bytes);
    if path.extension().is_some_and(|ext| ext == "jsonl") {
        let rows: Vec<Value> = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str::<Value>(line)
                    .ok()
                    .and_then(|row| row.get("data").filter(|data| data.is_object()).cloned())
            })
            .collect::<Option<_>>()?;
        return Some((rows, true));
    }
    let value = serde_json::from_str::<Value>(&text).ok()?;
    let rows = value
        .as_array()
        .or_else(|| value.as_object()?.values().find_map(Value::as_array))?;
    Some((rows.clone(), false))
}

fn inspection_events(
    conn: &rusqlite::Connection,
    table: &str,
    filter: &str,
    key: &str,
    task: bool,
) -> rusqlite::Result<InspectionItems> {
    let sql = format!("SELECT {key}, summary, id FROM {table} WHERE {filter} AND {key} IS NOT NULL AND {key} != '' ORDER BY id");
    let mut statement = conn.prepare(&sql)?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, Option<String>>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    let mut items = InspectionItems::status("ready");
    for row in rows {
        let (key, detail, id) = row?;
        let key = if task {
            key.split_whitespace()
                .take(12)
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            key
        };
        if !items.details.contains_key(&key) {
            if id > 0 {
                items
                    .provenance
                    .insert(key.clone(), json!({"kind":"event","id":id}));
            }
            items.details.insert(key, detail.unwrap_or_default());
        }
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_sets_added_removed_unchanged() {
        let mut a = BTreeMap::new();
        a.insert("svchost.exe".into(), "pid=1".into());
        a.insert("old.exe".into(), "pid=2".into());
        let mut b = BTreeMap::new();
        b.insert("svchost.exe".into(), "pid=9".into());
        b.insert("new.exe".into(), "pid=3".into());
        let d = diff_sets(&a, &b);
        assert_eq!(d["added"].as_array().unwrap().len(), 1);
        assert_eq!(d["added"][0]["key"], "new.exe");
        assert_eq!(d["removed"].as_array().unwrap().len(), 1);
        assert_eq!(d["removed"][0]["key"], "old.exe");
        assert_eq!(d["unchanged"], 1);
        assert_eq!(d["totalA"], 2);
        assert_eq!(d["totalB"], 2);
    }

    #[test]
    fn empty_vs_some_is_all_added() {
        let a = BTreeMap::new();
        let b: BTreeMap<String, String> = [("x".to_string(), "1".to_string())].into_iter().collect();
        let d = diff_sets(&a, &b);
        assert_eq!(d["added"].as_array().unwrap().len(), 1);
        assert!(d["removed"].as_array().unwrap().is_empty());
    }
}
