//! TLSC（tlsc/1，自研采集器 getlogs）解析：JSONL envelope → linux_event。
//! 类型码经 map_type 归一化为旧 source/kind 语义，现有查询/统计/前端零改动；
//! 与 collector.rs（HW_getlog result.linux 旧格式）并存，上传入口按 manifest.json 自动分派（双栈）。

use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::io::BufRead as _;
use std::path::Path;

use super::linux::collector::{self, LinuxEvent};

/// envelope ts（RFC3339 UTC）→ unix 秒；null/无效 → None
pub fn parse_ts_unix(ts: &str) -> Option<i64> {
    tl_core::timefmt::parse_unix(ts)
}

/// 批次目录是否为 TLSC 包（根 manifest.json 且 spec=tlsc/1）
pub fn is_tlsc(batch_dir: &Path) -> bool {
    manifest_of(batch_dir)
        .and_then(|m| m.get("spec").and_then(Value::as_str).map(|s| s == tl_core::schema::SPEC))
        .unwrap_or(false)
}

pub fn manifest_of(batch_dir: &Path) -> Option<Value> {
    std::fs::read(batch_dir.join("manifest.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

/// GA-G2：TLSC 包完整性校验——采集端 manifest.files[].sha256 与解压产物重算比对
/// （此前采集端哈希证据链无任何消费方）。返回 {checked, mismatched:[{path, reason}]}；
/// 文件缺失/字节数不符/哈希不符均记 mismatch（传输篡改、解压损坏、EDR 动过样本三种形态都可见）
pub fn verify_integrity(batch_dir: &Path) -> Value {
    use sha2::{Digest, Sha256};
    let Some(manifest) = manifest_of(batch_dir) else {
        return json!({ "checked": 0, "mismatched": [{ "path": "manifest.json", "reason": "manifest 缺失" }] });
    };
    let mut checked = 0u64;
    let mut mismatched: Vec<Value> = Vec::new();
    for f in manifest.get("files").and_then(Value::as_array).cloned().unwrap_or_default() {
        let (Some(rel), Some(want)) = (f["path"].as_str(), f["sha256"].as_str()) else {
            continue;
        };
        if want.is_empty() {
            continue;
        }
        let Some(relative_path) = super::safety::safe_entry_name(rel).filter(|_| !rel.contains(':')) else {
            mismatched.push(json!({ "path": rel, "reason": "非法证据路径" }));
            continue;
        };
        checked += 1;
        let p = batch_dir.join(&relative_path);
        let reason = match std::fs::File::open(&p) {
            Err(_) => {
                // 实机校准：平台解压把 zip 内嵌 .gz 展开一层（M15）——manifest 记的是压缩原件，
                // 展开后无 .gz 文件可比对。去后缀产物（含 gunzip 的 .N 重命名形态）存在即视为
                // 「平台已展开」，非篡改：不计入 mismatch，也不计入已校验数
                if relative_path.extension().is_some_and(|ext| ext == "gz") {
                    let stem_path = p.with_extension("");
                    let expanded = stem_path.is_file() || {
                        let base = stem_path.file_name().and_then(|name| name.to_str()).unwrap_or("");
                        std::fs::read_dir(stem_path.parent().unwrap_or(batch_dir))
                            .map(|rd| {
                                rd.filter_map(|e| e.ok()).any(|e| {
                                    let n = e.file_name().to_string_lossy().into_owned();
                                    n.starts_with(&format!("{base}.")) && n != format!("{base}.gz")
                                })
                            })
                            .unwrap_or(false)
                    };
                    if expanded {
                        checked -= 1;
                        continue;
                    }
                }
                "文件缺失".to_string()
            }
            Ok(mut file) => {
                let mut hasher = Sha256::new();
                let mut size = 0u64;
                let mut buf = [0u8; 64 * 1024];
                loop {
                    match std::io::Read::read(&mut file, &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                            size += n as u64;
                        }
                        Err(_) => break, // 读中断：按已读字节计哈希（与缺失/不符同判可见）
                    }
                }
                let got = format!("{:x}", hasher.finalize());
                let want_bytes = f["bytes"].as_u64().unwrap_or(0);
                if got != want.to_ascii_lowercase() {
                    "sha256 不符".to_string()
                } else if want_bytes > 0 && size != want_bytes {
                    format!("字节数不符（manifest {want_bytes} / 实际 {size}）")
                } else {
                    continue;
                }
            }
        };
        mismatched.push(json!({ "path": rel, "reason": reason }));
    }
    json!({ "checked": checked, "mismatched": mismatched })
}

/// 全部事件分片 → (事件列表, 主机名, 未知类型码清单)
/// 未知码（不在 tl-core schema 登记表内，通常来自更新版本的采集器）：
/// 事件以回退 source/kind 保全入库（降级可接受），清单上报 meta.unknownCodes（不可见不可接受，Q9）
pub fn parse_linux(batch_dir: &Path) -> Result<(Vec<LinuxEvent>, String, UnknownCodes)> {
    let mut out = Vec::new();
    let (hostname, unknown) = parse_linux_into(batch_dir, |ev| {
        out.push(ev);
        Ok(())
    })?;
    Ok((out, hostname, unknown))
}

/// GA-D1 流式版：逐事件回调 sink（上传主路径分块落库，免「整文件文本 + 全量事件 Vec」双份驻留）。
/// 快照读失败与旧口径一致——显式告警跳过（GA-D2：EDR/AV 隔离样本误读「采集器没采到」）；sink 错误中断上传
pub fn parse_linux_into<F: FnMut(LinuxEvent) -> anyhow::Result<()>>(batch_dir: &Path, mut sink: F) -> Result<(String, UnknownCodes)> {
    let (hostname, unknown, _) = parse_linux_with_source_into(batch_dir, |_, event| sink(event))?;
    Ok((hostname, unknown))
}

/// Returns the hostname, unknown types, and count of nonblank invalid event lines.
pub(super) fn parse_linux_with_source_into(
    batch_dir: &Path,
    mut sink: impl FnMut(&Path, LinuxEvent) -> Result<()>,
) -> Result<(String, UnknownCodes, u64)> {
    let manifest = manifest_of(batch_dir).context("manifest.json 缺失或损坏")?;
    let hostname = manifest
        .pointer("/host/hostname")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    let events_dir = batch_dir.join("events");
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&events_dir)
        .with_context(|| "TLSC 包缺少 events/ 目录")?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("jsonl"))
        .collect();
    files.sort();

    let mut unknown: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut skipped = 0;
    for f in files {
        let file = match std::fs::File::open(&f) {
            Ok(t) => t,
            Err(e) => {
                log::warn!("TLSC 快照读取失败（证据可能被 EDR/AV 隔离）：{}：{e}", f.display());
                continue;
            }
        };
        for line in std::io::BufReader::new(file).split(b'\n') {
            let raw = match line {
                Ok(r) => r,
                Err(e) => {
                    log::warn!("TLSC 快照读取失败（证据可能被 EDR/AV 隔离）：{}：{e}", f.display());
                    continue;
                }
            };
            if raw.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            let Ok(v) = serde_json::from_slice::<Value>(&raw) else {
                skipped += 1;
                continue;
            };
            let Some(typ) = v.get("type").and_then(Value::as_str) else {
                skipped += 1;
                continue;
            };
            if !tl_core::schema::LINUX_TYPES.contains(&typ) {
                *unknown.entry(typ.to_string()).or_insert(0) += 1;
            }
            let data = v.get("data").cloned().unwrap_or(Value::Null);
            let ts = v.get("ts").and_then(Value::as_str);
            sink(&f, to_event(typ, ts, &data, &hostname))?;
        }
    }
    Ok((hostname, sorted_unknown(unknown), skipped))
}

/// 未知类型码清单（码, 次数），按出现次数降序
pub type UnknownCodes = Vec<(String, u64)>;

/// 未知码按出现次数降序（同次数按码字典序，稳定呈现）
fn sorted_unknown(mut m: std::collections::HashMap<String, u64>) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = m.drain().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

/// TLSC 类型码 → (旧 source, 旧 kind)。ssh 取 method、webshell 按 suspect 动定；
/// 未登记类型回退（模块前缀.子类型），保证新版本采集器数据不丢失。
fn map_type(typ: &str, data: &Value) -> (String, String) {
    let fixed = match typ {
        "ln_login.invalid_user" => Some(("UserLoginInfo", "invalid_user")),
        "ln_login.sudo" => Some(("UserLoginInfo", "sudo")),
        "ln_login.su" => Some(("UserLoginInfo", "su")),
        "ln_login.wtmp_session" => Some(("UserLoginInfo", "wtmp")),
        "ln_login.btmp_failed" => Some(("UserLoginInfo", "btmp")),
        "ln_account.passwd" => Some(("AccountAudit", "PasswdMap")),
        "ln_account.shadow" => Some(("AccountAudit", "ShadowMap")),
        "ln_account.login_users" => Some(("AccountAudit", "LoginUsers")),
        "ln_account.root_accounts" => Some(("AccountAudit", "RootAccounts")),
        "ln_account.file_change" => Some(("AccountAudit", "RecentChanges")),
        "ln_account.sudoers" => Some(("AccountAudit", "Sudoers")),
        "ln_cron.entry" => Some(("CronJobsInfo", "cron")),
        "ln_host.hostname" => Some(("HostInfo", "Hostname")),
        "ln_host.os" => Some(("HostInfo", "OS")),
        "ln_host.uptime" => Some(("HostInfo", "Uptime")),
        "ln_host.listen" => Some(("HostInfo", "Listen")),
        "ln_host.ip" => Some(("HostInfo", "IP")),
        "ln_ransom.note" => Some(("RansomNote", "Note")),
        "ln_startup.entry" => Some(("StartUpInfo", "startup")),
        "ln_authkeys.entry" => Some(("authorized_keysFileInfo", "authorized_keys")),
        "ln_history.line" => Some(("CommandHistory", "history")),
        "ln_netstat.conn" => Some(("NetworkConnectionInfo", "conn")),
        "ln_process.proc" => Some(("ProcessesInfo", "proc")),
        "ln_files.recent_tmp" => Some(("LinuxFilesinfo", "RecentTmp")),
        "ln_files.suid" => Some(("LinuxFilesinfo", "SUID")),
        "ln_service.unit" => Some(("ServiceFilesInfo", "unit")),
        "ln_docker.container" => Some(("DockerInfo", "container")),
        "ln_persist.entry" => Some(("LnPersist", "persist")),
        _ => None,
    };
    if let Some((s, k)) = fixed {
        return (s.into(), k.into());
    }
    match typ {
        "ln_login.ssh_ok" | "ln_login.ssh_failed" => (
            "UserLoginInfo".into(),
            data.get("method").and_then(Value::as_str).unwrap_or("password").into(),
        ),
        "ln_files.webshell_scan" => (
            "LinuxFilesinfo".into(),
            if data.get("suspect") == Some(&Value::Bool(true)) { "Webshell".into() } else { "Webscan".into() },
        ),
        other => {
            let (m, s) = other.split_once('.').unwrap_or((other, ""));
            (m.into(), s.into())
        }
    }
}

/// envelope 行 → LinuxEvent（复用旧格式 summarize 渲染中文摘要，UI 语义一致）
fn to_event(typ: &str, ts: Option<&str>, data: &Value, hostname: &str) -> LinuxEvent {
    let (source, kind) = map_type(typ, data);
    let time = ts.and_then(tl_core::timefmt::parse_unix).unwrap_or(0);
    let s = |k: &str| data.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let user = s("user");
    let ip = s("src_ip");
    let path_raw = s("path");
    let path = if path_raw.is_empty() { s("file") } else { path_raw };
    let content = {
        let line = s("line");
        if line.is_empty() {
            serde_json::to_string(data).unwrap_or_default()
        } else {
            line
        }
    };
    let num_str = |k: &str| data.get(k).and_then(|v| v.as_i64()).map(|n| n.to_string()).unwrap_or_default();
    // L1：持久化/对抗痕迹快照特化摘要（suspicious 采集端已标记，前端与规则打标消费）
    if source == "LnPersist" {
        let susp = data.get("suspicious") == Some(&Value::Bool(true));
        let key = s("key");
        let summary = if !key.is_empty() {
            format!("{}{} = {}", if susp { "⚠ " } else { "" }, key, s("value"))
        } else if susp {
            format!("⚠ 对抗痕迹可疑：{path}")
        } else {
            format!("持久化检查：{path}")
        };
        return LinuxEvent {
            source, kind, time,
            hostname: hostname.to_string(),
            user: None, ip: None,
            path,
            content,
            summary,
        };
    }
    let (_, summary) = collector::summarize(&source, &kind, &path, &content, &user, &num_str("pid"), &num_str("ppid"));
    LinuxEvent {
        source,
        kind,
        time,
        hostname: hostname.to_string(),
        user: if user.is_empty() { None } else { Some(user) },
        ip: if ip.is_empty() { None } else { Some(ip) },
        path,
        content,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 采集端 schema 单一事实源互锁：每个已登记 Linux 类型码都能映射且关键类别落到旧 source
    #[test]
    fn mapping_covers_all_registered_types() {
        for t in tl_core::schema::LINUX_TYPES {
            let (s, k) = map_type(t, &serde_json::json!({}));
            assert!(!s.is_empty(), "{t} 映射 source 为空");
            assert!(!k.is_empty() || t.contains('.'), "{t} 映射 kind 为空");
        }
        // 关键旧 source 对齐（统计口径硬编码）
        let ssh = map_type("ln_login.ssh_failed", &serde_json::json!({"method": "publickey"}));
        assert_eq!(ssh, ("UserLoginInfo".into(), "publickey".into()));
        assert_eq!(map_type("ln_files.webshell_scan", &serde_json::json!({"suspect": true})).1, "Webshell");
        assert_eq!(map_type("ln_files.webshell_scan", &serde_json::json!({"suspect": false})).1, "Webscan");
        assert_eq!(map_type("ln_host.listen", &serde_json::json!({})).0, "HostInfo");
        assert_eq!(map_type("ln_cron.entry", &serde_json::json!({})).0, "CronJobsInfo");
        // 未登记类型回退不丢数据
        let (s, k) = map_type("ln_future.new_thing", &serde_json::json!({}));
        assert_eq!((s.as_str(), k.as_str()), ("ln_future", "new_thing"));
    }

    #[test]
    fn windows_event_mapping_covers_all_registered_types() {
        // 快照型走工件视图，不进 windows_event；其余事件型类型码必须可映射
        let snapshot_types = ["sys_process.proc", "sys_netstat.conn", "sys_service.svc", "sys_browser.visit", "sys_info.report", "win_ransom.note"];
        let data = serde_json::json!({ "user": "u", "line": "l", "exe": "e", "target": "t", "hive": "h", "run_count": 1 });
        for t in tl_core::schema::WINDOWS_TYPES {
            let mapped = to_win_event(t, 0, &data, "m", 1);
            if snapshot_types.contains(t) {
                assert!(mapped.is_none(), "{t} 应为快照型（跳过）");
            } else {
                assert!(mapped.is_some(), "事件型 {t} 未映射");
            }
        }
        let hid = to_win_event("win_user_check.hidden_account", 0, &serde_json::json!({ "line": "⚠ 隐藏账户痕迹：SID S-1-5-21-x-1001" }), "m", 1).unwrap();
        assert!(hid.summary.contains("⚠ 隐藏账户"));
        let pf = to_win_event("win_last_activity.exec", 1760000000, &serde_json::json!({ "exe": "NC.EXE", "run_count": 3 }), "m", 1).unwrap();
        assert!(pf.summary.contains("NC.EXE") && pf.summary.contains("3 次"));
    }

    #[test]
    fn envelope_to_event() {
        let e = to_event(
            "ln_login.ssh_failed",
            Some("2026-10-13T14:01:05.000Z"),
            &serde_json::json!({ "user": "admin", "src_ip": "185.1.2.3", "method": "password", "line": "Failed password for admin from 185.1.2.3 port 40001 ssh2" }),
            "k8s-master",
        );
        assert_eq!(e.source, "UserLoginInfo");
        assert_eq!(e.kind, "password");
        assert_eq!(e.ip.as_deref(), Some("185.1.2.3"));
        assert!(e.summary.contains("失败"));
        assert!(e.time > 0);
        // ts 为 null → time 0（无哨兵时间）
        let e2 = to_event("ln_history.line", None, &serde_json::json!({ "user": "root", "line": "whoami" }), "h");
        assert_eq!(e2.time, 0);
        assert_eq!(e2.source, "CommandHistory");
    }

    /// Q9：未知类型码上报（linux 回退保全 + windows 丢弃但可见），均按次数降序
    #[test]
    fn unknown_codes_reported() {
        let base = std::env::temp_dir().join(format!("tl_q9_{}", std::process::id()));
        let _guard_base = crate::testutil::TempRoot::adopt(base.clone());
        let _ = std::fs::remove_dir_all(&base);

        // Linux 包：已知码 1 条 + 未知码 3 条（new_thing×2、other×1）
        let lx = base.join("lx");
        let ev = lx.join("events");
        std::fs::create_dir_all(&ev).unwrap();
        std::fs::write(lx.join("manifest.json"), r#"{"spec":"tlsc/1","host":{"hostname":"h1"}}"#).unwrap();
        std::fs::write(
            ev.join("a.jsonl"),
            concat!(
                r#"{"type":"ln_host.hostname","ts":"2026-10-25T00:00:00Z","data":{"hostname":"h1"}}"#, "\n",
                r#"{"type":"ln_future.new_thing","data":{"x":1}}"#, "\n",
                r#"{"type":"ln_future.new_thing","data":{"x":2}}"#, "\n",
                r#"{"type":"ln_future.other","data":{}}"#, "\n",
            ),
        )
        .unwrap();
        let (events, host, unknown) = parse_linux(&lx).unwrap();
        assert_eq!(host, "h1");
        assert_eq!(events.len(), 4); // 未知码事件以回退 source/kind 保全入库
        assert_eq!(unknown, vec![("ln_future.new_thing".to_string(), 2), ("ln_future.other".to_string(), 1)]);

        // Windows 包：已知码 1 条 + 未知码 1 条（不产事件）
        let win = base.join("win");
        let ev = win.join("events");
        std::fs::create_dir_all(&ev).unwrap();
        std::fs::write(
            ev.join("w.jsonl"),
            concat!(
                r#"{"type":"win_task.definition","ts":"2026-10-25T00:00:00Z","data":{"name":"t","command":"c","arguments":""}}"#, "\n",
                r#"{"type":"win_future.new_code","data":{}}"#, "\n",
            ),
        )
        .unwrap();
        let (wev, wunknown) = parse_windows_events(&win).unwrap();
        assert_eq!(wev.len(), 1);
        assert_eq!(wunknown, vec![("win_future.new_code".to_string(), 1)]);

        let _ = std::fs::remove_dir_all(&base);
    }
}

// ---------- Windows 事件映射（events/*.jsonl + 浏览器下载行 → windows_event） ----------

use super::windows::evtx_service::WinEvent;

/// TLSC 包内事件型分片（evtx 原始事件由 raw/evtx 走既有 evtx 解析，此处只管非 evtx 采集器）→
/// (事件列表, 未知类型码清单)。快照型码不进 events/（走工件）；
/// 未登记码（更新版采集器）事件被丢弃但清单上报（Q9：不可见不可接受）
pub fn parse_windows_events(batch_dir: &Path) -> Result<(Vec<WinEvent>, UnknownCodes)> {
    let mut out = Vec::new();
    let unknown = parse_windows_events_into(batch_dir, |ev| {
        out.push(ev);
        Ok(())
    })?;
    Ok((out, unknown))
}

/// GA-D1 流式版：逐事件回调 sink（上传主路径分块落库，免「整文件文本 + 全量事件 Vec」双份驻留）
pub fn parse_windows_events_into<F: FnMut(WinEvent) -> anyhow::Result<()>>(batch_dir: &Path, mut sink: F) -> Result<UnknownCodes> {
    parse_windows_events_with_source_into(batch_dir, |_, event| sink(event))
}

pub(super) fn parse_windows_events_with_source_into(
    batch_dir: &Path,
    mut sink: impl FnMut(&Path, WinEvent) -> anyhow::Result<()>,
) -> Result<UnknownCodes> {
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    for rel in ["events", "snapshots"] {
        if let Ok(rd) = std::fs::read_dir(batch_dir.join(rel)) {
            files.extend(rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| {
                p.extension().and_then(|x| x.to_str()) == Some("jsonl")
                    && (rel != "snapshots" || p.file_name().and_then(|n| n.to_str()) == Some("sys_browser.jsonl"))
            }));
        }
    }
    files.sort();
    let mut unknown: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    for f in files {
        let module = f.file_stem().and_then(|n| n.to_str()).unwrap_or("?").to_string();
        // GA-D2：同 parse_linux——读失败显式告警不静默
        let file = match std::fs::File::open(&f) {
            Ok(t) => t,
            Err(e) => {
                log::warn!("TLSC 快照读取失败（证据可能被 EDR/AV 隔离）：{}：{e}", f.display());
                continue;
            }
        };
        let mut i: i64 = 0;
        for line in std::io::BufReader::new(file).split(b'\n') {
            let raw = match line {
                Ok(r) => r,
                Err(e) => {
                    log::warn!("TLSC 快照读取失败（证据可能被 EDR/AV 隔离）：{}：{e}", f.display());
                    continue;
                }
            };
            if raw.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            i += 1;
            let Ok(v) = serde_json::from_slice::<Value>(&raw) else { continue };
            let Some(typ) = v.get("type").and_then(Value::as_str) else { continue };
            if !tl_core::schema::WINDOWS_TYPES.contains(&typ) {
                *unknown.entry(typ.to_string()).or_insert(0) += 1;
                continue;
            }
            let data = v.get("data").cloned().unwrap_or(Value::Null);
            let time = v.get("ts").and_then(Value::as_str).and_then(parse_ts_unix).unwrap_or(0);
            let Some(ev) = to_win_event(typ, time, &data, &module, i) else { continue };
            sink(&f, ev)?;
        }
    }
    Ok(sorted_unknown(unknown))
}

/// 事件型类型码 → WinEvent；快照型（进程/网络/服务/浏览/主机信息）返回 None（走工件）
fn to_win_event(typ: &str, time: i64, data: &Value, module: &str, record_id: i64) -> Option<WinEvent> {
    let s = |k: &str| data.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let cut = |t: &str, max: usize| -> String {
        let one = t.replace(['\n', '\r'], " ");
        if one.chars().count() <= max {
            one
        } else {
            format!("{}…", one.chars().take(max).collect::<String>())
        }
    };
    let (provider, user, summary) = match typ {
        "win_user_check.hidden_account" => (
            "UserCheck",
            None,
            format!("⚠ {}", cut(&s("line"), 200)),
        ),
        "win_user_check.clone_detected" => (
            "UserCheck",
            None,
            format!("⚠ {}", cut(&s("line"), 200)),
        ),
        "sys_autorun.run_key" => (
            "Autorun",
            None,
            format!("自启动（{}）{}", s("hive"), cut(&s("line"), 160)),
        ),
        "sys_autorun.startup_folder" => (
            "Autorun",
            if s("user").is_empty() { None } else { Some(s("user")) },
            format!("自启动·启动文件夹 {}", cut(&s("line"), 160)),
        ),
        "sys_autorun.winlogon" => (
            "Autorun",
            None,
            format!("Winlogon {}", cut(&s("line"), 160)),
        ),
        "win_last_activity.exec" => (
            "LastActivity",
            None,
            format!("执行痕迹 {}（{} 次）", s("exe"), data.get("run_count").and_then(Value::as_u64).unwrap_or(0)),
        ),
        "win_last_activity.userassist" => (
            "LastActivity",
            Some(s("user")),
            format!("UserAssist {}（{} 次）", cut(&s("name"), 120), data.get("run_count").and_then(Value::as_u64).unwrap_or(0)),
        ),
        "sys_autorun.wmi_subscription" => (
            "Autorun",
            None,
            format!("⚠ {}", cut(&s("line"), 200)),
        ),
        "win_last_activity.file_open" => (
            "LastActivity",
            Some(s("user")),
            format!("最近打开（{}）{}", s("user"), cut(&s("target"), 160)),
        ),
        "win_user_check.account" => {
            let enabled = data.get("enabled") == Some(&Value::Bool(true));
            let role = if s("role") == "admin" { "管理员" } else { "普通用户" };
            (
                "UserCheck",
                Some(s("user")),
                format!("用户检查·{}（{}，{}，{}）", s("user"), if enabled { "启用" } else { "禁用" }, role, s("groups")),
            )
        }
        "win_task.definition" => (
            "TaskSchedule",
            None,
            format!("计划任务 {} → {}", s("name"), cut(&format!("{} {}", s("command"), s("arguments")), 160)),
        ),
        "win_console_history.line" => ("ConsoleHost", Some(s("user")), format!("控制台历史（{}）{}", s("user"), cut(&s("line"), 200))),
        "win_mssql.login_failed" => ("MSSQL", None, format!("⚠ MSSQL 登录失败 {}", cut(&s("line"), 180))),
        "win_mssql.login_ok" => ("MSSQL", None, format!("MSSQL 登录成功 {}", cut(&s("line"), 180))),
        "sys_browser.download" => (
            "Download",
            Some(s("user")),
            format!("下载 {}（{}/{}）", cut(&s("url"), 120), s("browser"), s("user")),
        ),
        _ => return None, // 快照型走工件视图
    };
    Some(WinEvent {
        source_file: format!("tlsc:{module}"),
        record_id,
        time,
        event_id: 0,
        provider: provider.into(),
        channel: String::new(),
        level: if typ == "win_mssql.login_failed" { 3 } else { 0 },
        computer: String::new(),
        login_type: None,
        user,
        ip: None,
        data_json: serde_json::to_string(data).unwrap_or_default(),
        summary,
    })
}

/// M17：ln_oracle.* envelope（快照分片）→ database_event（结构化库内取证，TLSC 派生用）。
/// 原件（raw/oracle/*.log）不经此函数，由 database::upload::derive_batch 走 M16 解析器工厂。
pub fn oracle_db_event(v: &Value) -> Option<crate::services::database::parsers::DatabaseEvent> {
    use crate::services::database::parsers::DatabaseEvent;
    let t = v.get("type").and_then(Value::as_str)?;
    let d = v.get("data").cloned().unwrap_or(Value::Null);
    let s = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    // 采集器输出的时间为 'YYYY-MM-DD HH24:MI:SS'（TO_CHAR 固定格式，规避 NLS 漂移），按本机时区解释
    let local_ts = |raw: &str| {
        chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S")
            .ok()
            .and_then(|n| n.and_local_timezone(chrono::Local).single())
            .map(|dt| dt.timestamp())
            .unwrap_or(0)
    };
    let content = serde_json::to_string(&d).unwrap_or_default();
    match t {
        "ln_oracle.objects" => Some(DatabaseEvent {
            source: "oracle_db".into(),
            kind: "ddl_object".into(),
            time: local_ts(&s("last_ddl_time")),
            ip: None,
            hostname: None,
            user: Some(s("owner")),
            program: None,
            service: None,
            summary: format!("近 30 天代码对象 {} {}.{}（created {}）", s("object_type"), s("owner"), s("name"), s("created")),
            content,
        }),
        "ln_oracle.source" => Some(DatabaseEvent {
            source: "oracle_db".into(),
            kind: "backdoor_source".into(),
            time: 0,
            ip: None,
            hostname: None,
            user: Some(s("owner")),
            program: None,
            service: Some(s("name")),
            summary: format!("库内源码危险特征 {}.{} 第 {} 行：{}", s("owner"), s("name"), s("line"), truncate_cs(&s("text"), 80)),
            content,
        }),
        "ln_oracle.jobs" => Some(DatabaseEvent {
            source: "oracle_db".into(),
            kind: "scheduler_job".into(),
            time: 0,
            ip: None,
            hostname: None,
            user: Some(s("owner")),
            program: None,
            service: Some(s("job_name")),
            summary: format!("调度任务 {} {}", s("job"), truncate_cs(&format!("{}{}", s("what"), s("job_action")), 100)),
            content,
        }),
        "ln_oracle.users" => Some(DatabaseEvent {
            source: "oracle_db".into(),
            kind: "account".into(),
            time: local_ts(&s("created")),
            ip: None,
            hostname: None,
            user: Some(s("username")),
            program: None,
            service: Some(s("profile")),
            summary: format!("账户 {} 状态 {}（profile {}）", s("username"), s("account_status"), s("profile")),
            content,
        }),
        _ => None,
    }
}

fn truncate_cs(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "…"
    }
}

#[cfg(test)]
mod oracle_tests {
    use super::*;
    use serde_json::json;

    /// 互锁：tl-core schema 登记的 ln_oracle.* 类型码必须全部有 database_event 映射
    #[test]
    fn oracle_mapping_covers_all_registered_types() {
        let codes = tl_core::schema::LINUX_TYPES.iter().filter(|t| t.starts_with("ln_oracle."));
        let mut n = 0;
        for c in codes {
            let v = json!({ "type": c, "data": { "owner": "SCOTT", "name": "PWN", "object_type": "PROCEDURE",
                "created": "2026-10-19 09:00:00", "last_ddl_time": "2026-10-19 09:05:00",
                "line": "12", "text": "Runtime.getRuntime().exec", "job": "1", "what": "run",
                "job_name": "J1", "job_type": "PLSQL_BLOCK", "job_action": "begin null; end;",
                "username": "SYS", "account_status": "OPEN", "profile": "DEFAULT" } });
            assert!(oracle_db_event(&v).is_some(), "{c} 应有映射");
            n += 1;
        }
        assert_eq!(n, 4, "schema 应登记 4 个 ln_oracle.* 类型码");
    }

    #[test]
    fn oracle_source_event_shape() {
        let v = json!({ "type": "ln_oracle.source", "data": { "owner": "SCOTT", "name": "PWN",
            "object_type": "PROCEDURE", "line": 12, "text": "Runtime.getRuntime().exec(cmd)" } });
        let ev = oracle_db_event(&v).unwrap();
        assert_eq!(ev.source, "oracle_db");
        assert_eq!(ev.kind, "backdoor_source");
        assert!(ev.summary.contains("SCOTT.PWN"));
        assert!(ev.content.contains("Runtime"));
        assert_eq!(ev.user.as_deref(), Some("SCOTT"));
    }

    /// GA-G2：manifest sha256 校验链——一致通过/篡改与缺失可见
    #[test]
    fn integrity_verify_detects_tamper() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!("tlsc_int_{}", std::process::id()));
        let _guard_dir = crate::testutil::TempRoot::adopt(dir.clone());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("events")).unwrap();
        let body = b"hello tlsc";
        let hash = format!("{:x}", Sha256::digest(body));
        std::fs::write(dir.join("events/a.jsonl"), body).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_string(&serde_json::json!({ "spec": "tlsc/1", "files": [
                { "path": "events/a.jsonl", "sha256": hash, "bytes": body.len() as u64, "lines": 1 }
            ]}))
            .unwrap(),
        )
        .unwrap();
        let v = verify_integrity(&dir);
        assert_eq!(v["checked"], 1, "{v}");
        assert_eq!(v["mismatched"].as_array().unwrap().len(), 0, "一致应通过：{v}");
        // 篡改
        std::fs::write(dir.join("events/a.jsonl"), b"hello tamper").unwrap();
        let v = verify_integrity(&dir);
        assert!(v["mismatched"][0]["reason"].as_str().unwrap().contains("sha256"), "{v}");
        // 缺失
        std::fs::remove_file(dir.join("events/a.jsonl")).unwrap();
        let v = verify_integrity(&dir);
        assert!(v["mismatched"][0]["reason"].as_str().unwrap().contains("缺失"), "{v}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn integrity_rejects_paths_outside_the_batch() {
        use sha2::{Digest, Sha256};
        let base = std::env::temp_dir().join(uuid::Uuid::new_v4().simple().to_string());
        let batch = base.join("batch");
        std::fs::create_dir_all(&batch).unwrap();
        let _guard = crate::services::BatchDirGuard::new(base.clone());
        let body = b"synthetic sibling";
        let hash = format!("{:x}", Sha256::digest(body));
        std::fs::write(base.join("sibling.txt"), body).unwrap();
        std::fs::write(
            batch.join("manifest.json"),
            json!({ "files": [{ "path": "../sibling.txt", "sha256": hash }] }).to_string(),
        )
        .unwrap();

        let report = verify_integrity(&batch);
        assert_eq!(report["checked"], 0);
        assert_eq!(report["mismatched"][0]["path"], "../sibling.txt");
        assert_eq!(report["mismatched"][0]["reason"], "非法证据路径");
    }
}
