//! 主机信息汇总：批次内 SystemInformation/UserCheck（legacy 采集包）或
//! sys_info 快照 + win_user_check 事件（TLSC 新包）→ 归一化结构（前端主机信息面板）
//! 字段缺失时置 null（存量旧包/旧采集器自然降级显示 "-"）。

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::path::Path;

pub fn summarize(batch_dir: &Path) -> Result<Value> {
    let evidence = super::evidence_root(batch_dir);
    let batch_dir = evidence.as_ref();
    if crate::services::tlsc::is_tlsc(batch_dir) {
        tlsc_summary(batch_dir)
    } else {
        legacy_summary(batch_dir)
    }
}

/// 从任意 JSON 值里收集可解析为 IP 的字符串（适配不同采集器的 Adapters 结构差异）
fn collect_ips(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            if s.parse::<std::net::IpAddr>().is_ok() && !out.contains(s) {
                out.push(s.clone());
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_ips(x, out)),
        Value::Object(o) => o.values().for_each(|x| collect_ips(x, out)),
        _ => {}
    }
}

// ---------- legacy（Get-Logs-Tool：SystemInformation.json + UserCheck.json） ----------

fn legacy_summary(batch_dir: &Path) -> Result<Value> {
    let sys = super::artifacts::read_items(batch_dir, "SystemInformation.json")
        .map_err(|e| anyhow!("读取 SystemInformation.json 失败：{e}"))?;
    let info = sys.first().cloned().ok_or(super::super::snapshot::Empty("SystemInformation.json 为空"))?;
    let s = |k: &str| info.get(k).and_then(Value::as_str).unwrap_or_default().to_string();

    let mut ips = Vec::new();
    if let Some(ad) = info.get("Adapters") {
        collect_ips(ad, &mut ips);
    }

    let domain = s("DomainName");
    let domain_joined = !domain.is_empty() && !domain.eq_ignore_ascii_case("WORKGROUP");

    // 补丁：Patchlist 数组（字符串或对象，字段名两种风格兼容）
    let patches = info.get("Patchlist").and_then(Value::as_array).cloned().unwrap_or_default()
        .iter()
        .map(|p| match p {
            Value::String(id) => json!({ "id": id, "desc": "", "installed_on": "" }),
            obj @ Value::Object(_) => {
                let val = |k: &str| obj.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
                let id = { let x = val("HotFixID"); if x.is_empty() { val("id") } else { x } };
                let desc = { let x = val("Description"); if x.is_empty() { val("desc") } else { x } };
                let on = { let x = val("InstalledOn"); if x.is_empty() { val("installed_on") } else { x } };
                json!({ "id": id, "desc": desc, "installed_on": on })
            }
            _ => json!({ "id": p.to_string(), "desc": "", "installed_on": "" }),
        })
        .collect::<Vec<_>>();

    // 用户：UserCheck.json（Hidden/Clone 为旧采集器的排查标记字段）
    let users = super::artifacts::read_items(batch_dir, "UserCheck.json")
        .unwrap_or_default()
        .iter()
        .map(|u| {
            let g = |k: &str| u.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
            let truthy = |k: &str| matches!(u.get(k), Some(Value::Bool(true))) || {
                let v = u.get(k);
                v.and_then(Value::as_str).map(|s| s.eq_ignore_ascii_case("true") || s == "1").unwrap_or(false)
            };
            // Enabled 缺省视为启用；字符串/布尔两种风格
            let enabled = match u.get("Enabled") {
                Some(Value::Bool(false)) => false,
                Some(Value::String(s)) => s.eq_ignore_ascii_case("false") || s == "0",
                _ => true,
            };
            json!({
                "name": g("User"),
                "admin": g("Groups").to_lowercase().contains("administrators"),
                "enabled": enabled,
                "hidden": truthy("Hidden"),
                "clone": truthy("Clone"),
                "groups": g("Groups"),
            })
        })
        .filter(|u| !u["name"].as_str().unwrap_or("").is_empty())
        .collect::<Vec<_>>();
    let admins: Vec<String> = users
        .iter()
        .filter(|u| u["admin"] == Value::Bool(true))
        .filter_map(|u| u["name"].as_str().map(|s| s.to_string()))
        .collect();

    Ok(json!({
        "source": "legacy",
        "hostname": s("ComputerName"),
        "os": s("OSVersion"),
        "ips": ips,
        "domainJoined": domain_joined,
        "domain": domain,
        "patches": patches,
        "users": users,
        "admins": admins,
        "rdpStatus": info.get("RDPStatus"),
        "shares": info.get("Share"),
        "primaryUser": s("UserName"),
        "raw": info,
    }))
}

// ---------- TLSC（sys_info.report + events/win_user_check.jsonl） ----------

fn tlsc_summary(batch_dir: &Path) -> Result<Value> {
    let text = super::artifacts::read_tlsc_snapshot(batch_dir, "sys_info", "snapshots/sys_info.jsonl")?
        .ok_or(super::super::snapshot::Empty("sys_info.jsonl 为空"))?;
    let line = text.lines().find(|l| !l.trim().is_empty()).ok_or(super::super::snapshot::Empty("sys_info.jsonl 为空"))?;
    let v: Value = serde_json::from_str(line)?;
    let info = v.get("data").cloned().unwrap_or(v);

    let mut ips = Vec::new();
    if let Some(ads) = info.get("adapters").and_then(Value::as_array) {
        for a in ads {
            if let Some(list) = a.get("ips").and_then(Value::as_array) {
                for ip in list {
                    if let Some(s) = ip.as_str() {
                        if !ips.contains(&s.to_string()) {
                            ips.push(s.to_string());
                        }
                    }
                }
            }
        }
    }

    let users = tlsc_users(batch_dir);
    let admins: Vec<String> = info
        .get("admins")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();

    Ok(json!({
        "source": "tlsc",
        "hostname": info.get("hostname"),
        "os": info.get("os"),
        "ips": ips,
        "domainJoined": info.get("domain_joined"),
        "domain": info.get("domain"),
        "patches": info.get("patches"),
        "users": users,
        "admins": admins,
        "uptimeS": info.get("uptime_s"),
        "softwareCount": info.get("software").and_then(Value::as_array).map(|a| a.len()),
        "raw": info,
    }))
}

/// TLSC 用户清单：events/win_user_check.jsonl（account 行为主，hidden/clone 行计入计数）
fn tlsc_users(batch_dir: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(batch_dir.join("events/win_user_check.jsonl")).unwrap_or_default();
    let mut users = Vec::new();
    let (mut hidden, mut clone) = (0u64, 0u64);
    for l in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(v) = serde_json::from_str::<Value>(l) else { continue };
        let (Some(typ), Some(d)) = (v.get("type").and_then(Value::as_str), v.get("data")) else { continue };
        match typ {
            "win_user_check.account" => {
                let name = d.get("user").and_then(Value::as_str).unwrap_or_default().to_string();
                if name.is_empty() {
                    continue;
                }
                users.push(json!({
                    "name": name,
                    "admin": d.get("role").and_then(Value::as_str) == Some("admin"),
                    "enabled": d.get("enabled") != Some(&Value::Bool(false)),
                    "hidden": false,
                    "clone": false,
                    "groups": d.get("groups"),
                }));
            }
            "win_user_check.hidden_account" => hidden += 1,
            "win_user_check.clone_detected" => clone += 1,
            _ => {}
        }
    }
    if hidden > 0 {
        users.push(json!({ "name": format!("⚠ 隐藏账户痕迹 ×{hidden}"), "warn": true }));
    }
    if clone > 0 {
        users.push(json!({ "name": format!("⚠ 克隆账户 ×{clone}"), "warn": true }));
    }
    users
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ip_collection_from_nested_adapters() {
        let v = json!({ "Adapters": [ { "Name": "eth0", "Ips": ["192.168.1.5", "10.0.0.2"] }, { "Gateway": "192.168.1.1" } ], "OSVersion": "Windows Server 2016" });
        let mut ips = Vec::new();
        collect_ips(&v, &mut ips);
        assert!(ips.contains(&"192.168.1.5".to_string()));
        assert!(ips.contains(&"10.0.0.2".to_string()));
        assert!(ips.contains(&"192.168.1.1".to_string()));
    }

    fn temp_dir(tag: &str) -> crate::testutil::TempRoot {
        crate::testutil::TempRoot::new(&format!("tl_hs_{tag}"))
    }

    #[test]
    fn legacy_summary_normalizes() {
        let dir = temp_dir("legacy");
        std::fs::write(
            dir.join("SystemInformation.json"),
            r#"{"SystemInformation":[{"ComputerName":"NAEN-BDC","OSVersion":"Windows Server 2016","DomainName":"naen.net","RDPStatus":"Open","Adapters":[{"Name":"eth","Ips":["192.168.5.230"]}],"Patchlist":["KB5034441",{"HotFixID":"KB5039212","Description":"Security","InstalledOn":"2026-01-10"}]}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("UserCheck.json"),
            r#"{"UserCheck":[{"User":"administrator","Groups":"Administrators","Enabled":"true"},{"User":"svc$","Groups":"","Hidden":"true","Clone":"true","Enabled":"false"}]}"#,
        )
        .unwrap();
        let s = summarize(&dir).unwrap();
        assert_eq!(s["source"], "legacy");
        assert_eq!(s["hostname"], "NAEN-BDC");
        assert_eq!(s["domainJoined"], true);
        assert_eq!(s["domain"], "naen.net");
        let ips = s["ips"].as_array().unwrap();
        assert!(ips.contains(&json!("192.168.5.230")));
        let patches = s["patches"].as_array().unwrap();
        assert_eq!(patches.len(), 2);
        assert_eq!(patches[1]["id"], "KB5039212");
        let users = s["users"].as_array().unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(users[1]["hidden"], true);
        assert_eq!(users[1]["clone"], true);
        let admins = s["admins"].as_array().unwrap();
        assert_eq!(admins, &vec![json!("administrator")]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tlsc_summary_normalizes() {
        let dir = temp_dir("tlsc");
        std::fs::write(dir.join("manifest.json"), r#"{"spec":"tlsc/1"}"#).unwrap();
        std::fs::create_dir(dir.join("snapshots")).unwrap();
        std::fs::create_dir(dir.join("events")).unwrap();
        std::fs::write(
            dir.join("snapshots/sys_info.jsonl"),
            r#"{"ts":"2026-10-14T00:00:00Z","type":"sys_info.report","data":{"hostname":"WEB-01","os":"Windows Server 2019","adapters":[{"name":"eth","ips":["10.1.1.8"]}],"patches":[{"id":"KB5001","desc":"","installed_on":""}],"domain_joined":true,"domain":"corp.local","admins":["corp\\adm"]}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("events/win_user_check.jsonl"),
            concat!(
                r#"{"ts":null,"type":"win_user_check.account","data":{"user":"webadmin","enabled":true,"role":"admin","groups":"Administrators"}}"#, "\n",
                r#"{"ts":null,"type":"win_user_check.hidden_account","data":{"line":"⚠ 隐藏账户痕迹：SID S-1-5-21-x-1001"}}"#, "\n",
            ),
        )
        .unwrap();
        let s = summarize(&dir).unwrap();
        assert_eq!(s["source"], "tlsc");
        assert_eq!(s["hostname"], "WEB-01");
        assert_eq!(s["domain"], "corp.local");
        let ips = s["ips"].as_array().unwrap();
        assert_eq!(ips, &vec![json!("10.1.1.8")]);
        let users = s["users"].as_array().unwrap();
        assert_eq!(users.len(), 2); // account 行 + 隐藏账户计数行
        assert_eq!(users[0]["admin"], true);
        assert_eq!(s["admins"].as_array().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
