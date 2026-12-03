//! 跨主机横向移动图（E2）：主机节点（H0 聚合）+ 边（某主机来源 IP 命中他机自身 IP）。
//! 边协议推断：4624 type10/7=RDP、MSSQL 审计、Linux SSH 来源、4624 type3+ADMIN$=SMB。
//! correlate::cross_host_signals 的产品化输出（带证据引用供跳转）。

use serde_json::{json, Value};
use std::collections::BTreeMap;

/// 一台主机的入站画像（纯函数输入）
pub struct HostInbound {
    pub label: String,
    pub own_ips: Vec<String>,
    /// (来源 IP, 协议, 次数, 首次, 末次, 证据批次)
    pub inbound: Vec<(String, &'static str, i64, i64, i64, String)>,
}

/// 纯函数：主机间边 = 来源 IP 命中他机自身 IP（跳板判定）
pub fn build_edges(hosts: &[HostInbound]) -> Vec<Value> {
    let mut edges = Vec::new();
    // owner=来源 IP 归属主机（自身 IP），victim=看到该来源的主机；边 owner → victim
    for owner in hosts {
        for victim in hosts {
            if owner.label == victim.label {
                continue;
            }
            for (ip, proto, count, t0, t1, batch) in &victim.inbound {
                if owner.own_ips.contains(ip) {
                    edges.push(json!({
                        "src": owner.label, "dst": victim.label, "ip": ip, "proto": proto,
                        "count": count, "t0": t0, "t1": t1, "batch": batch,
                    }));
                }
            }
        }
    }
    edges
}

fn batch_label(dir: &std::path::Path) -> String {
    std::fs::read(dir.join("meta.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|m| {
            let name = m["name"].as_str().unwrap_or_default().to_string();
            if name.is_empty() {
                None
            } else {
                Some(name)
            }
        })
        .unwrap_or_else(|| dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default())
}

fn ips_from_summary(dir: &std::path::Path, win: bool) -> Vec<String> {
    let sum = if win {
        crate::services::windows::host_summary::summarize(dir).ok()
    } else {
        crate::services::linux::host_summary::summarize(dir).ok()
    };
    sum.and_then(|s| s["ips"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect()
}

/// 每主机入站聚合（外部 IP 计数；协议证据行）
fn win_inbound(dir: &std::path::Path) -> Vec<(String, &'static str, i64, i64, i64, String)> {
    let Ok(conn) = crate::services::windows::db::open_readonly(dir) else {
        return Vec::new();
    };
    let mut map: BTreeMap<(String, &'static str), (i64, i64, i64)> = BTreeMap::new();
    let mut add = |ip: &str, proto: &'static str, t: i64| {
        if ip.is_empty() {
            return;
        }
        let e = map.entry((ip.to_string(), proto)).or_insert((0, t, t));
        e.0 += 1;
        e.1 = e.1.min(t);
        e.2 = e.2.max(t);
    };
    // RDP：4624 类型 10/7
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ip, time FROM windows_event WHERE event_id=4624 AND login_type IN (10,7) AND ip != ''",
    ) {
        let rows: Vec<(String, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for (ip, t) in rows {
            add(&ip, "rdp", t);
        }
    }
    // SMB：类型 3 + ADMIN$ 共现
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ip, MIN(time) FROM windows_event
         WHERE (summary LIKE '%ADMIN$%' OR data_json LIKE '%ADMIN$%') AND ip != '' GROUP BY ip",
    ) {
        let rows: Vec<String> = stmt.query_map([], |r| r.get(0)).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default();
        for ip in rows {
            add(&ip, "smb", 0);
        }
    }
    // MSSQL：失败/成功审计行
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ip, time FROM windows_event WHERE provider LIKE '%MSSQL%' AND ip != '' LIMIT 20000",
    ) {
        let rows: Vec<(String, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for (ip, t) in rows {
            add(&ip, "mssql", t);
        }
    }
    let batch = batch_label(dir);
    map.into_iter().map(|((ip, proto), (c, t0, t1))| (ip, proto, c, t0, t1, batch.clone())).collect()
}

fn linux_inbound(dir: &std::path::Path) -> Vec<(String, &'static str, i64, i64, i64, String)> {
    let Ok(conn) = crate::services::linux::db::open_readonly(dir) else {
        return Vec::new();
    };
    let mut map: BTreeMap<String, (i64, i64, i64)> = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ip, time FROM linux_event WHERE source='UserLoginInfo'
         AND (content LIKE '%Accepted%' OR content LIKE '%成功%') AND ip != ''",
    ) {
        let rows: Vec<(String, i64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for (ip, t) in rows {
            let e = map.entry(ip).or_insert((0, t, t));
            e.0 += 1;
            e.1 = e.1.min(t);
            e.2 = e.2.max(t);
        }
    }
    let batch = batch_label(dir);
    map.into_iter().map(|(ip, (c, t0, t1))| (ip, "ssh", c, t0, t1, batch.clone())).collect()
}

/// movement_graph{customer_id?}：节点=主机（含批次清单与风险），边=横向移动迹象
pub fn graph(customer_id: Option<i64>) -> anyhow::Result<Value> {
    // 客户过滤：该客户归属的 (module, batch_id) 集合
    let allowed: Option<std::collections::HashSet<(String, String)>> = match customer_id {
        Some(cid) => {
            let mut set = std::collections::HashSet::new();
            for module in ["windows", "linux"] {
                if let Ok(ids) = crate::services::customer::ref_ids(module, cid) {
                    for id in ids {
                        set.insert((module.to_string(), id));
                    }
                }
            }
            Some(set)
        }
        None => None,
    };
    let allow = |module: &str, id: &str| -> bool {
        allowed.as_ref().map(|s| s.contains(&(module.to_string(), id.to_string()))).unwrap_or(true)
    };

    // 以 H0 主机为骨架；同主机多批次合并入站
    let scope = customer_id.map(|id| [id]);
    let overview = crate::services::host::overview_scoped("", scope.as_ref().map(|ids| ids.as_slice()))?;
    let mut hosts: Vec<HostInbound> = Vec::new();
    let mut nodes: Vec<Value> = Vec::new();
    for h in &overview {
        let name = h["name"].as_str().unwrap_or_default().to_string();
        if name.is_empty() {
            continue;
        }
        let mut own_ips: Vec<String> = Vec::new();
        let mut inbound: Vec<(String, &'static str, i64, i64, i64, String)> = Vec::new();
        let mut batch_ids: Vec<Value> = Vec::new();
        let data_root = crate::data_dir();
        for b in h["batches"].as_array().cloned().unwrap_or_default() {
            let module = b["module"].as_str().unwrap_or_default().to_string();
            let id = b["batchId"].as_str().unwrap_or_default().to_string();
            if !allow(&module, &id) {
                continue;
            }
            batch_ids.push(json!({ "module": module, "batchId": id, "name": b["name"], "risk": b["risk"] }));
            let dir = match module.as_str() {
                "windows" => data_root.join("windows").join(&id),
                "linux" => data_root.join("linux").join(&id),
                _ => continue,
            };
            if !dir.is_dir() {
                continue;
            }
            if module == "windows" {
                own_ips.extend(ips_from_summary(&dir, true));
                inbound.extend(win_inbound(&dir));
            } else {
                own_ips.extend(ips_from_summary(&dir, false));
                inbound.extend(linux_inbound(&dir));
            }
        }
        if batch_ids.is_empty() {
            continue;
        }
        own_ips.sort();
        own_ips.dedup();
        nodes.push(json!({
            "name": name, "risk": h["risk"], "customers": h["customers"],
            "firstSeen": h["firstSeen"], "lastSeen": h["lastSeen"],
            "batches": batch_ids,
        }));
        hosts.push(HostInbound { label: name.clone(), own_ips, inbound });
    }
    let edges = build_edges(&hosts);
    Ok(json!({
        "nodes": nodes,
        "edges": edges,
        "generatedAt": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edges_when_src_ip_is_peer_own_ip() {
        let hosts = vec![
            HostInbound {
                label: "web-01".into(),
                own_ips: vec!["10.1.1.10".into()],
                inbound: vec![],
            },
            HostInbound {
                label: "db-01".into(),
                own_ips: vec!["10.1.1.20".into()],
                inbound: vec![("10.1.1.10".into(), "rdp", 3, 100, 200, "win.zip".into())],
            },
        ];
        let e = build_edges(&hosts);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0]["src"], "web-01");
        assert_eq!(e[0]["dst"], "db-01");
        assert_eq!(e[0]["proto"], "rdp");
        // 外网 IP（非任何主机自身 IP）不构成边
        let hosts2 = vec![HostInbound {
            label: "a".into(),
            own_ips: vec!["10.1.1.5".into()],
            inbound: vec![("203.0.113.9".into(), "ssh", 5, 1, 2, "lx.zip".into())],
        }];
        assert!(build_edges(&hosts2).is_empty());
    }
}
