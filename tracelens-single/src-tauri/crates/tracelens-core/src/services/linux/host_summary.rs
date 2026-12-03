//! Linux 主机信息汇总：linux_event 的 HostInfo 行（Hostname/OS/Uptime/Listen/IP）
//! + AccountAudit 用户清单 → 归一化结构（前端主机信息面板）。
//! HostInfo/IP 行由 TLSC 新采集器产生；legacy 包缺 IP 时置空。

use anyhow::Result;
use serde_json::{json, Value};
use std::path::Path;

pub fn summarize(batch_dir: &Path) -> Result<Value> {
    let conn = super::db::open_readonly(batch_dir)?;
    summarize_connection(&conn, batch_dir)
}

pub fn summarize_connection(conn: &rusqlite::Connection, batch_dir: &Path) -> Result<Value> {
    let pick = |kind: &str| -> Option<String> {
        conn.query_row(
            "SELECT content FROM linux_event WHERE source='HostInfo' AND kind=?1 LIMIT 1",
            [kind],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok()
        .flatten()
    };

    // hostname 兜底：meta.json
    let hostname = pick("Hostname").filter(|s| !s.trim().is_empty()).map(|s| s.trim().to_string())
        .or_else(|| {
            std::fs::read(batch_dir.join("meta.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .and_then(|m| m.get("hostname").and_then(Value::as_str).map(|s| s.to_string()))
        })
        .unwrap_or_default();

    let ips: Vec<String> = pick("IP")
        .map(|c| c.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();

    let mut listens: Vec<String> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT content FROM linux_event WHERE source='HostInfo' AND kind='Listen' LIMIT 200",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, Option<String>>(0))?;
        for r in rows.flatten().flatten() {
            listens.push(r);
        }
    }

    let mut users: Vec<String> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT user FROM linux_event WHERE source='AccountAudit' AND user IS NOT NULL AND user != '' ORDER BY user LIMIT 500",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for r in rows.flatten() {
            users.push(r);
        }
    }

    Ok(json!({
        "hostname": hostname,
        "os": pick("OS"),
        "uptime": pick("Uptime"),
        "ips": ips,
        "users": users,
        "listen": listens,
    }))
}
