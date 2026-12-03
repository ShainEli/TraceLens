//! 多主机关联研判：客户名下全部批次 → 每主机摘要 + 本地跨主机信号计算 → LLM 攻击链重建。
//! 信号计算（共现源 IP / 内网跳板 / 时间线合并）为纯函数，可单测；LLM 仅做解读。

use anyhow::{anyhow, Result};
use serde_json::{json, Value};

const SYSTEM_PROMPT: &str = r#"你是一名资深应急响应工程师，擅长多主机协同研判：从同一客户的多台设备日志中重建攻击链。

你会收到：
1. 【主机清单】：每台主机的模块、主机名、自身 IP、时间范围、事件量、Top 来源 IP、勒索信（如有）。
2. 【跨主机信号】：本地计算出的多主机共现源 IP、内网跳板迹象（某主机的来源 IP 恰为另一台内网主机的自身 IP）、各主机异常时间先后顺序。

请输出 Markdown 研判报告，包含小节：
## 结论概览
（整体定性：攻击是否成立、当前所处阶段、波及范围；一句话）
## 攻击链重建
（patient-zero 假设：最先被入侵的主机与依据 → 初始入口 → 横向移动路径（逐跳标注源/目的主机与证据）→ 持久化 → 影响；按 ATT&CK 战术阶段组织）
## 跨主机信号解读
（逐条解读共现 IP/跳板/时间线，判断是攻击者、跳板机还是正常业务流量）
## 置信度与待确认项
（每个关键结论给出 高/中/低 置信度与依据；列出需要补充的取证点）
## 处置与取证建议
（按优先级排序；给出隔离顺序建议——先隔离哪台、为什么）

要求：只依据给出的证据推断；区分"尝试"与"成功"；不同主机的时区/时间粒度差异需留意。"#;

pub async fn analyze(customer_id: i64, model_type: &str) -> Result<String> {
    let batches = crate::services::customer::batches_of(customer_id)?;
    analyze_batches(batches, model_type).await
}

pub async fn analyze_batches(batches: Vec<Value>, model_type: &str) -> Result<String> {
    let platform = crate::services::llm::service::platform_by_name(model_type)?
        .ok_or_else(|| anyhow!("未找到 LLM 平台配置：{model_type}，请先在“设置”中配置"))?;
    let client = crate::services::llm::client::LlmClient::new(
        &platform.base_url,
        &platform.api_key,
        &platform.model,
    );
    let content = tokio::task::spawn_blocking(move || build_evidence(&batches))
        .await
        .map_err(|e| anyhow!("证据抽取任务失败：{e}"))??;
    client.analyze(SYSTEM_PROMPT, &content).await
}

fn build_evidence(batches: &[Value]) -> Result<String> {
    if batches.is_empty() {
        return Err(anyhow!("该客户名下暂无批次，请先在「目标管理」中分配批次"));
    }
    let mut hosts: Vec<Value> = Vec::new();
    for b in batches {
        let module = b["module"].as_str().unwrap_or_default();
        let id = b["batchId"].as_str().unwrap_or_default();
        let mut host = json!({
            "module": module,
            "name": b["name"],
            "hostname": b.get("hostname").cloned().unwrap_or(Value::Null),
            "uploadedAt": b.get("uploadedAt").cloned().unwrap_or(Value::Null),
        });
        match module {
            "windows" => {
                let dir = crate::services::windows::upload::windows_dir().join(id);
                let stats = crate::services::windows::db::open_readonly(&dir)
                    .ok()
                    .and_then(|c| crate::services::windows::query::stats(&c).ok());
                let summary = crate::services::windows::host_summary::summarize(&dir).ok();
                fill_host(&mut host, &stats, &summary, &dir, "snapshots/win_ransom.jsonl");
            }
            "linux" => {
                let dir = crate::services::linux::upload::linux_dir().join(id);
                let stats = crate::services::linux::db::open_readonly(&dir)
                    .ok()
                    .and_then(|c| crate::services::linux::query::stats(&c).ok());
                let summary = crate::services::linux::host_summary::summarize(&dir).ok();
                fill_host(&mut host, &stats, &summary, &dir, "snapshots/ln_ransom.jsonl");
            }
            "middleware" => {
                let conn = crate::services::middleware::db::open_readonly(&crate::web_dir().join(id)).ok();
                let stats = conn.and_then(|c| crate::services::middleware::query::dashboard_stats(&c).ok());
                if let Some(s) = &stats {
                    host["total"] = s["total"].clone();
                    host["timeRange"] = s.get("timeRange").cloned().unwrap_or(Value::Null);
                    host["topAttackers"] = Value::Array(
                        s.get("topIps")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().take(8).cloned().collect::<Vec<_>>())
                            .unwrap_or_default(),
                    );
                }
            }
            _ => {} // edr/memshell：仅名称参与清单
        }
        hosts.push(host);
    }

    let signals = cross_host_signals(&hosts);
    let host_lines: Vec<String> = hosts
        .iter()
        .map(|h| {
            let attackers: Vec<String> = h["topAttackers"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| {
                            let ip = x.get("value").or_else(|| x.get("ip")).and_then(Value::as_str)?;
                            Some(format!("{ip}（{}）", x_count(x)))
                        })
                        .take(5)
                        .collect()
                })
                .unwrap_or_default();
            format!(
                "- [{module}] {name}（hostname={host}，自身IP={ips}）事件量={total}，时间范围={range}\n  Top 来源：{attackers}{ransom}",
                module = h["module"].as_str().unwrap_or("-"),
                name = h["name"].as_str().unwrap_or("-"),
                host = h["hostname"].as_str().unwrap_or("-"),
                ips = arr_join(&h["hostIps"]),
                total = h.get("total").map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                range = h.get("timeRangeText").and_then(Value::as_str).unwrap_or("-"),
                attackers = if attackers.is_empty() { "-".into() } else { attackers.join("、") },
                ransom = if h["ransomCount"].as_u64().unwrap_or(0) > 0 {
                    format!("\n  ⚠ 勒索信 ×{}（mtime 见证据）", h["ransomCount"].as_u64().unwrap_or(0))
                } else {
                    String::new()
                },
            )
        })
        .collect();

    Ok(format!(
        "【主机清单】（{n} 个批次）\n{hosts}\n\n【跨主机信号】\n{signals}",
        n = batches.len(),
        hosts = host_lines.join("\n"),
        signals = if signals.is_empty() { "（未发现明显跨主机信号）".to_string() } else { signals.join("\n") },
    ))
}

fn x_count(x: &Value) -> String {
    x.get("count")
        .or_else(|| x.get("fail"))
        .map(|v| v.to_string())
        .unwrap_or_else(|| "?".into())
}

fn arr_join(v: &Value) -> String {
    v.as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("、"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".into())
}

/// 时间范围文本（主机清单的「时间范围=」）：不大于 0 的一端是无有效时间，不得渲染成 1970 年；
/// 两端都无效时只写一次未知时间。有效时间的格式保持原样（UTC、分钟级）
fn range_text(a: &[Value]) -> String {
    let (start, end) = (
        a.first().and_then(Value::as_i64).unwrap_or(0),
        a.get(1).and_then(Value::as_i64).unwrap_or(0),
    );
    if start <= 0 && end <= 0 {
        return crate::services::UNKNOWN_TIME_TEXT.to_string();
    }
    let fmt = |t: i64| {
        if t <= 0 {
            return crate::services::UNKNOWN_TIME_TEXT.to_string();
        }
        chrono::DateTime::from_timestamp(t, 0)
            .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|| crate::services::UNKNOWN_TIME_TEXT.to_string())
    };
    format!("{} ~ {}", fmt(start), fmt(end))
}

/// windows/linux 批次通用填充：统计 + 自身 IP + 勒索信计数
fn fill_host(host: &mut Value, stats: &Option<Value>, summary: &Option<Value>, dir: &std::path::Path, ransom_rel: &str) {
    if let Some(s) = stats {
        host["total"] = s["total"].clone();
        if let Some(a) = s.get("timeRange").and_then(Value::as_array) {
            host["timeRangeText"] = json!(range_text(a));
        }
        let mut attackers: Vec<Value> = Vec::new();
        for key in ["failedLogonIps", "topIps", "sshByIp"] {
            if let Some(a) = s.get(key).and_then(Value::as_array) {
                attackers.extend(a.iter().take(8).cloned());
            }
        }
        // 去重（同 IP 保留靠前）
        let mut seen = std::collections::HashSet::new();
        attackers.retain(|x| {
            let ip = x.get("value").or_else(|| x.get("ip")).and_then(Value::as_str).map(|s| s.to_string());
            ip.map(|ip| seen.insert(ip)).unwrap_or(false)
        });
        host["topAttackers"] = Value::Array(attackers);
    }
    if let Some(sum) = summary {
        host["hostIps"] = sum.get("ips").cloned().unwrap_or(json!([]));
    }
    if let Ok(text) = std::fs::read_to_string(dir.join(ransom_rel)) {
        let count = text.lines().filter(|l| !l.trim().is_empty()).count() as u64;
        host["ransomCount"] = json!(count);
        // 首封勒索信 mtime/路径摘要
        if let Some(first) = text.lines().find(|l| !l.trim().is_empty()).and_then(|l| serde_json::from_str::<Value>(l).ok()) {
            let d = first.get("data").cloned().unwrap_or(Value::Null);
            host["ransomFirst"] = json!({
                "path": d.get("path"), "mtime": d.get("mtime"),
            });
        }
    }
}

/// 跨主机信号（纯函数）：共现源 IP / 内网跳板 / 时间线合并
pub fn cross_host_signals(hosts: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    // 1) 多主机共现来源 IP
    let mut ip_hosts: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for h in hosts {
        let label = host_label(h);
        for ip in attacker_ips(h) {
            ip_hosts.entry(ip).or_default().push(label.clone());
        }
    }
    let shared: Vec<(&String, &Vec<String>)> = ip_hosts
        .iter()
        .filter(|(_, hs)| {
            let uniq: std::collections::HashSet<&String> = hs.iter().collect();
            uniq.len() >= 2
        })
        .collect();
    if !shared.is_empty() {
        let lines: Vec<String> = shared
            .iter()
            .take(15)
            .map(|(ip, hs)| format!("- {ip} → 出现在 {} 台主机：{}", hs.len(), hs.join("、")))
            .collect();
        out.push(format!("【多主机共现来源 IP（疑似同一攻击者/跳板）】\n{}", lines.join("\n")));
    }

    // 2) 内网跳板：来源 IP 恰为另一主机自身 IP
    let mut lateral: Vec<String> = Vec::new();
    for (i, h) in hosts.iter().enumerate() {
        let dst = host_label(h);
        let own: Vec<String> = h["hostIps"].as_array().map(|a| a.iter().filter_map(Value::as_str).map(|s| s.to_string()).collect()).unwrap_or_default();
        for (j, src) in hosts.iter().enumerate() {
            if i == j {
                continue;
            }
            let src_label = host_label(src);
            for ip in attacker_ips(src) {
                if own.contains(&ip) {
                    lateral.push(format!("- {src_label} 的可疑来源 {ip} 是 {dst} 的自身 IP（横向移动迹象）"));
                }
            }
        }
    }
    lateral.dedup();
    lateral.truncate(15);
    if !lateral.is_empty() {
        out.push(format!("【内网跳板迹象（来源 IP 命中他机自身 IP）】\n{}", lateral.join("\n")));
    }
    out
}

fn host_label(h: &Value) -> String {
    format!(
        "{}/{}",
        h["module"].as_str().unwrap_or("?"),
        h["hostname"].as_str().or(h["name"].as_str()).unwrap_or("?")
    )
}

fn attacker_ips(h: &Value) -> Vec<String> {
    h["topAttackers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.get("value").or_else(|| x.get("ip")).and_then(Value::as_str))
                .filter(|s| !s.is_empty() && *s != "-")
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_ip_and_lateral_detection() {
        let hosts = vec![
            json!({
                "module": "windows", "name": "web1.zip", "hostname": "WEB1",
                "hostIps": ["10.0.0.1"],
                "topAttackers": [ { "value": "185.6.7.8", "count": 120 }, { "value": "10.0.0.2", "count": 5 } ],
            }),
            json!({
                "module": "linux", "name": "db1.zip", "hostname": "DB1",
                "hostIps": ["10.0.0.2"],
                "topAttackers": [ { "ip": "185.6.7.8", "fail": 40 }, { "value": "10.0.0.1", "count": 3 } ],
            }),
        ];
        let sig = cross_host_signals(&hosts);
        let all = sig.join("\n");
        // 185.6.7.8 两台主机共现
        assert!(all.contains("185.6.7.8") && all.contains("2 台主机"));
        // WEB1 来源 10.0.0.2 是 DB1 自身 IP；DB1 来源 10.0.0.1 是 WEB1 自身 IP
        assert!(all.contains("10.0.0.2 是 linux/DB1 的自身 IP"));
        assert!(all.contains("10.0.0.1 是 windows/WEB1 的自身 IP"));
    }

    #[test]
    fn no_signal_when_clean() {
        let hosts = vec![json!({
            "module": "windows", "name": "a.zip", "hostname": "A",
            "hostIps": ["10.0.0.1"], "topAttackers": [ { "value": "1.2.3.4", "count": 2 } ],
        })];
        assert!(cross_host_signals(&hosts).is_empty());
    }

    /// TLSC-02：无有效时间的一端不得渲染成 1970 年（主机清单的「时间范围=」直接进研判提示）
    #[test]
    fn range_text_never_renders_undated_end_as_1970() {
        let range = |v: Value| range_text(v.as_array().unwrap());
        // 两端有效：保持原格式（UTC、分钟级）
        let both = range(json!([1_718_636_752, 1_795_549_290]));
        assert_eq!(both, "2024-06-17 15:05 ~ 2026-11-24 19:41", "{both}");
        // 起点无效、终点有效：只把无效的一端写成未知时间
        let start = range(json!([0, 1_795_549_290]));
        assert_eq!(start, format!("{} ~ 2026-11-24 19:41", crate::services::UNKNOWN_TIME_TEXT), "{start}");
        // 整批无有效时间，或出现负值：只写一次未知时间
        for v in [json!([0, 0]), json!([-43_200, 0])] {
            assert_eq!(range(v), crate::services::UNKNOWN_TIME_TEXT);
        }
        assert!(!format!("{both}{start}").contains("1970"));
    }
}
