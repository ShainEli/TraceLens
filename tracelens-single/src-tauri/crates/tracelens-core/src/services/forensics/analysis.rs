//! 主机取证时间线 LLM 研判（Q6，module='forensics'）：注册表/文件系统/Prefetch 等
//! 主机侧时间线证据——补 T3/T5 定性常缺的证据面

use anyhow::{anyhow, Result};
use std::path::Path;

const SYSTEM_PROMPT: &str = r#"你是资深主机取证应急响应工程师，基于 plaso 提取的主机取证时间线（注册表/文件系统/Prefetch/浏览器等）研判入侵痕迹。
请输出中文 Markdown：
1. 【结论概览】（是否存在入侵痕迹 + 置信度 高/中/低）；
2. 【关键时间线】按时间排列可疑事件（文件落地/执行痕迹/持久化注册表/账户操作，标注 timestamp_desc 语义）；
3. 【手法分析】（落地路径与命名规律、执行链、持久化方式；对应证据逐条引用）；
4. 【处置建议】按 P0/P1/P2 分级。
要求：只引用给出的证据，不得编造路径/时间/用户名；证据不足时如实说明。"#;

pub async fn analyze(batch_dir: &Path, model_type: &str) -> Result<String> {
    let platform = crate::services::llm::service::platform_by_name(model_type)?
        .ok_or_else(|| anyhow!("未找到 LLM 平台配置：{model_type}，请先在“设置”中配置"))?;
    let client = crate::services::llm::client::LlmClient::new(
        &platform.base_url,
        &platform.api_key,
        &platform.model,
    );
    let content = build_evidence(batch_dir)?;
    client.analyze(SYSTEM_PROMPT, &content).await
}

/// 分析机 UTC 时间；无有效时间（不大于 0）输出统一文案，不得渲染成 1970 年
fn fmt(ts: i64) -> String {
    if ts <= 0 {
        return crate::services::UNKNOWN_TIME_TEXT.to_string();
    }
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| crate::services::UNKNOWN_TIME_TEXT.to_string())
}

/// 高价值事件预筛：执行类（Prefetch/执行痕迹）+ 持久化注册表 + 临时目录/双扩展/脚本落地 + 共享访问
fn interesting(row: &serde_json::Value) -> bool {
    let msg = row["message"].as_str().unwrap_or_default();
    let parser = row["parser"].as_str().unwrap_or_default();
    let desc = row["descKind"].as_str().unwrap_or_default();
    if !desc.contains("Creation") && !desc.contains("Modification") && !desc.contains("Update") {
        return false;
    }
    parser.contains("Prefetch")
        || parser.contains("Run") || msg.contains("Run\\") || msg.contains("RunOnce")
        || msg.contains("Startup")
        || msg.contains("Temp") || msg.contains("AppData\\Local\\Temp") || msg.contains("/tmp/")
        || crate::services::trace::engine::is_external_ip(msg.split_whitespace().next().unwrap_or("")) && false
        || msg.contains(".exe") || msg.contains(".dll") || msg.contains(".ps1") || msg.contains(".bat")
        || msg.contains("Scheduled Task") || parser.contains("SysCache") || parser.contains("Shimcache")
}

fn build_evidence(batch_dir: &Path) -> Result<String> {
    let conn = super::db::open_readonly(batch_dir)?;
    let s = super::query::stats(&conn)?;
    let mut out = String::new();
    out.push_str(&format!(
        "【批次统计】事件 {} 条，时间范围 {} ~ {}\n",
        s["total"],
        fmt(s["timeRange"][0].as_i64().unwrap_or(0)),
        fmt(s["timeRange"][1].as_i64().unwrap_or(0)),
    ));
    if let Some(p) = s["byParser"].as_array() {
        out.push_str(&format!(
            "【parser 分布】{}\n",
            p.iter().map(|x| format!("{}×{}", x["value"], x["count"])).collect::<Vec<_>>().join("、")
        ));
    }
    // 高价值时间线：预筛 + 时间升序（≤60 条）
    let mut stmt = conn.prepare(
        "SELECT time, desc_kind, parser, message, hostname, username FROM forensics_event
         WHERE time > 0 ORDER BY time ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(serde_json::json!({
                "time": r.get::<_, i64>(0)?, "descKind": r.get::<_, Option<String>>(1)?,
                "parser": r.get::<_, Option<String>>(2)?, "message": r.get::<_, Option<String>>(3)?,
                "hostname": r.get::<_, Option<String>>(4)?, "username": r.get::<_, Option<String>>(5)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    let hot: Vec<&serde_json::Value> = rows.iter().filter(|r| interesting(r)).take(60).collect();
    if !hot.is_empty() {
        out.push_str("【高价值事件时间线（执行/持久化/落地）】\n");
        for r in hot {
            out.push_str(&format!(
                "- {} [{}|{}] {}（{}\\{}）\n",
                fmt(r["time"].as_i64().unwrap_or(0)),
                r["descKind"].as_str().unwrap_or("?"),
                r["parser"].as_str().unwrap_or("?"),
                r["message"].as_str().unwrap_or(""),
                r["hostname"].as_str().unwrap_or("?"),
                r["username"].as_str().unwrap_or("?"),
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TLSC-02：无有效时间不得渲染成 1970 年（主机取证研判文本的时间范围与事件行）
    #[test]
    fn undated_time_is_rendered_as_unknown_not_1970() {
        for ts in [0, -1] {
            assert_eq!(fmt(ts), crate::services::UNKNOWN_TIME_TEXT);
        }
        let dated = fmt(1_795_549_290);
        assert!(dated.ends_with("UTC") && dated.contains("2026") && !dated.contains("1970"), "{dated}");
    }
}
