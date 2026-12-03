//! 内存取证 LLM 研判（Q4，module='memory'）：统计 + malfind 清单 + 隐藏进程差集 +
//! 历史连接锚点 → 自研中文 prompt（失败不阻断本地统计展示）

use anyhow::{anyhow, Result};
use std::path::Path;

const SYSTEM_PROMPT: &str = r#"你是资深内存取证应急响应工程师，基于 volatility3 提取的内存证据（进程列表/网络连接/malfind 注入嫌疑）研判入侵痕迹。
请输出中文 Markdown：
1. 【结论概览】（是否存在入侵痕迹 + 置信度 高/中/低）；
2. 【注入与恶意进程分析】（malfind 清单逐条评估：RWX/脏页/文件头特征；可疑进程名与命令行）；
3. 【网络行为】（外联地址、已断开历史连接的攻击窗口含义）；
4. 【隐藏进程嫌疑】（快照有而内存无的进程差集，rootkit 可能性评估——注意差集也可能因采集时间差/进程退出产生，需甄别）；
5. 【处置建议】按 P0/P1/P2 分级。
要求：只引用给出的证据，不得编造 PID/地址/进程名；证据不足时如实说明。"#;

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
    if let Some(kinds) = s["byKind"].as_array() {
        out.push_str(&format!(
            "【插件分布】{}\n",
            kinds.iter().map(|x| format!("{}×{}", x["value"], x["count"])).collect::<Vec<_>>().join("、")
        ));
    }
    let malfind = s["malfind"].as_array().cloned().unwrap_or_default();
    if !malfind.is_empty() {
        out.push_str("【malfind 注入嫌疑清单】\n");
        for m in malfind.iter().take(15) {
            out.push_str(&format!(
                "- pid={} {} [{}] {}\n",
                m["pid"].as_i64().unwrap_or(0),
                m["process"].as_str().unwrap_or("?"),
                m["protection"].as_str().unwrap_or("?"),
                m["notes"].as_str().unwrap_or(""),
            ));
        }
    }
    let conns = s["connections"].as_array().cloned().unwrap_or_default();
    if !conns.is_empty() {
        out.push_str("【外联地址 Top】\n");
        for c in conns.iter().take(10) {
            out.push_str(&format!(
                "- {}（{} 次{}）\n",
                c["addr"].as_str().unwrap_or("?"),
                c["count"].as_i64().unwrap_or(0),
                if c["external"].as_bool().unwrap_or(false) { "，外网 ⚠" } else { "" },
            ));
        }
    }
    // 差集分析（Q4 核心）
    let hidden = super::query::hidden_suspects(&conn, None);
    if let Some(sus) = hidden["suspects"].as_array().filter(|a| !a.is_empty()) {
        out.push_str(&format!(
            "【隐藏进程嫌疑（快照有、内存无；比对 {} 个 Windows 快照批次）】\n",
            hidden["batchesScanned"].as_u64().unwrap_or(0)
        ));
        for x in sus.iter().take(15) {
            out.push_str(&format!("- {}（{}，批次 {}）\n", x["process"].as_str().unwrap_or("?"), x["detail"].as_str().unwrap_or(""), x["batch"].as_str().unwrap_or("")));
        }
    }
    let dead = super::query::dead_connections(&conn, None);
    if let Some(eps) = dead["deadEndpoints"].as_array().filter(|a| !a.is_empty()) {
        out.push_str("【已断开历史连接（内存可见、快照无——采集时刻前关闭）】\n");
        for x in eps.iter().take(10) {
            out.push_str(&format!(
                "- {}:{}{}\n",
                x["addr"].as_str().unwrap_or("?"),
                x["port"].as_i64().unwrap_or(0),
                if x["external"].as_bool().unwrap_or(false) { "（外网 ⚠）" } else { "" },
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TLSC-02：无有效时间不得渲染成 1970 年（内存取证研判文本的时间范围与事件行）
    #[test]
    fn undated_time_is_rendered_as_unknown_not_1970() {
        for ts in [0, -1] {
            assert_eq!(fmt(ts), crate::services::UNKNOWN_TIME_TEXT);
        }
        let dated = fmt(1_795_549_290);
        assert!(dated.ends_with("UTC") && dated.contains("2026") && !dated.contains("1970"), "{dated}");
    }
}
