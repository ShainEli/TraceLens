//! 溯源 LLM 深度研判（两级研判的第二级，溯源 M3）：本地引擎结构化结论 → 自研中文 prompt
//! → 五段式 Markdown（攻击类型定性/攻击原因/攻击行为详情日志/总结/处置建议）。
//! 本地引擎独立出结论，LLM 仅增强；失败不阻断本地结果。

use anyhow::{anyhow, Result};
use serde_json::Value;

const SYSTEM_PROMPT: &str = concat!(
    "你是应急响应领域的攻击溯源研判专家。下面给出本地溯源引擎的结构化结论与证据明细",
    "（时间窗、定性攻击类型与置信度、理由、攻击者画像、按时间排序的证据行）。\n",
    "请输出中文 Markdown 报告，严格使用以下五个二级标题，顺序与原文不得改动：\n",
    "## 攻击类型定性\n## 攻击原因\n## 攻击行为详情日志\n## 总结\n## 处置建议\n",
    "要求：\n",
    "1. 攻击原因必须落到具体的时间、账号、来源 IP（取自证据，不得虚构）；\n",
    "2. 攻击行为详情日志按时间顺序引用给出的原始证据行（保留关键内容，可截断长文本），不得编造日志；\n",
    "3. 各类型结论标注置信度（高/中/低）并给出依据；对证据不足的类型明确说明不予定性；\n",
    "4. 处置建议按 P0（立即隔离/取证保全）、P1（清除与加固）、P2（持续监控）三级排序；\n",
    "5. 全文不出现编造的 IP、域名、文件名；证据不足时如实写「证据不足」。"
);

/// 引擎结论 → 研判输入文本（控噪：类型/画像/时间线阶段/Top 证据）
fn build_content(r: &Value) -> String {
    let mut out = String::new();
    let t0 = r["window"][0].as_i64().unwrap_or(0);
    let t1 = r["window"][1].as_i64().unwrap_or(0);
    let fmt = |ts: i64| {
        if ts <= 0 {
            return crate::services::UNKNOWN_TIME_TEXT.to_string();
        }
        chrono::DateTime::from_timestamp(ts, 0)
            .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
            .unwrap_or_else(|| crate::services::UNKNOWN_TIME_TEXT.to_string())
    };
    out.push_str(&format!(
        "【时间窗】{} ~ {}（锚点 ±）\n【扫描批次】Windows {} / 中间件 {} / Linux {}\n",
        fmt(t0),
        fmt(t1),
        r["scanned"]["windows"].as_u64().unwrap_or(0),
        r["scanned"]["middleware"].as_u64().unwrap_or(0),
        r["scanned"]["linux"].as_u64().unwrap_or(0),
    ));

    out.push_str("【本地引擎定性】\n");
    let types = r["types"].as_array().cloned().unwrap_or_default();
    if types.is_empty() {
        out.push_str("（窗口内未定性出攻击类型）\n");
    }
    for ty in &types {
        out.push_str(&format!(
            "- {} {}：置信度 {}；首见 {}\n",
            ty["id"].as_str().unwrap_or("?"),
            ty["name"].as_str().unwrap_or(""),
            ty["confidence"].as_str().unwrap_or("?"),
            ty["firstSeen"].as_i64().map(fmt).unwrap_or_default(),
        ));
        for reason in ty["reasons"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            if let Some(s) = reason.as_str() {
                out.push_str(&format!("  · {s}\n"));
            }
        }
        let actors: Vec<String> = ty["actors"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x["actor"].as_str())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        if !actors.is_empty() {
            out.push_str(&format!("  · 主体：{}\n", actors.join("、")));
        }
    }

    if let Some(actors) = r["actors"].as_array().filter(|a| !a.is_empty()) {
        out.push_str("【攻击者画像】\n");
        for a in actors.iter().take(10) {
            out.push_str(&format!(
                "- {}（{}，首见 {}，证据 {} 条）\n",
                a["actor"].as_str().unwrap_or("?"),
                if a["external"].as_bool().unwrap_or(false) { "外网" } else { "内网" },
                a["firstSeen"].as_i64().map(fmt).unwrap_or_default(),
                a["hits"].as_u64().unwrap_or(0),
            ));
        }
    }

    out.push_str("【证据明细（按严重度与锚点相关度选取，按时间呈现）】\n");
    if let Some(evs) = r["evidence"].as_array() {
        let mut selected = evs.iter().collect::<Vec<_>>();
        let anchor = r["attackTime"].as_i64().unwrap_or(0);
        selected.sort_by_key(|e| (std::cmp::Reverse(match e["severity"].as_str() {Some("严重"|"critical")=>3,Some("高危"|"high")=>2,Some("中危"|"medium")=>1,_=>0}),e["time"].as_i64().unwrap_or(0).abs_diff(anchor)));
        selected.truncate(40);
        selected.sort_by_key(|e|e["time"].as_i64().unwrap_or(0));
        out.push_str(&format!("本次送入模型 {} / 已匹配 {} 条证据；抓取触顶来源 {}\n",selected.len(),r["evidenceTotal"].as_u64().unwrap_or(evs.len() as u64),r["evidenceTruncated"]));
        if evs.is_empty() {
            out.push_str("（无）\n");
        }
        for e in selected {
            let text = e["text"].as_str().unwrap_or("");
            let snippet: String = text.chars().take(200).collect();
            out.push_str(&format!(
                "- [{}] [{}][{}][{}] {} | {}\n",
                fmt(e["time"].as_i64().unwrap_or(0)),
                e["module"].as_str().unwrap_or("?"),
                e["severity"].as_str().unwrap_or("-"),
                e["ruleTitle"].as_str().or(e["rule"].as_str()).unwrap_or("-"),
                e["actor"].as_str().unwrap_or("-"),
                snippet,
            ));
        }
    }
    out
}

/// 深度研判：返回五段式 Markdown 结论（失败由调用方降级处理，不影响本地结论）
pub async fn analyze(model_type: &str, engine_result: &Value) -> Result<String> {
    let platform = crate::services::llm::service::platform_by_name(model_type)?
        .ok_or_else(|| anyhow!("未找到 LLM 平台配置：{model_type}，请先在“设置”中配置"))?;
    let client = crate::services::llm::client::LlmClient::new(
        &platform.base_url,
        &platform.api_key,
        &platform.model,
    );
    let content = build_content(engine_result);
    let conclusion = client.analyze(SYSTEM_PROMPT, &content).await?;
    Ok(conclusion)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn content_contains_types_and_evidence() {
        let r = json!({
            "window": [1760000000, 1760043200],
            "scanned": { "windows": 1, "middleware": 1, "linux": 1 },
            "types": [{ "id": "T1", "name": "RDP 利用攻击", "confidence": "高", "firstSeen": 1760000100,
                        "reasons": ["1.2.3.4 在 5 次登录失败后成功登录"],
                        "actors": [{ "actor": "1.2.3.4", "external": true }] }],
            "actors": [{ "actor": "1.2.3.4", "external": true, "firstSeen": 1760000100, "hits": 6 }],
            "evidence": [{ "time": 1760000100, "module": "windows", "severity": "高危",
                            "ruleTitle": "登录失败", "rule": "w-logon-fail", "actor": "1.2.3.4",
                            "text": "登录失败 admin ip=1.2.3.4" }],
        });
        let c = build_content(&r);
        assert!(c.contains("T1 RDP 利用攻击"), "应含定性：{c}");
        assert!(c.contains("登录失败"), "应含证据行：{c}");
        assert!(c.contains("外网"), "画像外网标注");
    }

    /// TLSC-02：无有效时间的证据 / 首见不得渲染成 1970 年（溯源研判提示直接引用这些行）
    #[test]
    fn undated_times_are_rendered_as_unknown_not_1970() {
        let r = json!({
            "window": [0, 0],
            "scanned": { "windows": 1, "middleware": 0, "linux": 0 },
            "types": [],
            "actors": [{ "actor": "-", "external": false, "firstSeen": 0, "hits": 1 }],
            "evidence": [{ "time": 0, "module": "windows", "severity": "低危",
                            "ruleTitle": "示例", "rule": "r", "actor": "-", "text": "无时间的采集器事件" }],
        });
        let c = build_content(&r);
        assert!(!c.contains("1970"), "{c}");
        assert!(c.contains(crate::services::UNKNOWN_TIME_TEXT), "{c}");
        assert!(c.contains("无时间的采集器事件"), "证据行本身保留：{c}");
    }
}
