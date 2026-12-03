//! IOC 研判编排：类型识别 → TI 查询（可选）→ LLM 研判 → 历史入库

use anyhow::Result;
use serde_json::{json, Value};

use crate::services::threat::{self, IocKind};

const SYSTEM_PROMPT: &str = r#"你是一名威胁情报分析师。用户会给出一个 IOC（IP / 域名 / 文件哈希），可能附带威胁情报平台（TI）的查询结果。

请输出 Markdown 研判报告，包含：
## 恶意性判定
（恶意 / 可疑 / 干净 / 未知，并给出置信度）
## 依据分析
（TI 返回的标签、家族、APT 关联、首次/最近发现时间等；无 TI 数据时基于 IOC 本身特征与你的知识谨慎判断，并注明"无情报佐证"）
## 关联信息
（关联攻击组织/家族、常见攻击载荷、MITRE ATT&CK 技术编号——仅在情报明确支持时给出）
## 处置建议
（封禁 / 加白 / 持续观察，以及内网检索该 IOC 的建议命令）

要求：区分事实与推测；无情报佐证时不得编造 TI 结论。"#;

pub async fn analyze(ioc: &str, model_type: &str) -> Result<Value> {
    analyze_inner(ioc, model_type, None).await
}

#[derive(Clone)]
struct WebActor {
    username: String,
    sink: crate::services::EventSink,
}

pub async fn analyze_for_owner(
    ioc: &str,
    model_type: &str,
    username: &str,
    sink: crate::services::EventSink,
) -> Result<Value> {
    let actor = WebActor { username: username.to_owned(), sink };
    analyze_inner(ioc, model_type, Some(&actor)).await
}

async fn analyze_inner(ioc: &str, model_type: &str, actor: Option<&WebActor>) -> Result<Value> {
    let kind = threat::detect_kind(ioc);
    if kind == IocKind::Unknown {
        return Err(anyhow::anyhow!(
            "无法识别 IOC 类型：{ioc}（支持 IPv4 / 域名 / MD5/SHA1/SHA256）"
        ));
    }

    let ti = threat::query_ti(ioc).await.unwrap_or_else(|e| {
        Some(json!({ "_error": e.to_string() }))
    });

    let platform = crate::services::llm::service::platform_by_name(model_type)?
        .ok_or_else(|| anyhow::anyhow!("未找到 LLM 平台配置：{model_type}，请先在“设置”中配置"))?;
    let client = crate::services::llm::client::LlmClient::new(
        &platform.base_url,
        &platform.api_key,
        &platform.model,
    );

    let user_content = match &ti {
        None => format!("IOC：{ioc}\n类型：{}\n（未配置威胁情报平台，纯模型研判）", threat::kind_str(&kind)),
        Some(v) => format!("IOC：{ioc}\n类型：{}\n\n威胁情报平台返回：\n{v}", threat::kind_str(&kind)),
    };
    let request = client.analyze(SYSTEM_PROMPT, &user_content);
    let conclusion = match actor {
        Some(actor) => crate::services::llm::client::with_event_sink(actor.sink.clone(), request).await?,
        None => request.await?,
    };

    // 历史入库（含 TI 原文，便于复查；GA-B5：TI 原文裁到 20K 字符——部分网关返回全量情报库）
    let ti_raw = ti
        .as_ref()
        .map(|t| t.to_string().chars().take(20_000).collect::<String>())
        .unwrap_or_else(|| "（未配置）".into());
    let full = format!("{conclusion}\n\n---\nTI 原始返回：{ti_raw}");
    let hist_id = crate::services::note::ioc_save_for_owner(
        ioc, model_type, &full, actor.map(|actor| actor.username.as_str()),
    )?;

    Ok(json!({ "id": hist_id, "ioc": ioc, "kind": threat::kind_str(&kind), "ti": ti, "conclusion": conclusion }))
}

// ---------- E6①（原 A3）：IOC 批量研判 ----------

/// 批量研判：去重 + 类型过滤（≤50 条）→ 并发上限 3 逐条复用单条研判（TI+LLM+历史入库）
/// → 聚合结果；进度经 `ioc-batch-progress` 事件推送 {done,total,current}
pub async fn analyze_batch(iocs: &[String], model_type: &str, sink: &crate::services::EventSink) -> Result<Value> {
    analyze_batch_inner(iocs, model_type, sink, None).await
}

pub async fn analyze_batch_for_owner(
    iocs: &[String],
    model_type: &str,
    username: &str,
    sink: &crate::services::EventSink,
) -> Result<Value> {
    let actor = WebActor { username: username.to_owned(), sink: sink.clone() };
    analyze_batch_inner(iocs, model_type, sink, Some(actor)).await
}

async fn analyze_batch_inner(
    iocs: &[String],
    model_type: &str,
    sink: &crate::services::EventSink,
    actor: Option<WebActor>,
) -> Result<Value> {
    let mut seen = std::collections::HashSet::new();
    let list: Vec<String> = iocs
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && seen.insert(s.clone()))
        .take(50)
        .collect();
    if list.is_empty() {
        return Err(anyhow::anyhow!("IOC 列表为空"));
    }
    let total = list.len();
    sink("ioc-batch-progress", json!({ "done": 0, "total": total, "current": "" }));

    let mut results: Vec<Value> = Vec::with_capacity(total);
    let mut done = 0usize;
    // 并发上限 3：分批 join，兼顾速度与对 TI/LLM 端点的礼貌性
    for chunk in list.chunks(3) {
        let mut handles = Vec::new();
        for ioc in chunk {
            let ioc = ioc.clone();
            let mt = model_type.to_string();
            let actor = actor.clone();
            handles.push(tokio::spawn(async move {
                (ioc.clone(), analyze_inner(&ioc, &mt, actor.as_ref()).await)
            }));
        }
        for h in handles {
            let (ioc, r) = h.await.map_err(|e| anyhow::anyhow!("研判任务失败：{e}"))?;
            done += 1;
            let entry = match r {
                Ok(v) => json!({ "ioc": ioc, "ok": true, "kind": v["kind"], "id": v["id"] }),
                Err(e) => json!({ "ioc": ioc, "ok": false, "error": e.to_string() }),
            };
            sink("ioc-batch-progress", json!({ "done": done, "total": total, "current": ioc }));
            results.push(entry);
        }
    }
    let ok_n = results.iter().filter(|r| r["ok"].as_bool().unwrap_or(false)).count();
    Ok(json!({ "total": total, "ok": ok_n, "failed": total - ok_n, "results": results }))
}
