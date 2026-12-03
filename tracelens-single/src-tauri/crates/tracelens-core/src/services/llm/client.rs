//! LLM 客户端 —— OpenAI 兼容 /chat/completions（Kimi/DeepSeek 等平台均兼容）
//! U4（原 A5）：流式输出（SSE 分片 → `llm-stream` 事件）+ 全局取消令牌 + 耗时统计；
//! 单点改造——所有调用 `analyze` 的研判功能自动获得流式/取消/耗时能力，消费方零改动。
//! 流式失败（未收到内容即出错/非 200）时回退非流式；取消能力不依赖流式。

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String, // system / user / assistant
    pub content: String,
}

// ---------- P0-5：输出上限与截断可见 ----------

/// 单次生成的 max_tokens 上限（常量下发，不引配置项）。
/// 取值理由：8192 是主流 OpenAI 兼容端点（Kimi/DeepSeek/Qwen/GLM）通行的安全档——
/// 低于它，部分端点默认 4096 会把长研判报告静默腰斩；高于它，会撞上一批 model 声明的上限。
const MAX_TOKENS: u32 = 8192;

/// finish_reason == "length" 的可见标注（拼在返回内容末尾）
const TRUNC_NOTICE: &str = "\n\n> ⚠ 输出已达 max_tokens 上限，结论可能被截断";

/// 截断可见：把 finish_reason 的结论落到返回文本上，非 length 原样返回。
/// 三条返回路径（非流式 / 流式 / chat_msgs）共用，纯函数便于单测。
fn annotate_truncation(text: String, finish_reason: Option<&str>) -> String {
    if finish_reason != Some("length") {
        return text;
    }
    log::warn!("LLM 输出达 max_tokens={MAX_TOKENS} 上限（finish_reason=length），结论可能被截断");
    format!("{text}{TRUNC_NOTICE}")
}

#[derive(Debug, Deserialize)]
struct ChatResponse {
    choices: Vec<Choice>,
}

#[derive(Debug, Deserialize)]
struct Choice {
    message: RespMessage,
    /// P0-5：端点未返回时为 None（不编造）
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RespMessage {
    content: String,
}

#[derive(Debug, Deserialize)]
struct StreamChunk {
    #[serde(default)]
    choices: Vec<StreamChoice>,
}

#[derive(Debug, Deserialize)]
struct StreamChoice {
    #[serde(default)]
    delta: StreamDelta,
    /// P0-5：SSE 末帧通常带 finish_reason；端点不返回则保持 None
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct StreamDelta {
    #[serde(default)]
    content: String,
}

// ---------- 分级研判 Tier 2：多轮消息 + 原生工具调用 ----------

/// Agent 循环消息（OpenAI 兼容协议：assistant.tool_calls / tool.tool_call_id）
#[derive(Debug, Clone, Serialize)]
pub struct ChatTurn {
    pub role: String, // system / user / assistant / tool
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    #[serde(rename = "type", default)]
    pub call_type: String,
    pub function: ToolCallFn,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallFn {
    pub name: String,
    pub arguments: String,
}

#[derive(Debug)]
pub struct AgentReply {
    /// "length" 时内容末尾已追加截断标注（见 annotate_truncation）
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    /// P0-5：choices[0].finish_reason；端点不返回时为 None
    pub finish_reason: Option<String>,
}

impl AgentReply {
    /// 文本协议回退：模型以普通消息形式发出工具调用意图 → 转为 assistant 轮次入历史
    pub fn into_assistant(self) -> ChatTurn {
        ChatTurn {
            role: "assistant".into(),
            content: self.content,
            tool_calls: None,
            tool_call_id: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct AgentMsgResp {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<ToolCall>>,
}

// ---------- U4：全局取消令牌与事件出口 ----------

fn cancels() -> &'static Mutex<Vec<Arc<AtomicBool>>> {
    static C: OnceLock<Mutex<Vec<Arc<AtomicBool>>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(Vec::new()))
}

static SINK_HOLDER: OnceLock<crate::services::EventSink> = OnceLock::new();
tokio::task_local! {
    static REQUEST_EVENT_SINK: crate::services::EventSink;
    static REQUEST_AUTHORIZATION: RequestAuthorization;
}

pub type RequestAuthorization = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>>
        + Send
        + Sync,
>;

/// 启动时注入事件出口（app 注入 emit_safe 适配器；未注入时事件 no-op，单测可用）
pub fn set_event_sink(sink: crate::services::EventSink) {
    let _ = SINK_HOLDER.set(sink);
}

pub async fn with_event_sink<F: std::future::Future>(
    sink: crate::services::EventSink,
    future: F,
) -> F::Output {
    REQUEST_EVENT_SINK.scope(sink, future).await
}

pub async fn with_request_authorization<F: std::future::Future>(
    authorize: RequestAuthorization,
    future: F,
) -> F::Output {
    REQUEST_AUTHORIZATION.scope(authorize, future).await
}

async fn authorize_request() -> anyhow::Result<()> {
    if let Ok(authorization) = REQUEST_AUTHORIZATION.try_with(Clone::clone) {
        authorization().await?;
    }
    Ok(())
}

fn emit_stream(payload: &serde_json::Value) {
    if REQUEST_EVENT_SINK.try_with(|sink| sink("llm-stream", payload.clone())).is_err() {
        if let Some(sink) = SINK_HOLDER.get() {
            sink("llm-stream", payload.clone());
        }
    }
}

fn next_generation() -> u64 {
    static G: AtomicU64 = AtomicU64::new(1);
    G.fetch_add(1, Ordering::Relaxed)
}

/// 取消当前全部在途研判，返回取消数量（llm_cancel_all 命令消费）
pub fn cancel_all() -> usize {
    let mut n = 0;
    if let Ok(list) = cancels().lock() {
        for f in list.iter() {
            if !f.load(Ordering::Relaxed) {
                f.store(true, Ordering::Relaxed);
                n += 1;
            }
        }
    }
    n
}

/// 取消监视 future：flag 置位即完成（与请求 future 做 select，150ms 粒度足够人工取消语义）
async fn cancel_watch(flag: Arc<AtomicBool>) {
    while !flag.load(Ordering::Relaxed) {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
}

/// GA-B3：响应体按 chunk 累积并设上限（非流式 LLM 与 TI 查询共用）——
/// reqwest 的 text()/json() 会整读响应体，恶意/异常端点一个无限流即打爆内存
pub async fn read_body_capped(mut resp: reqwest::Response, cap_bytes: usize, what: &str) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        let message=format!("{what}: {e}");
        anyhow::Error::new(e).context(message)
    })? {
        out.extend_from_slice(&chunk);
        if out.len() > cap_bytes {
            return Err(anyhow::anyhow!("{what} 响应体超 {} 字节上限（端点行为异常）", cap_bytes));
        }
    }
    Ok(out)
}

/// 仅重试一次未得到可用响应的传输中断/截断 JSON；认证、业务错误和体积上限不重试。
fn retry_agent_response(error: &anyhow::Error, attempt: usize) -> bool {
    attempt == 0 && error.chain().any(|cause| {
        cause.downcast_ref::<reqwest::Error>().is_some_and(|e|e.is_connect() || e.is_timeout() || e.is_body() || e.is_decode())
            || cause.downcast_ref::<serde_json::Error>().is_some_and(|e|e.is_eof())
    })
}

/// 单轮请求体：普通与流式共用一套字段，仅 `stream` 不同。
/// 单点构造，便于单测断言 max_tokens 一定下发（P0-5）。
fn single_request_body(model: &str, system: &str, content: &str, stream: bool) -> serde_json::Value {
    serde_json::json!({
        "model": model,
        "messages": [
            ChatMessage { role: "system".into(), content: system.into() },
            ChatMessage { role: "user".into(), content: content.into() },
        ],
        "temperature": 0.2,
        "stream": stream,
        "max_tokens": MAX_TOKENS,
    })
}

/// Tier 2 请求体：多轮消息 + 可选原生工具调用；tools 传 None 即普通多轮。
fn agent_request_body(model: &str, messages: &[ChatTurn], tools: Option<&serde_json::Value>) -> serde_json::Value {
    let mut body = serde_json::json!({
        "model": model,
        "messages": messages,
        "temperature": 0.2,
        "stream": false,
        "max_tokens": MAX_TOKENS,
    });
    if let Some(t) = tools {
        body["tools"] = t.clone();
        body["tool_choice"] = serde_json::json!("auto");
    }
    body
}

pub struct LlmClient {
    http: reqwest::Client,
    pub base_url: String,
    pub api_key: String,
    pub model: String,
}

impl LlmClient {
    pub fn new(base_url: &str, api_key: &str, model: &str) -> Self {
        Self {
            // GA-B2：总预算 300s 保持（长结论需要），补连接超时（网关失联 10s 即报）；
            // 禁跟随重定向（防 Authorization 经 3xx 挪到非预期主机，断链场景显式报错更可诊断）
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(300))
                .connect_timeout(std::time::Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("http client"),
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            model: model.to_string(),
        }
    }

    /// 单轮：system prompt + 用户内容（各研判功能共用）。
    /// 内置流式（`llm-stream` 事件：start/delta/done，done 携带 elapsedSec）+ 取消令牌。
    pub async fn analyze(&self, system: &str, content: &str) -> anyhow::Result<String> {
        let flag = Arc::new(AtomicBool::new(false));
        {
            let mut list = cancels().lock().unwrap_or_else(|e| e.into_inner());
            list.retain(|f| !f.load(Ordering::Relaxed)); // 顺手清理已完成的僵尸令牌
            list.push(flag.clone());
        }
        let gen = next_generation();
        let started = std::time::Instant::now();
        emit_stream(&serde_json::json!({ "generation": gen, "kind": "start", "model": self.model }));

        let result = tokio::select! {
            r = self.analyze_inner(system, content, &flag, gen) => r,
            _ = cancel_watch(flag.clone()) => Err(anyhow::anyhow!("研判已取消")),
        };

        let elapsed = started.elapsed().as_secs_f64();
        {
            let mut list = cancels().lock().unwrap_or_else(|e| e.into_inner());
            list.retain(|f| !Arc::ptr_eq(f, &flag));
        }
        emit_stream(&serde_json::json!({ "generation": gen, "kind": "done", "elapsedSec": elapsed, "ok": result.is_ok() }));
        result.map_err(|e| {
            if e.to_string().contains("取消") {
                anyhow::anyhow!("研判已取消（{elapsed:.1}s）")
            } else {
                e
            }
        })
    }

    async fn analyze_inner(&self, system: &str, content: &str, flag: &Arc<AtomicBool>, gen: u64) -> anyhow::Result<String> {
        match self.request_stream(system, content, |text| async move {
            emit_stream(&serde_json::json!({ "generation": gen, "kind": "delta", "text": text }));
            Ok(())
        }).await {
            Ok(text) => Ok(text),
            Err(_) if flag.load(Ordering::Relaxed) => Err(anyhow::anyhow!("研判已取消")),
            // 流式失败（未收到内容即出错/HTTP 非 200/中断）→ 回退非流式重试；
            // 非标准 OpenAI 兼容端不支持 SSE 时由此兜底（U4 风险对策）
            Err(e) => {
                log::warn!("流式请求失败，回退非流式：{e}");
                self.request_plain(system, content).await
            }
        }
    }

    /// Single-request analysis. The caller owns cancellation and the delta destination.
    pub async fn analyze_scoped<F, Fut>(&self, system: &str, content: &str, mut on_delta: F) -> anyhow::Result<String>
    where
        F: FnMut(String) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<()>>,
    {
        let mut emitted = false;
        let result = self.request_stream(system, content, |text| {
            emitted = true;
            on_delta(text)
        }).await;
        match result {
            Err(_) if !emitted => {
                let report = self.request_plain(system, content).await?;
                anyhow::ensure!(!report.trim().is_empty(), "模型返回空报告");
                anyhow::ensure!(report.len() <= 800_000, "模型报告超过长度限制");
                on_delta(report.clone()).await?;
                Ok(report)
            }
            result => result,
        }
    }

    /// Send a single streaming request, including when the model returns an error.
    pub async fn analyze_scoped_stream<F, Fut>(
        &self,
        system: &str,
        content: &str,
        on_delta: F,
    ) -> anyhow::Result<String>
    where
        F: FnMut(String) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<()>>,
    {
        self.request_stream(system, content, on_delta).await
    }

    async fn request_plain(&self, system: &str, content: &str) -> anyhow::Result<String> {
        authorize_request().await?;
        let url = format!("{}/chat/completions", self.base_url);
        let body = single_request_body(&self.model, system, content, false);
        // GA-B3：.json() 整读响应体无上限——改 chunk 累积 4MB 封顶后解析
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        let bytes = read_body_capped(resp, 4 * 1024 * 1024, "LLM 响应").await?;
        let resp: ChatResponse = serde_json::from_slice(&bytes)?;
        let choice = resp
            .choices
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("LLM 返回为空，请检查日志和模型配置"))?;
        Ok(annotate_truncation(choice.message.content, choice.finish_reason.as_deref()))
    }

    /// 流式请求：解析 SSE `data: {...}`，增量交由调用方发送。
    async fn request_stream<F, Fut>(&self, system: &str, content: &str, mut on_delta: F) -> anyhow::Result<String>
    where
        F: FnMut(String) -> Fut,
        Fut: std::future::Future<Output = anyhow::Result<()>>,
    {
        authorize_request().await?;
        let url = format!("{}/chat/completions", self.base_url);
        let body = single_request_body(&self.model, system, content, true);
        let mut resp = self
            .http
            .post(&url)
            .bearer_auth(&self.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("stream: {e}"))?;
        if !resp.status().is_success() {
            return Err(anyhow::anyhow!("stream: http {}", resp.status()));
        }

        let mut full = String::new();
        let mut buf = Vec::new();
        let mut seen_done = false;
        // GA-B3：体积上限——SSE 单行超 1MB 无换行（无界行缓冲）即报错；结论累积超 20 万字符
        // （与历史入库 200K 截断同口径）停止累积并标注截断，帧数上限之外再加一道内存防线
        const MAX_LINE_BUF: usize = 1024 * 1024;
        const MAX_FULL_CHARS: usize = 200_000;
        let mut full_chars: usize = 0;
        let mut truncated = false;
        // P0-5：SSE 末帧的 finish_reason（端点不给就保持 None，不编造）
        let mut finish_reason: Option<String> = None;
        // GA-E6：delta 攒批发送（~80ms 或自然换行），并限制总帧数——每帧一次 run_on_main_thread
        // 的 emit 在长结论下高频轰炸 UI 线程（BUG-002 同源风险）；超 2 万帧视为端点异常
        let mut pend = String::new();
        let mut last_flush = None::<std::time::Instant>;
        let mut frames = 0u64;
        while let Some(bytes) = resp.chunk().await.map_err(|e| anyhow::anyhow!("stream: {e}"))? {
            frames += 1;
            if frames > 20_000 {
                return Err(anyhow::anyhow!("流式帧数超 2 万（端点行为异常，疑似循环响应）"));
            }
            // SSE 按行处理：`data: {json}` / `data: [DONE]`（EVD-04：冒号后空格可有可无——
            // SSE 规范允许 data:json 紧凑形态，原 strip_prefix("data: ") 会静默丢弃全部增量）
            for part in bytes.split_inclusive(|&byte| byte == b'\n') {
                anyhow::ensure!(buf.len() + part.len() <= MAX_LINE_BUF, "SSE 单行超过 1MB");
                buf.extend_from_slice(part);
                if !part.ends_with(b"\n") {
                    continue;
                }
                let line = String::from_utf8(std::mem::take(&mut buf))?;
                let line = line.trim_end();
                let Some(payload) = line.strip_prefix("data:").map(str::trim_start) else { continue };
                if payload == "[DONE]" {
                    seen_done = true;
                    break;
                }
                let choice = serde_json::from_str::<StreamChunk>(payload)
                    .ok()
                    .and_then(|c| c.choices.into_iter().next());
                let Some(choice) = choice else { continue };
                if let Some(fr) = choice.finish_reason {
                    finish_reason = Some(fr);
                }
                let delta_text = choice.delta.content;
                if !delta_text.is_empty() && !truncated {
                    let n = delta_text.chars().count();
                    if full_chars + n > MAX_FULL_CHARS {
                        truncated = true;
                    } else {
                        full_chars += n;
                        full.push_str(&delta_text);
                        pend.push_str(&delta_text);
                        if delta_text.contains('\n') || last_flush.is_none_or(|at| at.elapsed() >= std::time::Duration::from_millis(80)) {
                            on_delta(std::mem::take(&mut pend)).await?;
                            last_flush = Some(std::time::Instant::now());
                        }
                    }
                }
            }
            if seen_done {
                break;
            }
        }
        if !pend.is_empty() {
            on_delta(pend).await?;
        }
        // EVD-04：空/半截流不再当成功——未见 [DONE]（中途断流/普通 JSON 200 假流式）或
        // 零增量都显式报错，调用侧回退非流式请求
        if !seen_done {
            return Err(anyhow::anyhow!("流式响应未收到 [DONE] 结束标记（响应中断或端点非 SSE 流式）"));
        }
        if full.trim().is_empty() {
            return Err(anyhow::anyhow!("流式响应无有效内容（请检查日志与模型配置）"));
        }
        if truncated {
            full.push_str("\n\n…（响应超长已截断，保留前 20 万字符）");
        }
        Ok(annotate_truncation(full, finish_reason.as_deref()))
    }

    /// Tier 2：多轮消息 + 原生工具调用（非流式；参与全局取消）。
    /// tools 传 None 即普通多轮。返回 content 与解析后的 tool_calls。
    pub async fn chat_msgs(
        &self,
        messages: &[ChatTurn],
        tools: Option<&serde_json::Value>,
    ) -> anyhow::Result<AgentReply> {
        let flag = Arc::new(AtomicBool::new(false));
        {
            let mut list = cancels().lock().unwrap_or_else(|e| e.into_inner());
            list.retain(|f| !f.load(Ordering::Relaxed));
            list.push(flag.clone());
        }
        let fut = async {
            let url = format!("{}/chat/completions", self.base_url);
            let body = agent_request_body(&self.model, messages, tools);
            let mut attempt=0;
            loop {
            authorize_request().await?;
            let response: anyhow::Result<AgentReply> = async {
            let resp = self
                .http
                .post(&url)
                .bearer_auth(&self.api_key)
                .json(&body)
                .send()
                .await?
                .error_for_status()?;
            // P1-2：.json() 整读响应体无上限——改 4MB 封顶后再解析（与 request_plain 同口径）
            let resp: serde_json::Value =
                serde_json::from_slice(&read_body_capped(resp, 4 * 1024 * 1024, "LLM 响应").await?)?;
            let msg: AgentMsgResp = resp
                .pointer("/choices/0/message")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .ok_or_else(|| anyhow::anyhow!("LLM 返回为空，请检查日志和模型配置"))?;
            let finish_reason = resp
                .pointer("/choices/0/finish_reason")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            Ok(AgentReply {
                content: annotate_truncation(msg.content.unwrap_or_default(), finish_reason.as_deref()),
                tool_calls: msg.tool_calls.unwrap_or_default(),
                finish_reason,
            })
            }.await;
            match response {
                Err(e) if retry_agent_response(&e,attempt) => {
                    attempt+=1;
                    log::warn!("LLM 单轮响应传输中断，保留调查上下文重试一次：{e:#}");
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
                result => return result,
            }
            }
        };
        let result = tokio::select! {
            r = fut => r,
            _ = cancel_watch(flag.clone()) => Err(anyhow::anyhow!("研判已取消")),
        };
        {
            let mut list = cancels().lock().unwrap_or_else(|e| e.into_inner());
            list.retain(|f| !Arc::ptr_eq(f, &flag));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_retry_is_bounded_and_only_for_interrupted_response() {
        let eof=anyhow::Error::new(serde_json::from_str::<serde_json::Value>("{\"choices\":").unwrap_err());
        assert!(retry_agent_response(&eof,0));
        assert!(!retry_agent_response(&eof,1));
        let malformed=anyhow::Error::new(serde_json::from_str::<serde_json::Value>("{wrong}").unwrap_err());
        assert!(!retry_agent_response(&malformed,0));
        assert!(!retry_agent_response(&anyhow::anyhow!("LLM 响应体超 4MB 上限"),0));
        assert!(!retry_agent_response(&anyhow::anyhow!("研判已取消"),0));
    }

    fn max_tokens_of(body: &serde_json::Value) -> u64 {
        body.get("max_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or_else(|| panic!("请求体未下发 max_tokens：{body}"))
    }

    /// P0-5 验收 1：两条请求路径都显式下发 max_tokens（单轮普通/流式共用 single_request_body）
    #[test]
    fn request_bodies_carry_max_tokens() {
        for stream in [false, true] {
            let body = single_request_body("m1", "sys", "usr", stream);
            assert_eq!(max_tokens_of(&body), MAX_TOKENS as u64);
            assert!(max_tokens_of(&body) > 0);
            assert_eq!(body["stream"], serde_json::json!(stream));
            assert_eq!(body["messages"].as_array().map(|a| a.len()), Some(2));
            assert_eq!(body["messages"][0]["role"], serde_json::json!("system"));
        }

        let turns = [ChatTurn {
            role: "user".into(),
            content: "线索：45.151.74.183".into(),
            tool_calls: None,
            tool_call_id: None,
        }];
        let plain = agent_request_body("m1", &turns, None);
        assert_eq!(max_tokens_of(&plain), MAX_TOKENS as u64);
        assert!(plain.get("tools").is_none());

        let tools = serde_json::json!([{ "type": "function", "function": { "name": "f" } }]);
        let agent = agent_request_body("m1", &turns, Some(&tools));
        assert_eq!(max_tokens_of(&agent), MAX_TOKENS as u64);
        assert!(agent.get("tools").is_some());
        assert_eq!(agent["tool_choice"], serde_json::json!("auto"));
    }

    /// P0-5 验收 2：finish_reason="length" 追加截断标注；"stop" 与缺失不追加
    #[test]
    fn length_finish_reason_marks_truncation() {
        let truncated = annotate_truncation("结论正文".into(), Some("length"));
        assert!(truncated.starts_with("结论正文"));
        assert!(truncated.contains("输出已达 max_tokens 上限"));
        assert!(truncated.ends_with("结论可能被截断"));

        assert_eq!(annotate_truncation("结论正文".into(), Some("stop")), "结论正文");
        assert_eq!(annotate_truncation("结论正文".into(), None), "结论正文");
        assert_eq!(annotate_truncation(String::new(), Some("length")), TRUNC_NOTICE);
    }

    /// 非流式响应：choices[0].finish_reason 被解析出来并参与标注（旧端点不返回时不报错）
    #[test]
    fn non_stream_response_reads_finish_reason() {
        let raw = r#"{"choices":[{"message":{"content":"OK"},"finish_reason":"length"}]}"#;
        let resp: ChatResponse = serde_json::from_str(raw).expect("parse");
        let choice = resp.choices.into_iter().next().expect("choice");
        assert_eq!(choice.finish_reason.as_deref(), Some("length"));
        assert!(annotate_truncation(choice.message.content, choice.finish_reason.as_deref())
            .contains("输出已达 max_tokens 上限"));

        let legacy: ChatResponse =
            serde_json::from_str(r#"{"choices":[{"message":{"content":"OK"}}]}"#).expect("parse legacy");
        let choice = legacy.choices.into_iter().next().expect("choice");
        assert_eq!(choice.finish_reason, None);
        assert_eq!(annotate_truncation(choice.message.content, choice.finish_reason.as_deref()), "OK");
    }

    /// 流式分片：末帧 finish_reason 可读到，中间增量帧为 None（拿不到不编造）
    #[test]
    fn stream_chunk_reads_finish_reason() {
        let last: StreamChunk =
            serde_json::from_str(r#"{"choices":[{"delta":{},"finish_reason":"length"}]}"#).expect("parse");
        let choice = last.choices.into_iter().next().expect("choice");
        assert_eq!(choice.finish_reason.as_deref(), Some("length"));
        assert!(choice.delta.content.is_empty());

        let mid: StreamChunk =
            serde_json::from_str(r#"{"choices":[{"delta":{"content":"片"}}]}"#).expect("parse");
        let choice = mid.choices.into_iter().next().expect("choice");
        assert_eq!(choice.finish_reason, None);
        assert_eq!(choice.delta.content, "片");
    }
}
