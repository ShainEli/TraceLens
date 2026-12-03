//! 内存马检测：上传可疑文件（jsp/jar/class/dump/脚本）→ 提取可读内容 → LLM 特征研判
//! 落盘 data/memshell/<uuid>/<file>

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::path::PathBuf;

pub fn memshell_dir() -> PathBuf {
    crate::data_dir().join("memshell")
}

const MAX_UPLOAD: u64 = 1024 * 1024 * 1024;
/// 送入 LLM 的内容上限（字符）
const MAX_CONTENT: usize = 60_000;

const SYSTEM_PROMPT: &str = r#"你是 Java Web 内存马检测专家。用户给出一个可疑文件的内容（可能是在线脚本、JSP、JAR 反编译片段或内存 dump 的可读字符串）。

请判断其是否为内存马（Memory Shell），输出 Markdown 报告：
## 判定结论
（是内存马 / 疑似 / 不是，给出置信度）
## 类型识别
（Servlet 型 / Filter 型 / Listener 型 / WebSocket 型 / Agent 型 / 框架型（Spring Controller/Interceptor）/ 其他）
## 关键证据
（引用文件中的具体代码或字符串：如动态注册 Servlet/Filter 的 API 调用、defineClass、TransletTemplates、Base64 解码执行、命令回显、冰蝎/哥斯拉/蚁剑特征字节等；逐条列出）
## 外联与持久化
（通信密钥、URL 模式、回显方式、如何驻留）
## 处置建议

要求：只依据给出的内容判断；证据不足时明确说"内容不足以下结论"，不要编造代码；如已附「本地静态指纹」请复核其与内容是否一致。"#;

/// D4：Java 内存马静态指纹（类型, 特征正则, 权重）。命中累计权重定置信，
/// 证据样例随研判返回（LLM 前的本地预判，LLM 失败仍可用；注入器样本为演练实测形态）。
const FINGERPRINTS: &[(&str, &str, &str, u8)] = &[
    // ---- Filter 型（Tomcat 动态注册）----
    ("Filter 型", r#"getDeclaredField\(\s*["']filterConfigs["']"#, "反射取 StandardContext.filterConfigs（Filter 型内存马注入核心）", 4),
    ("Filter 型", r"addFilterMapBefore\s*\(", "FilterMap 注册到链首（拦截全部请求）", 4),
    ("Filter 型", r"addFilterDef\s*\(", "动态注册 FilterDef", 3),
    ("Filter 型", r"ApplicationFilterConfig\b[^;]{0,60}getDeclaredConstructor|getDeclaredConstructor\([^)]{0,80}FilterDef", "反射构造 ApplicationFilterConfig（未公开 API）", 4),
    ("Filter 型", r"StandardContext\b", "拿 StandardContext（需 Facade 两层解包，注入器典型手法）", 1),
    // ---- Servlet 型 ----
    ("Servlet 型", r"addServletMappingDecoded\s*\(|addServlet\s*\(", "动态注册 Servlet 与映射", 3),
    ("Servlet 型", r"createWrapper\s*\(", "StandardWrapper 创建（Servlet 注册链）", 3),
    // ---- Listener 型 ----
    ("Listener 型", r"addApplicationEventListener\s*\(|addListener\s*\(", "动态注册事件监听器（Listener 型驻留）", 3),
    // ---- WebSocket 型 ----
    ("WebSocket 型", r"ServerContainer\b[^;]{0,80}addServerToContainer|addEndpoint\s*\(", "WebSocket 端点动态注册", 3),
    // ---- Spring/框架型 ----
    ("框架型", r"RequestMappingHandlerMapping\b[^;]{0,120}registerMapping|registerMapping\s*\([^;)]{0,120}RequestMappingHandlerMapping|registerHandler\s*\(", "Spring Controller 动态注册", 3),
    ("框架型", r"AbstractHandlerMethodMapping\b", "Spring 映射注册内部类引用", 2),
    // ---- Agent/字节码注入型 ----
    ("Agent 型", r"defineClass\s*\(", "运行时 defineClass 装载字节码", 3),
    ("Agent 型", r"TransformerImpl|TransletTemplates|_bytecodes", "JSP/Webshell 常见字节码注入载体", 4),
    // ---- 通用命令执行面（降权）----
    ("通用", r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec", "命令执行回显", 2),
    ("通用", r"ProcessBuilder\s*\(", "命令执行（ProcessBuilder）", 1),
    ("通用", r#"getHeader\s*\(\s*["'][A-Za-z-]{2,20}["']\s*\)"#, "从自定义请求头取指令（隐蔽通信）", 2),
    ("通用", r"getParameter\s*\([^)]*\)\s*.{0,60}(exec|ProcessBuilder|defineClass)", "参数直通执行（一句话形态）", 2),
    ("通用", r"Base64\s*\.\s*getDecoder|new\s+String\s*\(\s*Base64", "Base64 解码（载荷隐匿常见）", 1),
    ("通用", r"write\s*\(\s*sb\.toString|getWriter\s*\(\s*\)\s*\.\s*write", "回显写回响应", 1),
];

/// 字符边界对齐（Rust str 切片须落在边界上；std 的 floor/ceil_char_boundary 尚未稳定）。
/// P0-6：pub(crate) 供 deep_analysis 的 64KB 结果截断复用（同一事实源，避免两处各写一份）。
pub(crate) fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, mut i: usize) -> usize {
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// 本地静态指纹评估：返回 (置信 高/中/低, 类型统计, 证据清单)。
/// 权重口径：≥8 且含类型特征=高（明确注入器）；≥4=中（含核心 API 但不成链）；其余/零命中=低。
pub fn local_signals(content: &str) -> Value {
    use std::sync::OnceLock;
    struct Compiled {
        kind: &'static str,
        re: regex::Regex,
        note: &'static str,
        weight: u8,
    }
    static COMPILED: OnceLock<Vec<Compiled>> = OnceLock::new();
    let regs = COMPILED.get_or_init(|| {
        FINGERPRINTS
            .iter()
            .filter_map(|(kind, pat, note, w)| regex::Regex::new(pat).ok().map(|re| Compiled { kind, re, note, weight: *w }))
            .collect()
    });
    let mut kinds: std::collections::BTreeMap<&str, u32> = std::collections::BTreeMap::new();
    let mut evidence = Vec::new();
    let mut score = 0u32;
    let mut typed = false;
    for c in regs {
        if let Some(m) = c.re.find(content) {
            // CRS-04：上下文切片按字符边界对齐（±20 字节可能落在多字节字符中间，中文样本曾 panic）
            let start = floor_char_boundary(content, m.start().saturating_sub(20));
            let end = ceil_char_boundary(content, (m.end() + 20).min(content.len()));
            let ctx: String = content[start..end].replace('\n', " ");
            evidence.push(json!({ "kind": c.kind, "note": c.note, "match": ctx }));
            *kinds.entry(c.kind).or_insert(0) += 1;
            score += c.weight as u32;
            if c.kind != "通用" {
                typed = true;
            }
        }
    }
    // 类型归并：取命中数最多的非通用类型
    let ty = kinds
        .iter()
        .filter(|(k, _)| **k != "通用")
        .max_by_key(|(_, c)| **c)
        .map(|(k, c)| format!("{k}（特征 {c} 处）"))
        .unwrap_or_else(|| "未识别出类型特征".into());
    let confidence = if score >= 8 && typed {
        "高"
    } else if score >= 4 && typed {
        "中"
    } else if score > 0 {
        "低"
    } else {
        "无"
    };
    json!({
        "confidence": confidence, "score": score, "type": ty,
        "kinds": kinds.iter().map(|(k, c)| json!({ "kind": k, "count": c })).collect::<Vec<_>>(),
        "evidence": evidence,
    })
}

/// 复制上传文件到 data/memshell/<uuid>/，返回（批次 id，文件名）
pub fn import_file(src_path: &str) -> Result<(String, String)> {
    let src = std::path::Path::new(src_path);
    let meta = std::fs::metadata(src).with_context(|| format!("读取上传文件失败 {src_path}"))?;
    if !meta.is_file() {
        return Err(anyhow!("不是普通文件：{src_path}"));
    }
    if meta.len() > MAX_UPLOAD {
        return Err(anyhow!("文件超过 1GB 上限"));
    }
    // GA-F3：扩展名白名单（此前任意 ≤1GB 文件都会被复制进取证库）
    let ext = src.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "jsp" | "jspx" | "java" | "class" | "jar" | "war" | "php" | "asp" | "aspx" | "asa" | "cer" | "ashx" | "txt" | "log" | "bin" | "dat" | "xml" => {}
        _ => return Err(anyhow!("不支持的文件类型 .{ext}（支持 jsp/jspx/java/class/jar/war/php/asp 系/txt/log 等样本）")),
    }
    let batch = uuid::Uuid::new_v4().simple().to_string();
    let dir = memshell_dir().join(&batch);
    std::fs::create_dir_all(&dir)?;
    let name = crate::services::middleware::archive::copy_plain(src, &dir)?
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("upload")
        .to_string();
    Ok((batch, name))
}

/// 批次列表
pub fn list() -> Vec<Value> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(memshell_dir()) else {
        return out;
    };
    for e in entries.filter_map(|e| e.ok()) {
        if !e.path().is_dir() {
            continue;
        }
        let id = e.file_name().to_string_lossy().into_owned();
        let mut files = Vec::new();
        if let Ok(rd) = std::fs::read_dir(e.path()) {
            for f in rd.filter_map(|f| f.ok()) {
                if f.path().is_file() {
                    let size = f.metadata().map(|m| m.len()).unwrap_or(0);
                    files.push(json!({
                        "name": f.file_name().to_string_lossy(),
                        "size": size,
                    }));
                }
            }
        }
        if !files.is_empty() {
            out.push(json!({ "id": id, "files": files }));
        }
    }
    out.sort_by(|a, b| b["id"].as_str().cmp(&a["id"].as_str()));
    out
}

/// 提取可读内容：文本直接读，二进制抽取可见 ASCII/UTF-8 串（≥6 字符）
pub fn extract_text(batch_id: &str) -> Result<String> {
    let dir = safe_batch(batch_id)?;
    let mut buf = String::new();
    for e in std::fs::read_dir(&dir)?.filter_map(|e| e.ok()) {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        let raw = std::fs::read(&p).with_context(|| format!("读取 {:?} 失败", p.file_name()))?;
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let text = crate::services::middleware::detector::decode_bytes(&raw);
        let looks_binary = raw.iter().filter(|b| **b == 0).count() > raw.len() / 100;
        let content = if looks_binary {
            extract_ascii_strings(&raw)
        } else {
            text
        };
        buf.push_str(&format!("\n===== 文件：{name}（{} 字节）=====\n", raw.len()));
        buf.push_str(&content.chars().take(MAX_CONTENT).collect::<String>());
        if buf.chars().count() >= MAX_CONTENT {
            buf.push_str("\n…（内容过长已截断）");
            break;
        }
    }
    if buf.trim().is_empty() {
        return Err(anyhow!("批次内没有可分析文件"));
    }
    Ok(buf)
}

fn extract_ascii_strings(raw: &[u8]) -> String {
    let mut out = String::new();
    let mut cur = Vec::new();
    for &b in raw {
        if (0x20..=0x7e).contains(&b) || b >= 0x80 {
            cur.push(b);
        } else {
            if cur.len() >= 6 {
                out.push_str(&String::from_utf8_lossy(&cur));
                out.push('\n');
            }
            cur.clear();
        }
    }
    if cur.len() >= 6 {
        out.push_str(&String::from_utf8_lossy(&cur));
    }
    out
}

/// Q5：二进制启发式评分（借鉴 vol3 malfind 分层判定——确定性特征先筛、说明性标注后置）。
/// 纯字节层判定，与 D4 local_signals（源码/字符串级指纹）互补：
/// class 魔数与常量池合法度证明「这是可装载的 Java 字节码」，API 串密度刻画载荷行为。
/// 大文件仅取头部 512KB 评分（魔数在 0 偏移、特征串集中于代码段）。
pub fn binary_signals(batch_id: &str) -> Result<Value> {
    let dir = safe_batch(batch_id)?;
    let mut files = Vec::new();
    let mut total_score = 0u32;
    for e in std::fs::read_dir(&dir)?.filter_map(|e| e.ok()) {
        let p = e.path();
        if !p.is_file() {
            continue;
        }
        // GA-E5：只读头部 512KB（魔数在 0 偏移、特征串集中于代码段）——此前 std::fs::read
        // 整文件读入（上限 1GB）只为取头部，大样本白耗内存与时间；size 由元数据取
        let size = p.metadata().map(|m| m.len()).unwrap_or(0);
        let mut head = Vec::with_capacity(64 * 1024);
        {
            use std::io::Read;
            let mut f = match std::fs::File::open(&p) {
                Ok(f) => f,
                Err(_) => continue,
            };
            let _ = f.by_ref().take(512 * 1024).read_to_end(&mut head);
        }
        let (score, hits) = score_bytes(&head);
        if score > 0 || head.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            files.push(json!({ "file": name, "size": size, "score": score, "level": level_of(score), "hits": hits }));
            total_score = total_score.max(score);
        }
    }
    Ok(json!({
        "score": total_score, "level": level_of(total_score),
        "files": files,
    }))
}

fn level_of(score: u32) -> &'static str {
    if score >= 60 {
        "高可疑"
    } else if score >= 30 {
        "中可疑"
    } else if score > 0 {
        "低"
    } else {
        "无"
    }
}

/// 单文件字节评分：(分数, 命中说明)。确定性特征（class 魔数/常量池）打底，行为串加权。
fn score_bytes(raw: &[u8]) -> (u32, Vec<&'static str>) {
    let mut score = 0u32;
    let mut hits = Vec::new();
    // Java class 魔数 0xCAFEBABE @0：版本号后首个常量池 tag 应在 1..=12（合法 CP 条目）
    if raw.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        score += 30;
        hits.push("Java class 字节码（文件头魔数）");
        let tag_ok = raw.len() > 10 && (1..=12).contains(&raw[10]);
        if tag_ok {
            score += 10;
            hits.push("常量池结构合法（首 tag 在有效范围）");
        }
    } else if raw.windows(4).any(|w| w == [0xca, 0xfe, 0xba, 0xbe]) {
        score += 15;
        hits.push("内嵌 class 字节码（defineClass 载荷/内存 dump 片段）");
    }
    // 行为特征串（出现即计，权重按危险度）
    const APIS: &[(&[u8], u32, &str)] = &[
        (b"defineClass", 12, "defineClass 动态装载字节码"),
        (b"_bytecodes", 10, "Translet _bytecodes 载荷（XSLT 注入经典）"),
        (b"TransletTemplates", 10, "TransletTemplates 模板类特征"),
        (b"getRuntime", 5, "Runtime 调用"),
        (b"ProcessBuilder", 6, "ProcessBuilder 命令执行"),
        (b"ProcessImpl", 6, "ProcessImpl 底层进程创建"),
        (b"readObject", 4, "Java 反序列化入口"),
        (b"Base64", 3, "Base64 解码（载荷隐匿）"),
        (b"getHeader", 3, "请求头取参（隐蔽通信）"),
        (b"addFilterDef", 8, "Filter 动态注册（内存马）"),
        (b"addServlet", 8, "Servlet 动态注册（内存马）"),
    ];
    for (pat, w, note) in APIS {
        if contains_sub(raw, pat) {
            score += w;
            hits.push(note);
        }
    }
    (score.min(100), hits)
}

/// 字节子串查找（memchr 依赖可用则更优；朴素实现对 512KB 上限足够）
fn contains_sub(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

fn safe_batch(id: &str) -> Result<PathBuf> {
    let ok = !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !ok {
        return Err(anyhow!("非法批次 ID"));
    }
    let dir = memshell_dir().join(id);
    if !dir.is_dir() {
        return Err(anyhow!("批次不存在：{id}"));
    }
    Ok(dir)
}

/// LLM 研判（D4：先跑本地静态指纹——LLM 失败/未配置时仍有可用的本地结论）
pub async fn analyze(batch_id: String, model_type: &str) -> Result<Value> {
    let platform = crate::services::llm::service::platform_by_name(model_type)?
        .ok_or_else(|| anyhow!("未找到 LLM 平台配置：{model_type}，请先在“设置”中配置"))?;
    let bid = batch_id.clone();
    let (content, signals, binary) = tokio::task::spawn_blocking(move || {
        let c = extract_text(&bid)?;
        let s = local_signals(&c);
        // Q5：二进制启发式评分（失败不阻断——纯提示层）
        let b = binary_signals(&bid)
            .unwrap_or_else(|e| json!({ "score": 0, "level": "无", "files": [], "error": e.to_string() }));
        Ok::<_, anyhow::Error>((c, s, b))
    })
    .await
    .map_err(|e| anyhow!("内容提取失败：{e}"))??;
    // 本地指纹证据拼入 prompt 供 LLM 复核（样例截断防撑爆上下文）
    let mut prelude = String::new();
    if signals["score"].as_u64().unwrap_or(0) > 0 {
        let evs: Vec<String> = signals["evidence"]
            .as_array()
            .map(|a| {
                a.iter()
                    .take(12)
                    .map(|e| format!("- [{}] {}（{}）", e["kind"].as_str().unwrap_or(""), e["note"].as_str().unwrap_or(""), e["match"].as_str().unwrap_or("").chars().take(60).collect::<String>()))
                    .collect()
            })
            .unwrap_or_default();
        prelude.push_str(&format!(
            "【本地静态指纹】置信={} 类型={} 权重={}\n{}\n",
            signals["confidence"].as_str().unwrap_or("-"),
            signals["type"].as_str().unwrap_or("-"),
            signals["score"],
            evs.join("\n")
        ));
    }
    if binary["score"].as_u64().unwrap_or(0) > 0 {
        let fhits: Vec<String> = binary["files"]
            .as_array()
            .map(|a| {
                a.iter()
                    .take(3)
                    .map(|f| format!("- {}（{}，{}）：{}", f["file"].as_str().unwrap_or(""), f["level"].as_str().unwrap_or(""), f["score"], f["hits"].as_array().map(|h| h.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("、")).unwrap_or_default()))
                    .collect()
            })
            .unwrap_or_default();
        prelude.push_str(&format!("【二进制评分（malfind 式分层判定）】{} {}\n", binary["level"].as_str().unwrap_or(""), fhits.join("\n")));
    }
    let prompt_content = if prelude.is_empty() {
        content
    } else {
        format!("{prelude}\n【文件内容】\n{content}")
    };
    let client = crate::services::llm::client::LlmClient::new(
        &platform.base_url,
        &platform.api_key,
        &platform.model,
    );
    // LLM 失败不吞掉本地指纹（D4：静态预判独立可用，前端提示 LLM 错误）
    let conclusion = match client.analyze(SYSTEM_PROMPT, &prompt_content).await {
        Ok(c) => c,
        Err(e) => {
            return Ok(json!({ "batchId": batch_id, "conclusion": "", "llmError": e.to_string(), "localSignals": signals, "binarySignals": binary }));
        }
    };
    Ok(json!({ "batchId": batch_id, "conclusion": conclusion, "localSignals": signals, "binarySignals": binary }))
}

/// 删除批次（供命令层调用，含 ID 白名单校验）
pub fn delete_batch(id: &str) -> anyhow::Result<()> {
    let dir = safe_batch(id)?;
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_string_extraction() {
        let raw = b"\x00\x01ABCDEF\x00\xca\xfe\xba\xbe<defineClass>MemoryShell</>\x00short\x00";
        let s = extract_ascii_strings(raw);
        assert!(s.contains("ABCDEF"));
        assert!(s.contains("defineClass>MemoryShell"));
        assert!(!s.contains("short")); // <6 字节的碎片丢弃
    }

    /// D4：演练实测 Filter 型注入器形态（inject.jsp：Facade 两层解包 → filterConfigs → addFilterDef/Before → 反射构造）
    #[test]
    fn local_signals_filter_memshell_injector() {
        let injector = r#"
<%@ page import="java.lang.reflect.*,org.apache.catalina.core.*,org.apache.tomcat.util.descriptor.web.*" %>
<%
ServletContext facade = request.getServletContext();
Field fCtx = facade.getClass().getDeclaredField("context");
ApplicationContext appCtx = (ApplicationContext) fCtx.get(facade);
StandardContext ctx = (StandardContext) fStd.get(appCtx);
Field f = StandardContext.class.getDeclaredField("filterConfigs");
FilterDef def = new FilterDef();
ctx.addFilterDef(def);
FilterMap map = new FilterMap();
ctx.addFilterMapBefore(map);
Constructor<?> cons = ApplicationFilterConfig.class.getDeclaredConstructor(org.apache.catalina.Context.class, FilterDef.class);
String cmd = hreq.getHeader("X-Cmd");
Process p = Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", cmd});
res.getWriter().write(sb.toString());
%>
"#;
        let s = local_signals(injector);
        assert_eq!(s["confidence"], "高", "注入器样本应判高置信：{s}");
        assert!(s["type"].as_str().unwrap().contains("Filter"), "类型应识别为 Filter 型：{s}");
        let evs = s["evidence"].as_array().unwrap();
        assert!(evs.iter().any(|e| e["note"].as_str().unwrap().contains("filterConfigs")), "{s}");
        assert!(evs.iter().any(|e| e["match"].as_str().unwrap_or("").contains("addFilterMapBefore")), "{s}");
    }

    /// 一句话 webshell（非内存马）：只有通用特征 → 低置信、无类型
    #[test]
    fn local_signals_plain_webshell_low() {
        let webshell = r#"<?php system($_REQUEST['cmd']); ?>"#;
        let s = local_signals(webshell);
        assert_ne!(s["confidence"], "高", "无内存马 API 特征不应判高：{s}");
        assert!(s["type"].as_str().unwrap().contains("未识别"), "{s}");
        // 干净业务代码零命中
        let clean = "public class OrderService { public Order find(long id) { return repo.findById(id); } }";
        assert_eq!(local_signals(clean)["confidence"], "无");
    }

    /// CRS-04：中文注释紧邻命中特征时上下文切片不 panic（±20 字节曾落在多字节字符中间）
    #[test]
    fn local_signals_cjk_context_no_panic() {
        let cjk = "这里是超长的中文注释填充内容用于把字节偏移推到多字节字符中间区域。defineClass(\u{4e2d}\u{6587}\u{53c2}\u{6570}) 后续还有更多中文内容填充";
        let s = local_signals(cjk);
        assert!(s["confidence"] != "无", "defineClass 特征应命中：{s}");
        let cjk2 = "中文前缀攻击者注释\u{2014}\u{2014}TransformerImpl 字节码注入痕迹";
        let s2 = local_signals(cjk2);
        assert!(s2["confidence"] != "无", "{s2}");
    }

    /// Listener/Spring 框架型特征覆盖
    #[test]
    fn local_signals_listener_and_spring() {
        let listener = "ctx.addApplicationEventListener(new EvilListener()); servletContext.addListener(ev);";
        let s = local_signals(listener);
        assert!(s["type"].as_str().unwrap().contains("Listener"), "{s}");
        let spring = r#"((RequestMappingHandlerMapping) ctx.getBean("mvc")).registerMapping(info, handler, method);"#;
        let s2 = local_signals(spring);
        assert!(s2["type"].as_str().unwrap().contains("框架"), "{s2}");
    }
    /// Q5：二进制评分——恶意 class（魔数+合法常量池+defineClass/_bytecodes）→ 高可疑
    #[test]
    fn binary_score_malicious_class() {
        // Java class 头：magic + minor + major + cp_count + 首 tag=7（Classref）+ 尾部特征串
        let mut raw = vec![0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34, 0x00, 0x0f, 0x07];
        raw.extend_from_slice(b"...defineClass..._bytecodes...");
        let (score, hits) = score_bytes(&raw);
        assert!(score >= 60, "魔数 30+常量池 10+defineClass 12+_bytecodes 10 应 >=60（实际 {score}）：{hits:?}");
        assert!(hits.iter().any(|h| h.contains("魔数")));
        assert!(hits.iter().any(|h| h.contains("defineClass")));
    }

    /// Q5：良性文本零分；纯文本 webshell（无 class 魔数）行为串低-中；dump 内嵌 class +15
    #[test]
    fn binary_score_benign_and_text_webshell() {
        let clean = b"public class OrderService { public long find(long id) { return id; } }";
        let (s0, _) = score_bytes(clean);
        assert_eq!(s0, 0, "良性代码零分");
        let webshell = b"<?php eval($_POST[cmd]); java getRuntime exec ProcessBuilder";
        let (s1, hits) = score_bytes(webshell);
        assert!(s1 >= 10 && s1 < 60, "文本 webshell 行为串应低-中（实际 {s1}）：{hits:?}");
        let dump: Vec<u8> = b"....".to_vec().into_iter().chain([0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00]).collect();
        let (s2, _) = score_bytes(&dump);
        assert!(s2 >= 15, "内嵌 class 应 +15（实际 {s2}）");
    }
}
