//! 威胁情报服务：IOC 类型识别 + 可配置 TI 端点查询
//! TI 配置存 model.db 的 llm_config KV：ti_base_url / ti_api_key / ti_insecure(0|1)

use anyhow::{anyhow, Context, Result};
use regex::Regex;
use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq)]
pub enum IocKind {
    Ip,
    Domain,
    Hash,
    Unknown,
}

/// md5(32)/sha1(40)/sha256(64) 十六进制；IPv4；域名（含常见多级）
pub fn detect_kind(ioc: &str) -> IocKind {
    let s = ioc.trim();
    if Regex::new(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$").unwrap().is_match(s) {
        return IocKind::Hash;
    }
    if Regex::new(r"^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$")
        .unwrap()
        .is_match(s)
    {
        return IocKind::Ip;
    }
    if Regex::new(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$")
        .unwrap()
        .is_match(s)
    {
        return IocKind::Domain;
    }
    IocKind::Unknown
}

pub fn kind_str(k: &IocKind) -> &'static str {
    match k {
        IocKind::Ip => "ip",
        IocKind::Domain => "domain",
        IocKind::Hash => "hash",
        IocKind::Unknown => "unknown",
    }
}

/// 读 TI 配置（llm_config KV）
pub fn ti_config() -> Result<Option<(String, String, bool)>> {
    let conn = crate::services::llm::service::open_model_db()?;
    let get = |k: &str| -> Option<String> {
        conn.query_row("SELECT value FROM llm_config WHERE key=?1", [k], |r| r.get(0))
            .ok()
            .filter(|v: &String| !v.trim().is_empty())
    };
    let base = get("ti_base_url");
    let key = get("ti_api_key").unwrap_or_default();
    let insecure = get("ti_insecure").map(|v| v == "1").unwrap_or(false);
    Ok(base.map(|b| (b, key, insecure)))
}

/// 写 TI 配置
pub fn save_ti_config(base_url: &str, api_key: &str, insecure: bool) -> Result<()> {
    let conn = crate::services::llm::service::open_model_db()?;
    for (k, v) in [
        ("ti_base_url", base_url.to_string()),
        ("ti_api_key", api_key.to_string()),
        ("ti_insecure", if insecure { "1".into() } else { "0".into() }),
    ] {
        conn.execute(
            "INSERT INTO llm_config (key, value) VALUES (?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=?2, updated_at=CURRENT_TIMESTAMP",
            rusqlite::params![k, v],
        )?;
    }
    Ok(())
}

/// 查询 TI：GET {base}/mcp-ti/threat_intelligence_query_{ip|domain|hash}?参数
/// 未配置 TI 时返回 None（走纯 LLM 研判）
pub async fn query_ti(ioc: &str) -> Result<Option<Value>> {
    let Some((base, api_key, insecure)) = ti_config()? else {
        return Ok(None);
    };
    let kind = detect_kind(ioc);
    if kind == IocKind::Unknown {
        return Err(anyhow!("无法识别 IOC 类型（支持 IP / 域名 / MD5/SHA1/SHA256 哈希）"));
    }
    let url = format!(
        "{}/mcp-ti/threat_intelligence_query_{}",
        base.trim_end_matches('/'),
        kind_str(&kind)
    );
    let client = crate::services::llm::service::client_http_builder(insecure)?;
    let mut req = client
        .get(&url)
        .query(&[("query", ioc)]) // 参数名对齐常见 TI 网关，若网关不同可在前端 TI 设置调整
        .header("Accept", "application/json");
    if !api_key.is_empty() {
        req = req.bearer_auth(&api_key);
    }
    let resp = req.send().await.context("威胁情报查询请求失败")?;
    let status = resp.status();
    // GA-B3：text() 整读无上限——chunk 累积 4MB 封顶（TI 网关异常时不再无界占内存）
    let bytes = crate::services::llm::client::read_body_capped(resp, 4 * 1024 * 1024, "TI 响应")
        .await
        .context("读取威胁情报响应失败")?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if !status.is_success() {
        // CRS-02：错误体按字符截断（中文 TI 网关错误文本的字节切片会 panic）
        anyhow::bail!("威胁情报网关返回 {status}：{}", text.chars().take(200).collect::<String>());
    }
    let v: Value = serde_json::from_str(&text).unwrap_or(json!({ "raw": text }));
    Ok(Some(v))
}

/// EVD-10：TI 恶意判定按字段语义取值（verdict/label/is_malicious/布尔/分数阈值）——
/// 原实现把整段响应 JSON 做子串匹配，`{"malicious_score":0}` 这类键名/低分会误判为恶意硬加分；
/// 结构不符（含 {"raw": "..."} 回退形态）一律不加分。
/// W1-c 自命令层下沉（桌面与 Web server 单源）。
pub fn ti_says_malicious(v: &Value) -> bool {
    fn verdict_positive(key: &str, s: &str) -> bool {
        let s = s.trim().to_ascii_lowercase();
        match key {
            "verdict" | "label" | "classification" | "result" => {
                s == "malicious" || s == "malware" || s == "phishing" || s == "botnet" || s == "c2" || s.contains("恶意")
            }
            "threat_level" | "severity" | "level" | "confidence" => {
                s == "high" || s == "critical" || s == "malicious" || s.contains("恶意")
            }
            _ => false,
        }
    }
    fn walk(v: &Value) -> bool {
        match v {
            Value::Object(m) => {
                for (k, val) in m {
                    let kl = k.to_ascii_lowercase();
                    // 布尔型恶意标记
                    if matches!(kl.as_str(), "is_malicious" | "malicious" | "is_malware" | "threat" | "flagged")
                        && val.as_bool() == Some(true)
                    {
                        return true;
                    }
                    // 枚举型判定字段（值语义，非键名子串）
                    if matches!(kl.as_str(), "verdict" | "label" | "classification" | "result"
                        | "threat_level" | "severity" | "level" | "confidence")
                    {
                        if let Some(s) = val.as_str() {
                            if verdict_positive(&kl, s) {
                                return true;
                            }
                        }
                    }
                    // 分数型字段（0~100 口径 ≥70 判恶意）
                    if matches!(kl.as_str(), "malicious_score" | "threat_score" | "risk_score" | "score") {
                        if let Some(n) = val.as_f64() {
                            if (0.0..=100.0).contains(&n) && n >= 70.0 {
                                return true;
                            }
                        }
                    }
                    if walk(val) {
                        return true;
                    }
                }
                false
            }
            Value::Array(a) => a.iter().any(walk),
            _ => false,
        }
    }
    walk(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_detect() {
        assert_eq!(detect_kind("1.2.3.4"), IocKind::Ip);
        assert_eq!(detect_kind("evil.example.com"), IocKind::Domain);
        assert_eq!(detect_kind("d41d8cd98f00b204e9800998ecf8427e"), IocKind::Hash);
        assert_eq!(detect_kind(&"a".repeat(64)), IocKind::Hash);
        assert_eq!(detect_kind("not a ioc!"), IocKind::Unknown);
        assert_eq!(detect_kind("999.1.1.1"), IocKind::Unknown);
    }
}
