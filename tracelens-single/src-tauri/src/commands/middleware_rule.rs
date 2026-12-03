//! 中间件规则命令层 —— config.db 规则 CRUD
//! 参数名与前端传值一致（camelCase 由 serde rename 映射）

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Rule {
    pub id: i64,
    pub name: String,
    #[serde(rename = "middlewareType")]
    pub middleware_type: String,
    pub pattern: String,
    #[serde(rename = "fieldMap", default)]
    pub field_map: String,
    #[serde(rename = "timeFormat", default)]
    pub time_format: String,
    #[serde(rename = "detectKeyword", default)]
    pub detect_keyword: Option<String>,
    pub priority: i64,
    pub enabled: bool,
    #[serde(rename = "isSystem")]
    pub is_system: bool,
    #[serde(default)]
    pub description: Option<String>,
}

#[tauri::command]
pub fn list_middleware_rules(page: i64, per_page: i64, q: String) -> Result<serde_json::Value, String> {
    crate::services::middleware::config_rules::list(page, per_page, &q).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn create_middleware_rule(rule: serde_json::Value) -> Result<i64, String> {
    crate::services::middleware::config_rules::create(&rule).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn edit_middleware_rule(id: i64, rule: serde_json::Value) -> Result<(), String> {
    crate::services::middleware::config_rules::edit(id, &rule).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_middleware_rule(id: i64) -> Result<(), String> {
    crate::services::middleware::config_rules::delete(id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn toggle_middleware_rule(id: i64, enabled: bool) -> Result<(), String> {
    crate::services::middleware::config_rules::toggle(id, enabled).map_err(|e| e.to_string())
}

/// 合成多行样本：探测按行执行，跨行锚定（如 `(?s)^.*\n.*$`）或空匹配类写法将永不命中
const PROBE_SAMPLE_LINES: [&str; 2] = [
    r#"10.1.1.5 - - [13/Oct/2026:21:30:00 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0""#,
    r#"2026-10-13 10:00:00 GET /a.aspx 200"#,
];

/// GA-E7：正则试算进 blocking 线程 + 3s 预算——用户正则可能灾难性回溯，
/// 此前同步跑在 UI 线程会冻结整个应用；超时按「疑似回溯」拒绝保存
#[tauri::command]
pub async fn validate_middleware_rule(pattern: String) -> Result<serde_json::Value, String> {
    let re = match regex::Regex::new(&pattern) {
        Ok(re) => re,
        Err(e) => return Ok(serde_json::json!({ "valid": false, "error": e.to_string() })),
    };
    let groups = re.capture_names().filter_map(|c| c).map(String::from).collect::<Vec<_>>();
    let whole = format!("{}\n{}\n", PROBE_SAMPLE_LINES[0], PROBE_SAMPLE_LINES[1]);
    let lines: Vec<String> = PROBE_SAMPLE_LINES.iter().map(|s| s.to_string()).collect();
    let probe = tauri::async_runtime::spawn_blocking(move || {
        re.is_match(&whole) || lines.iter().any(|l| re.is_match(l))
    });
    let hit = match tokio::time::timeout(std::time::Duration::from_secs(3), probe).await {
        Ok(Ok(hit)) => hit,
        _ => {
            return Ok(serde_json::json!({
                "valid": false,
                "error": "正则匹配样本超时（疑似灾难性回溯），请简化正则后再试",
            }))
        }
    };
    let mut out = serde_json::json!({ "valid": true, "groups": groups });
    if !hit {
        out["warning"] = "该规则在多行文件探测中不会命中（检查 ^/$ 锚定或依赖跨行内容的写法）".into();
    }
    Ok(out)
}

/// 格式模板编译预览（M21）：粘贴 nginx log_format / Apache LogFormat / Tomcat pattern
/// → 生成规则正则（不落库）；可选粘贴真实样本试算命中率
#[tauri::command]
pub fn middleware_compile_template(
    template: String,
    family: Option<String>,
    sample_lines: Option<Vec<String>>,
) -> Result<serde_json::Value, String> {
    use crate::services::middleware::format_compiler;
    let hint = family.as_deref();
    let compiled = format_compiler::compile(&template, hint)?;
    let sample: Vec<String> = sample_lines
        .unwrap_or_default()
        .into_iter()
        .filter(|l| !l.trim().is_empty())
        .take(10)
        .collect();
    let mut out = serde_json::json!({
        "pattern": compiled.pattern,
        "timeFormat": compiled.time_format,
        "middlewareType": compiled.middleware_type,
        "warnings": compiled.warnings,
        "previewSample": format_compiler::preview_sample(&template, hint)?,
    });
    if !sample.is_empty() {
        let (hit, total) = format_compiler::trial_parse(&compiled, &sample);
        out["sampleParseRate"] = serde_json::json!({
            "hit": hit, "total": total,
            "rate": if total > 0 { hit as f64 / total as f64 } else { 0.0 },
        });
    }
    Ok(out)
}
