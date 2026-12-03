//! Windows 事件 LLM 自动研判：高价值事件抽取 + 统计摘要 → 研判结论

use anyhow::{anyhow, Context, Result};
use regex::Regex;
use serde_json::json;

const SYSTEM_PROMPT: &str = r#"你是一名资深 Windows 应急响应工程师，擅长从 Windows 事件日志（Security/System/Application/RDP）中研判入侵行为。

你会收到：
1. 【统计摘要】：事件总量、时间范围、Top 事件 ID、Top 源 IP、登录失败 IP 排行、新装服务列表。
2. 【高价值事件样本】：登录成功/失败、账户操作、服务安装（7045）、PowerShell 脚本块（4104，含命中可疑特征的）、RDP 远程连接（1149）、审计日志清除（1102）等。
3. 【-EncodedCommand 解码明文】：PowerShell 加密命令（Base64+UTF-16LE）已离线还原的明文，重点关注其中的下载执行、凭据操作、横向移动、持久化行为（注意：也可能包含处置/取证人员自己的命令，需结合时间与方向区分）。
4. 【勒索信】（如有）：勒索信内容与文件修改时间（≈加密发生时刻锚点），请推断勒索家族特征、联系方式（邮箱/onion 地址/比特币地址）、并围绕该时间点前后给出取证建议。
5. 【规则打标】：内置检测规则命中统计与首见时间线（严重级 + ATT&CK 编号），为预筛结果，可能含误报，请结合原始证据复核。

请输出 Markdown 研判报告，包含小节：
## 结论概览
（一句话定性：是否存在入侵、入侵阶段、是否成功；每个关键结论后标注置信度：高/中/低 + 一句依据）
## 攻击时间线
（按时间排列关键事件，标注事件 ID 与原始字段证据）
## ATT&CK 映射
（表格：编号 | 战术/技术名 | 本环境证据（事件 ID/时间/IP/命令））
## 横向移动与持久化迹象
（RDP/网络登录/新增账户/新装服务/计划任务等，逐项给证据或"未见"）
## 凭据与爆破分析
（登录失败分布、成功登录的异常源 IP/类型/时间）
## 处置建议
（按优先级 P0/P1/P2 排序）

要求：只依据给出的证据推断，不确定处标注"待确认"；区分"尝试"与"成功"。"#;

/// PowerShell 4104 脚本块可疑特征
fn ps_suspicious() -> Regex {
    Regex::new(concat!(
        r"(?i)(",
        r"downloadstring|downloadfile|invoke-expression|\biex\b|invoke-webrequest|\biwr\b|", // 下载执行
        r"frombase64string|encodedcommand|-enc\s|decode\(|gunzip|deflate|",                  // 解码解压
        r"net\s+user|net\s+localgroup|whoami|tasklist|taskkill|netstat\s+-an|ipconfig|",      // 信息收集
        r"add-type|p/invoke|reflection\.assembly|bypass|-nop|-w\s+hidden|",                   // 免杀隐藏
        r"reg\s+add|schtasks|sc\s+create|new-service|netsh\s+|wmic\s+",                       // 持久化
        r"mimikatz|sekurlsa|lsass|procdump|comsvcs\.dll|minidump|",                            // 凭据窃取
        r"add_dns\(|http_listener|tcpclient|reverse|backdoor|shellcode|encryptedshellcode",
        r")",
    ))
    .expect("内置 PS 可疑特征正则")
}

const MAX_PER_GROUP: i64 = 80; // 每类事件送入 LLM 的上限

pub async fn analyze(batch_dir: std::path::PathBuf, model_type: &str) -> Result<String> {
    let platform = crate::services::llm::service::platform_by_name(model_type)?
        .ok_or_else(|| anyhow!("未找到 LLM 平台配置：{model_type}，请先在“设置”中配置"))?;
    let client = crate::services::llm::client::LlmClient::new(
        &platform.base_url,
        &platform.api_key,
        &platform.model,
    );
    let content = tokio::task::spawn_blocking(move || build_evidence(&batch_dir))
        .await
        .map_err(|e| anyhow!("证据抽取任务失败：{e}"))??;
    client.analyze(SYSTEM_PROMPT, &content).await
}

pub fn build_evidence(batch_dir: &std::path::Path) -> Result<String> {
    let conn = super::db::open_readonly(batch_dir)?;
    let stats = super::query::stats(&conn).context("统计查询失败")?;
    let re = ps_suspicious();

    let mut sections: Vec<String> = Vec::new();

    // 1) 登录成功（非本机交互为主：type 3/10 + 有外部 IP）
    sections.push(pick(
        &conn,
        "【登录成功 4624（网络/RDP 优先）】",
        "SELECT time, user, ip, login_type, summary FROM windows_event
         WHERE event_id=4624 AND ip IS NOT NULL AND login_type IN (3,10)
         ORDER BY time ASC LIMIT ?1",
    ));
    // 2) 登录失败样本（按时间升序，最多 MAX 条；总量见统计）
    sections.push(pick(
        &conn,
        "【登录失败 4625 样本】",
        "SELECT time, user, ip, login_type, summary FROM windows_event
         WHERE event_id=4625 AND ip IS NOT NULL
         ORDER BY time ASC LIMIT ?1",
    ));
    // 3) 账户操作
    sections.push(pick(
        &conn,
        "【账户操作 4720/4722/4724/4726/4740】",
        "SELECT time, user, ip, login_type, summary FROM windows_event
         WHERE event_id IN (4720,4722,4724,4726,4740)
         ORDER BY time ASC LIMIT ?1",
    ));
    // 4) 新装服务 7045
    sections.push(pick(
        &conn,
        "【新装服务 7045】",
        "SELECT time, user, ip, login_type, summary FROM windows_event
         WHERE event_id=7045 ORDER BY time ASC LIMIT ?1",
    ));
    // 5) RDP 1149 + 会话登录/重连 21/39
    sections.push(pick(
        &conn,
        "【RDP 远程连接（1149 / 会话登录 21 / 重连 39）】",
        "SELECT time, user, ip, login_type, summary FROM windows_event
         WHERE event_id IN (1149, 21, 39) ORDER BY time ASC LIMIT ?1",
    ));
    // 6) 审计清除 1102
    sections.push(pick(
        &conn,
        "【审计日志清除 1102】",
        "SELECT time, user, ip, login_type, summary FROM windows_event
         WHERE event_id=1102 ORDER BY time ASC LIMIT ?1",
    ));
    // 7) MSSQL 可疑语句（provider 含 MSSQL 且摘要命中特征）
    sections.push(pick(
        &conn,
        "【MSSQL 可疑语句】",
        "SELECT time, user, ip, login_type, summary FROM windows_event
         WHERE summary LIKE '%⚠ MSSQL%' ORDER BY time ASC LIMIT ?1",
    ));
    // 8) PowerShell 4104（内存中过滤可疑特征）
    {
        let mut stmt = conn.prepare(
            "SELECT time, user, ip, summary FROM windows_event
             WHERE event_id=4104 ORDER BY time ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(json!({
                "time": r.get::<_, i64>(0)?,
                "user": r.get::<_, Option<String>>(1)?,
                "summary": r.get::<_, Option<String>>(3)?,
            }))
        })?;
        let mut lines = Vec::new();
        for row in rows {
            let row = row?;
            let summary = row["summary"].as_str().unwrap_or("");
            if re.is_match(summary) && (lines.len() as i64) < MAX_PER_GROUP {
                let t = crate::services::event_time(row["time"].as_i64().unwrap_or(0));
                let u = row["user"].as_str().unwrap_or("-");
                let s: String = summary.chars().take(200).collect();
                lines.push(format!("{t} user={u} {s}"));
            }
        }
        if !lines.is_empty() {
            sections.push(format!("【可疑 PowerShell 4104 脚本块】\n{}", lines.join("\n")));
        }
    }

    // 9) -EncodedCommand 解码明文（经典通道 400/600、模块 4104、进程创建 4688 全覆盖）
    {
        let mut stmt = conn.prepare(
            "SELECT time, event_id, summary, data_json FROM windows_event
             WHERE event_id IN (400, 600, 4104, 4688)
                OR summary LIKE '%ncodedcommand%' OR summary LIKE '%-enc %'
             ORDER BY time ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(json!({
                "time": r.get::<_, i64>(0)?,
                "eid": r.get::<_, Option<i64>>(1)?,
                "summary": r.get::<_, Option<String>>(2)?,
                "data": r.get::<_, Option<String>>(3)?,
            }))
        })?;
        let mut seen = std::collections::HashSet::new();
        let mut lines = Vec::new();
        for row in rows {
            let row = row?;
            let text = format!(
                "{}\n{}",
                row["summary"].as_str().unwrap_or(""),
                row["data"].as_str().unwrap_or("")
            );
            for d in crate::services::ps_decode::scan(&text) {
                if !seen.insert(d.encoded.clone()) || lines.len() >= 20 {
                    continue;
                }
                let t = crate::services::event_time(row["time"].as_i64().unwrap_or(0));
                let eid = row["eid"].as_i64().unwrap_or(0);
                let head: String = d.encoded.chars().take(32).collect();
                let plain: String = d.decoded.chars().take(800).collect();
                lines.push(format!("{t} [EID {eid}] 密文 {head}…\n{plain}"));
            }
        }
        if !lines.is_empty() {
            sections.push(format!("【-EncodedCommand 解码明文（离线还原）】\n{}", lines.join("\n\n")));
        }
    }

    // 10) 勒索信（TLSC 包 snapshots/win_ransom.jsonl；文件 mtime ≈ 加密发生时刻）
    if let Some(sec) = ransom_section(batch_dir, "snapshots/win_ransom.jsonl") {
        sections.push(sec);
    }

    // 11) 规则打标：内置检测规则（严重级 + ATT&CK）命中统计与首见时间线
    if let Some(sec) = rule_tag_section(
        &conn,
        "SELECT time, event_id, user, ip, summary FROM windows_event
         WHERE event_id IN (4624,4625,4672,4688,4720,4722,4724,4726,4740,7045,1149,1102,4104,4100,400,600,21,39)
            OR summary LIKE '%⚠%'
         ORDER BY time ASC",
    ) {
        sections.push(sec);
    }

    Ok(format!(
        "【统计摘要】\n{stats}\n\n{}",
        if sections.is_empty() { "（无高价值事件）".to_string() } else { sections.join("\n\n") },
    ))
}

/// 规则打标证据节：命中计数（每规则×主体去重）+ 首见时间线（按严重级配额）
fn rule_tag_section(conn: &rusqlite::Connection, sql: &str) -> Option<String> {
    let Ok(mut stmt) = conn.prepare(sql) else {
        return None;
    };
    let rows = stmt
        .query_map([], |r| {
            Ok(json!({
                "time": r.get::<_, i64>(0)?,
                "eid": r.get::<_, Option<i64>>(1)?,
                "user": r.get::<_, Option<String>>(2)?,
                "ip": r.get::<_, Option<String>>(3)?,
                "summary": r.get::<_, Option<String>>(4)?,
            }))
        })
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;

    let mut counts: std::collections::BTreeMap<&'static str, (&'static crate::services::detect_rules::Rule, u64)> =
        std::collections::BTreeMap::new();
    let mut seen: std::collections::HashSet<(&'static str, String)> = std::collections::HashSet::new();
    let mut used: std::collections::HashMap<&'static str, usize> = std::collections::HashMap::new();
    let mut timeline: Vec<String> = Vec::new();
    for row in &rows {
        let summary = row["summary"].as_str().unwrap_or("");
        let text = summary.to_string();
        for r in crate::services::detect_rules::tag_windows(row["eid"].as_i64(), &text) {
            counts.entry(r.id).or_insert((r, 0)).1 += 1;
            let actor = row["ip"]
                .as_str()
                .or(row["user"].as_str())
                .unwrap_or("-")
                .to_string();
            if !seen.insert((r.id, actor.clone())) {
                continue;
            }
            // 严重级配额（时间线行数）：越严重保留越多
            let quota = match r.severity {
                crate::services::detect_rules::Sev::Critical => 40,
                crate::services::detect_rules::Sev::High => 60,
                crate::services::detect_rules::Sev::Medium => 40,
                crate::services::detect_rules::Sev::Low => 20,
            };
            let taken = used.entry(r.id).or_insert(0);
            if *taken >= quota {
                continue;
            }
            *taken += 1;
            let t = crate::services::event_time(row["time"].as_i64().unwrap_or(0));
            let head: String = summary.chars().take(120).collect();
            timeline.push(format!(
                "- {t} [{}][{}] {} actor={actor} | {head}",
                r.severity.label(),
                r.mitre,
                r.title,
            ));
        }
    }
    if counts.is_empty() {
        return None;
    }
    let mut stat_lines: Vec<String> = counts
        .values()
        .map(|(r, n)| format!("- [{}][{}] {} ×{n}", r.severity.label(), r.mitre, r.title))
        .collect();
    stat_lines.sort();
    Some(format!(
        "【规则打标（内置规则，含误报可能请复核）】\n{}\n\n【规则打标时间线（每规则×主体首见）】\n{}",
        stat_lines.join("\n"),
        timeline.join("\n"),
    ))
}

/// 勒索信证据节：≤5 封，每封内容截 2000 字（家族推断/联系方式/比特币地址/时间锚点）
fn ransom_section(batch_dir: &std::path::Path, rel: &str) -> Option<String> {
    let text = std::fs::read_to_string(batch_dir.join(rel)).ok()?;
    let mut lines = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        if lines.len() >= 5 {
            break;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        let d = v.get("data")?;
        let path = d.get("path").and_then(|x| x.as_str()).unwrap_or("-");
        let mtime = d.get("mtime").and_then(|x| x.as_str()).unwrap_or("-");
        let sha = d.get("sha256").and_then(|x| x.as_str()).unwrap_or("");
        let content = d.get("content").and_then(|x| x.as_str()).unwrap_or("（图片类勒索信，内容未保全）");
        let head: String = content.chars().take(2000).collect();
        lines.push(format!("path={path} mtime={mtime} sha256={sha}\n{head}"));
    }
    (!lines.is_empty()).then(|| format!("【勒索信（{} 封；mtime 可作加密时刻锚点）】\n{}", lines.len(), lines.join("\n---\n")))
}

fn pick(conn: &rusqlite::Connection, title: &str, sql: &str) -> String {
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(_) => return String::new(),
    };
    let rows = stmt
        .query_map([MAX_PER_GROUP], |r| {
            Ok(json!({
                "time": r.get::<_, i64>(0)?,
                "user": r.get::<_, Option<String>>(1)?,
                "ip": r.get::<_, Option<String>>(2)?,
                "lt": r.get::<_, Option<i64>>(3)?,
                "summary": r.get::<_, Option<String>>(4)?,
            }))
        })
        .map(|mapped| mapped.collect::<Result<Vec<_>, _>>().unwrap_or_default())
        .unwrap_or_default();
    if rows.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = rows
        .iter()
        .map(|row| {
            let t = crate::services::event_time(row["time"].as_i64().unwrap_or(0));
            format!(
                "{t} user={} ip={} type={} | {}",
                row["user"].as_str().unwrap_or("-"),
                row["ip"].as_str().unwrap_or("-"),
                row["lt"].as_i64().map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                row["summary"].as_str().unwrap_or(""),
            )
        })
        .collect();
    let base = sql.rsplit_once("LIMIT").map(|(s,_)|s).unwrap_or(sql);
    let total = conn.query_row(&format!("SELECT COUNT(*) FROM ({base})"), [], |r| r.get::<_,i64>(0)).ok();
    format!("{title}（样本 {} / 总 {}，超出部分未送入模型）\n{}",rows.len(),total.map(|n|n.to_string()).unwrap_or_else(||"未知".into()),lines.join("\n"))
}
