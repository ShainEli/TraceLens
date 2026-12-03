//! Linux 采集数据 LLM 自动研判：登录/持久化/Webshell/文件扫描预筛 → 研判结论

use anyhow::{anyhow, Context, Result};
use regex::Regex;
use serde_json::json;

const SYSTEM_PROMPT: &str = r#"你是一名资深 Linux 应急响应工程师，擅长从主机采集数据（SSH 登录、账户审计、计划任务、启动项、授权公钥、命令历史、进程、网络连接、文件扫描）中研判入侵行为。

你会收到：
1. 【统计摘要】：事件总量、类别分布、SSH 来源 IP 排行（成功/失败次数）、文件扫描类型分布（含 Webshell 检出数）。
2. 【高价值证据】：SSH 失败/成功登录样本、Webshell 检出路径、可疑计划任务、授权公钥内容、关键账户文件近期变更、临时目录 ELF、监听端口、命令历史。
3. 【勒索信】（如有）：勒索信内容与文件修改时间（≈加密发生时刻锚点），请推断勒索家族特征、联系方式（邮箱/onion 地址/比特币地址）、并围绕该时间点前后给出取证建议。
4. 【规则打标】：内置检测规则命中统计与首见时间线（严重级 + ATT&CK 编号），为预筛结果，可能含误报，请结合原始证据复核。

请输出 Markdown 研判报告，包含小节：
## 结论概览
（一句话定性：是否存在入侵、入侵阶段、是否成功；每个关键结论后标注置信度：高/中/低 + 一句依据）
## 入口分析
（SSH 爆破/成功登录的来源 IP、时间窗口、登录方式与账户；或"未发现远程入口"）
## ATT&CK 映射
（表格：编号 | 战术/技术名 | 本环境证据（时间/IP/命令/路径））
## 持久化迹象
（计划任务/启动项/授权公钥/systemd 服务/新增账户，逐项给证据或"未见"）
## Webshell 与可疑文件
（文件扫描的 Webshell 检出与临时目录 ELF，评估路径与权限）
## 处置建议
（按优先级 P0/P1/P2 排序）

要求：只依据给出的证据推断，不确定处标注"待确认"；区分"尝试"与"成功"；注意区分运维正常行为与攻击行为（如 k8s 集群组件、监控探针）。"#;

/// 临时/敏感目录中的 ELF 与可疑脚本路径
fn suspicious_file() -> Regex {
    Regex::new(r"(?i)^/tmp/|^/dev/shm|^/var/tmp/|/\.ssh/|/root/\.").expect("内置可疑文件路径正则")
}

const MAX_PER_GROUP: i64 = 60;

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
    let mut sections: Vec<String> = Vec::new();
    let re_path = suspicious_file();

    // SSH 失败样本（爆破证据）
    sections.push(pick(
        &conn,
        "【SSH 登录失败样本】",
        "SELECT time, user, ip, summary FROM linux_event
         WHERE source='UserLoginInfo' AND content LIKE '%Failed%'
         ORDER BY time ASC LIMIT ?1",
    ));
    // SSH 成功（非本机环回）
    sections.push(pick(
        &conn,
        "【SSH 登录成功样本】",
        "SELECT time, user, ip, summary FROM linux_event
         WHERE source='UserLoginInfo' AND content LIKE '%Accepted%'
         ORDER BY time DESC LIMIT ?1",
    ));
    // Webshell 检出
    sections.push(pick(
        &conn,
        "【Webshell 检出】",
        "SELECT time, user, ip, summary FROM linux_event
         WHERE source='LinuxFilesinfo' AND kind='Webshell' LIMIT ?1",
    ));
    // 可疑路径 ELF/脚本（tmp/dev/shm/root 隐藏目录）
    {
        let mut stmt = conn.prepare(
            "SELECT time, user, path, kind FROM linux_event
             WHERE source='LinuxFilesinfo' AND kind IN ('ELF','Script') ORDER BY time DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({ "time": r.get::<_, i64>(0)?, "user": r.get::<_, Option<String>>(1)?,
                           "path": r.get::<_, String>(2)?, "kind": r.get::<_, String>(3)? }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let lines: Vec<String> = rows
            .iter()
            .filter(|r| re_path.is_match(r["path"].as_str().unwrap_or("")))
            .take(MAX_PER_GROUP as usize)
            .map(|r| format!("[{}] {} {}", r["kind"].as_str().unwrap_or(""), r["path"].as_str().unwrap_or(""), r["user"].as_str().unwrap_or("")))
            .collect();
        if !lines.is_empty() {
            sections.push(format!("【临时/敏感目录下的 ELF 与脚本】\n{}", lines.join("\n")));
        }
    }
    // 授权公钥
    sections.push(pick(
        &conn,
        "【授权公钥】",
        "SELECT time, user, ip, summary FROM linux_event
         WHERE source='authorized_keysFileInfo' LIMIT ?1",
    ));
    // 账户文件近期变更 + root 账户 + 可登录用户
    sections.push(pick(
        &conn,
        "【账户审计（含关键文件近期变更）】",
        "SELECT time, user, ip, summary FROM linux_event
         WHERE source='AccountAudit' LIMIT ?1",
    ));
    // 命令历史
    sections.push(pick(
        &conn,
        "【命令历史】",
        "SELECT time, user, ip, summary FROM linux_event
         WHERE source='CommandHistory' AND summary != '命令历史（）' LIMIT ?1",
    ));
    // 监听端口
    sections.push(pick(
        &conn,
        "【监听端口】",
        "SELECT time, user, ip, summary FROM linux_event
         WHERE source='HostInfo' AND kind='Listen' LIMIT ?1",
    ));
    // 勒索信（TLSC 包 snapshots/ln_ransom.jsonl；mtime ≈ 加密发生时刻）
    if let Some(sec) = ransom_section(batch_dir) {
        sections.push(sec);
    }

    // 规则打标：内置检测规则（严重级 + ATT&CK）命中统计与首见时间线
    if let Some(sec) = rule_tag_section(
        &conn,
        "SELECT time, source, user, ip, summary FROM linux_event
         WHERE source IN ('UserLoginInfo','AccountAudit','CronJobsInfo','authorized_keysFileInfo','LinuxFilesinfo','StartUpInfo','CommandHistory')
         ORDER BY time ASC LIMIT 20000",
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
                "source": r.get::<_, String>(1)?,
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
        let source = row["source"].as_str().unwrap_or_default();
        for r in crate::services::detect_rules::tag_linux(source, summary) {
            counts.entry(r.id).or_insert((r, 0)).1 += 1;
            let actor = row["ip"]
                .as_str()
                .or(row["user"].as_str())
                .unwrap_or("-")
                .to_string();
            if !seen.insert((r.id, actor.clone())) {
                continue;
            }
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

/// 勒索信证据节：≤5 封，每封内容截 2000 字
fn ransom_section(batch_dir: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(batch_dir.join("snapshots/ln_ransom.jsonl")).ok()?;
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
    let Ok(mut stmt) = conn.prepare(sql) else {
        return String::new();
    };
    let rows: Vec<serde_json::Value> = stmt
        .query_map([MAX_PER_GROUP], |r| {
            Ok(json!({
                "time": r.get::<_, i64>(0)?,
                "user": r.get::<_, Option<String>>(1)?,
                "ip": r.get::<_, Option<String>>(2)?,
                "summary": r.get::<_, Option<String>>(3)?,
            }))
        })
        .map(|mapped| mapped.filter_map(|x| x.ok()).collect())
        .unwrap_or_default();
    if rows.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = rows
        .iter()
        .map(|row| {
            let t = crate::services::event_time(row["time"].as_i64().unwrap_or(0));
            format!(
                "{t} user={} ip={} | {}",
                row["user"].as_str().unwrap_or("-"),
                row["ip"].as_str().unwrap_or("-"),
                row["summary"].as_str().unwrap_or(""),
            )
        })
        .collect();
    let base = sql.rsplit_once("LIMIT").map(|(s,_)|s).unwrap_or(sql);
    let total = conn.query_row(&format!("SELECT COUNT(*) FROM ({base})"), [], |r| r.get::<_,i64>(0)).ok();
    format!("{title}（样本 {} / 总 {}，超出部分未送入模型）\n{}",rows.len(),total.map(|n|n.to_string()).unwrap_or_else(||"未知".into()),lines.join("\n"))
}
