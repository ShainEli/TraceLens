//! 全局超级时间线（Q7，plaso timeliner 模式）：跨模块查询期归并——
//! **不动各模块分库**（plaso 的三表分离不搬），每批次按窗口/过滤直接查事件表，
//! 归并为统一 shape {time, module, batchId, kind, desc, actor, summary}。
//! 语义时间标签（timestamp_desc 的等价物）：各模块一份映射，跨模块可横向对照；
//! 去重按 (time, actor, summary)。EDR 已知表族（net/dns/processes_create/schtask，E7）并入——c_time 毫秒换算秒；通用浮表仍不入轴。

use serde_json::{json, Value};

#[derive(Default, Clone)]
pub struct TimelineQuery {
    pub time_start: Option<i64>,
    pub time_end: Option<i64>,
    /// 参与模块（空=全部）：middleware/windows/linux/database/memory/forensics
    pub modules: Vec<String>,
    /// 限定批次（空=全部；同 ID 跨模块约定与溯源引擎一致）
    pub batch_ids: Vec<String>,
    pub ip: Option<String>,
    pub user: Option<String>,
    pub q: Option<String>,
}

// 单批次归并上限 3000 行（SQL 内联 LIMIT 3000，防大批次撑爆归并缓冲）

struct Row {
    time: i64,
    module: &'static str,
    batch: String,
    batch_name: String,
    kind: String,
    desc: String,
    actor: String,
    summary: String,
}

/// 主入口：跨模块归并时间线（按时间升序分页）
pub fn unified(q: &TimelineQuery, page: i64, per_page: i64) -> Value {
    // GA-F6：分页参数服务层自夹取（unified_timeline 命令入口此前未 clamp）
    let page = page.max(1);
    let per_page = per_page.clamp(1, 500);
    let want = |m: &str| q.modules.is_empty() || q.modules.iter().any(|x| x == m);
    let mut rows: Vec<Row> = Vec::new();
    let mut scanned = std::collections::BTreeMap::new();
    let mut truncated = std::collections::BTreeMap::new(); // GA-E2：触顶截断的模块→批次数
    let mut undated: std::collections::BTreeMap<&'static str, u64> = std::collections::BTreeMap::new(); // TLSC-03：被 time > 0 排除的无时间事件计数

    let like = q.q.as_deref().map(crate::services::fts::like_pattern);
    let ip_like = q.ip.as_deref().map(crate::services::fts::like_pattern);
    let user_like = q.user.as_deref().map(crate::services::fts::like_pattern);

    macro_rules! collect {
        ($module:expr, $sub:expr, $open:expr, $sql:expr, $undated_sql:expr, $map:expr) => {
            if want($module) {
                for (id, name, dir) in batches($sub, &q.batch_ids) {
                    let Ok(conn) = $open(&dir) else { continue };
                    *scanned.entry($module).or_insert(0u64) += 1;
                    // TLSC-03：按同非时间过滤条件统计未纳入时间轴的 time <= 0 行数，避免静默排除
                    if let Ok(n_undated) = conn.query_row(
                        $undated_sql,
                        rusqlite::params![
                            like.clone().unwrap_or_default(),
                            ip_like.clone().unwrap_or_default(),
                            user_like.clone().unwrap_or_default(),
                        ],
                        |r| r.get::<_, i64>(0),
                    ) {
                        if n_undated > 0 {
                            *undated.entry($module).or_insert(0u64) += n_undated as u64;
                        }
                    }
                    // match（而非 if let）：语句临时值在臂内释放，避免借用跨越 conn 生命周期
                    match conn.prepare($sql) {
                        Ok(mut stmt) => {
                            if let Ok(data) = stmt.query_map(
                                rusqlite::params![
                                    q.time_start.unwrap_or(0),
                                    q.time_end.unwrap_or(i64::MAX),
                                    like.clone().unwrap_or_default(),
                                    ip_like.clone().unwrap_or_default(),
                                    user_like.clone().unwrap_or_default(),
                                ],
                                $map,
                            ) {
                                let mut n = 0usize;
                                for r in data.flatten() {
                                    n += 1;
                                    // GA-E2：LIMIT 3001 探测——单批次触顶时末行仅作截断信号不入轴
                                    if n > 3000 {
                                        *truncated.entry($module).or_insert(0u64) += 1;
                                        break;
                                    }
                                    rows.push(Row { time: r.0, module: $module, batch: id.clone(), batch_name: name.clone(), kind: r.1, desc: r.2, actor: r.3, summary: r.4 });
                                }
                            }
                        }
                        Err(_) => {}
                    }; // 分号收尾：match 尾表达式的 scrutinee 临时值（Result<Statement>）在此释放，不跨越 conn 生命周期
                }
            }
        };
    }

    // 中间件：语义标签 = 状态段（异常请求 / Web 写入 / Web 访问）
    collect!("middleware", "web",
        |d: &std::path::Path| crate::services::middleware::db::open_readonly(d),
        "SELECT 时间, 方法, CAST(URI AS TEXT), 状态码, 源IP FROM MiddlewareAccessLog
         WHERE 时间 > 0 AND (?1 = 0 OR 时间 >= ?1) AND (?2 = 9223372036854775807 OR 时间 <= ?2)
           AND (?3 = '' OR CAST(URI AS TEXT) LIKE ?3 ESCAPE '\\' OR CAST(UserAgent AS TEXT) LIKE ?3 ESCAPE '\\')
           AND (?4 = '' OR 源IP LIKE ?4 ESCAPE '\\') AND (?5 = '') ORDER BY 时间 ASC LIMIT 3001",
        "SELECT COUNT(*) FROM MiddlewareAccessLog
         WHERE 时间 <= 0
           AND (?1 = '' OR CAST(URI AS TEXT) LIKE ?1 ESCAPE '\\' OR CAST(UserAgent AS TEXT) LIKE ?1 ESCAPE '\\')
           AND (?2 = '' OR 源IP LIKE ?2 ESCAPE '\\') AND (?3 = '')",
        |r| {
            let status: Option<i64> = r.get(3)?;
            let method: String = r.get(1)?;
            let uri: String = r.get(2)?;
            let label = if status.unwrap_or(0) >= 400 { "异常请求" } else if method == "POST" || method == "PUT" { "Web 写入" } else { "Web 访问" };
            Ok((
                r.get::<_, i64>(0)?,
                label.to_string(),
                format!("{method} {uri} [{}]", status.unwrap_or(0)),
                r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                format!("{method} {uri}"),
            ))
        });

    // Windows：事件 ID → 语义标签
    collect!("windows", "windows",
        |d: &std::path::Path| crate::services::windows::db::open_readonly(d),
        "SELECT time, event_id, ip, user, summary FROM windows_event
         WHERE time > 0 AND (?1 = 0 OR time >= ?1) AND (?2 = 9223372036854775807 OR time <= ?2)
           AND (?3 = '' OR summary LIKE ?3 ESCAPE '\\') AND (?4 = '' OR ip LIKE ?4 ESCAPE '\\') AND (?5 = '' OR user LIKE ?5 ESCAPE '\\') ORDER BY time ASC LIMIT 3001",
        "SELECT COUNT(*) FROM windows_event
         WHERE time <= 0
           AND (?1 = '' OR summary LIKE ?1 ESCAPE '\\') AND (?2 = '' OR ip LIKE ?2 ESCAPE '\\') AND (?3 = '' OR user LIKE ?3 ESCAPE '\\')",
        |r| {
            let eid: i64 = r.get(1)?;
            Ok((
                r.get::<_, i64>(0)?,
                win_label(eid).to_string(),
                format!("事件 {eid}"),
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            ))
        });

    // Linux：source/kind 语义
    collect!("linux", "linux",
        |d: &std::path::Path| crate::services::linux::db::open_readonly(d),
        "SELECT time, source, kind, ip, user, summary FROM linux_event
         WHERE time > 0 AND (?1 = 0 OR time >= ?1) AND (?2 = 9223372036854775807 OR time <= ?2)
           AND (?3 = '' OR summary LIKE ?3 ESCAPE '\\' OR content LIKE ?3 ESCAPE '\\') AND (?4 = '' OR ip LIKE ?4 ESCAPE '\\') AND (?5 = '' OR user LIKE ?5 ESCAPE '\\') ORDER BY time ASC LIMIT 3001",
        "SELECT COUNT(*) FROM linux_event
         WHERE time <= 0
           AND (?1 = '' OR summary LIKE ?1 ESCAPE '\\' OR content LIKE ?1 ESCAPE '\\') AND (?2 = '' OR ip LIKE ?2 ESCAPE '\\') AND (?3 = '' OR user LIKE ?3 ESCAPE '\\')",
        |r| {
            let source: String = r.get(1)?;
            let kind: Option<String> = r.get(2)?;
            let label = match kind.as_deref() {
                Some("password") | Some("UserLoginInfo") if source.contains("Login") => "登录事件",
                Some(k) => k,
                None => "事件",
            };
            Ok((
                r.get::<_, i64>(0)?,
                format!("{source}·{label}"),
                source.clone(),
                r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                r.get::<_, Option<String>>(5)?.unwrap_or_default(),
            ))
        });

    // 数据库：kind 语义
    collect!("database", "db",
        |d: &std::path::Path| crate::services::database::db::open_readonly(d),
        "SELECT time, source, kind, ip, user, summary FROM database_event
         WHERE time > 0 AND (?1 = 0 OR time >= ?1) AND (?2 = 9223372036854775807 OR time <= ?2)
           AND (?3 = '' OR summary LIKE ?3 ESCAPE '\\' OR content LIKE ?3 ESCAPE '\\') AND (?4 = '' OR ip LIKE ?4 ESCAPE '\\') AND (?5 = '' OR user LIKE ?5 ESCAPE '\\') ORDER BY time ASC LIMIT 3001",
        "SELECT COUNT(*) FROM database_event
         WHERE time <= 0
           AND (?1 = '' OR summary LIKE ?1 ESCAPE '\\' OR content LIKE ?1 ESCAPE '\\') AND (?2 = '' OR ip LIKE ?2 ESCAPE '\\') AND (?3 = '' OR user LIKE ?3 ESCAPE '\\')",
        |r| {
            let kind: String = r.get(2)?;
            let source: String = r.get(1)?;
            let label = db_label(&kind).to_string();
            Ok((
                r.get::<_, i64>(0)?,
                format!("{source}·{label}"),
                label.to_string(),
                r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                r.get::<_, Option<String>>(5)?.unwrap_or_default(),
            ))
        });

    // 内存取证：kind 语义
    collect!("memory", "memory",
        |d: &std::path::Path| crate::services::memory::db::open_readonly(d),
        "SELECT time, kind, process, summary FROM memory_event
         WHERE time > 0 AND (?1 = 0 OR time >= ?1) AND (?2 = 9223372036854775807 OR time <= ?2)
           AND (?3 = '' OR summary LIKE ?3 ESCAPE '\\' OR content LIKE ?3 ESCAPE '\\') AND (?4 = '' OR process LIKE ?4 ESCAPE '\\' OR CAST(foreign_addr AS TEXT) LIKE ?4 ESCAPE '\\' OR CAST(local_addr AS TEXT) LIKE ?4 ESCAPE '\\')
           AND (?5 = '') ORDER BY time ASC LIMIT 3001",
        "SELECT COUNT(*) FROM memory_event
         WHERE time <= 0
           AND (?1 = '' OR summary LIKE ?1 ESCAPE '\\' OR content LIKE ?1 ESCAPE '\\') AND (?2 = '' OR process LIKE ?2 ESCAPE '\\' OR CAST(foreign_addr AS TEXT) LIKE ?2 ESCAPE '\\' OR CAST(local_addr AS TEXT) LIKE ?2 ESCAPE '\\')
           AND (?3 = '')",
        |r| {
            let kind: String = r.get(1)?;
            let label = match kind.as_str() {
                "malfind" => "注入嫌疑",
                "netscan" => "内存网络连接",
                "pslist" => "进程列表",
                "cmdline" => "命令行",
                _ => "内存事件",
            };
            Ok((
                r.get::<_, i64>(0)?,
                label.to_string(),
                kind.clone(),
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            ))
        });

    // 主机取证：timestamp_desc 透传（plaso 语义词汇）
    collect!("forensics", "forensics",
        |d: &std::path::Path| crate::services::forensics::db::open_readonly(d),
        "SELECT time, IFNULL(desc_kind,''), IFNULL(hostname,''), IFNULL(username,''), message FROM forensics_event
         WHERE time > 0 AND (?1 = 0 OR time >= ?1) AND (?2 = 9223372036854775807 OR time <= ?2)
           AND (?3 = '' OR message LIKE ?3 ESCAPE '\\' OR extra LIKE ?3 ESCAPE '\\') AND (?4 = '' OR hostname LIKE ?4 ESCAPE '\\') AND (?5 = '' OR username LIKE ?5 ESCAPE '\\') ORDER BY time ASC LIMIT 3001",
        "SELECT COUNT(*) FROM forensics_event
         WHERE time <= 0
           AND (?1 = '' OR message LIKE ?1 ESCAPE '\\' OR extra LIKE ?1 ESCAPE '\\') AND (?2 = '' OR hostname LIKE ?2 ESCAPE '\\') AND (?3 = '' OR username LIKE ?3 ESCAPE '\\')",
        |r| {
            let desc: String = r.get(1)?;
            let host: String = r.get(2)?;
            let user: String = r.get(3)?;
            Ok((
                r.get::<_, i64>(0)?,
                desc.clone(),
                desc,
                if host.is_empty() { user } else { host },
                r.get::<_, Option<String>>(4)?.unwrap_or_default(),
            ))
        });

    // EDR（E7）：已知表族四源入轴（c_time 毫秒 → 秒换算；表缺失静默跳过=旧批次降级）。
    // 一库四源不走 collect! 宏（scanned 每批次只计一次），语义标签与 actor 口径同上。
    if want("edr") {
        for (id, name, dir) in batches("edr", &q.batch_ids) {
            let Ok(conn) = crate::services::edr::query::open_readonly(&dir) else { continue };
            *scanned.entry("edr").or_insert(0u64) += 1;
            // ① 网络外联
            let stmt_res = conn.prepare(
                "SELECT CAST(n.c_time AS INTEGER)/1000, IFNULL(n.dst_ip,''), IFNULL(n.dst_port,''), IFNULL(n.src_ip,''), IFNULL(f.file,'')
                 FROM net_connect_operator n
                 LEFT JOIN processes p ON p.hash = n.src_hash
                 LEFT JOIN files f ON f.hash = p.p_path_hash
                 WHERE CAST(n.c_time AS INTEGER) > 0 AND (?1 = 0 OR CAST(n.c_time AS INTEGER)/1000 >= ?1) AND (?2 = 9223372036854775807 OR CAST(n.c_time AS INTEGER)/1000 <= ?2)
                   AND (?3 = '' OR n.dst_ip LIKE ?3 OR IFNULL(f.file,'') LIKE ?3)
                   AND (?4 = '' OR n.dst_ip LIKE ?4 OR n.src_ip LIKE ?4) AND (?5 = '' OR IFNULL(f.file,'') LIKE ?5)
                 ORDER BY n.c_time ASC LIMIT 3001",
            );
            if let Ok(mut stmt) = stmt_res {
                if let Ok(data) = stmt.query_map(
                    rusqlite::params![q.time_start.unwrap_or(0), q.time_end.unwrap_or(i64::MAX), like.clone().unwrap_or_default(), ip_like.clone().unwrap_or_default(), user_like.clone().unwrap_or_default()],
                    |r| {
                        Ok(Row {
                            time: r.get::<_, i64>(0)?,
                            module: "edr",
                            batch: id.clone(),
                            batch_name: name.clone(),
                            kind: "网络外联".into(),
                            desc: format!("{}:{}", r.get::<_, String>(1)?, r.get::<_, String>(2)?),
                            actor: r.get::<_, String>(4)?,
                            summary: format!("外联 {}:{}（进程 {}）", r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(4)?),
                        })
                    },
                ) {
                    let mut n = 0usize;
                    for row in data.flatten() {
                        n += 1;
                        if n > 3000 { *truncated.entry("edr").or_insert(0u64) += 1; break; }
                        rows.push(row);
                    }
                }
            }
            // ② DNS 请求
            let stmt_res = conn.prepare(
                "SELECT CAST(d.c_time AS INTEGER)/1000, IFNULL(d.name,''), IFNULL(d.results,''), IFNULL(f.file,'')
                 FROM dns_operator d
                 LEFT JOIN processes p ON p.hash = d.src_hash
                 LEFT JOIN files f ON f.hash = p.p_path_hash
                 WHERE CAST(d.c_time AS INTEGER) > 0 AND (?1 = 0 OR CAST(d.c_time AS INTEGER)/1000 >= ?1) AND (?2 = 9223372036854775807 OR CAST(d.c_time AS INTEGER)/1000 <= ?2)
                   AND (?3 = '' OR d.name LIKE ?3 OR IFNULL(d.results,'') LIKE ?3 OR IFNULL(f.file,'') LIKE ?3)
                   AND (?4 = '' OR IFNULL(d.results,'') LIKE ?4) AND (?5 = '' OR IFNULL(f.file,'') LIKE ?5)
                 ORDER BY d.c_time ASC LIMIT 3001",
            );
            if let Ok(mut stmt) = stmt_res {
                if let Ok(data) = stmt.query_map(
                    rusqlite::params![q.time_start.unwrap_or(0), q.time_end.unwrap_or(i64::MAX), like.clone().unwrap_or_default(), ip_like.clone().unwrap_or_default(), user_like.clone().unwrap_or_default()],
                    |r| {
                        Ok(Row {
                            time: r.get::<_, i64>(0)?,
                            module: "edr",
                            batch: id.clone(),
                            batch_name: name.clone(),
                            kind: "DNS 请求".into(),
                            desc: r.get::<_, String>(1)?.clone(),
                            actor: r.get::<_, String>(3)?,
                            summary: format!("解析 {} → {}", r.get::<_, String>(1)?, r.get::<_, String>(2)?),
                        })
                    },
                ) {
                    let mut n = 0usize;
                    for row in data.flatten() {
                        n += 1;
                        if n > 3000 { *truncated.entry("edr").or_insert(0u64) += 1; break; }
                        rows.push(row);
                    }
                }
            }
            // ③ 进程创建（processes_create × 进程路径 × 父进程路径）
            let stmt_res = conn.prepare(
                "SELECT CAST(pc.c_time AS INTEGER)/1000, IFNULL(fd.file,''), IFNULL(fsp.file,'')
                 FROM processes_create pc
                 LEFT JOIN processes pd ON pd.hash = pc.des_hash
                 LEFT JOIN files fd ON fd.hash = pd.p_path_hash
                 LEFT JOIN processes pp ON pp.hash = pc.src_hash
                 LEFT JOIN files fsp ON fsp.hash = pp.p_path_hash
                 WHERE CAST(pc.c_time AS INTEGER) > 0 AND (?1 = 0 OR CAST(pc.c_time AS INTEGER)/1000 >= ?1) AND (?2 = 9223372036854775807 OR CAST(pc.c_time AS INTEGER)/1000 <= ?2)
                   AND (?3 = '' OR IFNULL(fd.file,'') LIKE ?3) AND (?4 = '') AND (?5 = '' OR IFNULL(fd.file,'') LIKE ?5)
                 ORDER BY pc.c_time ASC LIMIT 3001",
            );
            if let Ok(mut stmt) = stmt_res {
                if let Ok(data) = stmt.query_map(
                    rusqlite::params![q.time_start.unwrap_or(0), q.time_end.unwrap_or(i64::MAX), like.clone().unwrap_or_default(), ip_like.clone().unwrap_or_default(), user_like.clone().unwrap_or_default()],
                    |r| {
                        let child = r.get::<_, String>(1)?;
                        let parent = r.get::<_, String>(2)?;
                        Ok(Row {
                            time: r.get::<_, i64>(0)?,
                            module: "edr",
                            batch: id.clone(),
                            batch_name: name.clone(),
                            kind: "进程创建".into(),
                            desc: child.clone(),
                            actor: child.clone(),
                            summary: format!("创建 {child}（父 {parent}）"),
                        })
                    },
                ) {
                    let mut n = 0usize;
                    for row in data.flatten() {
                        n += 1;
                        if n > 3000 { *truncated.entry("edr").or_insert(0u64) += 1; break; }
                        rows.push(row);
                    }
                }
            }
            // ④ 计划任务创建
            let stmt_res = conn.prepare(
                "SELECT CAST(c_time AS INTEGER)/1000, IFNULL(name,''), IFNULL(path,'')
                 FROM schtask_create
                 WHERE CAST(c_time AS INTEGER) > 0 AND (?1 = 0 OR CAST(c_time AS INTEGER)/1000 >= ?1) AND (?2 = 9223372036854775807 OR CAST(c_time AS INTEGER)/1000 <= ?2)
                   AND (?3 = '' OR name LIKE ?3 OR IFNULL(path,'') LIKE ?3) AND (?4 = '') AND (?5 = '' OR IFNULL(path,'') LIKE ?5)
                 ORDER BY c_time ASC LIMIT 3001",
            );
            if let Ok(mut stmt) = stmt_res {
                if let Ok(data) = stmt.query_map(
                    rusqlite::params![q.time_start.unwrap_or(0), q.time_end.unwrap_or(i64::MAX), like.clone().unwrap_or_default(), ip_like.clone().unwrap_or_default(), user_like.clone().unwrap_or_default()],
                    |r| {
                        let tname = r.get::<_, String>(1)?;
                        let tpath = r.get::<_, String>(2)?;
                        Ok(Row {
                            time: r.get::<_, i64>(0)?,
                            module: "edr",
                            batch: id.clone(),
                            batch_name: name.clone(),
                            kind: "计划任务创建".into(),
                            desc: tname.clone(),
                            actor: tpath.clone(),
                            summary: format!("新建计划任务 {tname} → {tpath}"),
                        })
                    },
                ) {
                    let mut n = 0usize;
                    for row in data.flatten() {
                        n += 1;
                        if n > 3000 { *truncated.entry("edr").or_insert(0u64) += 1; break; }
                        rows.push(row);
                    }
                }
            }
        }
    }

    // 去重 (time, actor, summary) + 时间升序
    rows.sort_by(|a, b| a.time.cmp(&b.time).then(a.module.cmp(b.module)));
    rows.dedup_by(|a, b| a.time == b.time && a.actor == b.actor && a.summary == b.summary && a.module == b.module);
    let total = rows.len() as i64;
    let page = page.max(1);
    let data: Vec<Value> = rows
        .iter()
        .skip(((page - 1) * per_page) as usize)
        .take(per_page as usize)
        .map(|r| json!({
            "time": r.time, "module": r.module, "batchId": r.batch, "batchName": r.batch_name,
            "kind": r.kind, "desc": r.desc, "actor": r.actor, "summary": r.summary,
        }))
        .collect();
    let undated_count: u64 = undated.values().copied().sum();
    json!({ "total": total, "page": page, "perPage": per_page, "scanned": scanned, "truncated": truncated, "undated": undated, "undatedCount": undated_count, "data": data })
}

fn batches(sub: &str, only: &[String]) -> Vec<(String, String, std::path::PathBuf)> {
    let root = crate::data_dir().join(sub);
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(&root) else {
        return out;
    };
    for e in entries.filter_map(|e| e.ok()) {
        let dir = e.path();
        if !dir.is_dir() || !dir.join("meta.json").is_file() {
            continue;
        }
        let id = e.file_name().to_string_lossy().into_owned();
        if !only.is_empty() && !only.iter().any(|x| *x == id) {
            continue;
        }
        let name = std::fs::read(dir.join("meta.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|m| m["name"].as_str().map(String::from))
            .unwrap_or_else(|| id.clone());
        out.push((id, name, dir));
    }
    out
}

/// Windows 事件 ID → 语义时间标签（timestamp_desc 等价物；高频高价值事件优先）
fn win_label(eid: i64) -> &'static str {
    match eid {
        4624 => "登录成功",
        4625 => "登录失败",
        4648 => "显式凭据登录",
        4672 => "特权登录",
        4688 => "进程创建",
        4720 => "账户创建",
        4726 => "账户删除",
        4740 => "账户锁定",
        7045 => "服务安装",
        1102 => "日志清除",
        1149 => "RDP 连接",
        4104 => "PowerShell 脚本",
        18456 => "MSSQL 登录失败",
        _ => "Windows 事件",
    }
}

fn db_label(kind: &str) -> &'static str {
    match kind {
        "auth_failed" => "认证失败",
        "connect" | "connection" => "连接",
        "query" | "statement" => "语句执行",
        "command" => "命令",
        "listener_error" => "监听失败",
        "listener_connect" => "监听连接",
        "alert_ora" => "数据库告警",
        "evidence_file" => "证据文件",
        _ => "数据库事件",
    }
}

/// 跳转路由（前端行点击 → 对应视图预填；time/ip 随行携带）
pub fn module_route(module: &str) -> &'static str {
    match module {
        "middleware" => "/middleware",
        "windows" => "/windows",
        "linux" => "/linux",
        "database" => "/database",
        "memory" => "/memory",
        "forensics" => "/forensics",
        "edr" => "/windows", // EDR 面板在 Windows 页
        _ => "/",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn labels() {
        assert_eq!(win_label(4625), "登录失败");
        assert_eq!(win_label(7045), "服务安装");
        assert_eq!(win_label(9999), "Windows 事件");
        assert_eq!(db_label("auth_failed"), "认证失败");
    }

    /// 归并/排序/去重/语义标签：跨模块合成批次（中间件 + Windows + forensics 同窗口）
    #[test]
    fn unified_merges_and_labels() {
        // 三模块各造一批（同 ID 约定；时间错开验证排序）
        let id = "q7synthbatch1";
        let t0 = 1792830000i64; // 2026-10-24 08:20:00 UTC 附近
        // 中间件
        {
            let dir = crate::web_dir().join(id);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let conn = Connection::open(dir.join("log.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE MiddlewareAccessLog (id INTEGER PRIMARY KEY AUTOINCREMENT, 时间 INTEGER, 源IP TEXT, 源端口 INTEGER, 方法 TEXT, URI BLOB, 状态码 INTEGER, 请求大小 INTEGER, 响应大小 INTEGER, 响应耗时 INTEGER, Refer BLOB, UserAgent BLOB, 中间件类型 TEXT);
                 INSERT INTO MiddlewareAccessLog (时间, 源IP, 方法, URI, 状态码, UserAgent) VALUES
                 (1792830000, '1.2.3.4', 'GET', X'2F61646D696E', 404, X'4D6F7A696C6C61'),
                 (1792830600, '1.2.3.4', 'POST', X'2F75706C6F6164', 200, X'6375726C'),
                 (1792830600, '1.2.3.4', 'POST', X'2F75706C6F6164', 200, X'6375726C');",
            )
            .unwrap();
            std::fs::write(dir.join("meta.json"), format!(r#"{{"id":"{id}","name":"q7-mw"}}"#)).unwrap();
        }
        // Windows
        {
            let dir = crate::data_dir().join("windows").join(id);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let conn = Connection::open(dir.join("win.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE windows_event (id INTEGER PRIMARY KEY AUTOINCREMENT, source_file TEXT, record_id INTEGER, time INTEGER, event_id INTEGER, provider TEXT, channel TEXT, level INTEGER, computer TEXT, login_type INTEGER, user TEXT, ip TEXT, data_json TEXT, summary TEXT);
                 INSERT INTO windows_event (time, event_id, ip, user, summary) VALUES
                 (1792831200, 4625, '1.2.3.4', 'admin', '登录失败 admin ip=1.2.3.4'),
                 (0, 0, '1.2.3.4', 'admin', '⚠ WMI 订阅无时间行');",
            )
            .unwrap();
            std::fs::write(dir.join("meta.json"), format!(r#"{{"id":"{id}","name":"q7-win"}}"#)).unwrap();
        }
        // forensics
        {
            let dir = crate::services::forensics::forensics_dir().join(id);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let conn = Connection::open(dir.join("forensics.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE forensics_event (id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER, desc_kind TEXT, source TEXT, parser TEXT, message TEXT, hostname TEXT, username TEXT, extra TEXT);
                 INSERT INTO forensics_event (time, desc_kind, parser, message, hostname) VALUES
                 (1792831800, 'Content Modification Time', 'filestat', 'File: C:\\Users\\pub\\ghost.exe', 'PC-1');",
            )
            .unwrap();
            std::fs::write(dir.join("meta.json"), format!(r#"{{"id":"{id}","name":"q7-fs"}}"#)).unwrap();
        }
        // EDR（E7）：c_time 毫秒 → 秒；四源中 net + schtask 两源入轴断言
        {
            let dir = crate::services::edr::import::edr_dir().join(id);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let conn = Connection::open(dir.join("edr.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE net_connect_operator (id INTEGER PRIMARY KEY AUTOINCREMENT, src_hash TEXT, dst_ip TEXT, dst_port TEXT, src_ip TEXT, c_time TEXT);
                 CREATE TABLE processes (hash TEXT, pid TEXT, p_path_hash TEXT);
                 CREATE TABLE files (hash TEXT, file TEXT, file_name TEXT);
                 CREATE TABLE schtask_create (id INTEGER PRIMARY KEY AUTOINCREMENT, src_hash TEXT, name TEXT, path TEXT, c_time TEXT);
                 INSERT INTO files VALUES ('-200', 'C:/Users/admin/AppData/Lenovo/LenovoAICCLoader.exe', 'lenovoaiccloader.exe');
                 INSERT INTO processes VALUES ('h2', '15380', '-200');
                 INSERT INTO net_connect_operator (src_hash, dst_ip, dst_port, src_ip, c_time) VALUES ('h2', '45.151.74.183', '443', '172.20.10.2', '1792832400986');
                 INSERT INTO schtask_create (src_hash, name, path, c_time) VALUES ('h2', 'Bad Task', 'C:/Users/admin/x.exe', '1792832500000');",
            )
            .unwrap();
            std::fs::write(dir.join("meta.json"), format!(r#"{{"id":"{id}","name":"q7-edr"}}"#)).unwrap();
        }
        let _ = t0;

        // 全部模块归并：时间升序、语义标签正确、去重（中间件重复 POST 行只留 1 条）
        let r = unified(&TimelineQuery { batch_ids: vec![id.to_string()], ..Default::default() }, 1, 50);
        assert_eq!(r["undatedCount"].as_u64(), Some(1), "应上报被排除的无时间事件条数：{r}");
        assert_eq!(r["undated"]["windows"].as_u64(), Some(1), "应按模块上报无时间事件：{r}");
        assert!(r["scanned"]["middleware"].as_u64().unwrap_or(0) >= 1, "{}", r["scanned"]);
        let data = r["data"].as_array().unwrap();
        let times: Vec<i64> = data.iter().filter_map(|x| x["time"].as_i64()).collect();
        let mut sorted = times.clone();
        sorted.sort();
        assert_eq!(times, sorted, "归并后应按时间升序：{data:?}");
        // 语义标签
        assert!(data.iter().any(|x| x["module"] == "middleware" && x["kind"] == "异常请求"), "{data:?}");
        assert!(data.iter().any(|x| x["module"] == "middleware" && x["kind"] == "Web 写入"), "{data:?}");
        assert!(data.iter().any(|x| x["module"] == "windows" && x["kind"] == "登录失败"), "{data:?}");
        assert!(data.iter().any(|x| x["module"] == "forensics" && x["kind"] == "Content Modification Time"), "timestamp_desc 应透传：{data:?}");
        // EDR：网络外联入轴（毫秒 1792832400986 → 秒 1792832400）+ 进程路径归因
        let edr_net = data.iter().find(|x| x["module"] == "edr" && x["kind"] == "网络外联")
            .expect("EDR 网络外联应入轴");
        assert_eq!(edr_net["time"].as_i64().unwrap(), 1792832400, "毫秒应换算为秒：{edr_net:?}");
        assert!(edr_net["summary"].as_str().unwrap().contains("45.151.74.183"));
        assert!(edr_net["summary"].as_str().unwrap().contains("LenovoAICCLoader"));
        assert!(data.iter().any(|x| x["module"] == "edr" && x["kind"] == "计划任务创建"), "{data:?}");
        // EDR 模块过滤 + 缺表降级（旧批次无行为表不报错）
        let r4 = unified(&TimelineQuery { modules: vec!["edr".into()], batch_ids: vec![id.to_string()], ..Default::default() }, 1, 50);
        assert!(r4["data"].as_array().unwrap().iter().all(|x| x["module"] == "edr"));
        let r5 = unified(&TimelineQuery { ip: Some("45.151.74.183".into()), batch_ids: vec![id.to_string()], ..Default::default() }, 1, 50);
        assert!(r5["data"].as_array().unwrap().iter().any(|x| x["module"] == "edr"), "按 IP 过滤应命中 EDR 外联行：{}", r5["data"]);
        // 去重：同 (time, actor, summary, module) 的重复 POST 行合并
        let posts = data.iter().filter(|x| x["kind"] == "Web 写入").count();
        assert_eq!(posts, 1, "重复行应去重：{data:?}");

        // 模块过滤 + ip 过滤
        let r2 = unified(&TimelineQuery { modules: vec!["windows".into()], batch_ids: vec![id.to_string()], ..Default::default() }, 1, 50);
        assert!(r2["data"].as_array().unwrap().iter().all(|x| x["module"] == "windows"));
        let r3 = unified(&TimelineQuery { ip: Some("9.9.9.9".into()), batch_ids: vec![id.to_string()], ..Default::default() }, 1, 50);
        assert_eq!(r3["total"], 0, "无匹配 IP 应为空");

        // 收尾
        let _ = std::fs::remove_dir_all(crate::web_dir().join(id));
        let _ = std::fs::remove_dir_all(crate::data_dir().join("windows").join(id));
        let _ = std::fs::remove_dir_all(crate::services::forensics::forensics_dir().join(id));
        let _ = std::fs::remove_dir_all(crate::services::edr::import::edr_dir().join(id));
    }
}
