//! ln_oracle：Oracle 数据库取证（M17）。
//! 流程：探测（/etc/oratab、ORACLE_HOME/BASE 环境、ora_pmon/tnslsnr 进程）→
//! 原件保全（listener.log / alert_*.log / *.aud，raw/oracle/，sha256 入 manifest）→
//! sqlplus 库内结构化取证（近 30 天代码对象 / 危险源码 / 调度任务 / 账户，竖线自拼规避 NLS 对齐漂移）。
//! 降级语义：未装 → empty；无 sqlplus / 非 root 且无 oracle 用户 / 查询失败 → 原件仍采，库内部分标 degraded。

use anyhow::Result;
use serde_json::json;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use tl_core::{Category, Collector, Ctx, Outcome, ShardWriter};
use walkdir::WalkDir;

pub struct OracleCollector;

/// listener/alert 各自最多保全数（多实例止损）
const MAX_PER_KIND: usize = 20;
/// 审计文件上限
const MAX_AUD: usize = 500;
/// 单文件保全上限 2GB
const MAX_FILE: u64 = 2 * 1024 * 1024 * 1024;
/// walkdir 深度止损
const MAX_DEPTH: usize = 8;

impl Collector for OracleCollector {
    fn id(&self) -> &'static str {
        "ln_oracle"
    }

    fn category(&self) -> Category {
        Category::Snapshots
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        run_oracle(ctx, out, false)
    }
}

pub struct OracleQueryCollector;
impl Collector for OracleQueryCollector {
    fn id(&self) -> &'static str {
        "ln_oracle"
    }
    fn category(&self) -> Category {
        Category::Snapshots
    }
    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        run_oracle(ctx, out, true)
    }
}

fn run_oracle(ctx: &Ctx, out: &mut ShardWriter, query: bool) -> Result<Outcome> {
    // ---- 探测 ----
    let oratab = ctx.read_string("etc/oratab");
    let env_home = std::env::var("ORACLE_HOME").ok().filter(|s| !s.is_empty());
    let env_base = std::env::var("ORACLE_BASE").ok().filter(|s| !s.is_empty());
    let oracle_proc = has_oracle_process(ctx);

    // diag 候选根（ORACLE_BASE/diag 优先；oratab 行解析 home 推 base；adump 在 base/admin/<db>/adump）
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut instances = Vec::<(String, PathBuf)>::new();
    if let Some(b) = &env_base {
        roots.push(ctx.path(b).join("diag"));
        roots.push(ctx.path(b).join("admin"));
    }
    if let Some(h) = &env_home {
        roots.push(ctx.path(h).join("diag"));
        roots.push(ctx.path(h).join("network").join("log"));
    }
    for line in oratab.iter().flat_map(|t| t.lines()) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 2 && !f[1].is_empty() {
            let home = ctx.path(f[1]);
            instances.push((f[0].into(), home.clone()));
            // base 约定：/u01/app/oracle/product/19c/db_1 → 上跳两级为 /u01/app/oracle
            if let Some(base) = home
                .ancestors()
                .find(|p| p.file_name().is_some_and(|n| n == "product"))
                .and_then(|p| p.parent())
            {
                roots.push(base.join("diag"));
                roots.push(base.join("admin"));
            }
            roots.push(home.join("diag"));
            roots.push(home.join("network").join("log"));
        }
    }
    roots.push(ctx.path("u01/app/oracle/diag"));
    roots.push(ctx.path("u01/app/oracle/admin"));
    roots.push(ctx.path("opt/oracle/diag"));
    roots.sort();
    roots.dedup();
    if instances.is_empty() {
        if let Some(h) = &env_home {
            instances.push((std::env::var("ORACLE_SID").unwrap_or_default(), ctx.path(h)));
        }
    }

    let installed = oratab.is_some() || env_home.is_some() || oracle_proc;

    // ---- 原件发现 ----
    let mut listeners: Vec<PathBuf> = Vec::new();
    let mut alerts: Vec<PathBuf> = Vec::new();
    let mut auds: Vec<PathBuf> = Vec::new();
    let mut found = HashSet::new();
    let mut discovery_problems = Vec::new();
    for root in &roots {
        if !root.is_dir() {
            continue;
        }
        for entry in WalkDir::new(root).max_depth(MAX_DEPTH).into_iter() {
            let e = match entry {
                Ok(e) => e,
                Err(e) => {
                    discovery_problems.push(e.to_string());
                    continue;
                }
            };
            if !e.file_type().is_file() || !found.insert(e.path().to_path_buf()) {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_lowercase();
            if name == "listener.log" && listeners.len() < MAX_PER_KIND {
                listeners.push(e.path().to_path_buf());
            } else if name.starts_with("alert_")
                && name.ends_with(".log")
                && alerts.len() < MAX_PER_KIND
            {
                alerts.push(e.path().to_path_buf());
            } else if name.ends_with(".aud") && auds.len() < MAX_AUD {
                auds.push(e.path().to_path_buf());
            } else if name == "listener.log"
                || (name.starts_with("alert_") && name.ends_with(".log"))
                || name.ends_with(".aud")
            {
                discovery_problems.push(format!("{}: Oracle 文件数量限额", e.path().display()));
            }
        }
        if listeners.len() >= MAX_PER_KIND && alerts.len() >= MAX_PER_KIND && auds.len() >= MAX_AUD
        {
            break;
        }
    }
    if !installed && listeners.is_empty() && alerts.is_empty() {
        return Ok(crate::diagnostics::outcome(0, discovery_problems)); // 未发现，不声称未安装
    }

    // ---- 原件保全（raw/oracle/，同名加序号防覆盖；超限跳过并记 degraded 理由）----
    let mut items: u64 = 0;
    let mut skipped: Vec<String> = discovery_problems;
    let mut seen_rel: HashSet<String> = HashSet::new();
    for (kind, files) in [("listener", &listeners), ("alert", &alerts), ("aud", &auds)] {
        for f in files {
            let size = std::fs::metadata(f).map(|m| m.len()).unwrap_or(0);
            if size > MAX_FILE {
                skipped.push(format!("{} 超过 2GB 跳过", f.display()));
                continue;
            }
            let base = f
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("{kind}.log"));
            let mut rel = format!("oracle/{base}");
            let mut n = 1;
            while !seen_rel.insert(rel.clone()) {
                rel = format!("oracle/{n}/{base}");
                n += 1;
            }
            match out.add_raw(f, &rel) {
                Ok(_) => items += 1,
                Err(e) => skipped.push(format!("{rel} 拷贝失败：{e}")),
            }
        }
    }

    // ---- sqlplus 库内取证（可选增强；任何失败不拖垮原件保全）----
    if query && ctx.real_root {
        if instances.is_empty() {
            skipped.push("Oracle 查询已启用，但未发现明确的 home/SID；未猜测实例".into());
        }
        for (sid, home) in instances {
            let (n, problem) = query_oracle_db(out, home.to_str(), &sid);
            items += n;
            if let Some(p) = problem {
                skipped.push(format!("SID={sid}: {p}"));
            }
        }
    } else if !ctx.real_root {
        skipped.push("非真实根（合成/复放），sqlplus 跳过".into());
    }

    if skipped.is_empty() {
        Ok(Outcome::ok(items))
    } else {
        Ok(Outcome::degraded(items, skipped.join("; ")))
    }
}

/// ora_pmon/tnslsnr 进程探测（/proc/<pid>/cmdline；合成根下无 proc → false）
fn has_oracle_process(ctx: &Ctx) -> bool {
    let Ok(rd) = std::fs::read_dir(ctx.path("proc")) else {
        return false;
    };
    for e in rd.filter_map(|e| e.ok()).take(4096) {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(b) = std::fs::read(e.path().join("cmdline")) {
            let s = String::from_utf8_lossy(&b).to_lowercase();
            if s.contains("ora_pmon") || s.contains("tnslsnr") {
                return true;
            }
        }
    }
    false
}

/// sqlplus 路径：$ORACLE_HOME/bin/sqlplus 或 PATH 上 which
fn find_sqlplus(env_home: Option<&str>) -> Option<PathBuf> {
    if let Some(h) = env_home {
        let p = Path::new(h).join("bin").join("sqlplus");
        if p.exists() {
            return Some(p);
        }
    }
    for d in ["/usr/bin", "/usr/local/bin"] {
        let p = PathBuf::from(d).join("sqlplus");
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// 竖线自拼查询（规避 NLS 列对齐漂移；平台按 `|` 分列）
const DB_QUERIES: &str = concat!(
    "set heading off feedback off pagesize 0 linesize 32767 trimspool on echo off verify off\n",
    "SELECT 'OBJ|'||owner||'|'||object_name||'|'||object_type||'|'||TO_CHAR(created,'YYYY-MM-DD HH24:MI:SS')||'|'||TO_CHAR(last_ddl_time,'YYYY-MM-DD HH24:MI:SS') FROM dba_objects WHERE object_type IN ('PROCEDURE','FUNCTION','PACKAGE','PACKAGE BODY','TRIGGER','JOB','LIBRARY','JAVA SOURCE','JAVA CLASS') AND last_ddl_time > SYSDATE-30;\n",
    "SELECT 'SRC|'||owner||'|'||name||'|'||TYPE||'|'||line||'|'||REPLACE(text,'|','~') FROM dba_source WHERE REGEXP_LIKE(UPPER(text),'RUNTIME\\.GETRUNTIME|PROCESSBUILDER|DBMS_JAVA|UTL_FILE') AND ROWNUM<=500;\n",
    "SELECT 'JOB|'||job||'|'||SUBSTR(REPLACE(what,CHR(10),' '),1,500)||'|'||TO_CHAR(last_date,'YYYY-MM-DD HH24:MI:SS') FROM dba_jobs;\n",
    "SELECT 'SJOB|'||owner||'|'||job_name||'|'||job_type||'|'||SUBSTR(REPLACE(job_action,CHR(10),' '),1,500) FROM dba_scheduler_jobs;\n",
    "SELECT 'USR|'||username||'|'||account_status||'|'||profile||'|'||TO_CHAR(created,'YYYY-MM-DD HH24:MI:SS') FROM dba_users;\n",
    "EXIT;\n",
);

/// 运行 sqlplus 并逐行映射为 TLSC 事件；返回 (行数, 降级原因)
fn query_oracle_db(
    out: &mut ShardWriter,
    env_home: Option<&str>,
    sid: &str,
) -> (u64, Option<String>) {
    let Some(sqlplus) = find_sqlplus(env_home) else {
        return (0, Some("sqlplus 不可用，库内取证跳过（原件已保全）".into()));
    };
    // Explicit opt-in, current identity only: never switch users or wait for authentication.
    let mut cmd = std::process::Command::new(&sqlplus);
    cmd.args(["-L", "-S", "/ as sysdba"]);
    if let Some(home) = env_home {
        cmd.env("ORACLE_HOME", home);
    }
    if !sid.is_empty() {
        cmd.env("ORACLE_SID", sid);
    }
    let result = match crate::command::run(
        cmd,
        std::time::Duration::from_secs(60),
        8 * 1024 * 1024,
        None,
        DB_QUERIES.as_bytes().to_vec(),
    ) {
        Ok(result) => result,
        Err(e) => return (0, Some(format!("sqlplus: {e}"))),
    };
    let text = String::from_utf8_lossy(&result.stdout);
    let command_problem = result.problem.or_else(|| {
        text.lines()
            .any(|l| l.trim_start().starts_with("ORA-") || l.trim_start().starts_with("SP2-"))
            .then(|| "SQL 部分失败（ORA/SP2），不能视为完整库内取证".into())
    });
    let mut items = 0u64;
    let mut bad = 0u32;
    for line in text.lines() {
        let line = line.trim();
        if !line.contains('|') {
            continue;
        }
        if let Err(e) = emit_db_row(out, line) {
            bad += 1;
            if bad == 1 {
                log_warn(&format!("ln_oracle 行解析失败：{e}"));
            }
            continue;
        }
        items += 1;
    }
    let degraded = if command_problem.is_some() {
        command_problem
    } else if items == 0 {
        Some("sqlplus 未返回有效库内数据（可能未装实例或权限不足，原件已保全）".to_string())
    } else if bad > 0 {
        Some(format!("{bad} 行解析失败已跳过"))
    } else {
        None
    };
    (items, degraded)
}

fn log_warn(msg: &str) {
    eprintln!("[ln_oracle] {msg}");
}

/// 竖线行 → TLSC 事件（OBJ/SRC/JOB/SJOB/USR）
fn emit_db_row(out: &mut ShardWriter, line: &str) -> Result<()> {
    let f: Vec<&str> = line.splitn(7, '|').collect();
    if f.len() < 2 {
        anyhow::bail!("字段不足：{line}");
    }
    match f[0] {
        "OBJ" if f.len() >= 6 => {
            out.emit(
                None,
                "ln_oracle.objects",
                &json!({ "owner": f[1], "name": f[2], "object_type": f[3], "created": f[4], "last_ddl_time": f[5] }),
            )?;
        }
        "SRC" if f.len() >= 6 => {
            out.emit(
                None,
                "ln_oracle.source",
                &json!({ "owner": f[1], "name": f[2], "object_type": f[3], "line": f[4], "text": f[5] }),
            )?;
        }
        "JOB" if f.len() >= 4 => {
            out.emit(
                None,
                "ln_oracle.jobs",
                &json!({ "job": f[1], "what": f[2], "last_date": f.get(3).copied().unwrap_or("") }),
            )?;
        }
        "SJOB" if f.len() >= 5 => {
            out.emit(
                None,
                "ln_oracle.jobs",
                &json!({ "owner": f[1], "job_name": f[2], "job_type": f[3], "job_action": f.get(4).copied().unwrap_or("") }),
            )?;
        }
        "USR" if f.len() >= 5 => {
            out.emit(
                None,
                "ln_oracle.users",
                &json!({ "username": f[1], "account_status": f[2], "profile": f[3], "created": f.get(4).copied().unwrap_or("") }),
            )?;
        }
        other => anyhow::bail!("未知前缀 {other}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tl_core::testutil::TempRoot;

    /// 合成 ORACLE_BASE 树：oratab + diag listener/alert + adump 审计
    #[test]
    fn synthetic_tree_raw_preserved_and_degraded_without_sqlplus() {
        let root = TempRoot::new("tl-oracle");
        let out_dir = TempRoot::new("tl-oracle-out");
        let listener = root.join("u01/app/oracle/diag/tnslsnr/db01/listener/trace/listener.log");
        let alert = root.join("u01/app/oracle/diag/rdbms/o1/o1/trace/alert_o1.log");
        let aud = root.join("u01/app/oracle/admin/o1/adump/o1_ora_1.aud");
        for p in [&listener, &alert, &aud] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        }
        std::fs::write(
            &listener,
            "19-OCT-2026 16:57:31 * (CONNECT_DATA=(SERVICE_NAME=orcl)) * establish * orcl * 0\n",
        )
        .unwrap();
        std::fs::write(
            &alert,
            "2026-10-19T17:01:00+08:00\nORA-00600: internal error\n",
        )
        .unwrap();
        std::fs::write(&aud, "AUDIT RECORD").unwrap();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(
            root.join("etc/oratab"),
            "o1:/u01/app/oracle/product/19c/db_1:N\n",
        )
        .unwrap();

        let ctx = Ctx {
            root: root.clone(),
            hostname: "db01".into(),
            since: None,
            until: None,
            full_disk: false,
            hash: false,
            real_root: false, // 合成根：sqlplus 跳过（走 degraded 分支断言）
        };
        let mut shard = ShardWriter::new(&out_dir, Category::Snapshots, "ln_oracle");
        let outcome = OracleCollector.run(&ctx, &mut shard).unwrap();
        assert_eq!(outcome.items, 3, "listener+alert+aud 三件原件");
        let reason = outcome.degraded.expect("无 sqlplus 应标 degraded");
        assert!(
            reason.contains("sqlplus") || reason.contains("合成"),
            "{reason}"
        );
        let stats = shard.finish().unwrap();
        assert_eq!(stats.len(), 3, "jsonl 零行 + 3 个 raw FileStat");
        assert!(stats.iter().all(|s| s.path.starts_with("raw/oracle/")));
        assert!(out_dir.join("raw/oracle/listener.log").exists());
        assert_eq!(stats[0].sha256.len(), 64);
    }

    /// 未装 Oracle → empty
    #[test]
    fn no_oracle_is_empty() {
        let root = TempRoot::new("tl-oracle-none");
        let out_dir = TempRoot::new("tl-oracle-none-out");
        let ctx = Ctx {
            root: root.to_path_buf(),
            hostname: "plain".into(),
            since: None,
            until: None,
            full_disk: false,
            hash: false,
            real_root: false,
        };
        let mut shard = ShardWriter::new(&out_dir, Category::Snapshots, "ln_oracle");
        let outcome = OracleCollector.run(&ctx, &mut shard).unwrap();
        assert_eq!(outcome.items, 0);
        assert!(
            outcome.degraded.is_none(),
            "未装不应 degraded（empty 语义）"
        );
    }

    /// 竖线行 → 事件映射
    #[test]
    fn db_row_emits_types() {
        let out_dir = TempRoot::new("tl-oracle-rows");
        let mut shard = ShardWriter::new(&out_dir, Category::Snapshots, "ln_oracle");
        emit_db_row(
            &mut shard,
            "OBJ|SCOTT|PWN|PROCEDURE|2026-10-19 09:00:00|2026-10-19 09:05:00",
        )
        .unwrap();
        emit_db_row(
            &mut shard,
            "SRC|SCOTT|PWN|PROCEDURE|12|Runtime.getRuntime().exec",
        )
        .unwrap();
        emit_db_row(&mut shard, "JOB|1|begin run_shell; end|2026-10-19 10:00:00").unwrap();
        emit_db_row(&mut shard, "USR|SYS|OPEN|DEFAULT|2020-01-01 00:00:00").unwrap();
        assert!(emit_db_row(&mut shard, "XXX|bad").is_err());
        drop(shard);
        let text = std::fs::read_to_string(out_dir.join("snapshots/ln_oracle.jsonl")).unwrap();
        assert!(text.contains("ln_oracle.objects") && text.contains("ln_oracle.source"));
        assert!(text.contains("ln_oracle.jobs") && text.contains("ln_oracle.users"));
    }

    #[test]
    fn schema_registered() {
        assert!(tl_core::schema::is_registered("ln_oracle.objects"));
        assert!(tl_core::schema::is_registered("ln_oracle.source"));
        assert!(tl_core::schema::is_registered("ln_oracle.jobs"));
        assert!(tl_core::schema::is_registered("ln_oracle.users"));
    }
}

#[cfg(test)]
mod optimization_tests {
    use super::*;
    use tl_core::testutil::TempRoot;
    #[test]
    fn custom_oratab_base_is_preserved_without_default_fallback() {
        let r = TempRoot::new("tl-oracle-custom");
        let file = r.join("data/app/oracle/diag/rdbms/o1/o1/trace/alert_o1.log");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::create_dir_all(r.join("etc")).unwrap();
        std::fs::write(
            r.join("etc/oratab"),
            "o1:/data/app/oracle/product/19c/db_1:N\n",
        )
        .unwrap();
        std::fs::write(&file, "ORA-00600 sample\n").unwrap();
        let mut ctx = Ctx::real("test".into());
        ctx.root = r.clone();
        ctx.real_root = false;
        let out = r.join("out");
        let mut w = ShardWriter::new(&out, Category::Snapshots, "ln_oracle");
        let result = OracleCollector.run(&ctx, &mut w).unwrap();
        assert_eq!(result.items, 1);
        assert_eq!(w.finish().unwrap().len(), 1);
    }
    #[test]
    #[cfg(unix)]
    fn sqlplus_stdin_identity_and_partial_error_are_visible() {
        use std::os::unix::fs::PermissionsExt;
        let r = TempRoot::new("tl-oracle-command");
        std::fs::create_dir_all(r.join("bin")).unwrap();
        let exe = r.join("bin/sqlplus");
        std::fs::write(&exe,"#!/bin/sh\n[ \"$ORACLE_SID\" = o1 ] || exit 9\ncat > \"$ORACLE_HOME/input.sql\"\nprintf '%s\\n' 'USR|SYS|OPEN|DEFAULT|2020-01-01' 'ORA-01031: denied'\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut w = ShardWriter::new(&r.join("out"), Category::Snapshots, "ln_oracle");
        let (n, error) = query_oracle_db(&mut w, r.to_str(), "o1");
        assert_eq!(n, 1);
        assert!(error.unwrap().contains("部分失败"));
        assert!(std::fs::read_to_string(r.join("input.sql"))
            .unwrap()
            .contains("SELECT"));
        assert_eq!(w.finish().unwrap()[0].lines, 1);
    }
}
