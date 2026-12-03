//! EDR 数据导入（json2sqlite 思路）：
//! 已知源表（processes/cmds/files/file_desc/dns_operator/net_connect_operator）按固定结构建表；
//! 未知 JSON 数组走通用回退（列名取键并集，清洗为安全标识符）。
//! 批次落盘 data/edr/<uuid>/edr.db + meta.json；导入期 PRAGMA 优化与其他模块同款。

use anyhow::{anyhow, Context, Result};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::services::middleware::{archive, detector};

const MAX_UPLOAD: u64 = 4 * 1024 * 1024 * 1024;
const INSERT_CHUNK: usize = 5000;

pub fn edr_dir() -> PathBuf {
    crate::data_dir().join("edr")
}

/// 已知表：表名 →（签名列：判表用，键覆盖 ≥2/3；导入列：建表与取值用，缺失键置 NULL）。
/// E 线 E1：导入列从最小集扩展到全画像列（md5/sha256/签名/伪装标志/首见等），TLSC edr.json
/// 采集端本就 SELECT * 全行输出，扩展后自动受益；旧批次缺列由查询侧降级（PRAGMA 探测）。
static KNOWN_TABLES: &[(&str, &[&str], &[&str])] = &[
    (
        "processes",
        &["hash", "pid", "p_path_hash"],
        &[
            "hash", "pid", "p_guid", "p_path_hash", "md5", "sha256", "cmd_hash", "dir_hash",
            "user_hash", "proc_time", "signature", "sign_status", "file_src_type",
            "icon_spoof_flag", "file_hide_flag", "object_oriname", "proc_file_ctime",
            "user", "group", "euid", "fuid", "gfuid", "path_permit",
        ],
    ),
    ("cmds", &["hash", "cmd_line"], &["hash", "cmd_line"]),
    ("files", &["hash", "file", "file_name"], &["hash", "file", "file_name"]),
    ("file_desc", &["hash", "file_des"], &["hash", "file_des"]),
    (
        "dns_operator",
        // 签名用表独有列（name/results）：若含 src_hash 会与 net 行交叉误抢（src_hash+c_time 即 2/3）
        &["name", "results", "c_time"],
        &["src_hash", "name", "status", "results", "c_time"],
    ),
    (
        "net_connect_operator",
        &["dst_ip", "dst_port", "c_time"],
        &["src_hash", "dst_ip", "dst_port", "src_ip", "src_port", "proto", "c_time"],
    ),
];

/// 行为表族（E1）：进程创建/退出/注入、计划任务、账户、服务、模块/驱动加载、WMI、
/// 以及全部 `*_operator` 操作流水（需含 c_time 列——file_stream_operator 等无时间表自然排除）。
/// 静态关联表 users（hash→user，进程用户归因）单列。通用拷贝：全列 TEXT。
static BEHAVIOR_TABLES: &[&str] = &[
    "processes_create", "process_exit", "process_inject", "schtask_create",
    "account_create", "account_logon", "service_create", "service_update",
    "service_delete", "module_load", "driver_load", "wmi_bindings", "wmi_consumers",
    "wmifilters",
];
static STATIC_TABLES: &[&str] = &["users"];

fn is_behavior_table(name: &str, has_c_time: bool) -> bool {
    has_c_time && (name.ends_with("_operator") || BEHAVIOR_TABLES.contains(&name))
}

/// 依据数组首条记录的键集合判定已知表（签名列需覆盖 ≥2/3 且 ≥2 个）
fn detect_table(items: &[Value]) -> Option<(&'static str, &'static [&'static str])> {
    let keys: Vec<String> = items
        .iter()
        .filter_map(|v| v.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()))
        .next()
        .unwrap_or_default();
    for (name, sig, cols) in KNOWN_TABLES {
        let hit = sig.iter().filter(|c| keys.iter().any(|k| k.eq_ignore_ascii_case(c))).count();
        if hit * 3 >= sig.len() * 2 && hit >= 2 {
            return Some((name, cols));
        }
    }
    None
}

/// 未知键 → 安全列名（中文/特殊字符折叠为 _）
fn safe_col(k: &str) -> String {
    let mut out = String::new();
    for ch in k.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.chars().next().unwrap_or('0').is_ascii_digit() {
        format!("c_{out}")
    } else {
        out
    }
}

fn val_to_sql(v: &Value) -> rusqlite::types::Value {
    match v {
        Value::Null => rusqlite::types::Value::Null,
        Value::Bool(b) => rusqlite::types::Value::Integer(*b as i64),
        Value::Number(n) => n
            .as_i64()
            .map(rusqlite::types::Value::Integer)
            .or_else(|| n.as_f64().map(rusqlite::types::Value::Real))
            .unwrap_or(rusqlite::types::Value::Null),
        Value::String(s) => rusqlite::types::Value::Text(s.clone()),
        other => rusqlite::types::Value::Text(other.to_string()),
    }
}

pub(super) fn create_for_import(batch_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(batch_dir.join("edr.db"))?;
    conn.execute_batch(
        "PRAGMA journal_mode=OFF;
         PRAGMA synchronous=OFF;
         PRAGMA cache_size=-2621440;
         PRAGMA temp_store=MEMORY;",
    )?;
    Ok(conn)
}

fn insert_rows(conn: &mut Connection, table: &str, cols: &[String], rows: &[Vec<rusqlite::types::Value>]) -> Result<()> {
    let tx = conn.transaction()?;
    {
        let placeholders = cols.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        let columns = cols.iter().map(|c| quote_ident(c)).collect::<Vec<_>>().join(",");
        let sql = format!("INSERT INTO {} ({columns}) VALUES ({placeholders})", quote_ident(table));
        let mut stmt = tx.prepare(&sql)?;
        for r in rows {
            stmt.execute(rusqlite::params_from_iter(r.iter()))?;
        }
    }
    tx.commit()?;
    Ok(())
}

// ---------- E1：SQLite 原库直读（认领靠表结构签名，不靠文件名） ----------

pub(super) fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn is_sqlite_db(path: &Path) -> bool {
    let mut buf = [0u8; 16];
    match std::fs::File::open(path).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut buf)) {
        Ok(()) => buf == *b"SQLite format 3\0",
        Err(_) => false,
    }
}

fn open_ro(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("打开 SQLite 失败 {}", path.display()))?;
    conn.execute_batch("PRAGMA busy_timeout=10000;")?;
    Ok(conn)
}

/// 源库用户表清单：name → 列名列表
fn src_tables(conn: &Connection) -> Result<Vec<(String, Vec<String>)>> {
    let names: Vec<String> = {
        let mut stmt =
            conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")?;
        let v = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
        v
    };
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({})", quote_ident(&n)))?;
        let cols = stmt.query_map([], |r| r.get::<_, String>(1))?.collect::<Result<Vec<_>, _>>()?;
        out.push((n, cols));
    }
    Ok(out)
}

/// 签名命中数：已知表名存在且源列覆盖签名列 ≥2 个
fn known_hits(tables: &[(String, Vec<String>)]) -> Vec<&'static str> {
    KNOWN_TABLES
        .iter()
        .filter(|(name, sig, _)| {
            tables.iter().any(|(t, cols)| {
                t == name && sig.iter().filter(|c| cols.iter().any(|x| x.eq_ignore_ascii_case(c))).count() >= 2
            })
        })
        .map(|(name, _, _)| *name)
        .collect()
}

/// db 认领（纯只读旁路）：≥2 张已知表签名命中，或 1 张 ∈ {net/dns_operator}（表名高度特异）
pub fn db_claim(path: &Path) -> bool {
    if !is_sqlite_db(path) {
        return false;
    }
    let Ok(conn) = open_ro(path) else { return false };
    let Ok(tables) = src_tables(&conn) else { return false };
    let hits = known_hits(&tables);
    hits.len() >= 2
        || (hits.len() == 1 && (hits[0] == "net_connect_operator" || hits[0] == "dns_operator"))
}

/// 从源库拷贝一张表（列交集；分块事务）。目标表须已按 cols 建好。
fn copy_table(dst: &mut Connection, src: &Connection, table: &str, cols: &[String]) -> Result<u64> {
    let sel = cols.iter().map(|c| quote_ident(c)).collect::<Vec<_>>().join(",");
    let mut stmt = src.prepare(&format!("SELECT {sel} FROM {}", quote_ident(table)))?;
    let ncols = cols.len();
    let mut count = 0u64;
    let mut chunk: Vec<Vec<rusqlite::types::Value>> = Vec::with_capacity(INSERT_CHUNK);
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let mut v = Vec::with_capacity(ncols);
        for i in 0..ncols {
            let vr = row.get_ref(i)?;
            v.push(rusqlite::types::Value::from(vr));
        }
        chunk.push(v);
        count += 1;
        if chunk.len() >= INSERT_CHUNK {
            insert_rows(dst, table, cols, &chunk)?;
            chunk.clear();
        }
    }
    if !chunk.is_empty() {
        insert_rows(dst, table, cols, &chunk)?;
    }
    Ok(count)
}

fn ensure_table(conn: &Connection, table: &str, cols: &[String]) -> Result<()> {
    let col_defs = cols
        .iter()
        .map(|c| format!("{} TEXT", quote_ident(c)))
        .collect::<Vec<_>>()
        .join(",");
    conn.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS {} (id INTEGER PRIMARY KEY AUTOINCREMENT, {col_defs});",
        quote_ident(table)
    ))?;
    Ok(())
}

/// 源库整库导入结果：表行数清单、跳过表名、已知表是否导入≥1
type DbImportResult = (Vec<(String, u64)>, Vec<String>, bool);

/// 源库整库导入：已知表按扩展列集、行为表族/静态表全列、其余跳过（记 skipped 清单）。
/// 列名恒为源库合法标识符，不做清洗。
fn import_db(dst: &mut Connection, src_path: &Path) -> Result<DbImportResult> {
    let src = open_ro(src_path)?;
    let tables = src_tables(&src)?;
    let hits = known_hits(&tables);
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let mut known_imported = false;
    for (t, cols) in &tables {
        let tl = t.to_ascii_lowercase();
        if let Some((name, _, import_cols)) = KNOWN_TABLES.iter().find(|(n, _, _)| *n == tl) {
            let want: Vec<String> = import_cols
                .iter()
                .filter(|c| cols.iter().any(|x| x.eq_ignore_ascii_case(c)))
                .map(|s| s.to_string())
                .collect();
            if want.is_empty() {
                skipped.push(t.clone());
                continue;
            }
            ensure_table(dst, name, &want)?;
            let n = copy_table(dst, &src, name, &want)?;
            out.push((name.to_string(), n));
            if hits.contains(name) {
                known_imported = true;
            }
        } else if is_behavior_table(&tl, cols.iter().any(|c| c.eq_ignore_ascii_case("c_time")))
            || STATIC_TABLES.contains(&tl.as_str())
        {
            // 源表自带的 id 自增列与目标表 id 主键重名——剔除（行序由拷贝顺序保留）
            let want: Vec<String> = cols.iter().filter(|c| !c.eq_ignore_ascii_case("id")).cloned().collect();
            if want.is_empty() {
                skipped.push(t.clone());
                continue;
            }
            ensure_table(dst, &tl, &want)?;
            let n = copy_table(dst, &src, &tl, &want)?;
            out.push((tl.clone(), n));
        } else {
            skipped.push(t.clone());
        }
    }
    Ok((out, skipped, known_imported))
}

/// 单个 JSON 数组 → 表；返回 (表名, 行数)
fn import_array(conn: &mut Connection, items: &[Value], fallback_name: &str) -> Result<(String, u64)> {
    if items.is_empty() {
        return Ok((fallback_name.to_string(), 0));
    }
    // 列：已知表用固定列；通用表用键并集（保持出现顺序，前 64 列）
    let (table, cols): (String, Vec<String>) = match detect_table(items) {
        Some((name, cols)) => (name.to_string(), cols.iter().map(|s| s.to_string()).collect()),
        None => {
            let mut cols: Vec<String> = Vec::new();
            for it in items.iter().take(200) {
                if let Some(o) = it.as_object() {
                    for k in o.keys() {
                        let c = safe_col(k);
                        if !cols.contains(&c) && cols.len() < 64 {
                            cols.push(c);
                        }
                    }
                }
            }
            // GA-D5：回退表名加 gen_ 前缀（防与已知源表名冲突）；列全空则跳过该数组（建表语句会语法错）
            (format!("gen_{}", safe_col(fallback_name)), cols)
        }
    };
    if cols.is_empty() {
        log::warn!("edr 通用表 {fallback_name} 无可用列，跳过导入");
        return Ok((format!("gen_{}", safe_col(fallback_name)), 0));
    }

    ensure_table(conn, &table, &cols)?;

    let mut count = 0u64;
    let mut chunk: Vec<Vec<rusqlite::types::Value>> = Vec::with_capacity(INSERT_CHUNK);
    for it in items {
        let obj = it.as_object();
        let row: Vec<rusqlite::types::Value> = cols
            .iter()
            .map(|c| {
                // 已知表按大小写不敏感取键；通用表列名可能被清洗过，先原键再清洗键
                let v = obj
                    .and_then(|o| {
                        o.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(c) || safe_col(k) == *c)
                            .map(|(_, v)| v)
                    })
                    .unwrap_or(&Value::Null);
                val_to_sql(v)
            })
            .collect();
        chunk.push(row);
        count += 1;
        if chunk.len() >= INSERT_CHUNK {
            insert_rows(conn, &table, &cols, &chunk)?;
            chunk.clear();
        }
    }
    if !chunk.is_empty() {
        insert_rows(conn, &table, &cols, &chunk)?;
    }
    Ok((table, count))
}

/// E2：上传目录内嵌 EDR SQLite 原库探测派生（Windows/Linux 一包多库 v2，纯旁路认领）。
/// 逐文件表签名 db_claim，命中即建独立 EDR 批次；file_reports 增 edr-derived 条目。返回批次 ID。
pub fn derive_from_embedded_db<F: FnMut(&str, u32, &str)>(
    all_files: &[PathBuf],
    file_reports: &mut Vec<Value>,
    mut emit: F,
) -> Option<String> {
    for p in all_files {
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(ext.as_str(), "db" | "sqlite" | "db3") {
            continue;
        }
        if !db_claim(p) {
            continue;
        }
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("?").to_string();
        emit("derive", 95, "检测到 EDR 行为库（SQLite 表签名认领），正在派生 EDR 批次");
        match process(p.to_string_lossy().as_ref(), |_, _, _| {}) {
            Ok(s) => {
                if let Some(id) = s.get("id").and_then(Value::as_str) {
                    file_reports.push(json!({
                        "file": fname, "type": "edr-derived",
                        "events": s.get("totalRows").cloned().unwrap_or(json!(0)),
                    }));
                    return Some(id.to_string());
                }
            }
            Err(e) => log::warn!("内嵌 EDR db（{fname}）派生失败：{e:#}"),
        }
    }
    None
}

/// 上传编排：zip/gz/json → 逐文件导入；返回批次摘要
pub fn process<F: FnMut(&str, u32, &str)>(src_path: &str, mut emit: F) -> Result<Value> {
    let src = Path::new(src_path);
    let ext = validate_source(src)?;
    let orig_name = source_name(src);
    let batch_id = uuid::Uuid::new_v4().simple().to_string();
    let batch_dir = edr_dir().join(&batch_id);
    std::fs::create_dir_all(&batch_dir)?;
    let batch_guard = crate::services::BatchDirGuard::new(batch_dir.clone());

    emit("decompress", 5, &format!("正在处理 {orig_name}"));
    let mut all_files = extract(src, &ext, &batch_dir)?;
    // Keep an input named edr.db eligible as SQLite while reserving the destination name.
    if let Some(orig) = all_files.iter().find(|path| {
        path.parent() == Some(batch_dir.as_path()) && source_name(path).eq_ignore_ascii_case("edr.db")
    }).cloned() {
        let mut renamed = batch_dir.join("edr.source.db");
        let mut suffix = 1;
        while renamed.exists() || ["-wal", "-shm"].iter().any(|suffix| sqlite_companion(&renamed, suffix).exists()) {
            renamed = batch_dir.join(format!("edr.source.{suffix}.db"));
            suffix += 1;
        }
        for path in &mut all_files {
            let target = if *path == orig {
                Some(renamed.clone())
            } else {
                ["-wal", "-shm"].iter().find(|suffix| *path == sqlite_companion(&orig, suffix))
                    .map(|suffix| sqlite_companion(&renamed, suffix))
            };
            if let Some(target) = target {
                std::fs::rename(&*path, &target)?;
                *path = target;
            }
        }
    }

    let mut conn = create_for_import(&batch_dir)?;
    let (file_reports, total_rows) = import_files(&mut conn, &all_files, &mut emit, None)?;
    emit("index", 92, "正在建立索引");
    // Index failures for tables outside the imported schema are expected.
    for stmt in [
        "CREATE INDEX IF NOT EXISTS idx_procs_hash ON processes(hash)",
        "CREATE INDEX IF NOT EXISTS idx_files_hash ON files(hash)",
        "CREATE INDEX IF NOT EXISTS idx_cmds_hash ON cmds(hash)",
        "CREATE INDEX IF NOT EXISTS idx_dns_src ON dns_operator(src_hash)",
        "CREATE INDEX IF NOT EXISTS idx_net_src ON net_connect_operator(src_hash)",
        "ANALYZE",
    ] {
        if let Err(e) = conn.execute(stmt, []) {
            log::warn!("edr 收尾语句失败（未知结构批次属预期）：{stmt}：{e}");
        }
    }
    for pragma in ["PRAGMA journal_mode=DELETE", "PRAGMA synchronous=NORMAL"] {
        if let Err(e) = conn.execute(pragma, []) {
            log::warn!("edr 收尾 PRAGMA 失败：{pragma}：{e}");
        }
    }
    let (min_t, max_t) = time_range(&conn);
    drop(conn);

    let summary = json!({
        "id": batch_id,
        "name": orig_name,
        "uploadedAt": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "files": file_reports.into_iter().map(|(_, report)| report).collect::<Vec<_>>(),
        "totalRows": total_rows,
        "timeRange": [min_t, max_t],
    });
    std::fs::write(batch_dir.join("meta.json"), serde_json::to_vec_pretty(&summary)?)?;
    emit("done", 100, &format!("完成：导入 {total_rows} 行"));
    log::info!("EDR 上传完成：{orig_name} → 批次 {batch_id}（{total_rows} 行）");
    batch_guard.commit();
    Ok(summary)
}

pub(super) fn validate_source(src: &Path) -> Result<String> {
    let meta = std::fs::metadata(src).with_context(|| format!("读取上传文件失败 {}", src.display()))?;
    if !meta.is_file() {
        return Err(anyhow!("不是普通文件：{}", src.display()));
    }
    if meta.len() > MAX_UPLOAD {
        return Err(anyhow!("文件超过 4GB 上限"));
    }
    Ok(src
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default())
}

pub(super) fn source_name(path: &Path) -> &str {
    path.file_name().and_then(|name| name.to_str()).unwrap_or("upload")
}

pub(super) fn extract(src: &Path, ext: &str, dest: &Path) -> Result<Vec<PathBuf>> {
    match ext {
        "zip" | "gz" => archive::extract(src, dest),
        "json" | "db" | "sqlite" | "db3" => Ok(vec![archive::copy_plain(src, dest)?]),
        _ => Err(anyhow!("不支持的文件类型 .{ext}（支持 zip/gz/json/db）")),
    }
}

pub(super) type TrackRows<'a> = dyn FnMut(&Connection, &Path, &str, u64) -> Result<()> + 'a;

pub(super) struct ExportInput<'a> {
    pub staging: &'a Path,
    pub track_rows: &'a mut TrackRows<'a>,
}

pub(super) fn import_files(
    conn: &mut Connection,
    all_files: &[PathBuf],
    emit: &mut dyn FnMut(&str, u32, &str),
    mut export: Option<ExportInput<'_>>,
) -> Result<(Vec<(PathBuf, Value)>, u64)> {
    let by_ext = |want: &[&str]| -> Vec<PathBuf> {
        all_files
            .iter()
            .filter(|p| {
                p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| want.iter().any(|w| e.eq_ignore_ascii_case(w)))
                    .unwrap_or(false)
            })
            .cloned()
            .collect()
    };
    let json_files = by_ext(&["json"]);
    let db_files = by_ext(&["db", "sqlite", "db3"]);
    if json_files.is_empty() && db_files.is_empty() {
        return Err(anyhow!("未找到 .json 或 SQLite .db 数据文件"));
    }

    let mut file_reports = Vec::new();
    let mut total_rows: u64 = 0;

    // E1：SQLite 原库优先直读（表结构签名认领）；与 JSON 内已知表重复时跳过 JSON 侧防双份
    let mut known_from_db = false;
    let total_inputs = db_files.len() + json_files.len();
    for (i, f) in db_files.iter().enumerate() {
        let fname = f.file_name().and_then(|n| n.to_str()).unwrap_or("?").to_string();
        let base = 10 + (80 * i as u32) / total_inputs.max(1) as u32;
        emit("parse", base, &format!("正在导入 {fname}"));
        if !is_sqlite_db(f) {
            if export.is_some() {
                return Err(anyhow!("非 SQLite 文件（或读取失败）：{fname}"));
            }
            file_reports.push((f.clone(), json!({ "file": fname, "type": "sqlite", "note": "非 SQLite 文件（或读取失败），已跳过" })));
            continue;
        }
        let imported = if let Some(export) = &export {
            import_export_db(conn, f, export.staging)
        } else {
            import_db(conn, f)
        };
        match imported {
            Ok((tables, skipped, known)) => {
                known_from_db |= known;
                if let Some(export) = &mut export {
                    for (table, n) in &tables {
                        (export.track_rows)(conn, f, table, *n)?;
                    }
                }
                let rows: u64 = tables.iter().map(|(_, n)| n).sum();
                total_rows += rows;
                file_reports.push((f.clone(), json!({
                    "file": fname, "type": "sqlite",
                    "tables": tables.iter().map(|(t, n)| json!({ "table": t, "rows": n })).collect::<Vec<_>>(),
                    "skipped": skipped,
                })));
            }
            Err(e) => {
                if export.is_some() {
                    return Err(e).with_context(|| format!("导入 {fname} 失败"));
                }
                file_reports.push((f.clone(), json!({ "file": fname, "type": "sqlite", "note": format!("导入失败：{e:#}") })));
            }
        }
    }

    for (i, f) in json_files.iter().enumerate() {
        let fname = f.file_name().and_then(|n| n.to_str()).unwrap_or("?").to_string();
        let base = 10 + (80 * (db_files.len() + i) as u32) / total_inputs.max(1) as u32;
        emit("parse", base, &format!("正在导入 {fname}"));
        // GA-D1：from_reader 流式解析（不经整文件文本缓冲）；非 UTF-8 编码 JSON（规范外但历史
        // 宽容行为）失败时回退整读+解码再解析，行为与旧路径等价
        let v: Value = match serde_json::from_reader(std::io::BufReader::new(
            std::fs::File::open(f).with_context(|| format!("读取 {fname} 失败"))?,
        )) {
            Ok(v) => v,
            Err(e) => {
                let text = detector::decode_bytes(&std::fs::read(f).with_context(|| format!("读取 {fname} 失败"))?);
                serde_json::from_str(&text).with_context(|| format!("解析 {fname} 失败（非 JSON）：{e}"))?
            }
        };
        // 兼容两种结构：顶层数组 / {"表名": [...]} 多键对象（所有权移动——旧实现整树 clone 峰值内存翻倍）
        let arrays: Vec<(String, Vec<Value>)> = match v {
            Value::Array(items) => vec![(fname.trim_end_matches(".json").to_string(), items)],
            Value::Object(o) => o
                .into_iter()
                .filter_map(|(k, x)| if let Value::Array(a) = x { Some((k, a)) } else { None })
                .collect(),
            _ => return Err(anyhow!("{fname} 既不是数组也不是对象")),
        };
        if arrays.is_empty() {
            file_reports.push((f.clone(), json!({ "file": fname, "tables": [], "note": "无数组数据" })));
            continue;
        }
        let mut tables = Vec::new();
        for (name, items) in &arrays {
            if known_from_db && detect_table(items).is_some() {
                // 已从原库导入该表，跳过 JSON 侧防重复
                continue;
            }
            let (table, n) = import_array(conn, items, name)?;
            if let Some(export) = &mut export {
                (export.track_rows)(conn, f, &table, n)?;
            }
            total_rows += n;
            tables.push(json!({ "table": table, "rows": n }));
        }
        if tables.is_empty() {
            file_reports.push((f.clone(), json!({ "file": fname, "tables": [], "note": "已知表已从 SQLite 原库导入" })));
        } else {
            file_reports.push((f.clone(), json!({ "file": fname, "tables": tables })));
        }
    }

    Ok((file_reports, total_rows))
}

fn import_export_db(conn: &mut Connection, source: &Path, staging: &Path) -> Result<DbImportResult> {
    let mut header = [0u8; 20];
    std::fs::File::open(source)?.read_exact(&mut header)?;
    if header[18] != 2 && header[19] != 2 {
        return import_db(conn, source);
    }

    // SQLite read-only connections can write WAL/SHM sidecars in the source directory.
    let scratch = staging.join("input");
    std::fs::create_dir(&scratch)?;
    let guard = crate::services::BatchDirGuard::new(scratch.clone());
    let working = scratch.join("source.db");
    std::fs::copy(source, &working)?;
    for suffix in ["-wal", "-shm"] {
        let original = sqlite_companion(source, suffix);
        if original.is_file() {
            std::fs::copy(original, sqlite_companion(&working, suffix))?;
        }
    }
    let imported = import_db(conn, &working);
    drop(guard);
    imported
}

fn sqlite_companion(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

pub(super) fn time_range(conn: &Connection) -> (i64, i64) {
    // E8：时间范围（net_connect c_time 毫秒→秒；F1 风险锚点回退与批次显示用；缺表/空表为 0）
    conn
        .query_row(
            "SELECT IFNULL(MIN(CAST(c_time AS INTEGER)),0)/1000, IFNULL(MAX(CAST(c_time AS INTEGER)),0)/1000
             FROM net_connect_operator",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .unwrap_or((0, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> crate::testutil::TempRoot {
        crate::testutil::TempRoot::new(&format!("tracelens_edr_e1_{tag}"))
    }

    /// 造一个深信服形态的源库：已知六表（含扩展列）+ 行为表族 + 静态表 + 无时间表 + 无关表
    fn make_src_db(dir: &Path) -> PathBuf {
        let p = dir.join("datasrvnew.db");
        let conn = Connection::open(&p).unwrap();
        conn.execute_batch(
            "CREATE TABLE processes (hash INTEGER PRIMARY KEY, pid INTEGER, p_path_hash INTEGER, md5 TEXT, sha256 TEXT, cmd_hash INTEGER, user_hash INTEGER, proc_time INTEGER, signature TEXT, sign_status INTEGER, icon_spoof_flag INTEGER, proc_file_ctime INTEGER);
             CREATE TABLE cmds (hash INTEGER PRIMARY KEY, cmd_line TEXT);
             CREATE TABLE files (hash INTEGER PRIMARY KEY, file TEXT, file_name TEXT);
             CREATE TABLE file_desc (hash INTEGER PRIMARY KEY, file_des TEXT);
             CREATE TABLE dns_operator (id INTEGER PRIMARY KEY, src_hash INTEGER, name TEXT, status INTEGER, results TEXT, c_time INTEGER);
             CREATE TABLE net_connect_operator (id INTEGER PRIMARY KEY, src_hash INTEGER, dst_port INTEGER, dst_ip TEXT, src_port INTEGER, src_ip TEXT, proto TEXT, c_time INTEGER);
             CREATE TABLE processes_create (id INTEGER PRIMARY KEY AUTOINCREMENT, des_hash INTEGER, src_hash INTEGER, c_time INTEGER);
             CREATE TABLE schtask_create (id INTEGER PRIMARY KEY AUTOINCREMENT, src_hash INTEGER, name TEXT, path TEXT, c_time INTEGER);
             CREATE TABLE users (hash INTEGER PRIMARY KEY, user TEXT);
             CREATE TABLE file_stream_operator (id INTEGER PRIMARY KEY, src_hash INTEGER, des_hash INTEGER, is_end INTEGER);
             CREATE TABLE db_version (id INTEGER PRIMARY KEY, version TEXT);
             INSERT INTO processes VALUES (1903818596716590165, 15380, -7992891213300827782, '6a000a4aaec9048f4762d91350a5f1cb', '8f703004', 7844769737059833146, -5519270377022095685, 1793172649076, 'Lenovo', 1, 12, 1789462945936);
             INSERT INTO files VALUES (-7992891213300827782, 'C:/Users/admin/AppData/Roaming/Lenovo/LenovoAICCLoader.exe', 'lenovoaiccloader.exe');
             INSERT INTO net_connect_operator (src_hash, dst_port, dst_ip, src_port, src_ip, proto, c_time) VALUES (1903818596716590165, 443, '45.151.74.183', 54214, '172.20.10.2', 'TCP', 1793172649986);
             INSERT INTO processes_create (des_hash, src_hash, c_time) VALUES (1903818596716590165, 777, 1793172649123);
             INSERT INTO schtask_create (src_hash, name, path, c_time) VALUES (777, 't', 'C:/x.exe', 1793172000000);
             INSERT INTO users VALUES (-5519270377022095685, 'admin');",
        )
        .unwrap();
        p
    }

    #[test]
    fn e1_db_claim_positive_and_negative() {
        let dir = tmpdir("claim");
        let src = make_src_db(&dir);
        assert!(db_claim(&src));
        // 负例：无关 SQLite（表名/列签名均不匹配）
        let other = dir.join("other.db");
        let conn = Connection::open(&other).unwrap();
        conn.execute_batch("CREATE TABLE files (a TEXT, b TEXT);").unwrap();
        drop(conn);
        assert!(!db_claim(&other));
        // 负例：非 SQLite 文件
        let txt = dir.join("x.db");
        std::fs::write(&txt, b"not a sqlite file").unwrap();
        assert!(!db_claim(&txt));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn e1_import_db_known_extended_behavior_static() {
        let dir = tmpdir("import");
        let src = make_src_db(&dir);
        let dst_dir = dir.join("batch");
        std::fs::create_dir_all(&dst_dir).unwrap();
        let mut dst = Connection::open(dst_dir.join("edr.db")).unwrap();
        let (tables, skipped, known) = import_db(&mut dst, &src).unwrap();
        assert!(known);
        let get = |t: &str| tables.iter().find(|(n, _)| n == t).map(|(_, c)| *c).unwrap_or(0);
        assert_eq!(get("net_connect_operator"), 1);
        assert_eq!(get("processes_create"), 1);
        assert_eq!(get("schtask_create"), 1);
        assert_eq!(get("users"), 1);
        // 扩展列进入目标库：processes.md5 / signature / icon_spoof_flag
        let (md5, sig, spoof): (String, String, i64) = dst
            .query_row("SELECT md5, signature, CAST(icon_spoof_flag AS INTEGER) FROM processes", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(md5, "6a000a4aaec9048f4762d91350a5f1cb");
        assert_eq!(sig, "Lenovo");
        assert_eq!(spoof, 12);
        // 无 c_time 的 file_stream_operator 与无关 db_version 均不入
        assert!(skipped.iter().any(|s| s == "file_stream_operator"));
        assert!(skipped.iter().any(|s| s == "db_version"));
        let has = |t: &str| {
            dst.query_row("SELECT COUNT(*) FROM sqlite_master WHERE name=?1", [t], |r| r.get::<_, i64>(0))
                .unwrap()
                > 0
        };
        assert!(!has("file_stream_operator"));
        assert!(!has("db_version"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
