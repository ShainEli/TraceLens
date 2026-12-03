use anyhow::{anyhow, bail, Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use std::{
    ffi::OsStr,
    fs,
    path::{Component, Path},
};
use tracelens_core::services::{
    database, diff, edr, fileline, health, linux, middleware, risk, snapshot, tlsc, trace, windows,
};

#[derive(Clone, Copy)]
enum Module {
    Windows,
    Linux,
    Middleware,
    Database,
    Edr,
}

impl Module {
    fn locate(self, batch: &Path, kind: &str) -> Result<snapshot::Source> {
        match self {
            Self::Windows => windows::artifacts::snapshot_source(batch, kind),
            Self::Linux => linux::artifacts::snapshot_source(batch, kind),
            _ => bail!("模块不支持工件快照"),
        }
    }

    fn process_tree(self, batch: &Path) -> Result<Value> {
        match self {
            Self::Windows => windows::artifacts::process_tree(batch),
            Self::Linux => {
                linux::artifacts::process_tree(&linux::artifacts::inspection_root(batch))
            }
            _ => bail!("模块不支持进程树"),
        }
    }

    fn sqlite(self, batch: &Path, query: impl FnOnce(&Connection) -> Result<Value>) -> Value {
        self.sqlite_response(batch, |conn| {
            query(conn).map(|data| response("ready", None, data))
        })
    }

    fn sqlite_response(
        self,
        batch: &Path,
        query: impl FnOnce(&Connection) -> Result<Value>,
    ) -> Value {
        let database = batch.join(self.database());
        match fs::symlink_metadata(&database) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return response("unavailable", None, Value::Null);
            }
            _ => {}
        }
        let result = relative_file(batch, &database)
            .and_then(|_| {
                Ok(Connection::open_with_flags(
                    &database,
                    OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?)
            })
            .and_then(|connection| query(&connection));
        result.unwrap_or_else(|_| response("corrupt", None, Value::Null))
    }

    fn database(self) -> &'static str {
        match self {
            Self::Windows => "win.db",
            Self::Linux => "linux.db",
            Self::Middleware => "log.db",
            Self::Database => "db.db",
            Self::Edr => "edr.db",
        }
    }
}

pub(super) fn run(
    module: &OsStr,
    batch: &Path,
    operation: &OsStr,
    request: &Path,
) -> Result<Value> {
    let module = match module.to_str() {
        Some("windows") => Module::Windows,
        Some("linux") => Module::Linux,
        Some("middleware") => Module::Middleware,
        Some("database" | "db") => Module::Database,
        Some("edr") => Module::Edr,
        _ => bail!("未知工作台模块"),
    };
    let batch = batch.canonicalize().context("工作台批次目录不可用")?;
    if !batch.is_dir() {
        bail!("工作台批次路径必须为目录");
    }
    let args = read_request(request)?;
    match (module, operation.to_str()) {
        (_, Some("scoped_trace")) => scoped_trace(&args),
        (_, Some("health" | "risk")) => {
            governance(module, &batch, operation == "risk", &args)
        }
        (Module::Windows, Some("stats")) => {
            Ok(module.sqlite(&batch, |conn| Ok(windows::query::stats(conn)?)))
        }
        (Module::Linux, Some("stats")) => {
            Ok(module.sqlite(&batch, |conn| Ok(linux::query::stats(conn)?)))
        }
        (Module::Middleware, Some("stats")) => {
            Ok(module.sqlite(&batch, |conn| Ok(middleware::query::dashboard_stats(conn)?)))
        }
        (Module::Middleware, Some("time_range")) => Ok(module.sqlite(&batch, |conn| {
            Ok(middleware::query::time_range_analysis(conn)?)
        })),
        (Module::Middleware, Some("sessions")) => {
            let ip = optional_string(&args, "ip")?;
            let gap = if args["gapSec"].is_null() {
                300
            } else {
                integer(&args, "gapSec", 300)?
            };
            Ok(module.sqlite(&batch, |conn| middleware::session::sessions(conn, ip, gap)))
        }
        (Module::Database, Some("stats")) => {
            Ok(module.sqlite(&batch, |conn| Ok(database::query::stats(conn)?)))
        }
        (Module::Edr, Some("analysis_evidence")) => edr_analysis_evidence(module, &batch, &args),
        (Module::Database, Some("analysis_evidence")) => Ok(module.sqlite_response(&batch, |conn| {
            conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN;")?;
            let (text, rows) = database::analysis::build_evidence_on(conn)?;
            Ok(response("ready", None, json!({"markdown": cap_analysis_text(text), "rowCount": rows})))
        })),
        (Module::Middleware, Some("analysis_evidence")) => Ok(module.sqlite_response(&batch, |conn| {
            conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN;")?;
            let errors = args.get("errorTotal").map(|value| {
                value.as_i64().context("Invalid projected middleware error count")
            }).transpose()?;
            let (text, access, errors) = middleware::auto_analysis::build_evidence_on(conn, errors, true)?;
            Ok(response("ready", None, json!({"markdown": cap_analysis_text(text), "access": access, "errors": errors})))
        })),
        (Module::Edr, Some(operation @ ("dns_records" | "net_connections"))) => {
            let page = integer(&args, "page", 1)?.clamp(1, i64::MAX / 500);
            let per_page = integer(&args, "perPage", 50)?.clamp(1, 500);
            let q = optional_string(&args, "q")?.unwrap_or_default();
            let (producer, read): (&str, fn(&Connection, i64, i64, &str) -> Result<Value>) =
                if operation == "dns_records" {
                    ("dns_operator", edr::query::dns_records_with_ids)
                } else {
                    ("net_connect_operator", edr::query::net_connections_with_ids)
                };
            Ok(module.sqlite_response(&batch, |conn| {
                if !edr_has_tables(conn, &[producer, "processes", "files", "cmds"])? {
                    return Ok(response("unavailable", None, Value::Null));
                }
                let data = read(conn, page, per_page, q)?;
                Ok(response("ready", None, data))
            }))
        }
        (Module::Edr, Some("process_tree")) => Ok(module.sqlite_response(&batch, |conn| {
            if !edr_has_tables(conn, &["processes"])? {
                return Ok(response("unavailable", None, Value::Null));
            }
            if !conn.query_row("SELECT EXISTS (SELECT 1 FROM processes)", [], |row| {
                row.get::<_, bool>(0)
            })? {
                return Ok(response("empty", None, Value::Null));
            }
            Ok(response(
                "ready",
                None,
                edr::query::process_tree_with_ids(conn)?,
            ))
        })),
        (Module::Windows, Some("host_summary")) => Ok(inspect(
            &batch,
            module.locate(&batch, "system"),
            true,
            |_| windows::host_summary::summarize(&batch),
        )),
        (Module::Linux, Some("host_summary")) => Ok(module.sqlite(&batch, |conn| {
            linux::host_summary::summarize_connection(conn, &batch)
        })),
        (Module::Windows | Module::Linux, Some("process_tree")) => Ok(inspect(
            &batch,
            module.locate(&batch, "process"),
            true,
            |_| module.process_tree(&batch),
        )),
        (Module::Windows | Module::Linux, Some("ransom")) => {
            let page = integer(&args, "page", 1)?.clamp(1, i64::MAX / 500);
            let per_page = integer(&args, "perPage", 50)?.clamp(1, 500);
            let q = optional_string(&args, "q")?.unwrap_or_default();
            Ok(inspect(
                &batch,
                module.locate(&batch, "ransom"),
                q.is_empty() || matches!(module, Module::Linux),
                |path| match module {
                    Module::Windows => {
                        windows::artifacts::list(&batch, "ransom", page, per_page, q)
                    }
                    Module::Linux => linux::artifacts::ransom_notes_from(path),
                    _ => unreachable!("validated ransomware module"),
                },
            ))
        }
        (Module::Windows | Module::Linux, Some("fileline")) => {
            inspection_fileline(module, &batch, &args)
        }
        (Module::Windows | Module::Linux, Some("diff_batches")) => {
            inspection_diff(module, &batch, &args)
        }
        (Module::Windows, Some("artifact")) => {
            let kind = kind(&args, module)?;
            let page = integer(&args, "page", 1)?.clamp(1, i64::MAX / 500);
            let per_page = integer(&args, "perPage", 50)?.clamp(1, 500);
            let q = args
                .get("q")
                .map(|q| q.as_str().ok_or_else(|| anyhow!("无效的工件筛选")))
                .transpose()?
                .unwrap_or_default();
            Ok(inspect(
                &batch,
                module.locate(&batch, kind),
                q.is_empty(),
                |_| windows::artifacts::list(&batch, kind, page, per_page, q),
            ))
        }
        (Module::Windows | Module::Linux, Some("artifact_source")) => {
            let kind = kind(&args, module)?;
            let mut result = inspect(&batch, module.locate(&batch, kind), true, |path| {
                match (module, kind) {
                    (_, "process") => module.process_tree(&batch),
                    (Module::Windows, _) => windows::artifacts::list(&batch, kind, 1, 1, ""),
                    (Module::Linux, "system") => {
                        path.map(linux_host_source).unwrap_or(Ok(Value::Null))
                    }
                    (Module::Linux, "ransom") => linux::artifacts::ransom_notes_from(path),
                    _ => unreachable!("validated artifact kind"),
                }
            });
            result["data"] = Value::Null;
            Ok(result)
        }
        _ => bail!("未知工作台操作"),
    }
}

fn scoped_trace(args: &Value) -> Result<Value> {
    use std::collections::BTreeSet;
    use trace::engine::{TraceBatch, TraceQuery};

    let supplied = args["batches"].as_array().context("缺少已授权批次清单")?;
    anyhow::ensure!(supplied.len() <= 40, "超出溯源批次范围");
    let mut opened = Vec::with_capacity(supplied.len());
    let mut identifiers = BTreeSet::new();
    for batch in supplied {
        let (module, sub) = match batch["module"].as_str() {
            Some("windows") => (Module::Windows, "windows"),
            Some("linux") => (Module::Linux, "linux"),
            Some("middleware") => (Module::Middleware, "web"),
            Some("database") => (Module::Database, "db"),
            Some("edr") => (Module::Edr, "edr"),
            _ => bail!("无效的溯源模块"),
        };
        let id = batch["batchId"].as_str()
            .filter(|id| !id.is_empty() && id.len() <= 64
                && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
            .context("无效的溯源批次编号")?;
        anyhow::ensure!(identifiers.insert((sub, id)), "重复的溯源批次");
        let name = batch["name"].as_str().unwrap_or(id);
        let directory = Path::new(batch["directory"].as_str().context("未指定溯源批次目录")?).canonicalize()?;
        let database = directory.join(module.database());
        anyhow::ensure!(local_governance_file(&directory, &database) == "ready", "无法读取溯源批次数据库");
        for suffix in ["-shm", "-wal", "-journal"] {
            let filename = format!("{}{suffix}", module.database());
            anyhow::ensure!(local_governance_file(&directory, &directory.join(filename)) != "corrupt", "无效数据库辅助文件");
        }
        for path in match module {
            Module::Windows => &["snapshots/win_ransom.jsonl"][..],
            Module::Linux => &["manifest.json", "meta.json"][..],
            _ => &[][..],
        } {
            anyhow::ensure!(local_governance_file(&directory, &directory.join(path)) != "corrupt", "无效溯源工件");
        }
        let conn = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN")?;
        opened.push((sub, id, name, directory, conn));
    }
    let inputs: Vec<TraceBatch<'_>> = opened.iter().map(|(sub, id, name, dir, conn)| TraceBatch {
        sub, id, name, dir, connection: conn,
    }).collect();
    let query = TraceQuery {
        module: None,
        batch_id: None,
        attack_time: args["attackTime"].as_i64().context("无效的溯源时间")?,
        window_hours: args["windowHours"].as_i64().unwrap_or(12),
    };
    let config = optional_string(args, "configDb")?.map(Path::new);
    if let Some(config) = config {
        anyhow::ensure!(fs::symlink_metadata(config)?.is_file(), "无法读取溯源规则快照");
    }
    Ok(response("ready", None, trace::engine::analyze_scoped(&query, &inputs, config)?))
}

fn inspection_fileline(module: Module, batch: &Path, args: &Value) -> Result<Value> {
    let id = optional_string(args, "batchId")?
        .or_else(|| batch.file_name().and_then(OsStr::to_str))
        .filter(|id| !id.is_empty() && id.len() <= 128)
        .ok_or_else(|| anyhow!("批次 ID 无效"))?;
    let event_override = optional_string(args, "eventDb")?;
    let (events, event_status) = open_inspection_db(module, batch, event_override);
    let edr_override = optional_string(args, "edrDb")?;
    let (edr, edr_status) = if edr_override.is_some() {
        open_inspection_db(Module::Edr, batch, edr_override)
    } else {
        (None, "unavailable")
    };
    if event_status == "corrupt" || edr_status == "corrupt" {
        return Ok(response("corrupt", None, Value::Null));
    }
    if event_override.is_some() && events.is_none() || edr_override.is_some() && edr.is_none() {
        return Ok(response("unavailable", None, Value::Null));
    }
    let ransom = inspection_snapshot(module, batch, "ransom");
    let data = fileline::inspection_timeline(
        module.key(),
        id,
        events.as_ref(),
        ransom.path.as_deref(),
        edr.as_ref(),
    )?;
    let status = if data["items"].as_array().is_some_and(Vec::is_empty) {
        "empty"
    } else {
        "ready"
    };
    Ok(response(status, None, data))
}

fn inspection_diff(module: Module, batch: &Path, args: &Value) -> Result<Value> {
    let other = optional_string(args, "otherDir")?.ok_or_else(|| anyhow!("缺少批次 B 目录"))?;
    let other = Path::new(other)
        .canonicalize()
        .context("批次 B 目录不可用")?;
    if !other.is_dir() {
        bail!("批次 B 路径必须为目录");
    }
    let (event_a, status_a) = open_inspection_db(module, batch, optional_string(args, "eventDb")?);
    let (event_b, status_b) =
        open_inspection_db(module, &other, optional_string(args, "otherEventDb")?);
    let side = |root, events, status| diff::InspectionSide {
        dir: root,
        events,
        event_status: status,
        snapshots: if matches!(module, Module::Windows) {
            ["process", "service"]
                .into_iter()
                .map(|kind| (kind, inspection_snapshot(module, root, kind)))
                .collect()
        } else {
            Default::default()
        },
    };
    let a = side(batch, event_a.as_ref(), status_a);
    let b = side(&other, event_b.as_ref(), status_b);
    Ok(response(
        "ready",
        None,
        diff::inspection_diff(module.key(), &a, &b)?,
    ))
}

impl Module {
    fn key(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::Middleware => "middleware",
            Self::Database => "database",
            Self::Edr => "edr",
        }
    }
}

fn governance(module: Module, batch: &Path, scan: bool, args: &Value) -> Result<Value> {
    let id = optional_string(args, "batchId")?
        .filter(|id| !id.is_empty() && id.len() <= 64
            && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
        .ok_or_else(|| anyhow!("无效的批次编号"))?;
    let metadata = if let Some(meta) = args.get("meta") {
        meta.clone()
    } else {
        let path = batch.join("meta.json");
        match local_governance_file(batch, &path) {
            "ready" => match read_request(&path) {
                Ok(meta) => meta,
                Err(_) => return Ok(response("corrupt", None, Value::Null)),
            },
            status => return Ok(response(status, None, Value::Null)),
        }
    };
    if !metadata.is_object() {
        return Ok(response("corrupt", None, Value::Null));
    }
    if !scan {
        let signals = health::signals(module.key(), &metadata);
        let malformed = ["files", "unknownCodes"].iter().any(|key| {
            metadata.get(*key).is_some_and(|value| !value.is_array() && !value.is_null())
        });
        let status = if malformed {
            "corrupt"
        } else if !signals.is_empty() || ["files", "unknownCodes", "warnings"].iter().any(|key| {
            metadata.get(*key).is_some_and(Value::is_array)
        }) || metadata.pointer("/integrity/mismatched").is_some_and(Value::is_array) {
            "ready"
        } else {
            "unavailable"
        };
        let ok = (status == "ready").then_some(signals.is_empty());
        return Ok(response(status, None, json!({
            "module": module.key(), "batchId": id, "name": metadata["name"],
            "ok": ok, "signals": signals,
        })));
    }

    let database = batch.join(module.database());
    let status = local_governance_file(batch, &database);
    if status != "ready" {
        return Ok(response(status, None, Value::Null));
    }
    // The trace engine reads these optional adjacent files on host risk scans. Keep them
    // within the authorized batch just like its SQLite file.
    let optional_evidence: &[&str] = match module {
        Module::Windows => &["snapshots/win_ransom.jsonl"],
        Module::Linux => &["manifest.json", "meta.json"],
        _ => &[],
    };
    if optional_evidence.iter().any(|path| local_governance_file(batch, &batch.join(path)) == "corrupt") {
        return Ok(response("corrupt", None, Value::Null));
    }
    let config = optional_string(args, "configDb")?.map(Path::new);
    if config.is_some_and(|path| !fs::symlink_metadata(path).is_ok_and(|m| m.is_file())) {
        return Ok(response("corrupt", None, Value::Null));
    }
    let patterns: Vec<String> = args.get("adoptedPatterns").map(|value| {
        serde_json::from_value(value.clone()).context("无效的启用中间件规则")
    }).transpose()?.unwrap_or_default();
    match risk::calculate_batch(module.key(), id, batch, &metadata, config, &patterns) {
        Ok(data) => Ok(response("ready", None, data)),
        Err(_) => Ok(response("corrupt", None, Value::Null)),
    }
}

fn local_governance_file(batch: &Path, path: &Path) -> &'static str {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => "unavailable",
        Ok(metadata) if metadata.is_file() && relative_file(batch, path).is_ok() => "ready",
        _ => "corrupt",
    }
}

fn open_inspection_db(
    module: Module,
    root: &Path,
    override_path: Option<&str>,
) -> (Option<Connection>, &'static str) {
    let path = override_path
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            root.join(match module {
                Module::Windows => "win.db",
                Module::Linux => "linux.db",
                Module::Edr => "edr.db",
                _ => unreachable!("inspection database module"),
            })
        });
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return (None, "unavailable"),
        Ok(metadata) if metadata.is_file() => {}
        _ => return (None, "corrupt"),
    }
    if override_path.is_none() && relative_file(root, &path).is_err() {
        return (None, "corrupt");
    }
    let input = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).and_then(
        |connection| {
            connection.query_row("PRAGMA schema_version", [], |row| row.get::<_, i64>(0))?;
            Ok(connection)
        },
    );
    match input {
        Ok(connection) => (Some(connection), "ready"),
        Err(_) => (None, "corrupt"),
    }
}

fn inspection_snapshot(module: Module, batch: &Path, kind: &str) -> diff::InspectionSnapshot {
    use snapshot::Source;
    let status = match module.locate(batch, kind) {
        Ok(Source::Present(path)) => match verified_snapshot_path(batch, &path) {
            Ok(relative) => {
                return diff::InspectionSnapshot {
                    status: "ready",
                    path: Some(path),
                    relative: Some(relative),
                }
            }
            Err(_) => "corrupt",
        },
        Ok(Source::Empty) => "empty",
        Ok(Source::Unavailable) => "unavailable",
        Ok(Source::Missing) => "missing",
        Err(_) => "corrupt",
    };
    diff::InspectionSnapshot {
        status,
        path: None,
        relative: None,
    }
}

fn edr_has_tables(conn: &Connection, tables: &[&str]) -> rusqlite::Result<bool> {
    let mut exists = conn.prepare_cached(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
    )?;
    for &table in tables {
        if !exists.query_row([table], |row| row.get::<_, bool>(0))? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn cap_analysis_text(mut text: String) -> String {
    if text.len() > 96 * 1024 {
        let suffix = "\n\n（本地证据已按输入字节上限截断）\n";
        let limit = 96 * 1024 - suffix.len();
        let end = text.as_bytes()[..limit]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .unwrap_or(0);
        text.truncate(end);
        text.push_str(suffix);
    }
    text
}

fn edr_analysis_evidence(module: Module, batch: &Path, args: &Value) -> Result<Value> {
    // A legacy SQLite sidecar is not part of a frozen standalone evidence snapshot.
    if ["edr.db-wal", "edr.db-shm", "edr.db-journal"]
        .iter()
        .any(|name| fs::symlink_metadata(batch.join(name)).is_ok())
    {
        return Ok(response("corrupt", None, Value::Null));
    }
    Ok(module.sqlite_response(batch, |conn| {
        conn.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN;")?;
        let tables: i64 = conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )?;
        if tables > 4096 {
            return Ok(response("unavailable", None, Value::Null));
        }
        let counts = args.get("tableCounts").cloned();
        let (evidence, text) = edr::analysis::local_evidence_from_connection(conn, counts)?;
        let rows = evidence["tableCounts"]
            .as_array()
            .context("EDR table counts unavailable")?
            .iter()
            .map(|table| table["rows"].as_u64().context("Invalid EDR table count"))
            .try_fold(0_u64, |total, value| {
                total.checked_add(value?).context("EDR table count overflow")
            })?;
        Ok(response("ready", None, json!({"markdown": cap_analysis_text(text), "rowCount": rows})))
    }))
}

fn read_request(path: &Path) -> Result<Value> {
    let args: Value =
        serde_json::from_reader(fs::File::open(path)?).context("工作台请求 JSON 无效")?;
    if !args.is_object() {
        bail!("工作台请求必须为 JSON 对象");
    }
    Ok(args)
}

fn optional_string<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>> {
    args.get(key)
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| anyhow!("无效的文本参数：{key}"))
        })
        .transpose()
}

pub(super) fn compile_template(path: &Path) -> Result<Value> {
    use middleware::format_compiler;

    let request = read_request(path)?;
    let template =
        optional_string(&request, "template")?.ok_or_else(|| anyhow!("缺少日志格式模板"))?;
    let family = optional_string(&request, "family")?;
    let compiled = format_compiler::compile(template, family).map_err(|error| anyhow!(error))?;
    let preview =
        format_compiler::preview_sample(template, family).map_err(|error| anyhow!(error))?;
    let mut result = json!({"pattern": compiled.pattern, "timeFormat": compiled.time_format,
        "middlewareType": compiled.middleware_type, "warnings": compiled.warnings,
        "previewSample": preview});
    let lines = request["sampleLines"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|line| !line.trim().is_empty())
        .take(10)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if !lines.is_empty() {
        let (hit, total) = format_compiler::trial_parse(&compiled, &lines);
        result["sampleParseRate"] =
            json!({"hit": hit, "total": total, "rate": hit as f64 / total as f64});
    }
    Ok(result)
}

fn kind(args: &Value, module: Module) -> Result<&str> {
    let kind = args["kind"]
        .as_str()
        .ok_or_else(|| anyhow!("缺少工件类别"))?;
    if matches!(kind, "process" | "system" | "ransom")
        || matches!(module, Module::Windows) && matches!(kind, "network" | "service" | "browser")
    {
        return Ok(kind);
    }
    bail!("未知工件类别")
}

fn integer(args: &Value, key: &str, default: i64) -> Result<i64> {
    args.get(key)
        .map(|value| value.as_i64().ok_or_else(|| anyhow!("无效的分页参数")))
        .unwrap_or(Ok(default))
}

fn response(status: &str, path: Option<&str>, data: Value) -> Value {
    json!({"status": status, "sourcePath": path, "data": data})
}

fn inspect(
    batch: &Path,
    source: Result<snapshot::Source>,
    empty_result: bool,
    read: impl FnOnce(Option<&Path>) -> Result<Value>,
) -> Value {
    use snapshot::Source;
    let path = match source {
        Ok(Source::Present(path)) => path,
        Ok(Source::Empty) => return response("empty", None, read(None).unwrap_or(Value::Null)),
        Ok(Source::Unavailable) => {
            return response("unavailable", None, read(None).unwrap_or(Value::Null))
        }
        Ok(Source::Missing) => return response("missing", None, Value::Null),
        Err(_) => return response("corrupt", None, Value::Null),
    };
    let Ok(relative) = verified_snapshot_path(batch, &path) else {
        return response("corrupt", None, Value::Null);
    };
    let (status, data) = match read(Some(&path)) {
        Ok(data) if empty_result && data["total"].as_u64() == Some(0) => ("empty", data),
        Ok(data) => ("ready", data),
        Err(error) if error.downcast_ref::<snapshot::Empty>().is_some() => ("empty", Value::Null),
        Err(_) => ("corrupt", Value::Null),
    };
    response(status, Some(&relative), data)
}

fn verified_snapshot_path(batch: &Path, path: &Path) -> Result<String> {
    let relative = relative_file(batch, path)?;
    if let Some(manifest) = tlsc::manifest_of(batch).filter(|manifest| {
        manifest["schemaVersion"] == 1
            && matches!(
                manifest["eventsFile"].as_str(),
                Some("windows.ndjson" | "linux.ndjson")
            )
    }) {
        if !manifest["evidenceFiles"]
            .as_array()
            .is_some_and(|files| files.iter().any(|file| file == &relative))
        {
            bail!("证据路径未登记");
        }
    }
    Ok(relative)
}

fn relative_file(batch: &Path, file: &Path) -> Result<String> {
    let relative = file.strip_prefix(batch)?;
    let mut current = batch.to_path_buf();
    let mut parts = Vec::new();
    for component in relative.components() {
        let Component::Normal(segment) = component else {
            bail!("无效的证据路径");
        };
        let segment = segment
            .to_str()
            .filter(|s| !s.contains(['\\', ':']))
            .ok_or_else(|| anyhow!("无效的证据路径"))?;
        current.push(segment);
        if fs::symlink_metadata(&current)?.file_type().is_symlink() {
            bail!("证据路径包含符号链接");
        }
        parts.push(segment);
    }
    if parts.is_empty()
        || !fs::metadata(&current)?.is_file()
        || !current.canonicalize()?.starts_with(batch)
    {
        bail!("证据文件不可用");
    }
    Ok(parts.join("/"))
}

fn linux_host_source(path: &Path) -> Result<Value> {
    if path.file_name() == Some(OsStr::new("ln_host.jsonl")) {
        let text = fs::read_to_string(path)?;
        let mut rows = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .peekable();
        if rows.peek().is_none() {
            return Ok(json!({"total": 0}));
        }
        if !rows.any(|line| {
            serde_json::from_str::<Value>(line).is_ok_and(|row| row["data"].is_object())
        }) {
            bail!("无效的主机快照");
        }
        return Ok(Value::Null);
    }
    let text = middleware::detector::decode_bytes(&fs::read(path)?);
    let document: Value = serde_json::from_str(&text)?;
    let rows = document["HostInfo"]
        .as_array()
        .ok_or_else(|| anyhow!("无效的主机快照"))?;
    Ok(json!({"total": rows.len()}))
}
