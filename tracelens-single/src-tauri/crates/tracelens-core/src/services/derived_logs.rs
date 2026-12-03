//! 主机包内日志按内容认领，一次导入派生；不依赖采集器厂商或包内固定路径。
use serde_json::{json, Value};
use std::{io::Read, path::PathBuf};

pub(super) fn classify(
    files: &[PathBuf],
    rules: &[crate::services::middleware::parser::MatchedRule],
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    use crate::services::{database, middleware};
    let mut web = Vec::new();
    let mut db = Vec::new();
    for file in files {
        let fname = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if matches!(
            file.extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str(),
            "db" | "sqlite" | "db3" | "evtx" | "linux" | "jsonl"
        ) || fname == "manifest.json"
        {
            continue;
        }
        let mut sample = Vec::new();
        let Ok(f) = std::fs::File::open(file) else {
            continue;
        };
        if f.take(256 * 1024).read_to_end(&mut sample).is_err() || sample.contains(&0) {
            continue;
        }
        let text = middleware::detector::decode_bytes(&sample);
        let path = file
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let middleware_dir = [
            "raw_middleware/",
            "raw/middleware/",
            "/nginx/",
            "/apache",
            "/httpd/",
            "/tomcat",
            "/jboss",
            "/weblogic",
        ]
        .iter()
        .any(|p| path.contains(p));
        if database::parsers::pick(fname, &text).is_some() {
            db.push(file.clone());
        } else if middleware::detector::detect(rules, &text).is_some()
            || middleware::heuristic::try_plan(&text.lines().map(str::to_owned).collect::<Vec<_>>())
                .is_some()
            || middleware_dir && !middleware::error_scan::scan(file, fname).is_empty()
        {
            web.push(file.clone());
        }
    }
    (web, db)
}

pub fn derive(
    files: &[PathBuf],
    name: &str,
    reports: &mut Vec<Value>,
    extra: Vec<crate::services::database::parsers::DatabaseEvent>,
) -> (Option<Value>, Option<Value>) {
    use crate::services::{database, middleware};
    let rules = middleware::detector::load_enabled_rules().unwrap_or_default();
    let (web, db) = classify(files, &rules);
    let mut run = |module: &str, result: anyhow::Result<Value>| match result {
        Ok(meta) => {
            reports.push(json!({"file": format!("包内{module}日志"), "type": format!("{module}-derived"), "batch": meta["id"]}));
            Some(meta["id"].clone())
        }
        Err(e) => {
            reports.push(json!({"file": format!("包内{module}日志"), "type": "derive-failed", "note": format!("派生失败：{e:#}")}));
            None
        }
    };
    let web_id = if web.is_empty() {
        None
    } else {
        run(
            "middleware",
            middleware::upload::derive_batch(&web, &format!("{name}·middleware")),
        )
    };
    let db_id = if db.is_empty() && extra.is_empty() {
        None
    } else {
        run(
            "database",
            database::upload::derive_batch(&db, extra, &format!("{name}·database")),
        )
    };
    (web_id, db_id)
}
