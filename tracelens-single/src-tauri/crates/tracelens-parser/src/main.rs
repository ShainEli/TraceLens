use anyhow::{anyhow, bail, Result};
use serde_json::json;
use std::{ffi::OsStr, io::Write, path::Path};
use tracelens_core::services::{database, edr, linux, middleware, windows};

mod workbench;

const USAGE: &str = "用法: tracelens-parser <windows|linux|middleware|database|edr> <上传文件> <新输出目录> [中间件规则快照]\n\
                      tracelens-parser workbench <windows|linux|middleware|database|edr> <批次目录> <操作> <请求 JSON 文件>\n\
                      tracelens-parser middleware-template <请求 JSON 文件>";

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.as_slice() == [OsStr::new("--help")] {
        println!("{USAGE}");
        return Ok(());
    }
    if let [command, module, batch, operation, request] = args.as_slice() {
        if command == "workbench" {
            let result = workbench::run(module, Path::new(batch), operation, Path::new(request))?;
            writeln!(std::io::stdout().lock(), "{result}")?;
            return Ok(());
        }
    }
    if let [command, request] = args.as_slice() {
        if command == "middleware-template" {
            let result = workbench::compile_template(Path::new(request))?;
            writeln!(std::io::stdout().lock(), "{result}")?;
            return Ok(());
        }
    }
    let (module, input, output, snapshot) = match args.as_slice() {
        [module, input, output] => (module, input, output, None),
        [module, input, output, snapshot] if module == "middleware" => {
            (module, input, output, Some(Path::new(snapshot)))
        }
        _ => bail!("{USAGE}"),
    };
    let export: fn(&str, &Path, _) -> Result<()> = match module.to_str() {
        Some("windows") => windows::normalize::export,
        Some("linux") => linux::normalize::export,
        Some("middleware") => middleware::normalize::export,
        Some("database") => database::normalize::export,
        Some("edr") => edr::normalize::export,
        _ => bail!("{USAGE}"),
    };
    let input = input
        .to_str()
        .ok_or_else(|| anyhow!("上传路径必须为 UTF-8"))?;
    let mut stdout = std::io::stdout().lock();
    let progress = |stage: &str, percent, message: &str| {
        // Progress is best-effort. The exit status and manifest describe completion.
        let _ = writeln!(
            stdout,
            "{}",
            json!({"stage": stage, "percent": percent, "message": message})
        );
    };
    if let Some(snapshot) = snapshot {
        middleware::normalize::export_snapshot(input, Path::new(output), snapshot, progress)?;
    } else {
        export(input, Path::new(output), progress)?;
    }
    let _ = writeln!(
        stdout,
        "{}",
        json!({"stage": "done", "percent": 100, "message": "解析完成"})
    );
    Ok(())
}

struct StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            eprintln!("{}: {}", record.level(), record.args());
        }
    }

    fn flush(&self) {}
}

fn main() -> std::process::ExitCode {
    if log::set_logger(&StderrLogger).is_ok() {
        log::set_max_level(log::LevelFilter::Warn);
    }
    if let Err(error) = run() {
        eprintln!("{error:#}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
