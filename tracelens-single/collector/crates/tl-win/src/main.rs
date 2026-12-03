//! getlogs（TL-Collector Windows 端）：应急响应日志采集，输出 TLSC v1 包。
//! 只读、零网络；evtx 事件经 raw/evtx 渠道副本交给 TraceLens 既有 evtx 解析链路。

mod evtx;

use serde_json::json;
use tl_core::manifest::{CollectorStat, FileStat, HostInfo, Manifest, RunInfo, Status, ToolInfo};
use tl_core::runner::run_all;
use tl_core::timefmt;
use tl_core::Ctx;
use tl_win::collectors;
use tl_win::syshelp;

struct Args {
    out: String,
    since: Option<i64>,
    until: Option<i64>,
    only: Option<Vec<String>>,
    skip: Vec<String>,
    keep_dir: bool,
    list: bool,
    quiet: bool,
    elevate: bool,
    with_raw: bool,
}

const USAGE: &str = "用法：getlogs [OPTIONS]
  --out <dir>        输出目录（默认当前目录）
  --since <时间>     结构化事件行时间下限（RFC3339 或本地时间；无时间行/快照/原始 evtx 保全不裁剪）
  --until <时间>     事件时间上限
  --only <ids>       仅运行指定采集器（逗号分隔，--list 查看全部）
  --skip <ids>       跳过指定采集器
  --elevate          以管理员身份重启自身（UAC，计划任务/Security.evtx/Prefetch 需要；SAM 克隆检测需 SYSTEM）
  --with-raw         附带 Amcache.hve 等取证注册表副本（raw/registry/）
  --keep-dir         打包后保留展开目录
  --list             列出采集器后退出
  --quiet            仅输出错误
  --version          版本";

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        out: ".".into(),
        since: None,
        until: None,
        only: None,
        skip: vec![],
        keep_dir: false,
        list: false,
        quiet: false,
        elevate: false,
        with_raw: false,
    };
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    let need = |i: &mut usize, flag: &str| -> Result<String, String> {
        *i += 1;
        argv.get(*i)
            .cloned()
            .ok_or_else(|| format!("{flag} 需要参数"))
    };
    while i < argv.len() {
        match argv[i].as_str() {
            "--out" => a.out = need(&mut i, "--out")?,
            "--since" => a.since = Some(parse_time_arg(&need(&mut i, "--since")?, "--since")?),
            "--until" => a.until = Some(parse_time_arg(&need(&mut i, "--until")?, "--until")?),
            "--only" => {
                a.only = Some(
                    need(&mut i, "--only")?
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                )
            }
            "--skip" => {
                a.skip = need(&mut i, "--skip")?
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            "--elevate" => a.elevate = true,
            "--with-raw" => a.with_raw = true,
            "--keep-dir" => a.keep_dir = true,
            "--list" => a.list = true,
            "--quiet" | "-q" => a.quiet = true,
            "--version" | "-V" => {
                println!("getlogs {} (tlsc/1)", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("未知参数 {other}\n{USAGE}")),
        }
        i += 1;
    }
    if matches!((a.since, a.until), (Some(start), Some(end)) if start > end) {
        return Err("--since 不能晚于 --until".into());
    }
    Ok(a)
}

fn parse_time_arg(v: &str, flag: &str) -> Result<i64, String> {
    use chrono::TimeZone;
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(v) {
        return Ok(dt.timestamp());
    }
    let local = chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%d %H:%M:%S%.f")
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%dT%H:%M:%S%.f"));
    local
        .ok()
        .and_then(|dt| chrono::Local.from_local_datetime(&dt).single())
        .map(|dt| dt.timestamp())
        .ok_or_else(|| format!("{flag} 时间无法解析或存在夏令时歧义：{v}"))
}

fn main() {
    #[cfg(windows)]
    unsafe {
        let _ = windows::Win32::System::Console::SetConsoleOutputCP(65001);
    }
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let all = collectors::all();
    if args.list {
        println!("采集器（{} 个）：", all.len());
        for c in &all {
            println!("  {}", c.id());
        }
        println!("  raw_evtx   （固定步骤：事件通道导出 → raw/evtx/，部分通道需管理员）");
        return;
    }
    if let Err(e) = run(&args, all) {
        eprintln!("采集失败：{e:#}");
        std::process::exit(3);
    }
}

// ---------- 中间件日志副本（IIS + Windows 装 nginx/tomcat/apache） ----------

const MW_FILE_CAP: u64 = 2 * 1024 * 1024 * 1024;
const MW_TOTAL_CAP: u64 = 8 * 1024 * 1024 * 1024;
const MW_MAX_FILES: usize = 2000;
const MW_EXTS: &[&str] = &["log", "txt"];

/// Shared discovery for log and configuration copies.
fn middleware_installs(errors: &mut Vec<String>) -> Vec<std::path::PathBuf> {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut bases = vec![std::path::PathBuf::from(format!(r"{drive}\"))];
    for var in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(base) = std::env::var_os(var).map(std::path::PathBuf::from) {
            bases.push(base.join("Apache Software Foundation"));
            bases.push(base);
        }
    }
    let mut installs = Vec::new();
    for base in bases {
        let entries = match std::fs::read_dir(&base) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                errors.push(format!("{}: {e}", base.display()));
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    errors.push(format!("{}: {e}", base.display()));
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if ["nginx", "apache", "tomcat"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
            {
                match entry.file_type() {
                    Ok(kind) if kind.is_dir() => installs.push(entry.path()),
                    Ok(_) => {}
                    Err(e) => errors.push(format!("{}: {e}", entry.path().display())),
                }
            }
        }
    }
    installs.sort();
    installs.dedup();
    installs
}

fn middleware_log_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let name = name.strip_suffix(".gz").unwrap_or(&name);
    MW_EXTS.iter().any(|ext| name.ends_with(&format!(".{ext}")))
        || name.rsplit_once(".log.").is_some_and(|(_, suffix)| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Copy existing roots with the shared raw writer's no-overwrite, cap and hash checks.
fn copy_middleware_from(
    roots: &[std::path::PathBuf],
    staging: &std::path::Path,
) -> (Vec<FileStat>, Vec<String>) {
    let mut writer =
        tl_core::ShardWriter::new(staging, tl_core::Category::Snapshots, "raw_middleware");
    writer.set_raw_budget(Some(tl_core::sink::RawBudget::new(MW_TOTAL_CAP)));
    let mut skipped = Vec::new();
    let mut count = 0;
    let mut labels = std::collections::HashSet::new();
    'roots: for root in roots {
        match std::fs::symlink_metadata(root) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                skipped.push(format!("{}: 非普通目录", root.display()));
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                skipped.push(format!("{}: {e}", root.display()));
                continue;
            }
        }
        let base = root.file_name().unwrap_or_default().to_string_lossy();
        let parent = root
            .parent()
            .and_then(|p| p.file_name())
            .unwrap_or_default()
            .to_string_lossy();
        let preferred = if roots
            .iter()
            .filter(|r| r.file_name() == root.file_name())
            .count()
            > 1
        {
            format!("{parent}_{base}")
        } else {
            base.into_owned()
        };
        let mut label = preferred.clone();
        let mut suffix = 1;
        while !labels.insert(label.to_ascii_lowercase()) {
            suffix += 1;
            label = format!("{preferred}_{suffix}");
        }
        // System32\LogFiles\WMI（ETW 备份跟踪）仅 SYSTEM 可读，也不是中间件日志：整棵子树跳过。
        // 不跳过的话任何主机上这一步都恒为 degraded，真正的读取失败反而被淹没
        let system_only = |path: &std::path::Path| {
            root.file_name().is_some_and(|name| name.eq_ignore_ascii_case("LogFiles"))
                && path
                    .strip_prefix(root)
                    .ok()
                    .and_then(|relative| relative.components().next())
                    .is_some_and(|component| component.as_os_str().eq_ignore_ascii_case("WMI"))
        };
        for entry in walkdir::WalkDir::new(root).max_depth(4).sort_by_file_name() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    if !e.path().is_some_and(system_only) {
                        skipped.push(e.to_string());
                    }
                    continue;
                }
            };
            if system_only(entry.path()) {
                continue;
            }
            if !entry.file_type().is_file()
                || !middleware_log_name(&entry.file_name().to_string_lossy())
            {
                continue;
            }
            if count == MW_MAX_FILES {
                skipped.push(format!("已达 {MW_MAX_FILES} 个日志文件上限，其余未采集"));
                break 'roots;
            }
            let path = entry.path();
            let relative = path.strip_prefix(root).expect("WalkDir entry under root");
            let rel = format!(
                "middleware/{label}/{}",
                relative.to_string_lossy().replace('\\', "/")
            );
            match writer.add_raw_limited(path, &rel, MW_FILE_CAP) {
                Ok(_) => count += 1,
                Err(e) => skipped.push(format!("{}: {e}", path.display())),
            }
        }
    }
    (
        writer
            .finish()
            .expect("raw-only writer has no JSONL stream"),
        skipped,
    )
}

fn copy_middleware(staging: &std::path::Path) -> (Vec<FileStat>, Vec<String>) {
    let mut errors = Vec::new();
    let installs = middleware_installs(&mut errors);
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let sysdrive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let mut roots = vec![
        std::path::PathBuf::from(format!(r"{sysroot}\System32\LogFiles")),
        std::path::PathBuf::from(format!(r"{sysdrive}\inetpub\logs\LogFiles")),
    ];
    #[cfg(windows)]
    if let Some(dir) = syshelp::reg_string(
        r"SYSTEM\CurrentControlSet\Services\HTTP\Parameters",
        "ErrorLoggingDir",
    )
    .filter(|dir| std::path::Path::new(dir).is_absolute())
    {
        let root = std::path::Path::new(&dir).join("HTTPERR");
        if root != roots[0].join("HTTPERR") {
            roots.push(root);
        }
    }
    roots.extend(installs.iter().map(|path| path.join("logs")));
    let (mut files, skipped) = copy_middleware_from(&roots, staging);
    errors.extend(skipped);

    let mut writer =
        tl_core::ShardWriter::new(staging, tl_core::Category::Snapshots, "raw_middleware");
    let mut configs = vec![(
        std::path::PathBuf::from(format!(
            r"{sysroot}\System32\inetsrv\config\applicationHost.config"
        )),
        "middleware-conf/applicationHost.config".to_string(),
    )];
    for (index, install) in installs.iter().enumerate() {
        let label = install.file_name().unwrap_or_default().to_string_lossy();
        for name in ["nginx.conf", "httpd.conf", "apache2.conf", "server.xml"] {
            configs.push((
                install.join("conf").join(name),
                format!("middleware-conf/{index}_{label}/{name}"),
            ));
        }
    }
    for (path, relative) in configs {
        match writer.add_raw_limited(&path, &relative, 1024 * 1024) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => errors.push(format!("{}: {e}", path.display())),
        }
    }
    files.extend(
        writer
            .finish()
            .expect("raw-only writer has no JSONL stream"),
    );
    (files, errors)
}

fn run(args: &Args, all: Vec<Box<dyn tl_core::Collector>>) -> anyhow::Result<()> {
    let started_wall = std::time::Instant::now();
    let started_ts = timefmt::now_ms();

    // 提权：--elevate 未提权时 UAC 自重启
    let elevated = syshelp::is_elevated();
    if args.elevate && !elevated {
        #[cfg(windows)]
        {
            let exe = std::env::current_exe()?;
            // GA-G5：参数按 CommandLineToArgvW 规则逐参加引号（含空格路径此前重启即断参）；
            // 并检查 ShellExecuteW 返回值（≤32 失败——UAC 取消不再误报「已发起」）
            let cmdline = std::env::args()
                .skip(1)
                .filter(|a| a != "--elevate")
                .map(|a| quote_for_cmdline(&a))
                .collect::<Vec<_>>()
                .join(" ");
            use windows::core::PCWSTR;
            use windows::Win32::UI::Shell::ShellExecuteW;
            use windows::Win32::UI::WindowsAndMessaging::SW_SHOW;
            let verb = syshelp::to_wide("runas");
            let file = syshelp::to_wide(exe.to_string_lossy().as_ref());
            let params = syshelp::to_wide(&cmdline);
            let rc = unsafe {
                ShellExecuteW(
                    None,
                    PCWSTR(verb.as_ptr()),
                    PCWSTR(file.as_ptr()),
                    PCWSTR(params.as_ptr()),
                    None,
                    SW_SHOW,
                )
            };
            if rc.0 as isize <= 32 {
                anyhow::bail!("UAC 请求发起失败（可能被取消），错误码 {}", rc.0 as isize);
            } else {
                println!("[提权] 已发起 UAC 请求，请在弹出的新窗口继续");
            }
            return Ok(());
        }
    }
    if !args.quiet && !elevated {
        eprintln!("[提示] 非管理员运行：计划任务、Security 等通道可能不可读，建议 --elevate");
    }

    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "localhost".into());
    let ip = primary_ip();
    let mut ctx = Ctx::real(hostname.clone());
    ctx.since = args.since;
    ctx.until = args.until;

    let selected: Vec<Box<dyn tl_core::Collector>> = all
        .into_iter()
        .filter(|c| {
            args.only
                .as_ref()
                .map_or(true, |o| o.iter().any(|id| id == c.id()))
        })
        .filter(|c| !args.skip.iter().any(|id| id == c.id()))
        .collect();
    if selected.is_empty() {
        anyhow::bail!("--only 过滤后无采集器可运行");
    }

    let out_dir = std::path::PathBuf::from(&args.out);
    std::fs::create_dir_all(&out_dir).map_err(|e| anyhow::anyhow!("输出目录不可写：{e}"))?;
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let bundle = format!("{}_{}_{}", sanitize(&hostname), sanitize(&ip), stamp);
    let staging = out_dir.join(&bundle);
    std::fs::create_dir(&staging)?;

    if !args.quiet {
        println!(
            "[采集] 主机 {hostname}（{ip}）· {} 个采集器 + raw evtx · 权限 {}",
            selected.len(),
            if elevated { "administrator" } else { "user" }
        );
    }
    let mut run_result = run_all(&staging, &ctx, selected);

    // raw evtx 渠道副本（固定步骤，不占用采集器槽位）
    let (evtx_stat, evtx_files) = evtx::collect(&staging)?;
    run_result.stats.push(evtx_stat);
    run_result.files.extend(evtx_files);

    // EDR（深信服 datasrvnew.db）六表快照：snapshots/edr.json（与平台 edr 导入格式一致）
    match tl_win::edr::collect(&staging) {
        Ok((rows, db)) => {
            let file = staging.join("snapshots/edr.json");
            if file.is_file() {
                if let Ok(meta) = std::fs::metadata(&file) {
                    run_result.files.push(tl_core::FileStat {
                        path: "snapshots/edr.json".into(),
                        sha256: hash_file(&file),
                        bytes: meta.len(),
                        lines: rows,
                    });
                }
            }
            run_result.stats.push(tl_core::CollectorStat {
                id: "edr".into(),
                status: if rows == 0 {
                    tl_core::Status::Empty
                } else {
                    tl_core::Status::Ok
                },
                reason: (!db.is_empty()).then(|| format!("db={db}")),
                items: rows,
                ms: 0,
            });
        }
        Err(e) => run_result.stats.push(tl_core::CollectorStat {
            id: "edr".into(),
            status: tl_core::Status::Failed,
            reason: Some(format!("{e:#}")),
            items: 0,
            ms: 0,
        }),
    }

    // --with-raw：取证注册表副本（Amcache 应用兼容性痕迹；管理员可读）
    if args.with_raw {
        let sysroot = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let src = std::path::PathBuf::from(sysroot).join(r"Appcompat\Programs\Amcache.hve");
        let mut writer =
            tl_core::ShardWriter::new(&staging, tl_core::Category::Snapshots, "raw_registry");
        let (status, reason) = match writer.add_raw(&src, "registry/Amcache.hve") {
            Ok(_) => (Status::Ok, None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
                Status::Empty,
                Some(format!("{}: 文件不存在", src.display())),
            ),
            Err(e) => (Status::Failed, Some(format!("{}: {e}", src.display()))),
        };
        let files = writer.finish()?;
        run_result.stats.push(CollectorStat {
            id: "raw_registry".into(),
            status,
            reason,
            items: files.len() as u64,
            ms: 0,
        });
        run_result.files.extend(files);
    }

    // 中间件日志副本（IIS/nginx/tomcat/apache；固定步骤，存在才拷）
    {
        let (mw_files, mw_failed) = copy_middleware(&staging);
        let mw_stat = CollectorStat {
            id: "raw_middleware".into(),
            status: if mw_files.is_empty() {
                if mw_failed.is_empty() {
                    Status::Empty
                } else {
                    Status::Failed
                }
            } else if mw_failed.is_empty() {
                Status::Ok
            } else {
                Status::Degraded
            },
            reason: (!mw_failed.is_empty()).then(|| mw_failed.join("; ")),
            items: mw_files.len() as u64,
            ms: 0,
        };
        run_result.stats.push(mw_stat);
        run_result.files.extend(mw_files);
    }

    // manifest + 打包
    let manifest = Manifest {
        spec: tl_core::schema::SPEC.into(),
        tool: ToolInfo {
            name: tl_core::TOOL_NAME.into(),
            version: env!("CARGO_PKG_VERSION").into(),
        },
        host: HostInfo {
            hostname: hostname.clone(),
            ip: vec![ip],
            os: os_product(),
            arch: std::env::consts::ARCH.into(),
            tz: String::new(),
        },
        run: RunInfo {
            started: started_ts,
            finished: timefmt::now_ms(),
            elevation: if elevated { "administrator" } else { "user" }.into(),
            duration_ms: started_wall.elapsed().as_millis() as u64,
            args: json!({ "since": args.since, "until": args.until, "with_raw": args.with_raw }),
        },
        collectors: run_result.stats,
        files: run_result.files,
    };
    std::fs::write(
        staging.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;

    let zip_path = out_dir.join(format!("{bundle}.tlsc.zip"));
    tl_core::pack::pack(&staging, &zip_path)?;
    if !args.keep_dir {
        std::fs::remove_dir_all(&staging)?;
    }

    let ok = manifest
        .collectors
        .iter()
        .filter(|c| c.status == Status::Ok)
        .count();
    let empty = manifest
        .collectors
        .iter()
        .filter(|c| c.status == Status::Empty)
        .count();
    let deg = manifest
        .collectors
        .iter()
        .filter(|c| c.status == Status::Degraded);
    let failed = manifest
        .collectors
        .iter()
        .filter(|c| c.status == Status::Failed);
    let total_items: u64 = manifest.collectors.iter().map(|c| c.items).sum();
    if !args.quiet {
        println!(
            "[完成] {ok} ok / {empty} empty / {} degraded / {} failed · 共 {total_items} 条 · {}ms",
            deg.clone().count(),
            failed.clone().count(),
            manifest.run.duration_ms
        );
        for c in deg.chain(failed) {
            println!(
                "  - {}（{}）：{}",
                c.id,
                format!("{:?}", c.status).to_lowercase(),
                c.reason.as_deref().unwrap_or("-")
            );
        }
        println!("[产物] {}", zip_path.display());
    }
    Ok(())
}

/// 注册表取系统版本描述（Windows 11 23H2 (build 22631) 形态）
#[cfg(windows)]
fn os_product() -> String {
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let build = tl_win::syshelp::reg_string(base, "CurrentBuildNumber").unwrap_or_default();
    let disp = tl_win::syshelp::reg_string(base, "DisplayVersion").unwrap_or_default();
    let (b, _) = build
        .trim()
        .parse::<u32>()
        .map(|b| (b, 0))
        .unwrap_or((0, 0));
    let product = if b >= 22000 {
        "Windows 11"
    } else if b > 0 {
        "Windows 10"
    } else {
        "Windows"
    };
    if disp.is_empty() {
        format!("{product} (build {build})")
    } else {
        format!("{product} {disp} (build {build})")
    }
}

#[cfg(not(windows))]
fn os_product() -> String {
    String::new()
}

fn hash_file(p: &std::path::Path) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    if let Ok(mut f) = std::fs::File::open(p) {
        use std::io::Read;
        let mut buf = [0u8; 128 * 1024];
        while let Ok(n) = f.read(&mut buf) {
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    }
    format!("{:x}", hasher.finalize())
}

fn primary_ip() -> String {
    std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("10.255.255.255:1")?;
            s.local_addr()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "noip".into())
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

#[cfg(test)]
mod middleware_tests {
    use super::*;
    use tl_core::testutil::TempRoot;

    #[test]
    fn copies_iis_and_nginx_logs() {
        let root = TempRoot::new("tl-mw");
        let staging = TempRoot::new("tl-mw-stage");
        let iis = root.join("LogFiles");
        std::fs::create_dir_all(iis.join("W3SVC1")).unwrap();
        std::fs::write(
            iis.join("W3SVC1/ex251014.log"),
            "2026-10-14 01:00 GET / 200\n",
        )
        .unwrap();
        let ngx = root.join("nginx-1.24").join("logs");
        std::fs::create_dir_all(&ngx).unwrap();
        std::fs::write(ngx.join("access.log"), "GET / HTTP/1.1 200\n").unwrap();
        std::fs::write(ngx.join("nginx.exe"), b"MZbinary").unwrap(); // 扩展名不符应排除

        let (files, skipped) = copy_middleware_from(&[iis, ngx], &staging);
        let names: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert!(
            names.contains(&"raw/middleware/LogFiles/W3SVC1/ex251014.log"),
            "{names:?}"
        );
        assert!(
            names.contains(&"raw/middleware/logs/access.log"),
            "{names:?}"
        );
        assert!(!names.iter().any(|n| n.ends_with("nginx.exe")));
        assert!(skipped.is_empty());
        assert!(files.iter().all(|f| f.sha256.len() == 64));

        // 同名根消歧：两个安装目录的 logs → 父目录名前缀
        let t1 = root.join("tomcat9").join("logs");
        let t2 = root.join("tomcat10").join("logs");
        std::fs::create_dir_all(&t1).unwrap();
        std::fs::create_dir_all(&t2).unwrap();
        std::fs::write(t1.join("catalina.log"), "c1\n").unwrap();
        std::fs::write(t2.join("catalina.log"), "c2\n").unwrap();
        let (files2, _) = copy_middleware_from(&[t1.clone(), t2.clone()], &staging);
        let names2: Vec<&str> = files2.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(names2.len(), 2, "{names2:?}");
        assert!(
            names2
                .iter()
                .any(|n| n.starts_with("raw/middleware/tomcat9_logs/")),
            "{names2:?}"
        );
        assert!(
            names2
                .iter()
                .any(|n| n.starts_with("raw/middleware/tomcat10_logs/")),
            "{names2:?}"
        );
    }

    #[test]
    fn recognizes_rotated_middleware_logs() {
        for name in [
            "access.LOG",
            "error.log.2",
            "error.log.3.gz",
            "access.log.gz",
        ] {
            assert!(middleware_log_name(name), "{name}");
        }
        assert!(!middleware_log_name("nginx.exe.gz"));
    }

    /// 实机回归：System32\LogFiles\WMI 仅 SYSTEM 可读（提权也一样），也不是中间件日志。
    /// 此前每台主机上这一步都因它 degraded；现在整棵子树跳过且不计入失败
    #[test]
    fn skips_system_only_wmi_subtree() {
        let root = TempRoot::new("tl-mw-wmi");
        let staging = TempRoot::new("tl-mw-wmi-stage");
        let log_files = root.join("LogFiles");
        std::fs::create_dir_all(log_files.join("HTTPERR")).unwrap();
        std::fs::create_dir_all(log_files.join("WMI").join("RtBackup")).unwrap();
        std::fs::write(log_files.join("HTTPERR").join("httperr1.log"), "#Software: Microsoft HTTP API 2.0\n").unwrap();
        // 同一子树里即使是 .log 后缀也不拷
        std::fs::write(log_files.join("WMI").join("RtBackup").join("hidden.log"), "not middleware\n").unwrap();

        let (files, skipped) = copy_middleware_from(std::slice::from_ref(&log_files), &staging);
        let names: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(names, ["raw/middleware/LogFiles/HTTPERR/httperr1.log"]);
        assert!(skipped.is_empty(), "{skipped:?}");

        // 只对 LogFiles 根下的 WMI 生效：其他目录名下的 WMI 子目录照常采集
        let other = root.join("other");
        std::fs::create_dir_all(other.join("WMI").join("RtBackup")).unwrap();
        std::fs::write(other.join("WMI").join("RtBackup").join("trace.log"), "kept\n").unwrap();
        let (files, skipped) = copy_middleware_from(&[other], &staging);
        let names: Vec<&str> = files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(names, ["raw/middleware/other/WMI/RtBackup/trace.log"]);
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn accepts_both_rfc3339_offset_signs() {
        assert_eq!(
            parse_time_arg("2026-11-20T08:00:00+08:00", "--since"),
            parse_time_arg("2026-11-19T19:00:00-05:00", "--since")
        );
        assert!(parse_time_arg("2026-11-19T19:00:00-05:00", "--since").is_ok());
    }
}

/// GA-G5：按 CommandLineToArgvW 规则为单参加引号——无空格/引号原样；否则包裹并转义
/// （引号前反斜杠双写，尾部反斜杠补双写）
fn quote_for_cmdline(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                out.push(c);
            }
        }
    }
    // 尾部反斜杠紧邻闭引号，须双写（CommandLineToArgvW 规则）
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

#[cfg(test)]
mod quote_tests {
    use super::quote_for_cmdline;

    /// GA-G5：含空格路径/引号/尾部反斜杠的加引号规则
    #[test]
    fn cmdline_quoting() {
        assert_eq!(quote_for_cmdline("--quiet"), "--quiet");
        assert_eq!(
            quote_for_cmdline("C:\\Program Files\\t.exe"),
            "\"C:\\Program Files\\t.exe\""
        );
        assert_eq!(quote_for_cmdline("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_for_cmdline("C:\\dir\\"), "C:\\dir\\"); // 无空格/引号不加引号
        assert_eq!(
            quote_for_cmdline("C:\\Prog Files\\"),
            "\"C:\\Prog Files\\\\\""
        ); // 含空格：尾反斜杠双写
        assert_eq!(quote_for_cmdline(""), "\"\"");
    }
}
