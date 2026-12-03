//! getlogs（TL-Collector Linux 端）：应急响应日志采集，输出 TLSC v1 包。
//! 本地离线；外部命令有界执行，缺失／权限／截断均可见。

use tl_linux::collectors;

use serde_json::json;
use tl_core::manifest::{HostInfo, Manifest, RunInfo, ToolInfo};
use tl_core::runner::run_all_with_budget;
use tl_core::timefmt;
use tl_core::Ctx;

struct Args {
    out: String,
    config_file: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    only: Option<Vec<String>>,
    skip: Vec<String>,
    with_raw: bool,
    full_disk: bool,
    hash: bool,
    keep_dir: bool,
    list: bool,
    quiet: bool,
}

const USAGE: &str = "用法：getlogs [OPTIONS]
  --config <json>    额外日志路径、固定源禁用、字节预算；不执行配置内容
  --out <dir>        输出目录（默认当前目录）
  --since <时间>     事件时间下限（RFC3339 或 YYYY-MM-DD HH:MM:SS，本地时间）
  --until <时间>     事件时间上限
  --only <ids>       仅运行指定结构化采集器（固定原件步骤用配置 disabledSources 禁用）
  --skip <ids>       跳过指定采集器
  --with-raw         额外保全中间件配置原件（关键系统/Web/audit 日志默认采集）
  --full-disk        Web 目录排查扩为全盘浅层探测
  --hash             进程映像 sha256（显著增加耗时）
  --keep-dir         打包后保留展开目录
  --list             列出采集器后退出
  --quiet            仅输出错误
  --version          版本";

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        out: ".".into(),
        config_file: None,
        since: None,
        until: None,
        only: None,
        skip: vec![],
        with_raw: false,
        full_disk: false,
        hash: false,
        keep_dir: false,
        list: false,
        quiet: false,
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
            "--config" => a.config_file = Some(need(&mut i, "--config")?),
            "--out" => a.out = need(&mut i, "--out")?,
            "--since" => {
                let v = need(&mut i, "--since")?;
                a.since = Some(parse_time_arg(&v, "--since")?);
            }
            "--until" => {
                let v = need(&mut i, "--until")?;
                a.until = Some(parse_time_arg(&v, "--until")?);
            }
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
            "--with-raw" => a.with_raw = true,
            "--full-disk" => a.full_disk = true,
            "--hash" => a.hash = true,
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
    if a.since.zip(a.until).is_some_and(|(s, u)| s > u) {
        return Err("--since 必须 ≤ --until".into());
    }
    Ok(a)
}

fn parse_time_arg(v: &str, flag: &str) -> Result<i64, String> {
    use chrono::TimeZone;
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(v) {
        return Ok(dt.timestamp());
    }
    let local = chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%d %H:%M:%S")
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%dT%H:%M:%S"))
        .map_err(|_| format!("{flag} 时间无法解析：{v}"))?;
    chrono::Local
        .from_local_datetime(&local)
        .single()
        .map(|d| d.timestamp())
        .ok_or_else(|| format!("{flag} 时间不唯一或不存在：{v}"))
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let (config, config_hash) = match &args.config_file {
        Some(p) => match tl_linux::config::Config::load(std::path::Path::new(p)) {
            Ok(v) => (v.0, Some(v.1)),
            Err(e) => {
                eprintln!("配置错误：{e:#}");
                std::process::exit(2);
            }
        },
        None => (tl_linux::config::Config::default(), None),
    };
    let mut all = collectors::all();
    if config.oracle_query {
        if let Some(c) = all.iter_mut().find(|c| c.id() == "ln_oracle") {
            *c = Box::new(collectors::oracle::OracleQueryCollector);
        }
    }
    let known = all.iter().map(|c| c.id()).collect::<Vec<_>>();
    for id in args.only.iter().flatten().chain(args.skip.iter()) {
        if !known.contains(&id.as_str()) {
            eprintln!("未知采集器 {id}");
            std::process::exit(2);
        }
    }
    if args.list {
        println!("采集器（{} 个）：", all.len());
        for c in &all {
            println!("  {}", c.id());
        }
        return;
    }
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
    if let Err(e) = run(&args, all, &config, config_hash) {
        eprintln!("采集失败：{e:#}");
        std::process::exit(3);
    }
}

/// 提权等级：root / user（读 /proc/self/status Uid 行）
fn elevation() -> &'static str {
    let euid = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.strip_prefix("Uid:").and_then(|r| {
                    r.split_whitespace()
                        .nth(2)
                        .and_then(|v| v.parse::<u32>().ok())
                })
            })
        });
    if euid == Some(0) {
        "root"
    } else {
        "user"
    }
}

/// 主机 IP：UDP connect 选路（不发包），失败回退 hostname
fn primary_ip(hostname: &str) -> String {
    std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("10.255.255.255:1")?;
            s.local_addr()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| {
            if hostname.is_empty() {
                "noip".into()
            } else {
                hostname.to_string()
            }
        })
}

/// 时区名：/etc/localtime 符号链接（../usr/share/zoneinfo/Asia/Shanghai → Asia/Shanghai）
fn tz_name() -> String {
    std::fs::read_link("/etc/localtime")
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .and_then(|p| {
            let p = p.replace('\\', "/");
            p.rsplit_once("zoneinfo/").map(|(_, tz)| tz.to_string())
        })
        .unwrap_or_default()
}

fn run(
    args: &Args,
    all: Vec<Box<dyn tl_core::Collector>>,
    config: &tl_linux::config::Config,
    config_hash: Option<String>,
) -> anyhow::Result<()> {
    let started_wall = std::time::Instant::now();
    let started_ts = timefmt::now_ms();

    // 自检
    let hostname = std::fs::read_to_string("/etc/hostname")
        .or_else(|_| std::fs::read_to_string("/proc/sys/kernel/hostname"))
        .unwrap_or_default()
        .trim()
        .to_string();
    let hostname = if hostname.is_empty() {
        "localhost".into()
    } else {
        hostname
    };
    let elevation = elevation();
    if !args.quiet && elevation != "root" {
        eprintln!("[提示] 非 root 运行：shadow / 其他用户 history 等将标记 degraded");
    }

    let mut ctx = Ctx::real(hostname.clone());
    ctx.since = args.since;
    ctx.until = args.until;
    ctx.full_disk = args.full_disk;
    ctx.hash = args.hash;

    // 采集器过滤
    let selected: Vec<Box<dyn tl_core::Collector>> = all
        .into_iter()
        .filter(|c| {
            if let Some(only) = &args.only {
                only.iter().any(|id| id == c.id())
            } else {
                true
            }
        })
        .filter(|c| !args.skip.iter().any(|id| id == c.id()))
        .collect();
    if selected.is_empty() {
        anyhow::bail!("--only 过滤后无采集器可运行");
    }

    // staging 目录：out/<host>_<ip>_<时间戳>/
    let out_dir = std::path::PathBuf::from(&args.out);
    std::fs::create_dir_all(&out_dir).map_err(|e| anyhow::anyhow!("输出目录不可写：{e}"))?;
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S-%f");
    let ip = primary_ip(&hostname);
    let bundle = format!("{}_{}_{}", sanitize(&hostname), sanitize(&ip), stamp);
    let staging = out_dir.join(&bundle);
    std::fs::create_dir(&staging)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        let path = CString::new(out_dir.to_string_lossy().as_bytes())?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } == 0 {
            let stat = unsafe { stat.assume_init() };
            let free = (stat.f_bavail as u128).saturating_mul(stat.f_frsize as u128);
            anyhow::ensure!(free > 32 * 1024 * 1024, "输出空间不足 32MiB");
            if config.limits.total_raw_bytes > tl_linux::config::DEFAULT_RAW {
                anyhow::ensure!(
                    free / 2 >= u128::from(config.limits.total_raw_bytes),
                    "提高的原件预算需预留 staging + ZIP 空间"
                );
            }
        }
    }

    if !args.quiet {
        println!(
            "[采集] 主机 {hostname}（{ip}）· {} 个采集器{} · 权限 {elevation}",
            selected.len(),
            if args.with_raw { " + raw varlog" } else { "" }
        );
    }
    let budget = tl_core::sink::RawBudget::new(config.limits.total_raw_bytes);
    let mut run_result = run_all_with_budget(&staging, &ctx, selected, Some(budget.clone()));
    let mut sources = tl_linux::raw_logs::Sources::new(&ctx, &staging, &out_dir, budget, config);
    sources.defaults(args.with_raw);
    tl_linux::component_logs::collect(&mut sources);
    tl_linux::container_logs::collect(&mut sources);
    tl_linux::journal::collect(&mut sources)?;
    sources.extras();
    sources.write_metadata(&run_result.stats)?;
    run_result.stats.extend(sources.stats);
    run_result.files.extend(sources.files);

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
            os: std::fs::read_to_string("/etc/os-release")
                .ok()
                .and_then(|t| {
                    t.lines().find_map(|l| {
                        l.strip_prefix("PRETTY_NAME=")
                            .map(|v| v.trim_matches('"').to_string())
                    })
                })
                .unwrap_or_default(),
            arch: std::env::consts::ARCH.into(),
            tz: tz_name(),
        },
        run: RunInfo {
            started: started_ts,
            finished: timefmt::now_ms(),
            elevation: elevation.into(),
            duration_ms: started_wall.elapsed().as_millis() as u64,
            args: json!({
                "since": args.since, "until": args.until,
                "full_disk": args.full_disk, "with_raw": args.with_raw, "hash": args.hash,
                "only":args.only,"skip":args.skip,"config":config,"configSha256":config_hash,
                "commandTimeoutSeconds":{"iptables":10,"ps":10,"getcap":60,"journal":120,"oracle":60},
            }),
        },
        collectors: run_result.stats,
        files: run_result.files,
    };
    std::fs::write(
        staging.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;

    let registered = manifest
        .files
        .iter()
        .map(|f| f.path.as_str())
        .collect::<std::collections::HashSet<_>>();
    for entry in walkdir::WalkDir::new(&staging)
        .into_iter()
        .filter_entry(|e| e.depth() != 1 || !e.file_name().to_string_lossy().starts_with("tmp-"))
    {
        let e = entry?;
        if e.file_type().is_file() {
            let rel = e
                .path()
                .strip_prefix(&staging)?
                .to_string_lossy()
                .replace('\\', "/");
            anyhow::ensure!(
                rel == "manifest.json" || registered.contains(rel.as_str()),
                "未登记文件，拒绝伪装完整包: {rel}"
            );
        }
    }
    let zip_path = out_dir.join(format!("{bundle}.tlsc.zip"));
    tl_core::pack::pack(&staging, &zip_path)?;
    if !args.keep_dir {
        std::fs::remove_dir_all(&staging)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&zip_path, std::fs::Permissions::from_mode(0o600))?;
    }
    // 摘要
    let ok = manifest
        .collectors
        .iter()
        .filter(|c| c.status == tl_core::Status::Ok)
        .count();
    let empty = manifest
        .collectors
        .iter()
        .filter(|c| c.status == tl_core::Status::Empty)
        .count();
    let deg = manifest
        .collectors
        .iter()
        .filter(|c| c.status == tl_core::Status::Degraded);
    let failed = manifest
        .collectors
        .iter()
        .filter(|c| c.status == tl_core::Status::Failed);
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
mod tests {
    use super::*;
    #[test]
    fn offsets() {
        assert_eq!(
            parse_time_arg("2026-11-17T00:00:00-05:00", "--since").unwrap(),
            parse_time_arg("2026-11-17T05:00:00Z", "--since").unwrap()
        );
        assert!(parse_time_arg("bad", "--since").is_err());
    }
}
