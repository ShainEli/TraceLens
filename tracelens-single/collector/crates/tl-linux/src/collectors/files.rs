//! ln_files：文件排查（Web 目录扫描含静态特征初筛 / tmp 近期文件 / SUID）

use anyhow::Result;
use serde_json::json;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};
use walkdir::WalkDir;

/// 默认 Web 根目录清单（--full-disk 时再全盘浅层探测同名目录）
const WEB_ROOTS: &[&str] = &[
    "/var/www",
    "/srv",
    "/usr/share/nginx",
    "/usr/local/nginx/html",
    "/usr/local/apache2/htdocs",
    "/usr/local/www",
    "/home/wwwroot",
    "/opt/lampp/htdocs",
    "/usr/local/tomcat/webapps",
    "/var/lib/tomcat9/webapps",
    "/var/lib/tomcat10/webapps",
];

const WEB_EXTS: &[&str] = &["php", "jsp", "jspx", "asp", "aspx", "ashx", "cer", "asa"];

/// 强特征：单独命中即 suspect
const STRONG_FEATURES: &[&str] = &[
    "eval(",
    "assert(",
    "system(",
    "shell_exec(",
    "passthru(",
    "pcntl_exec(",
    "popen(",
    "proc_open(",
    "Runtime.getRuntime",
    "ProcessBuilder",
    "<%@ page",
];
/// 弱特征：命中 ≥2 才 suspect
const WEAK_FEATURES: &[&str] = &[
    "base64_decode",
    "base64_encode",
    "str_rot13",
    "gzinflate",
    "gzuncompress",
    "chr(",
    "pack(",
    "create_function",
    "$_POST[",
    "$_GET[",
    "$_REQUEST[",
    "preg_replace",
    "call_user_func",
    "<%=",
    "WebClient",
    "DownloadFile",
];

const READ_CAP: u64 = 256 * 1024;
const MAX_SCAN_FILES: usize = 50_000;
const MAX_TMP_FILES: usize = 20_000;

pub struct FilesCollector;

impl Collector for FilesCollector {
    fn id(&self) -> &'static str {
        "ln_files"
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut degraded: Option<String> = None;
        let mut problems = Vec::new();

        // 1) Web 目录扫描 + Webshell 特征初筛（复核交由平台 LLM/规则）
        let mut roots: Vec<String> = WEB_ROOTS.iter().map(|s| s.to_string()).collect();
        if ctx.full_disk {
            roots.extend(full_disk_web_roots(&ctx.root, &mut problems));
        }
        let mut scanned = 0usize;
        for root in &roots {
            let base = ctx.path(root.trim_start_matches('/'));
            if !base.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&base).max_depth(6).into_iter() {
                let e = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        problems.push(e.to_string());
                        continue;
                    }
                };
                if !e.file_type().is_file() {
                    continue;
                }
                let ext = e
                    .path()
                    .extension()
                    .and_then(|x| x.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if !WEB_EXTS.contains(&ext.as_str()) {
                    continue;
                }
                if scanned >= MAX_SCAN_FILES {
                    degraded = Some(format!("Web 扫描超 {MAX_SCAN_FILES} 文件截断"));
                    break;
                }
                scanned += 1;
                let meta = e.metadata().ok();
                let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                let content = read_head_bytes(e.path(), READ_CAP).unwrap_or_else(|e| {
                    problems.push(format!("{}: {e}", e));
                    String::new()
                });
                let mut feats: Vec<&str> = STRONG_FEATURES
                    .iter()
                    .filter(|f| content.contains(**f))
                    .copied()
                    .collect();
                let weak: Vec<&str> = WEAK_FEATURES
                    .iter()
                    .filter(|f| content.contains(**f))
                    .copied()
                    .collect();
                let suspect = !feats.is_empty() || weak.len() >= 2;
                feats.extend(weak);
                let rel = format!(
                    "/{}",
                    e.path()
                        .strip_prefix(&ctx.root)
                        .unwrap_or(e.path())
                        .to_string_lossy()
                        .replace('\\', "/")
                );
                let mtime = meta
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64);
                out.emit_state(
                    mtime.map(timefmt::fmt_unix).as_deref(),
                    "ln_files.webshell_scan",
                    &json!({
                        "path": rel, "size": size, "suspect": suspect,
                        "features": feats,
                        "line": if suspect {
                            format!("features=[{}] size={size}", feats.join(","))
                        } else {
                            format!("clean size={size}")
                        },
                    }),
                )?;
                items += 1;
            }
        }

        // 2) tmp / dev/shm 近期文件（默认 7 天，--since 优先）
        let cutoff = ctx
            .since
            .unwrap_or_else(|| chrono::Utc::now().timestamp() - 7 * 86_400);
        let mut tmp_n = 0usize;
        for d in ["/tmp", "/var/tmp", "/dev/shm"] {
            for entry in WalkDir::new(ctx.path(d.trim_start_matches('/')))
                .max_depth(4)
                .into_iter()
            {
                let e = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        problems.push(e.to_string());
                        continue;
                    }
                };
                if !e.file_type().is_file() {
                    continue;
                }
                let Ok(meta) = e.metadata() else { continue };
                let Some(mt) = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                else {
                    continue;
                };
                let mtime = mt.as_secs() as i64;
                if mtime < cutoff {
                    continue;
                }
                if tmp_n >= MAX_TMP_FILES {
                    degraded = Some(format!("tmp 近期文件超 {MAX_TMP_FILES} 截断"));
                    break;
                }
                tmp_n += 1;
                let rel = format!(
                    "/{}",
                    e.path()
                        .strip_prefix(&ctx.root)
                        .unwrap_or(e.path())
                        .to_string_lossy()
                        .replace('\\', "/")
                );
                out.emit(
                    Some(timefmt::fmt_unix(mtime).as_str()),
                    "ln_files.recent_tmp",
                    &json!({ "path": rel, "size": meta.len(), "line": format!("size={} mtime={}", meta.len(), timefmt::fmt_unix(mtime)) }),
                )?;
                items += 1;
            }
        }

        // 3) SUID 文件（仅 Linux 本机有效；合成树测试下为空）
        for p in suid_files(&ctx.root) {
            out.emit(
                None,
                "ln_files.suid",
                &json!({ "path": p, "line": "setuid bit" }),
            )?;
            items += 1;
        }

        if let Some(d) = degraded {
            problems.push(d);
        }
        Ok(crate::diagnostics::outcome(items, problems))
    }
}

/// 读文件头部（UTF-8 lossy，二进制内容按字节包含匹配特征即可）
fn read_head_bytes(p: &std::path::Path, cap: u64) -> std::io::Result<String> {
    use std::io::Read;
    let cap = cap as usize;
    let mut buf = vec![0u8; cap];
    let n = std::fs::File::open(p).and_then(|mut f| f.read(&mut buf))?;
    buf.truncate(n);
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// 全盘浅层（≤4 层）探测 Web 根名目录
fn full_disk_web_roots(root: &std::path::Path, problems: &mut Vec<String>) -> Vec<String> {
    const NAMES: &[&str] = &["www", "wwwroot", "htdocs", "webapps", "html"];
    let mut out = Vec::new();
    let mut scanned = 0;
    for entry in WalkDir::new(root).same_file_system(true).max_depth(4).into_iter().filter_entry(|e|{
        let rel=e.path().strip_prefix(root).unwrap_or(e.path());!matches!(rel.components().next(),Some(std::path::Component::Normal(v)) if v=="proc"||v=="sys"||v=="dev")
    }){
        scanned+=1;if scanned>50000{problems.push("全盘浅层发现达到 50000 目录项上限".into());break;}
        let e=match entry{Ok(e)=>e,Err(e)=>{problems.push(e.to_string());continue;}};
        if !e.file_type().is_dir(){continue;}
        let name = e.file_name().to_string_lossy().into_owned();
        if NAMES.contains(&name.as_str()) {
            let rel = e
                .path()
                .strip_prefix(root)
                .unwrap_or(e.path())
                .to_string_lossy()
                .replace('\\', "/");
            out.push(format!("/{rel}"));
        }
    }
    out
}

/// 常见二进制目录 SUID 扫描（cfg(unix)；其他平台返回空）
#[cfg(unix)]
fn suid_files(root: &std::path::Path) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let mut out = Vec::new();
    for d in [
        "/usr/bin",
        "/usr/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/bin",
        "/sbin",
    ] {
        let base = root.join(d.trim_start_matches('/'));
        let Ok(rd) = std::fs::read_dir(&base) else {
            continue;
        };
        for e in rd.filter_map(|e| e.ok()).filter(|e| e.path().is_file()) {
            if let Ok(m) = e.metadata() {
                if m.permissions().mode() & 0o4000 != 0 {
                    out.push(format!("{}/{}", d, e.file_name().to_string_lossy()));
                }
            }
        }
    }
    out
}

#[cfg(not(unix))]
fn suid_files(_root: &std::path::Path) -> Vec<String> {
    Vec::new()
}
