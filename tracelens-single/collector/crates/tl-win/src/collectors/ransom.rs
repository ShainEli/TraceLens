//! win_ransom：勒索信采集（常见文件名特征 + 候选目录浅扫描，内容与 sha256 保全）
//! 快照型（snapshots/win_ransom.jsonl），供平台勒索信工件视图与 LLM 研判；
//! 文件 mtime 即加密发生时刻的近似锚点。

use anyhow::Result;
use serde_json::json;
use std::path::{Path, PathBuf};
use tl_core::{timefmt, Collector, Ctx, Outcome, ShardWriter};
use walkdir::WalkDir;

const MAX_NOTES: usize = 200; // 勒索信数量上限
const READ_CAP: u64 = 256 * 1024; // 单文件读取上限
const CONTENT_CAP: usize = 64 * 1024; // 文本内容入库上限

/// 文件名关键词（小写包含即命中；配合扩展名白名单控误报）
const NAME_KEYS: &[&str] = &[
    "how_to", "read_me", "readme", "restore", "decrypt", "recover", "all_your",
    "files_encrypted", "encrypted", "!!!", "wanna", "unlock", "ransom", "bitcoin",
    "help_your", "get_my", "your_files",
];
const TEXT_EXTS: &[&str] = &["txt", "html", "htm", "hta", "ini"];
const ALL_EXTS: &[&str] = &["txt", "html", "htm", "hta", "ini", "bmp", "png", "jpg"];

pub struct RansomCollector;

impl Collector for RansomCollector {
    fn id(&self) -> &'static str {
        "win_ransom"
    }

    fn category(&self) -> tl_core::Category {
        tl_core::Category::Snapshots
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items = 0u64;
        for (root, depth) in scan_roots(ctx) {
            if !root.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&root).max_depth(depth).into_iter().filter_map(|e| e.ok()) {
                if !entry.file_type().is_file() || items as usize >= MAX_NOTES {
                    continue;
                }
                let path = entry.path();
                if !is_candidate(path) {
                    continue;
                }
                if let Some(note) = read_note(path) {
                    let mtime = note.0;
                    out.emit(
                        (mtime > 0).then(|| timefmt::fmt_unix(mtime)).as_deref(),
                        "win_ransom.note",
                        &note.1,
                    )?;
                    items += 1;
                }
            }
        }
        Ok(Outcome::ok(items))
    }
}

/// 候选扫描根：真实运行取用户桌面/文档、系统 Temp、inetpub 与各盘根；测试注入走 ctx.root
fn scan_roots(ctx: &Ctx) -> Vec<(PathBuf, usize)> {
    let mut roots: Vec<(PathBuf, usize)> = Vec::new();
    if ctx.real_root {
        for (_, home) in crate::syshelp::user_profiles() {
            roots.push((home.join("Desktop"), 1));
            roots.push((home.join("Documents"), 1));
        }
        roots.push((PathBuf::from(r"C:\Windows\Temp"), 1));
        roots.push((PathBuf::from(r"C:\inetpub\wwwroot"), 3));
        for l in b'A'..=b'Z' {
            let r = PathBuf::from(format!("{}:\\", l as char));
            if r.is_dir() {
                roots.push((r, 1));
            }
        }
    } else {
        roots.push((ctx.root.join("Users"), 3));
        roots.push((ctx.root.join("Windows").join("Temp"), 1));
        roots.push((ctx.root.join("inetpub"), 3));
        roots.push((ctx.root.clone(), 1));
    }
    roots
}

fn is_candidate(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()) else {
        return false;
    };
    if !ALL_EXTS.contains(&ext.as_str()) {
        return false;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.to_ascii_lowercase())
        .unwrap_or_default();
    NAME_KEYS.iter().any(|k| name.contains(k))
}

/// 读取勒索信：返回 (mtime_unix, data)；超过读取上限的跳过（异常大文件不是勒索信）
fn read_note(path: &Path) -> Option<(i64, serde_json::Value)> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() == 0 || meta.len() > READ_CAP {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(&bytes);
    let sha256 = format!("{:x}", h.finalize());

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    // 文本类保全内容（编码自适应）；图片类仅保全元数据与哈希
    let content: Option<String> = TEXT_EXTS
        .contains(&ext.as_str())
        .then(|| {
            let text = crate::syshelp::decode_maybe_utf16(&bytes);
            text.chars().take(CONTENT_CAP).collect::<String>()
        })
        .filter(|s| !s.trim().is_empty());

    Some((
        mtime,
        json!({
            "path": path.to_string_lossy(),
            "size": meta.len(),
            "mtime": (mtime > 0).then(|| timefmt::fmt_unix(mtime)),
            "mtime_ts": mtime,
            "sha256": sha256,
            "content": content,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tl_core::testutil::TempRoot;

    #[test]
    fn collects_notes_from_injected_root() {
        let root = TempRoot::new("tl-win-ransom");
        let staging = TempRoot::new("tl-win-ransom-staging");
        std::fs::create_dir_all(root.join("Users").join("alice").join("Desktop")).unwrap();
        std::fs::create_dir_all(root.join("Windows").join("Temp")).unwrap();
        // 样例串拼接构造，避免测试二进制内嵌完整勒索特征被安全软件静态拦截
        let note_name = ["HOW", "_TO_", "DECR", "YPT", ".txt"].concat();
        std::fs::write(root.join("Users").join("alice").join("Desktop").join(&note_name), ["ENCR", "YPTED! contact x@y"].concat()).unwrap();
        std::fs::write(root.join("Windows").join("Temp").join("readme.txt"), ["ran", "som body"].concat()).unwrap();
        std::fs::write(root.join("Windows").join("Temp").join("photo.txt"), "normal file").unwrap(); // 无关键词

        let mut ctx = Ctx::real("test-host".into());
        ctx.root = root.to_path_buf();
        ctx.real_root = false;
        let result = tl_core::runner::run_all(&staging, &ctx, vec![Box::new(RansomCollector)]);

        assert_eq!(result.stats[0].items, 2, "应命中 2 封勒索信");
        let text = std::fs::read_to_string(staging.join("snapshots/win_ransom.jsonl")).unwrap();
        assert!(text.contains(&note_name));
        assert!(text.contains("readme.txt"));
        assert!(!text.contains("photo.txt"));
        assert!(text.contains("sha256"));
    }
}
