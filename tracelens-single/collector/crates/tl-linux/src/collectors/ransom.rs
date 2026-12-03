//! ln_ransom：勒索信采集（常见文件名特征 + 候选目录浅扫描，内容与 sha256 保全）
//! 快照型（snapshots/ln_ransom.jsonl）；文件 mtime 即加密发生时刻的近似锚点。

use anyhow::Result;
use serde_json::json;
use std::path::{Path, PathBuf};
use tl_core::{timefmt, Collector, Ctx, Outcome, ShardWriter};
use walkdir::WalkDir;

const MAX_NOTES: usize = 200;
const READ_CAP: u64 = 256 * 1024;
const CONTENT_CAP: usize = 64 * 1024;

/// 文件名关键词（小写包含即命中；配合扩展名白名单控误报）
const NAME_KEYS: &[&str] = &[
    "how_to",
    "read_me",
    "readme",
    "restore",
    "decrypt",
    "recover",
    "all_your",
    "files_encrypted",
    "encrypted",
    "!!!",
    "wanna",
    "unlock",
    "ransom",
    "bitcoin",
    "help_your",
    "get_my",
    "your_files",
];
const TEXT_EXTS: &[&str] = &["txt", "html", "htm", "hta"];
const ALL_EXTS: &[&str] = &["txt", "html", "htm", "hta", "bmp", "png", "jpg"];

pub struct RansomCollector;

impl Collector for RansomCollector {
    fn id(&self) -> &'static str {
        "ln_ransom"
    }

    fn category(&self) -> tl_core::Category {
        tl_core::Category::Snapshots
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items = 0u64;
        let mut problems = Vec::new();
        // 家目录（每用户一层）、root、临时目录与 Web 根
        let mut roots: Vec<(PathBuf, usize)> = vec![
            (ctx.root.join("root"), 1),
            (ctx.root.join("tmp"), 2),
            (ctx.root.join("var/tmp"), 2),
            (ctx.root.join("srv"), 3),
            (ctx.root.join("var/www"), 3),
        ];
        if let Ok(rd) = std::fs::read_dir(ctx.root.join("home")) {
            for e in rd.filter_map(|e| e.ok()) {
                roots.push((e.path(), 2));
            }
        }
        for (root, depth) in roots {
            if !root.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&root).max_depth(depth).into_iter() {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        problems.push(e.to_string());
                        continue;
                    }
                };
                if !entry.file_type().is_file() || items as usize >= MAX_NOTES {
                    continue;
                }
                let path = entry.path();
                if !is_candidate(path) {
                    continue;
                }
                let note = match read_note(path) {
                    Ok(v) => v,
                    Err(e) => {
                        problems.push(format!("{}: {e}", path.display()));
                        continue;
                    }
                };
                if let Some((mtime, data)) = note {
                    out.emit(
                        (mtime > 0).then(|| timefmt::fmt_unix(mtime)).as_deref(),
                        "ln_ransom.note",
                        &data,
                    )?;
                    items += 1;
                }
            }
        }
        if items as usize >= MAX_NOTES {
            problems.push("勒索信达到 200 条上限，候选范围可能不完整".into());
        }
        Ok(crate::diagnostics::outcome(items, problems))
    }
}

fn is_candidate(path: &Path) -> bool {
    let Some(ext) = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
    else {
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
fn read_note(path: &Path) -> std::io::Result<Option<(i64, serde_json::Value)>> {
    let meta = std::fs::metadata(path)?;
    if meta.len() == 0 || meta.len() > READ_CAP {
        return Err(std::io::Error::other(
            "候选勒索信为空或超过 256KiB，未收集内容",
        ));
    }
    let bytes = std::fs::read(path)?;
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
    let content: Option<String> = TEXT_EXTS
        .contains(&ext.as_str())
        .then(|| {
            String::from_utf8_lossy(&bytes)
                .chars()
                .take(CONTENT_CAP)
                .collect::<String>()
        })
        .filter(|s| !s.trim().is_empty());

    Ok(Some((
        mtime,
        json!({
            "path": path.to_string_lossy(),
            "size": meta.len(),
            "mtime": (mtime > 0).then(|| timefmt::fmt_unix(mtime)),
            "mtime_ts": mtime,
            "sha256": sha256,
            "content": content,
        }),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_matching() {
        assert!(is_candidate(Path::new(
            "/home/u/Desktop/HOW_TO_DECRYPT.txt"
        )));
        assert!(is_candidate(Path::new("/home/u/!!!RESTORE_FILES!!!.html")));
        assert!(is_candidate(Path::new("/tmp/readme.txt")));
        assert!(!is_candidate(Path::new("/home/u/notes.db"))); // 扩展名不符
        assert!(!is_candidate(Path::new("/home/u/photo.txt"))); // 文件名无关键词
    }
}
