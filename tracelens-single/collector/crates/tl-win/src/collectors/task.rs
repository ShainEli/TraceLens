//! win_task：计划任务定义（C:\Windows\System32\Tasks XML：<Command>/<Arguments>/<Author> 提取）

use anyhow::Result;
use serde_json::json;
#[cfg(any(windows, test))]
use std::path::Path;
use walkdir::WalkDir;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::syshelp;

pub struct TaskCollector;

const MAX_TASKS: usize = 3000;

impl Collector for TaskCollector {
    fn id(&self) -> &'static str {
        "win_task"
    }

    fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut reasons: Vec<String> = Vec::new();
        #[cfg(windows)]
        let items: u64;
        #[cfg(not(windows))]
        let items: u64 = 0;

        #[cfg(windows)]
        {
            let root = r"C:\Windows\System32\Tasks";
            if !Path::new(root).is_dir() {
                anyhow::bail!("Tasks 目录不可访问（需管理员）：{root}");
            }
            let mut empty_cmd_nul: u64 = 0;
            // Tasks 目录对标准用户不可列、不可读；遍历与读取失败必须计数上报，
            // 静默丢弃会让「读不到」看起来像「没有计划任务」
            let (unreadable, found, first_unreadable, truncated) = walk_task_files(
                Path::new(root),
                |path| std::fs::read(path),
                |path, bytes| {
                    let text = syshelp::decode_maybe_utf16(&bytes);
                    // 提取动作命令与作者（XML 简单抽取，全文头部留证据）
                    let command = tag_value(&text, "Command").unwrap_or_default();
                    let arguments = tag_value(&text, "Arguments").unwrap_or_default();
                    let author = tag_value(&text, "Author").unwrap_or_default();
                    let date = tag_value(&text, "Date").unwrap_or_default();
                    // GA-G9：Command 为空且正文仍含 NUL = 解码失败金丝雀（UTF-16 嗅探漏网形态）；
                    // 正当的 ComHandler 型任务（无 Command）解码后不含 NUL，不计入
                    if command.is_empty() && text.contains('\0') {
                        empty_cmd_nul += 1;
                    }
                    let mtime = std::fs::metadata(path).ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64);
                    let name = path.strip_prefix(root).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| path.to_string_lossy().into_owned());
                    out.emit(
                        timefmt::parse_unix(&date).or(mtime).map(timefmt::fmt_unix).as_deref(),
                        "win_task.definition",
                        &json!({
                            "name": name, "path": path.to_string_lossy(),
                            "command": command, "arguments": arguments, "author": author,
                            "line": head(&text, 2048),
                        }),
                    )?;
                    Ok(())
                },
            )?;
            items = found;
            if truncated {
                reasons.push(format!("计划任务超 {MAX_TASKS} 截断"));
            }
            if unreadable > 0 {
                reasons.push(format!(
                    "{unreadable} 个任务路径不可读（多为权限，建议 --elevate）：{}",
                    first_unreadable.unwrap_or_default()
                ));
            }
            if empty_cmd_nul > 0 {
                reasons.push(format!("{empty_cmd_nul} 个任务解码异常（Command 为空且含 NUL，疑似未识别的 UTF-16 变体）"));
            }
        }

        #[cfg(not(windows))]
        {
            reasons.push("win_task 仅 Windows 平台".into());
        }

        Ok(match reasons.is_empty() {
            true => Outcome::ok(items),
            false => Outcome::degraded(items, reasons.join("；")),
        })
    }
}

/// 遍历任务目录里的文件并逐个读取。遍历失败（标准用户下列不了目录）与单文件读取失败
/// 都不静默丢弃：返回 (不可读条目数, 成功读取数, 首个错误, 是否超上限截断)，由调用方写进降级原因。
#[cfg(any(windows, test))]
fn walk_task_files(
    root: &Path,
    mut read: impl FnMut(&Path) -> std::io::Result<Vec<u8>>,
    mut on_file: impl FnMut(&Path, Vec<u8>) -> Result<()>,
) -> Result<(usize, u64, Option<String>, bool)> {
    let mut unreadable = 0usize;
    let mut found: u64 = 0;
    let mut first_unreadable: Option<String> = None;
    for next in WalkDir::new(root).max_depth(6) {
        let entry = match next {
            Ok(entry) => entry,
            Err(error) => {
                unreadable += 1;
                first_unreadable.get_or_insert_with(|| format!("{}: {}", error.path().unwrap_or(root).display(), error));
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        if found as usize >= MAX_TASKS {
            return Ok((unreadable, found, first_unreadable, true));
        }
        let bytes = match read(entry.path()) {
            Ok(bytes) => bytes,
            Err(error) => {
                unreadable += 1;
                first_unreadable.get_or_insert_with(|| format!("{}: {error}", entry.path().display()));
                continue;
            }
        };
        found += 1;
        on_file(entry.path(), bytes)?;
    }
    Ok((unreadable, found, first_unreadable, false))
}

/// 取首个 <tag>…</tag> 内容（XML 实体最小解码）
pub(crate) fn tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let rest = &xml[start..];
    let gt = rest.find('>')?;
    let body = &rest[gt + 1..];
    let end = body.find(&format!("</{tag}>"))?;
    Some(xml_decode(body[..end].trim()))
}

pub(crate) fn xml_decode(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// 头部保留（≤max 字节语义按字符截断）
pub(crate) fn head(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max).collect();
        format!("{t}…[truncated]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tl_core::testutil::TempRoot;

    #[test]
    fn extract_tags_with_entities() {
        let xml = r#"<Task><Actions><Exec><Command>"C:\Program Files\X\a.exe"</Command><Arguments>--run &amp; go</Arguments></Exec></Actions><RegistrationInfo><Author>SHAIN</Author></RegistrationInfo></Task>"#;
        assert_eq!(tag_value(xml, "Command").unwrap(), r#""C:\Program Files\X\a.exe""#);
        assert_eq!(tag_value(xml, "Arguments").unwrap(), "--run & go");
        assert_eq!(tag_value(xml, "Author").unwrap(), "SHAIN");
        assert!(tag_value(xml, "Missing").is_none());
    }

    /// 实机回归：读不到的条目必须计数上报，不能当作「没有任务」
    /// （非管理员下列不了 Tasks 目录，此前得到的是无原因的 empty，提权后其实有 290 个任务）
    #[test]
    fn unreadable_entries_are_counted() {
        let root = TempRoot::new("tl-task");
        std::fs::create_dir_all(root.join("Microsoft")).unwrap();
        std::fs::write(root.join("a.xml"), "<Task><Actions><Exec><Command>a.exe</Command></Exec></Actions></Task>").unwrap();
        std::fs::write(root.join("Microsoft").join("b.xml"), "<Task></Task>").unwrap();
        let mut seen = Vec::new();
        let (unreadable, found, first_unreadable, truncated) = walk_task_files(
            &root,
            |path| {
                if path.ends_with("b.xml") {
                    Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"))
                } else {
                    std::fs::read(path)
                }
            },
            |path, bytes| {
                seen.push(path.file_name().unwrap().to_string_lossy().into_owned());
                assert!(!bytes.is_empty());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!((unreadable, found, truncated), (1, 1, false));
        assert_eq!(seen, ["a.xml"], "读不到的文件不应交给调用方");
        assert!(first_unreadable.unwrap().contains("b.xml"));

        // 根目录不存在：遍历本身就失败，同样计入
        let (unreadable, found, first_unreadable, truncated) =
            walk_task_files(&root.join("missing"), |path| std::fs::read(path), |_, _| Ok(())).unwrap();
        assert_eq!((unreadable, found, truncated), (1, 0, false));
        assert!(first_unreadable.is_some());
    }
}
