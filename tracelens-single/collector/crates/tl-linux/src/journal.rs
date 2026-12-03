//! Journal export is a derived artifact, not a filesystem-consistent binary original.
use crate::raw_logs::Sources;
use serde_json::json;
use std::io::{BufRead, Read, Seek, SeekFrom};
use std::path::Path;

/// Locate complete export records, including native binary fields. Never split inside a payload.
pub fn complete_export(path: &Path) -> std::io::Result<(u64, serde_json::Value)> {
    let mut reader = std::io::BufReader::new(std::fs::File::open(path)?);
    let mut complete = 0;
    let mut line = Vec::new();
    let mut first = None::<String>;
    let mut last = None::<String>;
    let mut records = 0u64;
    let mut fields = 0usize;
    let mut record_ts = None::<String>;
    let mut cursor = None::<String>;
    let mut first_cursor = None::<String>;
    let mut last_cursor = None::<String>;
    loop {
        line.clear();
        let n = (&mut reader)
            .take(1024 * 1024 + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if n > 1024 * 1024 || line.last() != Some(&b'\n') {
            break;
        }
        if line == b"\n" {
            if fields > 0 {
                complete = reader.stream_position()?;
                records += 1;
                if first.is_none() {
                    first = record_ts.clone();
                }
                last = record_ts.take();
                if first_cursor.is_none() {
                    first_cursor = cursor.clone();
                }
                last_cursor = cursor.take();
                fields = 0;
            }
            continue;
        }
        fields += 1;
        if let Some(eq) = line.iter().position(|b| *b == b'=') {
            if &line[..eq] == b"__REALTIME_TIMESTAMP" {
                let ts = String::from_utf8_lossy(&line[eq + 1..line.len() - 1]).into_owned();
                record_ts = Some(ts);
            } else if &line[..eq] == b"__CURSOR" {
                cursor = Some(String::from_utf8_lossy(&line[eq + 1..line.len() - 1]).into_owned());
            }
        } else {
            let mut len = [0u8; 8];
            if reader.read_exact(&mut len).is_err() {
                break;
            }
            let size = u64::from_le_bytes(len);
            let position = reader.stream_position()?;
            let end = reader.get_ref().metadata()?.len();
            if size > end.saturating_sub(position).saturating_sub(1) {
                break;
            }
            reader.seek(SeekFrom::Current(size as i64))?;
            let mut newline = [0];
            if reader.read_exact(&mut newline).is_err() || newline != *b"\n" {
                break;
            }
        }
    }
    Ok((
        complete,
        json!({"records":records,"firstRealtimeMicroseconds":first,"lastRealtimeMicroseconds":last,"firstCursor":first_cursor,"lastCursor":last_cursor,"order":"newest_first","artifact":"journal_export_derived","consistentSnapshot":false}),
    ))
}
pub fn collect(s: &mut Sources<'_>) -> anyhow::Result<()> {
    s.begin("raw_journal");
    if !s.enabled() {
        s.end();
        return Ok(());
    }
    if !s.ctx.real_root {
        s.note(
            Path::new("journalctl"),
            "disabled",
            "合成根不调用本机 journalctl",
            json!({}),
        );
        s.end();
        return Ok(());
    }
    let cap = s.remaining().min(2 * 1024 * 1024 * 1024);
    if cap == 0 {
        s.note(
            Path::new("journalctl"),
            "truncated",
            "全局原件预算耗尽",
            json!({}),
        );
        s.end();
        return Ok(());
    }
    let temp = s.staging.join("tmp-journal");
    std::fs::create_dir_all(&temp)?;
    let path = temp.join("export");
    let mut cmd = std::process::Command::new("journalctl");
    cmd.args(["--no-pager", "--reverse", "--output=export"]);
    match crate::command::run(
        cmd,
        std::time::Duration::from_secs(120),
        cap,
        Some(&path),
        vec![],
    ) {
        Ok(result) => {
            if let Some(problem) = result.problem {
                s.note(
                    Path::new("journalctl"),
                    "truncated",
                    &problem,
                    json!({"byteLimit":cap}),
                );
            }
            if !result.stderr.trim().is_empty() {
                s.note(
                    Path::new("journalctl"),
                    "warning",
                    &result.stderr.chars().take(1024).collect::<String>(),
                    json!({}),
                );
            }
            let original = std::fs::metadata(&path)?.len();
            let (len, detail) = complete_export(&path)?;
            if len < original {
                s.note(
                    Path::new("journalctl"),
                    "truncated",
                    "尾部不完整 export 记录已剔除",
                    json!({"discardedBytes":original-len}),
                );
            }
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)?
                .set_len(len)?;
            if len > 0 {
                s.generated(&path, "raw/journal/local.export", detail)?;
            } else {
                s.note(
                    Path::new("journalctl"),
                    "empty",
                    "未导出可读 journal 记录，不能证明没有日志",
                    json!({}),
                );
            }
        }
        Err(e) => s.note(Path::new("journalctl"), "failed", &e.to_string(), json!({})),
    }
    let _ = std::fs::remove_dir_all(temp);
    s.end();
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use tl_core::testutil::TempRoot;
    #[test]
    fn binary_record_boundaries() {
        // 记录文件放在自动清理的临时根目录里（此前直接落在系统临时目录下，失败即残留）
        let dir = TempRoot::new("tl-journal");
        let p = dir.join("boundary.export");
        let mut b = b"__REALTIME_TIMESTAMP=1000000\nMESSAGE\n".to_vec();
        b.extend_from_slice(&5u64.to_le_bytes());
        b.extend_from_slice(b"a\n\nb\0\n\n");
        let good = b.len();
        b.extend_from_slice(b"MESSAGE\n\x10\0\0");
        std::fs::write(&p, b).unwrap();
        let (n, v) = complete_export(&p).unwrap();
        assert_eq!(n, good as u64);
        assert_eq!(v["records"], 1);
    }
}
