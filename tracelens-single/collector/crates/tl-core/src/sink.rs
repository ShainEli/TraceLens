//! JSONL 分片写入器：每个采集器独占一个分片文件（events/<id>.jsonl 或 snapshots/<id>.jsonl），
//! 懒创建（零行不落空文件）、边写边算 sha256、单行 ≤ 1MB 截断标记。

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::manifest::FileStat;

/// A run-wide raw byte budget shared by parallel collectors and fixed Linux sources.
#[derive(Clone)]
pub struct RawBudget(pub std::sync::Arc<std::sync::Mutex<(u64, u64)>>);
impl RawBudget {
    pub fn new(limit: u64) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new((0, limit))))
    }
    pub fn used(&self) -> u64 {
        self.0.lock().unwrap().0
    }
}

const MAX_LINE_BYTES: usize = 1024 * 1024;

/// 分片类别（决定子目录名）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Events,
    Snapshots,
}

impl Category {
    pub fn dir_name(self) -> &'static str {
        match self {
            Category::Events => "events",
            Category::Snapshots => "snapshots",
        }
    }
}

pub struct ShardWriter {
    out_dir: PathBuf,
    rel: String,
    writer: Option<BufWriter<File>>,
    lines: u64,
    bytes: u64,
    hasher: Sha256,
    /// add_raw 保全的原始证据文件（finish 时并入 manifest files 记账）
    raw_files: Vec<FileStat>,
    time_window: (Option<i64>, Option<i64>),
    filtered: u64,
    raw_budget: Option<RawBudget>,
}

impl ShardWriter {
    /// 仅记录路径，文件在首次 emit 时才创建
    pub fn new(out_dir: &std::path::Path, category: Category, module: &str) -> Self {
        let rel = format!("{}/{}.jsonl", category.dir_name(), module);
        Self {
            out_dir: out_dir.to_path_buf(),
            rel,
            writer: None,
            lines: 0,
            bytes: 0,
            hasher: Sha256::new(),
            raw_files: Vec::new(),
            time_window: (None, None),
            filtered: 0,
            raw_budget: None,
        }
    }

    /// 保全原始证据文件：拷贝到包内 `raw/<rel>`，边拷边算 sha256 并记账（finish 并入 manifest files）。
    /// 供需要原件取证采集扩展使用（如 Oracle listener/alert；任何 Collector 实现内可调用）
    pub fn add_raw(&mut self, src: &std::path::Path, rel: &str) -> std::io::Result<u64> {
        self.add_raw_limited(src, rel, 2 * 1024 * 1024 * 1024)
    }

    pub fn add_raw_limited(
        &mut self,
        src: &std::path::Path,
        rel: &str,
        limit: u64,
    ) -> std::io::Result<u64> {
        use std::io::Read;
        if rel.contains('\\')
            || rel.contains(':')
            || std::path::Path::new(rel).is_absolute()
            || std::path::Path::new(rel)
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "unsafe raw path",
            ));
        }
        let meta = fs::symlink_metadata(src)?;
        if !meta.is_file() {
            return Err(std::io::Error::other("raw source is not a regular file"));
        }
        let size = meta.len();
        if size > limit {
            return Err(std::io::Error::other("raw file exceeds byte limit"));
        }
        // Hold the ledger while copying: parallel raw writers cannot overspend the run budget.
        let mut ledger = self.raw_budget.as_ref().map(|b| b.0.lock().unwrap());
        if ledger
            .as_ref()
            .is_some_and(|b| b.0.saturating_add(size) > b.1)
        {
            return Err(std::io::Error::other("raw run byte budget exhausted"));
        }
        let dest = self.out_dir.join("raw").join(rel);
        if let Some(p) = dest.parent() {
            fs::create_dir_all(p)?;
        }
        let mut created = false;
        let copy_result = (|| -> std::io::Result<(u64, String)> {
            let mut options = fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
            }
            let mut opened = options.open(src)?;
            let opened_meta = opened.metadata()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
                    return Err(std::io::Error::other("raw source replaced before open"));
                }
            }
            if !opened_meta.is_file() {
                return Err(std::io::Error::other("raw source changed file type"));
            }
            let mut r = (&mut opened).take(size);
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)?;
            created = true;
            let mut w = BufWriter::new(file);
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 65536];
            let mut total = 0;
            loop {
                let n = r.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                w.write_all(&buf[..n])?;
                total += n as u64;
            }
            w.flush()?;
            if total != size {
                return Err(std::io::Error::other(
                    "raw source shrank while reading; incomplete copy removed",
                ));
            }
            Ok((total, format!("{:x}", hasher.finalize())))
        })();
        let (total, sha256) = match copy_result {
            Ok(v) => v,
            Err(e) => {
                if created {
                    let _ = fs::remove_file(&dest);
                }
                return Err(e);
            }
        };
        if let Some(b) = ledger.as_mut() {
            b.0 += total;
        }
        self.raw_files.push(FileStat {
            path: format!("raw/{rel}"),
            sha256,
            bytes: total,
            lines: 0,
        });
        Ok(total)
    }

    /// 写一行 envelope：{"ts":…|null,"type":"…","data":{…}}
    pub fn emit(&mut self, ts: Option<&str>, typ: &str, data: &Value) -> std::io::Result<()> {
        if let Some(t) = ts.and_then(crate::timefmt::parse_unix) {
            if self.time_window.0.is_some_and(|s| t < s)
                || self.time_window.1.is_some_and(|u| t > u)
            {
                self.filtered += 1;
                return Ok(());
            }
        }
        let mut envelope = json!({ "ts": ts, "type": typ, "data": data });
        let mut line = serde_json::to_string(&envelope).unwrap_or_default();
        if line.len() > MAX_LINE_BYTES {
            // P3 单行上限两级防线：①字段级——超 64K 的字符串截断（保留 envelope 结构）
            if let Some(obj) = envelope.get_mut("data").and_then(Value::as_object_mut) {
                for (_k, v) in obj.iter_mut() {
                    if let Value::String(s) = v {
                        if s.len() > 64 * 1024 {
                            let cut: String = s.chars().take(64 * 1024).collect();
                            *s = format!("{cut}…[truncated]");
                        }
                    }
                }
            }
            envelope["truncated"] = json!(true);
            line = serde_json::to_string(&envelope).unwrap_or_default();
            // ②字节级兜底——多字段各居中位或大非字符串值（数组/嵌套）字段级截断后仍超限时，
            // 整体舍弃 data 只留丢弃字节数说明：行恒为有界且合法 JSON，平台侧类型码可见不静默
            if line.len() > MAX_LINE_BYTES {
                let dropped = line.len();
                envelope["data"] = json!({ "droppedBytes": dropped, "note": "字段级截断后仍超单行上限，data 已整体舍弃" });
                line = serde_json::to_string(&envelope).unwrap_or_default();
            }
        }
        if self.writer.is_none() {
            let path = self.out_dir.join(&self.rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            self.writer = Some(BufWriter::new(File::create(path)?));
        }
        let w = self.writer.as_mut().expect("writer just created");
        w.write_all(line.as_bytes())?;
        w.write_all(b"\n")?;
        self.hasher.update(line.as_bytes());
        self.hasher.update(b"\n");
        self.bytes += line.len() as u64 + 1;
        self.lines += 1;
        Ok(())
    }

    pub fn set_raw_budget(&mut self, budget: Option<RawBudget>) {
        self.raw_budget = budget;
    }

    /// State evidence retains its historical timestamp without event-window filtering.
    pub fn emit_state(&mut self, ts: Option<&str>, typ: &str, data: &Value) -> std::io::Result<()> {
        let window = self.time_window;
        self.time_window = (None, None);
        let result = self.emit(ts, typ, data);
        self.time_window = window;
        result
    }

    pub fn lines(&self) -> u64 {
        self.lines
    }

    pub fn set_time_window(&mut self, since: Option<i64>, until: Option<i64>) {
        self.time_window = (since, until);
    }

    pub fn filtered(&self) -> u64 {
        self.filtered
    }

    /// 分片根目录（run 级 staging）——GA-G8：采集器需要临时落盘时在此内建随机名
    /// 子目录，不再写可预测的 %TEMP% 路径（同用户恶意进程可预置 reparse point 劫持落点）
    pub fn out_dir(&self) -> &std::path::Path {
        &self.out_dir
    }

    /// 关闭并返回文件统计（jsonl 分片 + add_raw 保全的原始证据）；均未写入返回空
    pub fn finish(self) -> std::io::Result<Vec<FileStat>> {
        let (files, error) = self.finish_recover();
        if let Some(e) = error {
            Err(e)
        } else {
            Ok(files)
        }
    }

    /// Keep already committed raw evidence registered when the JSONL flush fails.
    pub fn finish_recover(mut self) -> (Vec<FileStat>, Option<std::io::Error>) {
        let mut out = std::mem::take(&mut self.raw_files);
        if let Some(mut w) = self.writer.take() {
            if let Err(e) = w.flush() {
                drop(w);
                let _ = fs::remove_file(self.out_dir.join(&self.rel));
                return (out, Some(e));
            }
            drop(w);
            out.push(FileStat {
                path: self.rel,
                sha256: format!("{:x}", self.hasher.finalize()),
                bytes: self.bytes,
                lines: self.lines,
            });
        }
        (out, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempRoot;

    #[test]
    fn event_time_window_keeps_bounds_and_undated_evidence() {
        let dir = TempRoot::new("tl-window");
        let mut w = ShardWriter::new(&dir, Category::Events, "window");
        w.set_time_window(Some(100), Some(200));
        for ts in [
            Some(crate::timefmt::fmt_unix(99)),
            Some(crate::timefmt::fmt_unix(100)),
            Some(crate::timefmt::fmt_unix(200)),
            Some(crate::timefmt::fmt_unix(201)),
            None,
        ] {
            w.emit(ts.as_deref(), "event", &json!({})).unwrap();
        }
        assert_eq!(w.lines(), 3);
        assert_eq!(w.filtered(), 2);
        assert_eq!(w.finish().unwrap()[0].lines, 3);
    }

    #[test]
    fn lazy_create_and_stat() {
        let dir = TempRoot::new("tl-core-sink");
        let w0 = ShardWriter::new(&dir, Category::Events, "demo");
        assert!(w0.finish().unwrap().is_empty(), "零行不落文件");

        let mut w = ShardWriter::new(&dir, Category::Events, "demo");
        w.emit(
            Some("2025-10-13T14:08:53.771Z"),
            "demo.x",
            &serde_json::json!({"a":1}),
        )
        .unwrap();
        w.emit(None, "demo.y", &serde_json::json!({})).unwrap();
        let stats = w.finish().unwrap();
        assert_eq!(stats.len(), 1);
        let stat = &stats[0];
        assert_eq!(stat.path, "events/demo.jsonl");
        assert_eq!(stat.lines, 2);
        assert_eq!(stat.sha256.len(), 64);
        assert!(stat.bytes > 0);

        let text = fs::read_to_string(dir.join("events/demo.jsonl")).unwrap();
        let first: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first["ts"], "2025-10-13T14:08:53.771Z");
        assert_eq!(first["type"], "demo.x");
        assert_eq!(first["data"]["a"], 1);
        let second: Value = serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
        assert!(second["ts"].is_null());
    }

    #[test]
    fn oversized_line_truncated() {
        let dir = TempRoot::new("tl-core-sink-big");
        let mut w = ShardWriter::new(&dir, Category::Snapshots, "big");
        let big = "x".repeat(2 * MAX_LINE_BYTES);
        w.emit(None, "big.x", &json!({ "content": big })).unwrap();
        let stats = w.finish().unwrap();
        let stat = &stats[0];
        assert!(
            stat.bytes <= MAX_LINE_BYTES as u64 + 512,
            "截断后行仍有上限"
        );
        let text = fs::read_to_string(dir.join("snapshots/big.jsonl")).unwrap();
        let v: Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(v["truncated"], true);
        assert!(v["data"]["content"]
            .as_str()
            .unwrap()
            .contains("[truncated]"));
    }

    /// P3：多字段各居中位（无单字段超 64K 触发字段级截断）整体超限时，字节级兜底生效——
    /// 行恒为有界合法 JSON，data 舍弃但 droppedBytes 可见
    #[test]
    fn oversized_many_fields_hard_capped() {
        let dir = TempRoot::new("tl-core-sink-many");
        let mut w = ShardWriter::new(&dir, Category::Snapshots, "many");
        // 40 × 60K 字符 = 2.4MB：任一单字段都不超 64K 阈值
        let mut obj = serde_json::Map::new();
        for i in 0..40 {
            obj.insert(format!("f{i}"), json!("y".repeat(60 * 1024)));
        }
        w.emit(None, "many.x", &Value::Object(obj)).unwrap();
        let stats = w.finish().unwrap();
        assert!(
            stats[0].bytes <= MAX_LINE_BYTES as u64 + 512,
            "兜底后行仍有上限"
        );
        let text = fs::read_to_string(dir.join("snapshots/many.jsonl")).unwrap();
        let v: Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(v["truncated"], true, "兜底截断标记应在");
        assert!(
            v["data"]["droppedBytes"].as_u64().unwrap() > MAX_LINE_BYTES as u64,
                "应整体舍弃 data 并标注字节数：{v}"
        );
    }

    #[test]
    fn add_raw_preserves_file_with_hash() {
        let dir = TempRoot::new("tl-core-sink-raw");
        let src = dir.join("listener.log");
        fs::write(
            &src,
            "19-OCT-2026 16:57:31 * (CONNECT_DATA=(SERVICE_NAME=orcl)) * establish * orcl * 0\n",
        )
        .unwrap();

        let mut w = ShardWriter::new(&dir, Category::Snapshots, "ln_demo");
        let n = w.add_raw(&src, "oracle/listener.log").unwrap();
        assert!(n > 0);
        // jsonl 零行：finish 只含 raw 一项
        let stats = w.finish().unwrap();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].path, "raw/oracle/listener.log");
        assert_eq!(stats[0].sha256.len(), 64);
        assert_eq!(stats[0].bytes, n);
        assert!(
            dir.join("raw").join("oracle").join("listener.log").exists(),
            "原件应落包内"
        );
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use crate::testutil::TempRoot;
    #[test]
    fn budget_failure_and_duplicate_do_not_destroy_committed_evidence() {
        let root = TempRoot::new("tl-budget");
        let source = root.join("source");
        fs::write(&source, "abcdef").unwrap();
        let budget = RawBudget::new(10);
        let mut w = ShardWriter::new(&root, Category::Events, "test");
        w.set_raw_budget(Some(budget.clone()));
        assert_eq!(w.add_raw(&source, "a.log").unwrap(), 6);
        assert!(w.add_raw(&source, "b.log").is_err());
        assert_eq!(budget.used(), 6);
        assert!(w.add_raw(&source, "../escape").is_err());
        // Duplicate destination must not unlink the already committed file.
        w.set_raw_budget(None);
        assert!(w.add_raw(&source, "a.log").is_err());
        assert_eq!(
            fs::read_to_string(root.join("raw/a.log")).unwrap(),
            "abcdef"
        );
        assert_eq!(w.finish().unwrap().len(), 1);
    }
    #[test]
    #[cfg(unix)]
    fn flush_failure_preserves_raw_registration() {
        use std::os::unix::fs::symlink;
        if !std::path::Path::new("/dev/full").exists() {
            return;
        }
        let root = TempRoot::new("tl-flush");
        fs::create_dir_all(root.join("events")).unwrap();
        let source = root.join("source");
        fs::write(&source, "raw").unwrap();
        let mut w = ShardWriter::new(&root, Category::Events, "bad");
        w.add_raw(&source, "good.log").unwrap();
        symlink("/dev/full", root.join("events/bad.jsonl")).unwrap();
        w.emit(None, "test", &json!({"small":true})).unwrap();
        let (files, error) = w.finish_recover();
        assert!(error.is_some());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "raw/good.log");
    }
}
