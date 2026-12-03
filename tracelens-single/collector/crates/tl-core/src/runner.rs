//! 并行采集运行器：线程池 + panic 隔离 + manifest 汇总。
//! 单采集器失败只记 manifest（status=failed + reason），不拖垮整包。

use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Instant;

use anyhow::Result;

use crate::manifest::{CollectorStat, FileStat, Status};
use crate::sink::{Category, ShardWriter};

/// 采集上下文：root 允许注入合成根（测试/复放），默认真实根 "/"
#[derive(Clone)]
pub struct Ctx {
    pub root: PathBuf,
    pub hostname: String,
    /// unix 秒下限（事件/文件时间过滤）
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub full_disk: bool,
    pub hash: bool,
    /// root 是否为真实系统根（决定 journalctl 等子进程兜底是否允许）
    pub real_root: bool,
}

impl Ctx {
    pub fn real(hostname: String) -> Self {
        Self {
            root: PathBuf::from("/"),
            hostname,
            since: None,
            until: None,
            full_disk: false,
            hash: false,
            real_root: true,
        }
    }

    /// 根相对路径（rel 以 `/` 开头的写法或直接相对均可）
    pub fn path(&self, rel: &str) -> PathBuf {
        let rel = rel.trim_start_matches('/');
        self.root.join(rel)
    }

    /// 读文本（UTF-8 lossy；Linux 日志实践中非 UTF-8 罕见）
    pub fn read_string(&self, rel: &str) -> Option<String> {
        let b = std::fs::read(self.path(rel)).ok()?;
        Some(String::from_utf8_lossy(&b).into_owned())
    }

    pub fn read_bytes(&self, rel: &str) -> Option<Vec<u8>> {
        std::fs::read(self.path(rel)).ok()
    }

    /// 时间窗过滤：None 视为通过
    pub fn in_window(&self, ts: Option<i64>) -> bool {
        match ts {
            None => true,
            Some(t) => self.since.is_none_or(|s| t >= s) && self.until.is_none_or(|u| t <= u),
        }
    }
}

/// 采集器产出：items=0 → status=empty；degraded 有值 → status=degraded
pub struct Outcome {
    pub items: u64,
    pub degraded: Option<String>,
}

impl Outcome {
    pub fn ok(items: u64) -> Self {
        Self {
            items,
            degraded: None,
        }
    }
    pub fn degraded(items: u64, reason: impl Into<String>) -> Self {
        Self {
            items,
            degraded: Some(reason.into()),
        }
    }
}

/// 采集器 trait：一个采集模块 = 一个分片文件
pub trait Collector: Send + Sync {
    /// 模块 id，同时是分片文件名（如 ln_login）
    fn id(&self) -> &'static str;
    fn category(&self) -> Category {
        Category::Events
    }
    /// Output location and event time semantics are independent. Default preserves Windows behavior.
    fn filter_time(&self) -> bool {
        self.category() == Category::Events
    }
    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome>;
}

pub struct RunResult {
    pub stats: Vec<CollectorStat>,
    pub files: Vec<FileStat>,
}

const MAX_THREADS: usize = 8;

/// 并行执行全部采集器（保持传入顺序汇总），返回逐采集器状态与分片文件统计
pub fn run_all(dir: &std::path::Path, ctx: &Ctx, collectors: Vec<Box<dyn Collector>>) -> RunResult {
    run_all_with_budget(dir, ctx, collectors, None)
}

pub fn run_all_with_budget(
    dir: &std::path::Path,
    ctx: &Ctx,
    collectors: Vec<Box<dyn Collector>>,
    budget: Option<crate::sink::RawBudget>,
) -> RunResult {
    let results: Mutex<Vec<(usize, CollectorStat, Vec<FileStat>)>> = Mutex::new(Vec::new());
    let next: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let total = collectors.len();
    let n_threads = total.clamp(1, MAX_THREADS);

    let collectors_ref: &[Box<dyn Collector>] = &collectors;
    std::thread::scope(|scope| {
        for _ in 0..n_threads {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if i >= total {
                    break;
                }
                let c = &collectors_ref[i];
                let started = Instant::now();
                let mut shard = ShardWriter::new(dir, c.category(), c.id());
                if c.filter_time() {
                    shard.set_time_window(ctx.since, ctx.until);
                }
                shard.set_raw_budget(budget.clone());
                let run = std::panic::catch_unwind(AssertUnwindSafe(|| c.run(ctx, &mut shard)));
                let ms = started.elapsed().as_millis() as u64;
                let mut stat = match run {
                    Ok(Ok(outcome)) => {
                        let status = if outcome.degraded.is_some() {
                            Status::Degraded
                        } else if outcome.items.saturating_sub(shard.filtered()) == 0 {
                            Status::Empty
                        } else {
                            Status::Ok
                        };
                        CollectorStat {
                            id: c.id().to_string(),
                            status,
                            reason: outcome.degraded,
                            items: outcome.items.saturating_sub(shard.filtered()),
                            ms,
                        }
                    }
                    Ok(Err(e)) => CollectorStat {
                        id: c.id().to_string(),
                        status: Status::Failed,
                        reason: Some(format!("{e:#}")),
                        items: 0,
                        ms,
                    },
                    Err(p) => CollectorStat {
                        id: c.id().to_string(),
                        status: Status::Failed,
                        reason: Some(format!("panic: {}", panic_msg(&p))),
                        items: 0,
                        ms,
                    },
                };
                let (files, close_error) = shard.finish_recover();
                if let Some(e) = close_error {
                    stat.status = Status::Failed;
                    stat.reason = Some(format!(
                        "{}; 分片关闭失败：{e}",
                        stat.reason.as_deref().unwrap_or("")
                    ));
                }
                stat.items = files
                    .iter()
                    .map(|f| {
                        if f.path.ends_with(".jsonl") {
                            f.lines
                        } else {
                            1
                        }
                    })
                    .sum();
                results.lock().unwrap().push((i, stat, files));
            });
        }
    });

    let mut all = results.into_inner().unwrap();
    all.sort_by_key(|(i, _, _)| *i);
    let stats = all.iter().map(|(_, s, _)| s.clone()).collect();
    let files = all.into_iter().flat_map(|(_, _, f)| f).collect();
    RunResult { stats, files }
}

fn panic_msg(p: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::Category;
    use crate::testutil::TempRoot;
    use serde_json::json;

    struct Demo(&'static str, Behavior);
    enum Behavior {
        Ok(u64),
        Empty,
        Degraded,
        Err,
        Panic,
    }
    impl Collector for Demo {
        fn id(&self) -> &'static str {
            self.0
        }
        fn category(&self) -> Category {
            Category::Snapshots
        }
        fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
            match &self.1 {
                Behavior::Ok(n) => {
                    for i in 0..*n {
                        out.emit(None, "demo.ok", &json!({ "i": i }))?;
                    }
                    Ok(Outcome::ok(*n))
                }
                Behavior::Empty => Ok(Outcome::ok(0)),
                Behavior::Degraded => Ok(Outcome::degraded(3, "shadow unreadable")),
                Behavior::Err => anyhow::bail!("boom"),
                Behavior::Panic => panic!("kaboom"),
            }
        }
    }

    #[test]
    fn statuses_and_isolation() {
        let dir = TempRoot::new("tl-core-runner");
        let ctx = Ctx::real("t".into());
        let r = run_all(
            &dir,
            &ctx,
            vec![
                Box::new(Demo("ok_one", Behavior::Ok(5))),
                Box::new(Demo("empty_one", Behavior::Empty)),
                Box::new(Demo("deg_one", Behavior::Degraded)),
                Box::new(Demo("err_one", Behavior::Err)),
                Box::new(Demo("panic_one", Behavior::Panic)),
            ],
        );
        let by: Vec<(&str, Status)> = r.stats.iter().map(|s| (s.id.as_str(), s.status)).collect();
        assert_eq!(
            by,
            vec![
                ("ok_one", Status::Ok),
                ("empty_one", Status::Empty),
                ("deg_one", Status::Degraded),
                ("err_one", Status::Failed),
                ("panic_one", Status::Failed),
            ]
        );
        assert_eq!(r.stats[3].reason.as_deref(), Some("boom"));
        assert!(r.stats[4].reason.as_deref().unwrap().contains("kaboom"));
        // 只有真实产出行的采集器落分片：ok_one 与 deg_one（degraded 的 Demo 未 emit，仅状态）
        assert!(r.files.iter().all(|f| f.path.ends_with(".jsonl")));
        let ok_file = r
            .files
            .iter()
            .find(|f| f.path == "snapshots/ok_one.jsonl")
            .unwrap();
        assert_eq!(ok_file.lines, 5);
    }
}
