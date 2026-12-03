//! Linux source discovery and preservation, one shared budget and an auditable source ledger.
use crate::config::Config;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tl_core::{Category, CollectorStat, Ctx, FileStat, ShardWriter, Status};

pub struct Sources<'a> {
    pub ctx: &'a Ctx,
    pub staging: &'a Path,
    pub budget: tl_core::sink::RawBudget,
    pub config: &'a Config,
    pub files: Vec<FileStat>,
    pub stats: Vec<CollectorStat>,
    pub details: Vec<Value>,
    seen: HashMap<String, String>,
    excluded: Vec<PathBuf>,
    active: String,
    problems: Vec<String>,
    problem_count: u64,
    items: u64,
    detail_count: u64,
    started: std::time::Instant,
}
impl<'a> Sources<'a> {
    pub fn new(
        ctx: &'a Ctx,
        staging: &'a Path,
        out: &Path,
        budget: tl_core::sink::RawBudget,
        config: &'a Config,
    ) -> Self {
        Self {
            ctx,
            staging,
            budget,
            config,
            files: vec![],
            stats: vec![],
            details: vec![],
            seen: HashMap::new(),
            excluded: vec![
                std::fs::canonicalize(out).unwrap_or_else(|_| out.to_path_buf()),
                staging.into(),
            ],
            active: String::new(),
            problems: vec![],
            problem_count: 0,
            items: 0,
            detail_count: 0,
            started: std::time::Instant::now(),
        }
    }
    pub fn begin(&mut self, id: &str) {
        self.started = std::time::Instant::now();
        self.active = id.into();
        self.problems.clear();
        self.problem_count = 0;
        self.items = 0;
    }
    pub fn enabled(&self) -> bool {
        self.config.enabled(&self.active)
    }
    pub fn note(&mut self, origin: &Path, state: &str, reason: &str, extra: Value) {
        self.detail_count += 1;
        if !matches!(
            state,
            "absent" | "copied" | "alias" | "disabled" | "empty" | "scope"
        ) {
            self.problem_count += 1;
            if self.problems.len() < 20 {
                self.problems
                    .push(format!("{}: {reason}", origin.display()));
            }
        }
        if self.details.len() < 20000 {
            self.details.push(json!({"sourceId":self.active,"discovery":"default_or_static_configuration","origin":origin,"status":state,"reason":reason,"timeBasis":"raw_file_unfiltered","detail":extra}));
        }
    }
    pub fn end(&mut self) {
        if !self.enabled() {
            self.note(Path::new(""), "disabled", "配置显式禁用", json!({}));
        }
        let total = self.problem_count;
        let sample = self
            .problems
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        self.stats.push(CollectorStat {
            id: self.active.clone(),
            status: if total > 0 {
                Status::Degraded
            } else if self.items == 0 {
                Status::Empty
            } else {
                Status::Ok
            },
            reason: if total > 0 {
                Some(format!("{sample}（问题共 {total} 项）"))
            } else {
                None
            },
            items: self.items,
            ms: self.started.elapsed().as_millis() as u64,
        });
    }
    pub fn remaining(&self) -> u64 {
        self.config
            .limits
            .total_raw_bytes
            .saturating_sub(self.budget.used())
    }
    pub fn excluded(&self, path: &Path) -> bool {
        let p = std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
        self.excluded.iter().any(|e| p.starts_with(e))
    }
    pub fn copy(&mut self, path: &Path, rel: &str, cap: u64, allow_link: Option<&Path>) {
        if self.ctx.real_root {
            if let Ok(canonical) = std::fs::canonicalize(path) {
                if crate::config::validate_path(&canonical.to_string_lossy()).is_err() {
                    self.note(path, "skipped", "解析后路径处于禁止来源根", json!({}));
                    return;
                }
            }
        }
        if self.excluded(path) {
            self.note(path, "skipped", "输出目录不得作为采集源", json!({}));
            return;
        }
        let before = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.note(path, "absent", "未发现，未验证日志启用状态", json!({}));
                return;
            }
            Err(e) => {
                self.note(path, "failed", &e.to_string(), json!({}));
                return;
            }
        };
        let mut actual = path.to_path_buf();
        if before.file_type().is_symlink() {
            let target = std::fs::canonicalize(path);
            if let (Ok(t), Some(root)) = (target, allow_link) {
                let allowed = std::fs::canonicalize(root).unwrap_or_else(|_| root.into());
                if t.starts_with(&allowed) {
                    actual = t;
                } else {
                    self.note(path, "skipped", "链接目标超出批准源根", json!({"target":t}));
                    return;
                }
            } else {
                self.note(path, "skipped", "符号链接跳过（未批准目标根）", json!({}));
                return;
            }
        }
        let meta = match std::fs::metadata(&actual) {
            Ok(m) if m.is_file() => m,
            Ok(_) => {
                self.note(path, "skipped", "不是普通文件", json!({}));
                return;
            }
            Err(e) => {
                self.note(path, "failed", &e.to_string(), json!({}));
                return;
            }
        };
        if meta.len() > cap {
            self.note(
                path,
                "skipped",
                "单文件或来源字节限额",
                json!({"bytes":meta.len(),"limit":cap}),
            );
            return;
        }
        let identity = identity(&actual, &meta);
        if let Some(package) = self.seen.get(&identity).cloned() {
            self.note(
                path,
                "alias",
                "已有相同文件身份",
                json!({"packagePath":package}),
            );
            return;
        }
        let mut w = ShardWriter::new(self.staging, Category::Snapshots, "raw-unused");
        w.set_raw_budget(Some(self.budget.clone()));
        match w.add_raw_limited(&actual, rel, cap) {
            Ok(_) => {
                let files = w.finish().expect("raw-only writer has no buffered JSONL");
                let f = &files[0];
                self.seen.insert(identity, f.path.clone());
                self.items += 1;
                self.note(path,"copied","打开长度内有限保全；非一致性快照",json!({"packagePath":f.path,"bytes":f.bytes,"sourceBytes":meta.len(),"mtime":crate::sysinfo::mtime_unix(&actual),"limit":cap,"linkTarget":if actual!=path{Some(&actual)}else{None}}));
                if let Ok(after) = std::fs::metadata(&actual) {
                    if meta.len() != after.len()
                        || meta.modified().ok() != after.modified().ok()
                        || identity_changed(&meta, &after)
                    {
                        self.note(
                            path,
                            "changed",
                            "采集期间源发生变化",
                            json!({"before":meta.len(),"after":after.len()}),
                        );
                    }
                }
                self.files.extend(files);
            }
            Err(e) => {
                self.note(path, "failed", &e.to_string(), json!({}));
            }
        }
    }
    #[allow(clippy::too_many_arguments)] // File/source budgets and approved link root stay explicit at each call.
    pub fn tree(
        &mut self,
        path: &Path,
        group: &str,
        depth: usize,
        patterns: &[String],
        cap: u64,
        max_bytes: u64,
        allow_links: Option<&Path>,
    ) {
        if !self.enabled() {
            return;
        }
        if self.ctx.real_root {
            if let Ok(canonical) = std::fs::canonicalize(path) {
                if crate::config::validate_path(&canonical.to_string_lossy()).is_err() {
                    self.note(path, "skipped", "解析后目录处于禁止来源根", json!({}));
                    return;
                }
            }
        }
        let before = self.budget.used();
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.note(path, "absent", "未发现，未验证启用状态", json!({}));
                return;
            }
            Err(e) => {
                self.note(path, "failed", &e.to_string(), json!({}));
                return;
            }
            Ok(m) if m.is_file() || m.file_type().is_symlink() => {
                self.copy(path, group, cap.min(max_bytes), allow_links);
                return;
            }
            _ => (),
        }
        let mut paths = Vec::new();
        let mut visited = 0usize;
        let excluded = self.excluded.clone();
        for entry in walkdir::WalkDir::new(path)
            .follow_links(false)
            .same_file_system(true)
            .max_depth(depth)
            .into_iter()
            .filter_entry(|e| {
                let p = std::fs::canonicalize(e.path()).unwrap_or_else(|_| e.path().into());
                !excluded.iter().any(|x| p.starts_with(x))
            })
        {
            match entry {
                Ok(e) => {
                    visited += 1;
                    if visited > 50000 {
                        self.note(
                            path,
                            "truncated",
                            "目录项达到 50000 上限",
                            json!({"maxDepth":depth}),
                        );
                        break;
                    }
                    if depth > 1
                        && e.depth() == depth
                        && e.file_type().is_dir()
                        && std::fs::read_dir(e.path()).is_ok_and(|mut r| r.next().is_some())
                    {
                        self.note(
                            e.path(),
                            "truncated",
                            "递归深度上限",
                            json!({"maxDepth":depth}),
                        );
                    }
                    if e.file_type().is_file() || e.file_type().is_symlink() {
                        let name = e.file_name().to_string_lossy();
                        if patterns
                            .iter()
                            .any(|p| crate::sysinfo::glob_match(p, &name))
                        {
                            paths.push(e.into_path());
                        }
                    }
                }
                Err(e) => self.note(path, "failed", &e.to_string(), json!({})),
            }
        }
        paths.sort_by(|a, b| {
            let ma = crate::sysinfo::mtime_unix(a).unwrap_or(0);
            let mb = crate::sysinfo::mtime_unix(b).unwrap_or(0);
            mb.cmp(&ma).then(a.cmp(b))
        });
        for p in paths {
            let rel = p.strip_prefix(path).unwrap_or(&p);
            let target = format!("{group}/{}", encode_path(rel));
            let remaining = max_bytes.saturating_sub(self.budget.used().saturating_sub(before));
            self.copy(&p, &target, cap.min(remaining), allow_links);
        }
    }
    pub fn rotated(&mut self, path: &Path, group: &str) {
        let Some(parent) = path.parent() else {
            return;
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let patterns = vec![name.to_string(), format!("{name}.*"), format!("{name}-*")];
        self.tree(
            parent,
            group,
            1,
            &patterns,
            2 * 1024 * 1024 * 1024,
            u64::MAX,
            None,
        );
    }
    pub fn expand(&mut self, pattern: &str) -> Vec<PathBuf> {
        let (paths, problems) = crate::sysinfo::expand_paths_checked(&self.ctx.root, pattern);
        for p in problems {
            self.note(Path::new(pattern), "failed", &p, json!({}));
        }
        paths
    }
    pub fn defaults(&mut self, with_conf: bool) {
        self.begin("raw_varlog");
        if self.enabled() {
            self.tree(
                &self.ctx.path("var/log"),
                "varlog",
                1,
                &crate::sysinfo::RAW_LOG_PREFIXES
                    .iter()
                    .map(|s| format!("{s}*"))
                    .collect::<Vec<_>>(),
                2 * 1024 * 1024 * 1024,
                u64::MAX,
                None,
            );
            for pattern in crate::sysinfo::RAW_LOG_DIRS {
                for p in self.expand(pattern) {
                    let rel = p.strip_prefix(&self.ctx.root).unwrap_or(&p);
                    let rel = rel.strip_prefix("var/log").unwrap_or(rel);
                    self.tree(
                        &p,
                        &format!("varlog/{}", encode_path(rel)),
                        8,
                        &["*".into()],
                        2 * 1024 * 1024 * 1024,
                        u64::MAX,
                        None,
                    );
                }
            }
        }
        self.end();
        self.begin("raw_conf");
        if self.enabled() && with_conf {
            for pattern in crate::sysinfo::CONF_ORIGINS {
                for p in self.expand(pattern) {
                    let rel = p.strip_prefix(&self.ctx.root).unwrap_or(&p);
                    let root = if rel.starts_with("etc/apache2") {
                        self.ctx.path("etc/apache2")
                    } else if rel.starts_with("etc/nginx") {
                        self.ctx.path("etc/nginx")
                    } else {
                        p.parent().unwrap_or(&p).to_path_buf()
                    };
                    self.tree(
                        &p,
                        &format!("conf/{}", encode_path(rel)),
                        8,
                        &["*".into()],
                        1024 * 1024,
                        u64::MAX,
                        Some(&root),
                    );
                }
            }
        } else if !with_conf {
            self.note(
                Path::new(""),
                "disabled",
                "未指定 --with-raw，配置原件不采集",
                json!({}),
            );
        }
        self.end();
        self.begin("raw_history");
        if self.enabled() {
            for (home, _) in crate::collectors::startup::user_homes(self.ctx) {
                for name in [".bash_history", ".sh_history", ".zsh_history"] {
                    let rel = format!("{home}/{name}");
                    self.copy(
                        &self.ctx.path(&rel),
                        &format!("history/{}", encode_path(Path::new(&rel))),
                        128 * 1024 * 1024,
                        None,
                    );
                }
            }
        }
        self.end();
    }
    pub fn extras(&mut self) {
        self.begin("raw_extra");
        if self.enabled() {
            for s in &self.config.extra_sources {
                let start = self.budget.used();
                for p in &s.paths {
                    let source = self.ctx.path(p);
                    let group = format!(
                        "extra/{}/{}",
                        s.id,
                        encode_path(Path::new(p.trim_start_matches('/')))
                    );
                    let left = s.max_bytes.saturating_sub(self.budget.used() - start);
                    self.tree(
                        &source,
                        &group,
                        if s.recursive { s.max_depth } else { 1 },
                        &s.include,
                        2 * 1024 * 1024 * 1024,
                        left,
                        None,
                    );
                }
            }
        }
        self.end();
    }
    pub fn generated(&mut self, source: &Path, rel: &str, detail: Value) -> anyhow::Result<()> {
        use sha2::Digest;
        use std::io::Read;
        let size = std::fs::metadata(source)?.len();
        {
            let mut ledger = self.budget.0.lock().unwrap();
            anyhow::ensure!(ledger.0 + size <= ledger.1, "原件预算不足");
            ledger.0 += size;
        }
        let dest = self.staging.join(rel);
        std::fs::create_dir_all(dest.parent().unwrap())?;
        std::fs::rename(source, &dest)?;
        let mut hash = sha2::Sha256::new();
        let mut f = std::fs::File::open(&dest)?;
        let mut b = [0u8; 65536];
        loop {
            let n = f.read(&mut b)?;
            if n == 0 {
                break;
            }
            hash.update(&b[..n]);
        }
        self.files.push(FileStat {
            path: rel.into(),
            sha256: format!("{:x}", hash.finalize()),
            bytes: size,
            lines: 0,
        });
        self.items += 1;
        self.note(
            source,
            "copied",
            "派生导出，非二进制原件",
            json!({"packagePath":rel,"bytes":size,"coverage":detail}),
        );
        Ok(())
    }
    pub fn write_metadata(&mut self, collector_stats: &[CollectorStat]) -> anyhow::Result<()> {
        use sha2::Digest;
        let path = "metadata/linux-sources.json";
        let dest = self.staging.join(path);
        std::fs::create_dir_all(dest.parent().unwrap())?;
        let b = serde_json::to_vec_pretty(
            &json!({"version":1,"scope":"local readable sources, bounded best-effort; absence is not proof of no activity","limits":{"totalRawBytes":self.config.limits.total_raw_bytes,"usedRawBytes":self.budget.used(),"fileBytes":2u64*1024*1024*1024,"maxDepth":8,"maxEntries":50000,"detailLimit":20000},"detailsTotal":self.detail_count,"detailsTruncated":self.detail_count>20000,"sources":self.details,"fixedSources":self.stats,"collectors":collector_stats}),
        )?;
        std::fs::write(dest, &b)?;
        self.files.push(FileStat {
            path: path.into(),
            sha256: format!("{:x}", sha2::Sha256::digest(&b)),
            bytes: b.len() as u64,
            lines: 0,
        });
        Ok(())
    }
}
pub fn encode_path(path: &Path) -> String {
    path.components()
        .filter_map(|c| {
            if let std::path::Component::Normal(s) = c {
                Some(
                    s.to_string_lossy()
                        .chars()
                        .map(|c| match c {
                            '%' => "%25".into(),
                            '\\' => "%5C".into(),
                            ':' => "%3A".into(),
                            _ => c.to_string(),
                        })
                        .collect::<String>(),
                )
            } else {
                None
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}
fn identity(path: &Path, meta: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        format!("{}:{}", meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        path.to_string_lossy().into_owned()
    }
}
fn identity_changed(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() != b.dev() || a.ino() != b.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}
