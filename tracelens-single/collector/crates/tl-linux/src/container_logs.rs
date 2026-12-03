use crate::raw_logs::{encode_path, Sources};
use serde_json::json;
use std::path::PathBuf;
use tl_core::Ctx;

pub fn docker_roots(ctx: &Ctx, problems: &mut Vec<String>) -> Vec<PathBuf> {
    let mut roots = vec![ctx.path("var/lib/docker")];
    let mut configs = vec![ctx.path("etc/docker/daemon.json")];
    for (home, _) in crate::collectors::startup::user_homes(ctx) {
        roots.push(ctx.path(&format!("{home}/.local/share/docker")));
        configs.push(ctx.path(&format!("{home}/.config/docker/daemon.json")));
    }
    for config in configs {
        if let Some(text) = crate::diagnostics::read(&config, problems) {
            match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(v) => {
                    if let Some(p) = v["data-root"].as_str() {
                        if crate::config::validate_path(p).is_ok() {
                            roots.push(ctx.path(p));
                        } else {
                            problems.push(format!("{}: 非法 data-root", config.display()));
                        }
                    }
                }
                Err(e) => problems.push(format!("{}: {e}", config.display())),
            }
        }
    }
    roots.sort();
    roots.dedup();
    roots
}

pub fn collect(s: &mut Sources<'_>) {
    s.begin("raw_container_logs");
    if !s.enabled() {
        s.end();
        return;
    }
    let mut problems = Vec::new();
    let roots = docker_roots(s.ctx, &mut problems);
    for p in problems {
        s.note(
            std::path::Path::new("docker configuration"),
            "failed",
            &p,
            json!({}),
        );
    }
    for root in roots {
        let base = root.join("containers");
        let rd = match std::fs::read_dir(&base) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                s.note(
                    &base,
                    "absent",
                    "未发现默认/配置的容器根；不能证明无容器",
                    json!({}),
                );
                continue;
            }
            Err(e) => {
                s.note(&base, "failed", &e.to_string(), json!({}));
                continue;
            }
        };
        let mut entries = Vec::new();
        for entry in rd.take(50001) {
            match entry {
                Ok(e) => entries.push(e),
                Err(e) => s.note(&base, "failed", &e.to_string(), json!({})),
            }
        }
        if entries.len() > 50000 {
            s.note(&base, "truncated", "容器候选达到 50000 项上限", json!({}));
            entries.truncate(50000);
        }
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let dir = e.path();
            let cfg = dir.join("config.v2.json");
            let mut issues = Vec::new();
            let text = crate::diagnostics::read(&cfg, &mut issues);
            for p in issues {
                s.note(&cfg, "failed", &p, json!({}));
            }
            let v: serde_json::Value = match text {
                Some(t) => match serde_json::from_str(&t) {
                    Ok(v) => v,
                    Err(e) => {
                        s.note(&cfg, "failed", &e.to_string(), json!({}));
                        continue;
                    }
                },
                None => continue,
            };
            let host: serde_json::Value = std::fs::read(dir.join("hostconfig.json"))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            let driver = host["LogConfig"]["Type"].as_str().unwrap_or("unknown");
            let cid = e.file_name().to_string_lossy().into_owned();
            s.note(&cfg,"scope","容器日志来源映射",json!({"containerId":cid,"name":v["Name"],"image":v["Config"]["Image"],"driver":driver,"journalSource":if driver=="journald"{Some("raw_journal")}else{None}}));
            let rel = root.strip_prefix(&s.ctx.root).unwrap_or(&root);
            let group = format!("containers/docker/{}/{}", encode_path(rel), cid);
            s.tree(
                &dir,
                &group,
                2,
                &["*-json.log*".into(), "container.log*".into()],
                2 * 1024 * 1024 * 1024,
                u64::MAX,
                None,
            );
            if let Some(log) = v["LogPath"].as_str().filter(|v| !v.is_empty()) {
                if crate::config::validate_path(log).is_ok() {
                    let path = s.ctx.path(log);
                    if !path.starts_with(&dir) {
                        s.rotated(
                            &path,
                            &format!(
                                "containers/docker/custom/{}",
                                encode_path(
                                    path.parent()
                                        .unwrap_or(&path)
                                        .strip_prefix(&s.ctx.root)
                                        .unwrap_or(&path)
                                )
                            ),
                        );
                    }
                } else {
                    s.note(
                        &cfg,
                        "skipped",
                        "LogPath 非法，需要人工指定日志路径",
                        json!({}),
                    );
                }
            }
            if !matches!(driver, "json-file" | "local" | "journald" | "unknown" | "") {
                s.note(
                    &cfg,
                    "unsupported",
                    "不支持的日志驱动，未读取远端后端",
                    json!({"driver":driver}),
                );
            }
        }
    }
    let mut pod_roots = vec![s.ctx.path("var/log/pods")];
    for cfg in [
        "var/lib/kubelet/config.yaml",
        "etc/kubernetes/kubelet-config.yaml",
    ] {
        let mut issues = Vec::new();
        if let Some(t) = crate::diagnostics::read(&s.ctx.path(cfg), &mut issues) {
            for l in t.lines() {
                if let Some(p) = l.trim().strip_prefix("podLogsDir:") {
                    let p = p.trim().trim_matches(['\'', '"']);
                    if crate::config::validate_path(p).is_ok() {
                        pod_roots.push(s.ctx.path(p));
                    }
                }
            }
        }
        for issue in issues {
            s.note(&s.ctx.path(cfg), "failed", &issue, json!({}));
        }
    }
    pod_roots.sort();
    pod_roots.dedup();
    for root in &pod_roots {
        let rel = root.strip_prefix(&s.ctx.root).unwrap_or(root);
        s.note(
            root,
            "scope",
            "CRI 相对路径保留 namespace_pod_uid/container/restart；非默认运行时需配置额外源",
            json!({}),
        );
        s.tree(
            root,
            &format!("containers/cri/{}", encode_path(rel)),
            8,
            &["*.log*".into()],
            2 * 1024 * 1024 * 1024,
            u64::MAX,
            None,
        );
    }
    let aliases = s.ctx.path("var/log/containers");
    match std::fs::read_dir(&aliases) {
        Ok(rd) => {
            for e in rd.flatten() {
                let p = e.path();
                match std::fs::canonicalize(&p) {
                    Ok(target) => {
                        if pod_roots.iter().any(|root| {
                            target.starts_with(
                                std::fs::canonicalize(root).unwrap_or_else(|_| root.clone()),
                            )
                        }) {
                            s.note(
                                &p,
                                "alias",
                                "CRI 别名映射；实体文件采集结果见 pods 来源",
                                json!({"target":target}),
                            );
                        } else {
                            s.note(
                                &p,
                                "skipped",
                                "容器别名目标超出批准的 Pod 根",
                                json!({"target":target}),
                            );
                        }
                    }
                    Err(e) => s.note(&p, "failed", &e.to_string(), json!({})),
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => s.note(&aliases, "failed", &e.to_string(), json!({})),
    }
    s.end();
}
