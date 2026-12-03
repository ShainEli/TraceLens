//! ln_docker：容器清单（离线读取 /var/lib/docker/containers/*/config.v2.json，不依赖 docker CLI）

use anyhow::Result;
use serde_json::json;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

pub struct DockerCollector;

impl Collector for DockerCollector {
    fn id(&self) -> &'static str {
        "ln_docker"
    }

    fn filter_time(&self) -> bool {
        false
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let mut problems = Vec::new();
        for root in crate::container_logs::docker_roots(ctx, &mut problems) {
            let base = root.join("containers");
            let rd = match std::fs::read_dir(&base) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    problems.push(format!("{}: {e}", base.display()));
                    continue;
                }
            };
            for (index, entry) in rd.enumerate() {
                if index >= 50000 {
                    problems.push(format!("{}: 容器候选超过 50000 项上限", base.display()));
                    break;
                }
                let e = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        problems.push(format!("{}: {e}", base.display()));
                        continue;
                    }
                };
                if !e.path().is_dir() {
                    continue;
                }

                let cfg = e.path().join("config.v2.json");
                let Some(text) = crate::diagnostics::read(&cfg, &mut problems) else {
                    continue;
                };
                let v = match serde_json::from_str::<serde_json::Value>(&text) {
                    Ok(v) => v,
                    Err(e) => {
                        problems.push(format!("{}: {e}", cfg.display()));
                        continue;
                    }
                };
                let id = e.file_name().to_string_lossy().into_owned();
                let name = v
                    .get("Name")
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .trim_matches('/')
                    .to_string();
                let image = v
                    .get("Config")
                    .and_then(|c| c.get("Image"))
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .to_string();
                let state = v.get("State");
                let running = state
                    .and_then(|s| s.get("Running"))
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false);
                let started = state
                    .and_then(|s| s.get("StartedAt"))
                    .and_then(|x| x.as_str())
                    .and_then(timefmt::parse_unix);
                out.emit(
                started.map(timefmt::fmt_unix).as_deref(),
                "ln_docker.container",
                &json!({
                    "id": id.chars().take(12).collect::<String>(),
                    "name": name, "image": image, "running": running,
                    "line": format!("{} image={} state={}", if running { "RUNNING" } else { "STOPPED" }, image, if running { "up" } else { "exited" }),
                }),
            )?;
                items += 1;
            }
        }
        Ok(crate::diagnostics::outcome(items, problems))
    }
}
