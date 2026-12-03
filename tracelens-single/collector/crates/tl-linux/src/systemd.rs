//! Static unit evidence. Preserve layers rather than pretending to evaluate systemd semantics.
use serde_json::json;
use std::collections::HashSet;
use std::path::PathBuf;
use tl_core::{Ctx, ShardWriter};

pub fn collect(
    ctx: &Ctx,
    out: &mut ShardWriter,
    suffix: &str,
    typ: &str,
) -> anyhow::Result<tl_core::Outcome> {
    let mut bases: Vec<(String, String)> = [
        "etc/systemd/system",
        "run/systemd/system",
        "usr/lib/systemd/system",
        "lib/systemd/system",
    ]
    .iter()
    .map(|p| (p.to_string(), "system".into()))
    .collect();
    for p in [
        "etc/systemd/user",
        "usr/lib/systemd/user",
        "lib/systemd/user",
    ] {
        bases.push((p.into(), "user-global".into()));
    }
    for (home, user) in crate::collectors::startup::user_homes(ctx) {
        bases.push((format!("{home}/.config/systemd/user"), user));
    }
    if let Ok(rd) = std::fs::read_dir(ctx.path("run/user")) {
        for e in rd.flatten() {
            bases.push((
                format!("run/user/{}/systemd", e.file_name().to_string_lossy()),
                format!("uid:{}", e.file_name().to_string_lossy()),
            ));
        }
    }
    let canonical_root = std::fs::canonicalize(&ctx.root)?;
    let mut seen = HashSet::<PathBuf>::new();
    let mut items = 0;
    let mut problems = Vec::new();
    for (base, scope) in bases {
        match std::fs::metadata(ctx.path(&base)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                problems.push(format!("{base}: {e}"));
                continue;
            }
            Ok(_) => (),
        }
        for entry in walkdir::WalkDir::new(ctx.path(&base))
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                !(e.file_type().is_dir()
                    && matches!(e.file_name().to_str(), Some("units" | "inaccessible")))
            })
        {
            let e = match entry {
                Ok(e) => e,
                Err(e) => {
                    problems.push(e.to_string());
                    continue;
                }
            };
            let path = e.path();
            let name = e.file_name().to_string_lossy();
            let dropin = name.ends_with(".conf")
                && path
                    .parent()
                    .and_then(|p| p.file_name())
                    .is_some_and(|p| p.to_string_lossy().ends_with(&format!("{suffix}.d")));
            if !name.ends_with(suffix) && !dropin {
                continue;
            }
            if items >= 5000 {
                problems.push("systemd 证据达到 5000 条上限".into());
                break;
            }
            let rel = path
                .strip_prefix(&ctx.root)
                .unwrap_or(path)
                .to_string_lossy();
            if e.file_type().is_symlink() {
                let target = std::fs::read_link(path)?;
                out.emit_state(None,typ,&json!({"path":format!("/{rel}"),"scope":scope,"link":target,"masked":target==std::path::Path::new("/dev/null"),"line":format!("link → {}",target.display()),"timeBasis":"configuration_state"}))?;
                items += 1;
                if target != std::path::Path::new("/dev/null") {
                    match std::fs::canonicalize(path) {
                        Ok(resolved)
                            if resolved.starts_with(&canonical_root)
                                && resolved
                                    .file_name()
                                    .is_some_and(|n| n.to_string_lossy().ends_with(suffix))
                                && !resolved.starts_with(canonical_root.join("proc"))
                                && !resolved.starts_with(canonical_root.join("sys"))
                                && !resolved.starts_with(canonical_root.join("dev")) =>
                        {
                            if seen.insert(resolved.clone()) {
                                if let Some(text) =
                                    crate::diagnostics::read(&resolved, &mut problems)
                                {
                                    let content: String = text.chars().take(128 * 1024).collect();
                                    if content.len() < text.len() {
                                        problems.push(format!("{rel}: linked unit 内容截断"));
                                    }
                                    out.emit_state(None,typ,&json!({"path":format!("/{rel}"),"resolvedPath":resolved.strip_prefix(&canonical_root).unwrap_or(&resolved),"scope":scope,"line":content,"timeBasis":"linked_configuration_state"}))?;
                                    items += 1;
                                }
                            }
                        }
                        Ok(_) => {
                            problems.push(format!("{rel}: 非批准 unit 链接目标，仅保留链接关系"))
                        }
                        Err(e) => problems.push(format!("{rel}: unit 链接无法解析: {e}")),
                    }
                }
                continue;
            }
            if !e.file_type().is_file() {
                continue;
            }
            let canonical = std::fs::canonicalize(path)?;
            if !seen.insert(canonical) {
                continue;
            }
            if let Some(text) = crate::diagnostics::read(path, &mut problems) {
                let content: String = text.chars().take(128 * 1024).collect();
                if content.len() < text.len() {
                    problems.push(format!("{rel}: unit 内容超过展示上限"));
                }
                out.emit_state(crate::sysinfo::mtime_unix(path).map(tl_core::timefmt::fmt_unix).as_deref(),typ,&json!({"path":format!("/{rel}"),"scope":scope,"dropIn":dropin,"line":content,"bytes":text.len(),"timeBasis":"configuration_mtime"}))?;
                items += 1;
            }
        }
    }
    Ok(crate::diagnostics::outcome(items, problems))
}
