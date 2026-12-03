//! Static log-path discovery only; never execute configuration, connect to services or copy data directories.
use crate::raw_logs::{encode_path, Sources};
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

/// Small, deliberately bounded subset of INI, Redis and YAML path settings.
/// Unknown expressions are reported instead of evaluated.
pub fn settings(text: &str) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    let mut sections: Vec<(usize, String)> = vec![];
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';', '[']) {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        let split = line
            .split_once('=')
            .or_else(|| line.split_once(':'))
            .or_else(|| line.split_once(char::is_whitespace));
        let Some((key, value)) = split else {
            continue;
        };
        let key = key
            .trim()
            .trim_start_matches('-')
            .to_lowercase()
            .replace('-', "_");
        let value = value.trim().trim_end_matches(';').trim();
        if raw.contains(':') && !raw.contains('=') {
            while sections.last().is_some_and(|(i, _)| *i >= indent) {
                sections.pop();
            }
            if value.is_empty() {
                sections.push((indent, key));
                continue;
            }
            let full = sections
                .iter()
                .map(|(_, s)| s.as_str())
                .chain(std::iter::once(key.as_str()))
                .collect::<Vec<_>>()
                .join(".");
            result.insert(full, value.trim_matches(['\'', '"']).to_string());
        } else {
            result.insert(key, value.trim_matches(['\'', '"']).to_string());
        }
    }
    result
}
fn read_config(
    s: &mut Sources<'_>,
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    if depth > 8 || visited.len() >= 128 {
        s.note(
            path,
            "truncated",
            "配置 include 达到 8 层/128 文件限制",
            json!({}),
        );
        return result;
    }
    if !visited.insert(path.into()) {
        return result;
    }
    let mut errors = Vec::new();
    let Some(text) = crate::diagnostics::read(path, &mut errors) else {
        for e in errors {
            s.note(path, "failed", &e, json!({}));
        }
        return result;
    };
    if text.len() > 1024 * 1024 {
        s.note(path, "truncated", "定位配置超过 1MiB，未求值", json!({}));
        return result;
    }
    let mut pending = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let include_dir = fields
            .first()
            .is_some_and(|v| matches!(*v, "!includedir" | "include_dir"));
        let include = include_dir
            || fields
                .first()
                .is_some_and(|v| matches!(*v, "!include" | "include" | "include_if_exists"));
        if include {
            result.extend(settings(&pending));
            pending.clear();
            let value = line
                .split_once(char::is_whitespace)
                .map(|(_, v)| {
                    v.trim()
                        .trim_start_matches('=')
                        .trim()
                        .trim_matches(['\'', '"'])
                })
                .unwrap_or("");
            let target = resolve(s, path.parent().unwrap_or(Path::new("/")), value);
            if let Some(target) = target {
                if include_dir {
                    match std::fs::read_dir(&target) {
                        Ok(rd) => {
                            let mut ps = rd
                                .flatten()
                                .map(|e| e.path())
                                .filter(|p| {
                                    p.extension().is_some_and(|x| x == "cnf" || x == "conf")
                                })
                                .collect::<Vec<_>>();
                            ps.sort();
                            for p in ps {
                                result.extend(read_config(s, &p, visited, depth + 1));
                            }
                        }
                        Err(e) => s.note(&target, "failed", &e.to_string(), json!({})),
                    }
                } else if value.contains('*') {
                    let rel = target
                        .strip_prefix(&s.ctx.root)
                        .unwrap_or(&target)
                        .to_string_lossy();
                    for p in crate::sysinfo::expand_paths(&s.ctx.root, &rel) {
                        result.extend(read_config(s, &p, visited, depth + 1));
                    }
                } else {
                    result.extend(read_config(s, &target, visited, depth + 1));
                }
            }
        } else {
            pending.push_str(raw);
            pending.push('\n');
        }
    }
    result.extend(settings(&pending));
    result
}
fn resolve(s: &mut Sources<'_>, base: &Path, value: &str) -> Option<PathBuf> {
    let value = value
        .split(" #")
        .next()
        .unwrap_or(value)
        .trim()
        .trim_matches(['\'', '"']);
    if value.is_empty() || value == "stdout" || value == "stderr" {
        return None;
    }
    if value.contains(['$', '%', '`', '\0']) || value.split('/').any(|p| p == "..") {
        s.note(
            base,
            "unsupported",
            "配置路径含变量或表达式，需显式额外路径",
            json!({"value":value}),
        );
        return None;
    }
    let p = if value.starts_with('/') {
        s.ctx.path(value)
    } else {
        base.join(value)
    };
    let rel = p.strip_prefix(&s.ctx.root).unwrap_or(&p);
    if crate::config::validate_path(&format!("/{}", rel.display())).is_err() {
        s.note(&p, "skipped", "非法组件日志位置", json!({}));
        None
    } else {
        Some(p)
    }
}
fn preserve(s: &mut Sources<'_>, name: &str, path: &Path, directory: bool) {
    let rel = path.strip_prefix(&s.ctx.root).unwrap_or(path);
    let group = format!("components/{name}/{}", encode_path(rel));
    if directory {
        s.tree(
            path,
            &group,
            8,
            &[
                "*.log*".into(),
                "*.err*".into(),
                "*.csv*".into(),
                "*.json*".into(),
            ],
            2 * 1024 * 1024 * 1024,
            u64::MAX,
            None,
        );
    } else {
        s.rotated(
            path,
            &format!(
                "components/{name}/{}",
                encode_path(rel.parent().unwrap_or(rel))
            ),
        );
    }
}
pub fn collect(s: &mut Sources<'_>) {
    s.begin("raw_component_logs");
    if !s.enabled() {
        s.end();
        return;
    }
    for (name, dirs, files, configs) in [
        (
            "mysql",
            vec!["var/log/mysql", "var/log/mariadb"],
            vec!["var/log/mysqld.log", "var/log/mariadb.log"],
            vec![
                "etc/my.cnf",
                "etc/mysql/my.cnf",
                "etc/mysql/mysql.conf.d/*.cnf",
                "etc/mysql/mariadb.conf.d/*.cnf",
            ],
        ),
        (
            "postgresql",
            vec!["var/log/postgresql"],
            vec![],
            vec![
                "etc/postgresql/*/*/postgresql.conf",
                "var/lib/pgsql/data/postgresql.conf",
                "var/lib/postgresql/*/data/postgresql.conf",
            ],
        ),
        (
            "redis",
            vec!["var/log/redis"],
            vec!["var/log/redis.log"],
            vec!["etc/redis/redis.conf", "etc/redis.conf"],
        ),
        (
            "mongodb",
            vec!["var/log/mongodb"],
            vec!["var/log/mongod.log"],
            vec!["etc/mongod.conf", "etc/mongodb.conf"],
        ),
        (
            "vsftpd",
            vec![],
            vec!["var/log/vsftpd.log", "var/log/xferlog"],
            vec!["etc/vsftpd.conf", "etc/vsftpd/vsftpd.conf"],
        ),
        (
            "postfix",
            vec![],
            vec!["var/log/mail.log", "var/log/maillog"],
            vec![],
        ),
    ] {
        for d in dirs {
            preserve(s, name, &s.ctx.path(d), true);
        }
        for f in files {
            preserve(s, name, &s.ctx.path(f), false);
        }
        for pattern in configs {
            for path in s.expand(pattern) {
                let cfg = read_config(s, &path, &mut HashSet::new(), 0);
                if cfg.is_empty() {
                    continue;
                }
                s.note(
                    &path,
                    "scope",
                    "仅读取日志定位字段；未开启日志，不复制配置正文或数据文件",
                    json!({"component":name}),
                );
                let base = match name {
                    "mysql" => cfg
                        .get("datadir")
                        .and_then(|v| resolve(s, &s.ctx.root.clone(), v)),
                    "postgresql" => cfg
                        .get("data_directory")
                        .and_then(|v| resolve(s, path.parent().unwrap(), v)),
                    _ => None,
                }
                .unwrap_or_else(|| path.parent().unwrap().to_path_buf());
                let keys: &[&str] = match name {
                    "mysql" => &[
                        "log_error",
                        "general_log_file",
                        "slow_query_log_file",
                        "audit_log_file",
                        "server_audit_file_path",
                    ],
                    "postgresql" => &["log_directory"],
                    "redis" => &["logfile"],
                    "mongodb" => &["systemlog.path", "auditlog.path"],
                    "vsftpd" => &["vsftpd_log_file", "xferlog_file"],
                    _ => &[],
                };
                for key in keys {
                    if let Some(value) = cfg.get(*key) {
                        if let Some(p) = resolve(s, &base, value) {
                            preserve(s, name, &p, name == "postgresql");
                        }
                    }
                }
                if name == "mysql" && cfg.contains_key("datadir") {
                    let group = format!(
                        "components/mysql/{}",
                        encode_path(base.strip_prefix(&s.ctx.root).unwrap_or(&base))
                    );
                    s.tree(
                        &base,
                        &group,
                        1,
                        &["*.err".into(), "*.err.*".into()],
                        2 * 1024 * 1024 * 1024,
                        u64::MAX,
                        None,
                    );
                }
                if name == "postgresql" {
                    let current = base.join("current_logfiles");
                    let mut errors = Vec::new();
                    if let Some(t) = crate::diagnostics::read(&current, &mut errors) {
                        for line in t.lines() {
                            if let Some((_, v)) = line.split_once(' ') {
                                if let Some(p) = resolve(s, &base, v) {
                                    preserve(s, name, &p, false);
                                }
                            }
                        }
                    }
                    for e in errors {
                        s.note(&current, "failed", &e, json!({}));
                    }
                }
            }
        }
    }
    s.note(Path::new("components"),"scope","仅已发现的文件日志；stdout/syslog/journal 见对应来源；未发现不等于日志已关闭。Redis AOF 默认不采",json!({}));
    s.end();
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn static_paths() {
        let s =
            settings("systemLog:\n  path: /data/mongo.log\nauditLog:\n  path: /data/audit.log\n");
        assert_eq!(s["systemlog.path"], "/data/mongo.log");
        assert_eq!(s["auditlog.path"], "/data/audit.log");
        assert_eq!(
            settings("log-error = /data/mysql.err\n")["log_error"],
            "/data/mysql.err"
        );
    }
}
