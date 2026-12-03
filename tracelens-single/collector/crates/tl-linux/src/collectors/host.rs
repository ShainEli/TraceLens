//! ln_host：主机信息（主机名 / OS / 运行时长 / 端口监听）

use anyhow::Result;
use serde_json::json;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::sysinfo;

pub struct HostCollector;

impl Collector for HostCollector {
    fn id(&self) -> &'static str {
        "ln_host"
    }

    fn filter_time(&self) -> bool {
        false
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;

        // 主机名：/etc/hostname 优先，回退 /proc/sys/kernel/hostname
        let hostname = ctx
            .read_string("etc/hostname")
            .or_else(|| ctx.read_string("proc/sys/kernel/hostname"))
            .unwrap_or_default()
            .trim()
            .to_string();
        if !hostname.is_empty() {
            out.emit(None, "ln_host.hostname", &json!({ "line": hostname }))?;
            items += 1;
        }

        // 操作系统：os-release PRETTY_NAME + 内核版本
        let os = ctx
            .read_string("etc/os-release")
            .and_then(|t| {
                t.lines().find_map(|l| {
                    l.strip_prefix("PRETTY_NAME=")
                        .map(|v| v.trim_matches('"').to_string())
                })
            })
            .unwrap_or_default();
        let kernel = ctx
            .read_string("proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string();
        if !os.is_empty() || !kernel.is_empty() {
            let line = if kernel.is_empty() {
                os.clone()
            } else {
                format!("{os} (kernel {kernel})")
            };
            out.emit(None, "ln_host.os", &json!({ "line": line }))?;
            items += 1;
        }

        // 运行时长
        if let Some(t) = ctx.read_string("proc/uptime") {
            let secs: f64 = t
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0);
            let days = (secs / 86400.0) as i64;
            let hours = ((secs % 86400.0) / 3600.0) as i64;
            let mins = ((secs % 3600.0) / 60.0) as i64;
            out.emit(None, "ln_host.uptime", &json!({ "line": format!("up {days}d {hours}h {mins}m ({secs:.0} s)"), "seconds": secs as i64 }))?;
            items += 1;
        }

        // 网卡 IP：fib_trie 的 /32 host 条目（IPv4）+ if_inet6（IPv6）
        let ips = ip_list(ctx);
        if !ips.is_empty() {
            out.emit(
                None,
                "ln_host.ip",
                &json!({ "ips": ips, "line": ips.join(", ") }),
            )?;
            items += 1;
        }

        // 端口监听（LISTEN 行；inode 尽力关联进程）
        let inode_map = sysinfo::inode_pid_map(&ctx.root);
        for (file, proto) in [
            ("proc/net/tcp", "tcp"),
            ("proc/net/tcp6", "tcp6"),
            ("proc/net/udp", "udp"),
            ("proc/net/udp6", "udp6"),
        ] {
            if let Some(text) = ctx.read_string(file) {
                for row in sysinfo::parse_proc_net(&text, proto) {
                    if row.state != "LISTEN" {
                        continue;
                    }
                    let proc_part = inode_map
                        .get(&row.inode)
                        .map(|(pid, comm)| format!(" pid={pid} comm={comm}"))
                        .unwrap_or_default();
                    let line = format!(
                        "{} {}{}{}",
                        proto,
                        row.local,
                        proc_part,
                        if proto.starts_with("udp") {
                            " (udp)"
                        } else {
                            ""
                        }
                    );
                    out.emit(
                        None,
                        "ln_host.listen",
                        &json!({
                            "proto": proto, "local": row.local,
                            "pid": inode_map.get(&row.inode).map(|(p, _)| *p),
                            "comm": inode_map.get(&row.inode).map(|(_, c)| c.clone()),
                            "line": line,
                        }),
                    )?;
                    items += 1;
                }
            }
        }

        Ok(Outcome::ok(items))
    }
}

/// fib_trie 的 /32 host 条目即本机地址（IP 在 `|-- x.x.x.x` 行、其后随 `/ 32 host LOCAL`）
fn fib_trie_ips(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut last: Option<String> = None;
    for l in text.lines() {
        let t = l.trim();
        if let Some(ip) = t.strip_prefix("|-- ") {
            last = Some(ip.trim().to_string());
        } else if t.contains("/32 host") || t.contains("32 host LOCAL") {
            if let Some(ip) = last.take() {
                if ip != "0.0.0.0" && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

fn ip_list(ctx: &Ctx) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(t) = ctx.read_string("proc/net/fib_trie") {
        out.extend(fib_trie_ips(&t));
    }
    if let Some(t) = ctx.read_string("proc/net/if_inet6") {
        for l in t.lines() {
            let hex = l.split_whitespace().next().unwrap_or("");
            if hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                let groups: Vec<String> =
                    (0..8).map(|i| hex[i * 4..i * 4 + 4].to_string()).collect();
                let ip = groups.join(":");
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fib_trie_local_ips() {
        // fib_trie 片段：本机地址行 `|-- ip` 后随 `/ 32 host LOCAL`；子网行不带 32 host
        let fib = "\t\t|-- 127.0.0.1\n\t\t   / 32 host LOCAL\n\n\t\t|-- 192.168.187.12\n\t\t   / 32 host LOCAL\n\t\t|-- 192.168.187.0\n\t\t   / 24 subnet\n";
        assert_eq!(fib_trie_ips(fib), vec!["127.0.0.1", "192.168.187.12"]);
        // 重复接口表去重
        let dup = format!("{fib}{fib}");
        assert_eq!(fib_trie_ips(&dup).len(), 2);
    }
}
