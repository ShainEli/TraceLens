//! ln_netstat：全量网络连接（/proc/net 四表 + inode→pid 关联）

use anyhow::Result;
use serde_json::json;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::sysinfo;

pub struct NetstatCollector;

impl Collector for NetstatCollector {
    fn id(&self) -> &'static str {
        "ln_netstat"
    }

    fn filter_time(&self) -> bool {
        false
    }

    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        let inode_map = sysinfo::inode_pid_map(&ctx.root);
        for (file, proto) in [
            ("proc/net/tcp", "tcp"),
            ("proc/net/tcp6", "tcp6"),
            ("proc/net/udp", "udp"),
            ("proc/net/udp6", "udp6"),
        ] {
            let Some(text) = ctx.read_string(file) else {
                continue;
            };
            for row in sysinfo::parse_proc_net(&text, proto) {
                let (pid, comm) = match inode_map.get(&row.inode) {
                    Some((p, c)) => (Some(*p), Some(c.clone())),
                    None => (None, None),
                };
                let arrow = if row.state == "LISTEN" {
                    String::new()
                } else {
                    format!("←{}", row.remote)
                };
                let line = format!(
                    "{} {} {}{}{}",
                    proto,
                    row.state,
                    row.local,
                    arrow,
                    pid.map(|p| format!(" pid={p}")).unwrap_or_default()
                );
                out.emit(
                    None,
                    "ln_netstat.conn",
                    &json!({ "proto": proto, "local": row.local, "remote": row.remote, "state": row.state, "pid": pid, "comm": comm, "line": line }),
                )?;
                items += 1;
            }
        }
        Ok(Outcome::ok(items))
    }
}
