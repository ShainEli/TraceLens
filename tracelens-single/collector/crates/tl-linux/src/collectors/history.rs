//! Shell history: timestamped logical commands, latest matching entries, originals preserved by raw_history.
use super::startup::user_homes;
use anyhow::Result;
use serde_json::json;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};
const MAX_COMMANDS_PER_FILE: usize = 5000;
pub struct HistoryCollector;

/// Bash timestamps delimit multiline commands; zsh continuations are retained as one command.
pub fn commands(text: &str, zsh: bool) -> Vec<(Option<i64>, String)> {
    let mut result = Vec::new();
    let mut ts = None;
    let mut pending = String::new();
    let mut timestamped = false;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let bash_ts = (!zsh)
            .then(|| line.strip_prefix('#').and_then(|s| s.parse::<i64>().ok()))
            .flatten();
        if let Some(t) = bash_ts {
            if !pending.is_empty() {
                result.push((ts, std::mem::take(&mut pending)));
            }
            ts = Some(t);
            timestamped = true;
            continue;
        }
        let zsh_head = if zsh {
            line.strip_prefix(": ")
                .and_then(|s| s.split_once(';'))
                .and_then(|(h, c)| {
                    h.split_once(':')
                        .and_then(|(t, _)| t.parse::<i64>().ok())
                        .map(|t| (t, c))
                })
        } else {
            None
        };
        if let Some((t, c)) = zsh_head {
            if !pending.is_empty() {
                result.push((ts, std::mem::take(&mut pending)));
            }
            ts = Some(t);
            pending = c.to_string();
            if !pending.ends_with('\\') {
                result.push((ts, std::mem::take(&mut pending)));
            }
            continue;
        }
        if line.is_empty() && pending.is_empty() {
            continue;
        }
        if !pending.is_empty() {
            pending.push('\n');
        }
        pending.push_str(line);
        if !timestamped && (!zsh || !pending.ends_with('\\')) {
            result.push((ts, std::mem::take(&mut pending)));
        }
    }
    if !pending.is_empty() {
        result.push((ts, pending));
    }
    result
}
impl Collector for HistoryCollector {
    fn id(&self) -> &'static str {
        "ln_history"
    }
    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items = 0;
        let mut problems = Vec::new();
        for (home, user) in user_homes(ctx) {
            // Probe known files directly: inaccessible home directories must be distinguishable from absence.
            for name in [".bash_history", ".sh_history", ".zsh_history"] {
                let rel = format!("{home}/{name}");
                let Some(text) = crate::diagnostics::read(&ctx.path(&rel), &mut problems) else {
                    continue;
                };
                let rows: Vec<_> = commands(&text, name == ".zsh_history")
                    .into_iter()
                    .filter(|(ts, _)| ctx.in_window(*ts))
                    .collect();
                if rows.len() > MAX_COMMANDS_PER_FILE {
                    problems.push(format!(
                        "/{rel}: 最新 {MAX_COMMANDS_PER_FILE}/{} 条命令；原件见 raw/history",
                        rows.len()
                    ));
                }
                for (ts, cmd) in rows
                    .iter()
                    .skip(rows.len().saturating_sub(MAX_COMMANDS_PER_FILE))
                {
                    out.emit(ts.map(tl_core::timefmt::fmt_unix).as_deref(),"ln_history.line",&json!({"user":user,"file":format!("/{rel}"),"line":cmd,"timeBasis":if ts.is_some(){"shell_timestamp"}else{"unknown"}}))?;
                    items += 1;
                }
            }
        }
        Ok(crate::diagnostics::outcome(items, problems))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timestamps_and_multiline() {
        let rows = commands("#1790000000\necho one\necho two\n#1790000001\nid\n", false);
        assert_eq!(
            rows,
            vec![
                (Some(1790000000), "echo one\necho two".into()),
                (Some(1790000001), "id".into())
            ]
        );
        assert_eq!(commands(": 1790000000:0;id\n", true)[0].0, Some(1790000000));
    }
}
