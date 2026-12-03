//! 文件落地时间线（E5）：按路径基名合并多来源（服务安装 7045 / 命令行 4688 / 浏览器下载 /
//! Prefetch 首跑工件 / 勒索信 mtime / Linux 命令历史与进程映像），输出 first-seen 升序时间线。
//! 纯读聚合：路径抽取 + 合并 + 可疑标注（临时目录/双重扩展）。

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// 尾部散文裁剪（P0-3 配套）：字符类放行非 ASCII 后，"…(1).pdf 完成" 这类「路径+中文叙述」
/// 会被连成一段。在「最后一段扩展名 + 其后空格/非 ASCII」处切断：保住完整文件名（含西里尔/
/// 汉字），又不把叙述吞进 path（否则 basename/可疑标注全失效）。
fn trim_prose_tail(p: &str) -> &str {
    let cs: Vec<char> = p.chars().collect();
    let Some(dot) = cs.iter().rposition(|c| *c == '.') else { return p };
    let mut n = 0usize;
    while dot + 1 + n < cs.len() && n < 5 && cs[dot + 1 + n].is_ascii_alphanumeric() {
        n += 1;
    }
    if n < 2 {
        return p;
    }
    match cs.get(dot + 1 + n) {
        Some(c) if *c == ' ' || !c.is_ascii() => {
            let cut: usize = cs[..dot + 1 + n].iter().map(|c| c.len_utf8()).sum();
            &p[..cut]
        }
        _ => p,
    }
}

/// 路径抽取（Windows 盘符/UNC 与 Unix 绝对路径）
fn extract_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    // P3：正则进程内缓存（extract_paths 每行调用，5 万行即 5 万次重复编译）
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        // 显式字符类（\w 在 (?i) 下按 Unicode 折叠会让 {2,80} 重复撑爆编译体积，故不用 \w）。
        // P0-3：非 ASCII 用码点区间 [\x{80}-\x{10FFFF}] 显式放行——此前西里尔/汉字文件名在第一个
        // 非 ASCII 字符处被截断（"D:\Download\Менлибаев….pdf" → "D:\Download\"）。区间类不建
        // Unicode 脚本表（\p{Han}/\p{Cyrillic} 之类会放大编译体积），实测编译仍为毫秒级。
        regex::RegexBuilder::new(
            r#"(?:[A-Za-z]:\\[0-9A-Za-z_ \\.\-%()@^=+!~\[\]\x{80}-\x{10FFFF}]{2,80}|\\\\[0-9A-Za-z_\-.]+\\[0-9A-Za-z_ \\.\-%()@^=+!~\[\]\x{80}-\x{10FFFF}]{2,80}|/[0-9A-Za-z_][0-9A-Za-z_/\-.]{2,80})"#,
        )
        .case_insensitive(false)
        .size_limit(8 * 1024 * 1024)
        .build()
        .expect("路径正则")
    });
    for m in re.find_iter(text) {
        let p = trim_prose_tail(m.as_str().trim_end_matches([',', ';', ')', '"'])).trim_end();
        if p.len() >= 5 {
            out.push(p.to_string());
        }
    }
    out
}

/// 基名（兼容 \ 与 /）
fn basename(p: &str) -> String {
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_ascii_lowercase()
}

/// 可疑标注：临时/用户可写目录、双重扩展、系统目录外仿冒系统进程、系统目录 8 位随机名 exe
fn suspicious(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let temp = ["/tmp/", "/dev/shm", "\\temp\\", "\\appdata\\local\\temp", "\\downloads\\"];
    if temp.iter().any(|t| lower.contains(t)) {
        return true;
    }
    let base = basename(path);
    let dbl = [".exe.exe", ".jpg.exe", ".png.exe", ".pdf.exe", ".doc.exe", ".txt.exe", ".xls.exe", ".rar.exe", ".zip.exe"];
    if dbl.iter().any(|d| base.ends_with(d)) {
        return true;
    }
    // 系统目录（\Windows\）内 8 位纯十六进制随机名 exe：PsExec 横向落地特征
    if lower.contains("\\windows\\") {
        let stem = base.strip_suffix(".exe").unwrap_or(&base);
        if stem.len() == 8 && stem.chars().all(|c| c.is_ascii_hexdigit()) {
            return true;
        }
        return false;
    }
    // 非系统目录仿冒系统进程名
    base.ends_with(".exe")
        && (base.starts_with("svchost") || base.starts_with("csrss") || base.starts_with("lsass"))
        && !(lower.contains("/usr/") || lower.contains("/bin/"))
}

#[derive(Default, Clone)]
struct Entry {
    first_seen: i64,
    sources: Vec<String>,
    sample: String,
}

/// 合并纯函数：[(time, path, source)] → 时间线（first_seen 升序、同基名合并）
pub fn merge_rows(rows: &[(i64, String, &str)]) -> Vec<Value> {
    let mut map: BTreeMap<String, Entry> = BTreeMap::new();
    for (t, path, source) in rows {
        if path.is_empty() || *t <= 0 {
            continue;
        }
        let key = basename(path);
        let e = map.entry(key).or_default();
        if e.first_seen == 0 || *t < e.first_seen {
            e.first_seen = *t;
            e.sample = path.clone();
        }
        if !e.sources.iter().any(|s| s == source) {
            e.sources.push(source.to_string());
        }
    }
    let mut out: Vec<(i64, Value)> = map
        .into_iter()
        .map(|(base, e)| {
            (
                e.first_seen,
                json!({
                    "path": e.sample, "basename": base, "firstSeen": e.first_seen,
                    "sources": e.sources, "suspicious": suspicious(&e.sample),
                }),
            )
        })
        .collect();
    out.sort_by_key(|(t, _)| *t);
    out.into_iter().map(|(_, v)| v).collect()
}

/// E10：派生 EDR 批次的进程路径首见（首见 = proc_time 与 proc_file_ctime 较早者，毫秒→秒）。
/// 读父批次 meta.edrBatch 定位 EDR 批次；缺列/缺表自然降级为空。
fn edr_rows(parent_dir: &std::path::Path, allows_edr: &dyn Fn(&str) -> bool) -> Vec<(i64, String, &'static str)> {
    let mut out = Vec::new();
    let Ok(meta) = std::fs::read(parent_dir.join("meta.json")) else { return out };
    let Ok(meta) = serde_json::from_slice::<Value>(&meta) else { return out };
    let Some(edr_id) = meta.get("edrBatch").and_then(Value::as_str) else { return out };
    if !crate::services::safety::valid_batch_id(edr_id) || !allows_edr(edr_id) {
        return out;
    }
    let dir = crate::services::edr::import::edr_dir().join(edr_id);
    let Ok(conn) = crate::services::edr::query::open_readonly(&dir) else { return out };
    // 优先 proc_time + proc_file_ctime 双列（E1 扩展列批次），缺列回退 proc_time 单列
    let sqls = [
        "SELECT IFNULL(f.file,''), IFNULL(MIN(CAST(p.proc_time AS INTEGER)),0),
                IFNULL(MIN(CAST(p.proc_file_ctime AS INTEGER)),0)
         FROM processes p LEFT JOIN files f ON f.hash = p.p_path_hash
         WHERE IFNULL(f.file,'') != '' GROUP BY f.file",
        "SELECT IFNULL(f.file,''), IFNULL(MIN(CAST(p.proc_time AS INTEGER)),0), 0
         FROM processes p LEFT JOIN files f ON f.hash = p.p_path_hash
         WHERE IFNULL(f.file,'') != '' GROUP BY f.file",
    ];
    for sql in sqls {
        let Ok(mut stmt) = conn.prepare(sql) else { continue };
        let Ok(rows) = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
            })
            .map(|it| it.filter_map(Result::ok).collect::<Vec<_>>())
        else {
            continue;
        };
        for (path, t1, t2) in rows {
            let first = [t1, t2].into_iter().filter(|t| *t > 0).min().unwrap_or(0);
            if first > 0 {
                out.push((first / 1000, path, "EDR 进程首见"));
            }
        }
        if !out.is_empty() {
            break; // 双列版成功即不再走回退
        }
    }
    out
}

/// Windows 批次落地时间线
pub fn windows_timeline(batch_id: &str) -> Result<Value> {
    windows_timeline_scoped(batch_id, &|_| true)
}

pub(crate) fn windows_timeline_scoped(batch_id: &str, allows_edr: &dyn Fn(&str) -> bool) -> Result<Value> {
    // GA-F1：批次 ID 白名单（防路径穿越）
    if batch_id.is_empty() || !batch_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(anyhow!("非法批次 ID"));
    }
    let dir = crate::data_dir().join("windows").join(batch_id);
    if !dir.is_dir() {
        return Err(anyhow!("批次不存在：{batch_id}"));
    }
    let mut rows = Vec::new();
    if let Ok(conn) = crate::services::windows::db::open_readonly(&dir) {
        rows.extend(windows_rows(&conn, false).into_iter().map(without_provenance));
    }
    // 勒索信 mtime（TS 就 ts，否则 0 排除）
    if let Ok(text) = std::fs::read_to_string(dir.join("snapshots").join("win_ransom.jsonl")) {
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                let d = &v["data"];
                if let Some(path) = d["path"].as_str() {
                    let ts = v["ts"].as_i64().unwrap_or(0);
                    rows.push((ts / 1000, path.to_string(), "勒索信 mtime"));
                }
            }
        }
    }
    // E10：派生 EDR 批次进程路径首见（proc_time/proc_file_ctime 最早）
    rows.extend(edr_rows(&dir, allows_edr));
    Ok(json!({ "batchId": batch_id, "module": "windows", "items": merge_rows(&rows) }))
}

type TimelineRow = (i64, String, &'static str, Option<Value>);

fn without_provenance(row: TimelineRow) -> (i64, String, &'static str) {
    (row.0, row.1, row.2)
}

fn event_reference(id: Option<i64>) -> Option<Value> {
    id.filter(|id| *id > 0)
        .map(|id| json!({"kind":"event","id":id}))
}

fn windows_rows(conn: &rusqlite::Connection, identify: bool) -> Vec<TimelineRow> {
    let mut rows = Vec::new();
    let id = if identify { "id" } else { "NULL" };
    let tie = if identify { ", id ASC" } else { "" };
    // 7045 服务安装 / 4688 命令行 / 浏览器下载。
    // R5 实测修正：Get-Logs-Tool 采集器的 provider 恒为 "Get-Logs-Tool"，
    // 原 provider LIKE '%Download%' 一个下载行都收不到 → 补 source_file 条件。
    // TLSC-06：下载来源归类统一认旧格式文件名 + TLSC 来源名（tlsc:sys_browser）。
    let dl = crate::services::event_source::Category::Download.source_condition();
    if let Ok(mut stmt) = conn.prepare(&format!(
            "SELECT time, event_id, IFNULL(source_file,''), summary, {id} FROM windows_event
             WHERE event_id IN (7045, 4688) OR provider LIKE '%Download%' OR {dl}
             ORDER BY time ASC{tie} LIMIT 50000",
        )) {
            let rs: Vec<(i64, Option<i64>, String, Option<String>, Option<i64>)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default();
            for (t, eid, src, summary, id) in rs {
                let source = match eid {
                    Some(7045) => "7045 服务安装",
                    Some(4688) => "4688 命令行",
                    _ if src.to_ascii_lowercase().contains("download") => "浏览器下载",
                    _ => "浏览器下载",
                };
                for p in extract_paths(&summary.unwrap_or_default()) {
                    rows.push((t, p, source, event_reference(id)));
                }
            }
        }
    rows
}

/// Linux 批次落地时间线
pub fn linux_timeline(batch_id: &str) -> Result<Value> {
    linux_timeline_scoped(batch_id, &|_| true)
}

pub(crate) fn linux_timeline_scoped(
    batch_id: &str,
    allows_edr: &dyn Fn(&str) -> bool,
) -> Result<Value> {
    // GA-F1：批次 ID 白名单（防路径穿越）
    if batch_id.is_empty()
        || !batch_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(anyhow!("非法批次 ID"));
    }
    let dir = crate::data_dir().join("linux").join(batch_id);
    if !dir.is_dir() {
        return Err(anyhow!("批次不存在：{batch_id}"));
    }
    let mut rows = Vec::new();
    if let Ok(conn) = crate::services::linux::db::open_readonly(&dir) {
        rows.extend(linux_rows(&conn, false).into_iter().map(without_provenance));
    }
    // E10：派生 EDR 批次进程路径首见（Linux 包一包多库派生时同样并入）
    rows.extend(edr_rows(&dir, allows_edr));
    Ok(json!({ "batchId": batch_id, "module": "linux", "items": merge_rows(&rows) }))
}

fn linux_rows(conn: &rusqlite::Connection, identify: bool) -> Vec<TimelineRow> {
    let mut rows = Vec::new();
    let id = if identify { "id" } else { "NULL" };
    let tie = if identify { ", id ASC" } else { "" };
    if let Ok(mut stmt) = conn.prepare(&format!(
            "SELECT time, source, path, content, {id} FROM linux_event
             WHERE source IN ('CommandHistory','ProcessesInfo','LinuxFilesinfo','CronJobsInfo','StartUpInfo')
             ORDER BY time ASC{tie} LIMIT 50000",
        )) {
            let rs: Vec<(i64, String, Option<String>, Option<String>, Option<i64>)> = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default();
            for (t, source, path, content, id) in rs {
                let src_label = match source.as_str() {
                    "CommandHistory" => "命令历史",
                    "ProcessesInfo" => "进程映像",
                    "CronJobsInfo" => "cron",
                    "StartUpInfo" => "启动项",
                    _ => "文件采集",
                };
                let text = format!("{} {}", path.unwrap_or_default(), content.unwrap_or_default());
                let mut ps = extract_paths(&text);
                if ps.is_empty() {
                    // Linux 采集行常无绝对路径：内容中带 /tmp、/dev/shm 的词也收
                    if text.contains("/tmp") || text.contains("/dev/shm") {
                        ps = vec![text.trim().to_string()];
                    }
                }
                for p in ps {
                    rows.push((t, p, src_label, event_reference(id)));
                }
            }
        }
    // 勒索信（source=RansomNote）
    if let Ok(mut stmt) = conn.prepare(&format!(
        "SELECT time, path, {id} FROM linux_event WHERE source='RansomNote'"
    )) {
        let rs: Vec<(i64, Option<String>, Option<i64>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default();
        for (t, path, id) in rs {
            rows.push((
                t,
                path.unwrap_or_default(),
                "勒索信 mtime",
                event_reference(id),
            ));
        }
    }
    rows
}

pub fn inspection_timeline(
    module: &str,
    batch_id: &str,
    events: Option<&rusqlite::Connection>,
    ransom_shard: Option<&std::path::Path>,
    edr: Option<&rusqlite::Connection>,
) -> Result<Value> {
    let mut rows = match (module, events) {
        ("windows", Some(conn)) => windows_rows(conn, true),
        ("linux", Some(conn)) => linux_rows(conn, true),
        ("windows" | "linux", None) => Vec::new(),
        _ => return Err(anyhow!("不支持的文件落地模块")),
    };
    if let Some(path) = ransom_shard {
        let notes = super::snapshot::ransom_rows(path).unwrap_or_default();
        rows.extend(notes.iter().filter_map(|row| {
            Some((
                super::snapshot::ransom_time(row)?,
                row["data"]["path"].as_str()?.to_owned(),
                "勒索信 mtime",
                Some(json!({"kind":"artifact","artifactKind":"ransom"})),
            ))
        }));
    }
    if let Some(edr) = edr {
        rows.extend(inspection_edr_rows(edr));
    }

    let mut provenances = BTreeMap::<String, (i64, Option<Value>)>::new();
    let rows = rows
        .into_iter()
        .map(|(time, path, source, provenance)| {
            if time > 0 && !path.is_empty() {
                let first = provenances
                    .entry(basename(&path))
                    .or_insert((i64::MAX, None));
                if time < first.0 {
                    *first = (time, provenance);
                }
            }
            (time, path, source)
        })
        .collect::<Vec<_>>();
    let mut items = merge_rows(&rows);
    for item in &mut items {
        if let Some((_, Some(provenance))) = item["basename"]
            .as_str()
            .and_then(|key| provenances.remove(key))
        {
            item["provenance"] = provenance;
        }
    }
    Ok(json!({"batchId":batch_id, "module":module, "items":items}))
}

fn inspection_edr_rows(conn: &rusqlite::Connection) -> Vec<TimelineRow> {
    type Minimum = (i64, Option<i64>);
    let mut result = Vec::new();
    for ctime in ["CAST(p.proc_file_ctime AS INTEGER)", "NULL"] {
        let sql = format!(
            "SELECT f.file, CAST(p.proc_time AS INTEGER), {ctime}, p._rowid_
            FROM processes p JOIN files f ON f.hash=p.p_path_hash WHERE IFNULL(f.file,'') != ''"
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            continue;
        };
        let Ok(rows) = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                [row.get::<_, Option<i64>>(1)?, row.get::<_, Option<i64>>(2)?],
                row.get::<_, i64>(3)?,
            ))
        }) else {
            continue;
        };
        let mut minima = BTreeMap::<String, [Option<Minimum>; 2]>::new();
        for (path, times, id) in rows.flatten() {
            for (minimum, time) in minima.entry(path).or_default().iter_mut().zip(times) {
                let Some(time) = time else {
                    continue;
                };
                update_minimum(minimum, time, Some(id));
            }
        }
        for (path, minima) in minima {
            let mut first = None;
            for (time, row_id) in minima.into_iter().flatten().filter(|(time, _)| *time > 0) {
                update_minimum(&mut first, time, row_id);
            }
            if let Some((time, id)) = first {
                let provenance = id
                    .filter(|id| *id > 0)
                    .map(|id| json!({"kind":"edr","id":id,"table":"processes"}));
                result.push((time / 1000, path, "EDR 进程首见", provenance));
            }
        }
        if !result.is_empty() {
            break;
        }
    }
    result
}

fn update_minimum(old: &mut Option<(i64, Option<i64>)>, time: i64, id: Option<i64>) {
    match old {
        Some((previous, chosen)) if *previous == time => {
            if *chosen != id {
                *chosen = None;
            }
        }
        Some((previous, _)) if *previous < time => {}
        _ => *old = Some((time, id)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_and_suspicious() {
        let rows = vec![
            (2000, "C:\\Windows\\ab12cd34.exe".into(), "7045 服务安装"),
            (1000, "c:\\windows\\system32\\svchost.exe".into(), "4688 命令行"),
            (3000, "C:\\Users\\pub\\AppData\\Local\\Temp\\x.exe".into(), "浏览器下载"),
            (500, "/tmp/.x/miner".into(), "进程映像"),
        ];
        let items = merge_rows(&rows);
        assert_eq!(items.len(), 4);
        assert_eq!(items[0]["basename"], "/tmp/.x/miner".rsplit('/').next().unwrap(), "firstSeen 升序");
        assert_eq!(items[0]["firstSeen"], 500);
        // 顺序（按 firstSeen）：/tmp 临时目录 → system32\svchost（系统目录不标）→ Windows 8 位随机名 → Temp
        assert_eq!(items[1]["suspicious"], false, "系统目录 svchost 不误标");
        assert_eq!(items[2]["suspicious"], true, "8 位随机名 exe");
        assert_eq!(items[3]["suspicious"], true, "临时目录");
        // 同基名合并取最早
        let merged = merge_rows(&[
            (2000, "/tmp/payload.exe".into(), "命令历史"),
            (1200, "/opt/app/payload.exe".into(), "进程映像"),
        ]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0]["firstSeen"], 1200);
        assert_eq!(merged[0]["sources"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn path_extraction() {
        let ps = extract_paths("cmd.exe /c C:\\Users\\a\\Temp\\run.exe && powershell -f \\\\srv\\share\\s.ps1; wget /tmp/x.sh");
        assert!(ps.iter().any(|p| p.contains("run.exe")));
        assert!(ps.iter().any(|p| p.starts_with("\\\\srv\\share")));
        assert!(ps.iter().any(|p| p == "/tmp/x.sh"));
    }

    /// P0-3：非 ASCII 文件名（西里尔/汉字）完整抽出，且不吞掉路径后的中文叙述
    #[test]
    fn path_extraction_non_ascii() {
        // 真实包形态：D:\Download\Менлибаев Нурмухан (3) (1).pdf（此前截成 "D:\Download\"）
        let ps = extract_paths(r"下载已保存 D:\Download\Менлибаев Нурмухан (3) (1).pdf 完成");
        let hit = ps.iter().find(|p| p.contains("Менлибаев")).expect("西里尔文件名应被抽出");
        assert!(
            hit.ends_with("(1).pdf"),
            "西里尔文件名应完整（不截断、不吞叙述）：{hit:?} / {ps:?}"
        );
        assert!(!ps.iter().any(|p| p == r"D:\Download\"), "不得再截成盘符+目录：{ps:?}");
        // 汉字目录 + 汉字文件名的下载落地行
        let ps2 = extract_paths(r"落地 C:\Users\张三\Desktop\发票 2026.pdf 打开");
        let hit2 = ps2.iter().find(|p| p.contains("发票")).expect("汉字文件名应被抽出");
        assert!(hit2.ends_with("2026.pdf"), "汉字路径应完整：{hit2:?} / {ps2:?}");
        // 编译开销约束：字符类不得退化成 Unicode 全表（首次编译+匹配须毫秒级）
        let t0 = std::time::Instant::now();
        let _ = extract_paths("C:\\Windows\\System32\\cmd.exe");
        assert!(t0.elapsed().as_millis() < 500, "路径正则编译应远低于 500ms，实测 {:?}", t0.elapsed());
    }

    /// E10：落地时间线并入派生 EDR 批次进程路径首见（meta.edrBatch 挂接）
    #[test]
    fn windows_timeline_merges_edr_first_seen() {
        use rusqlite::Connection;
        let wid = format!("e10win{}", std::process::id());
        let eid = format!("e10edr{}", std::process::id());
        let wdir = crate::data_dir().join("windows").join(&wid);
        let edir = crate::services::edr::import::edr_dir().join(&eid);
        let _ = std::fs::remove_dir_all(&wdir);
        let _ = std::fs::remove_dir_all(&edir);
        std::fs::create_dir_all(&wdir).unwrap();
        std::fs::create_dir_all(&edir).unwrap();
        // Windows 批次：空库 + meta 指向派生 EDR 批次
        std::fs::write(
            wdir.join("meta.json"),
            format!(r#"{{"id":"{wid}","name":"e10","edrBatch":"{eid}"}}"#),
        )
        .unwrap();
        {
            let conn = Connection::open(edir.join("edr.db")).unwrap();
            conn.execute_batch(
                "CREATE TABLE processes (hash TEXT, p_path_hash TEXT, proc_time TEXT, proc_file_ctime TEXT);
                 CREATE TABLE files (hash TEXT, file TEXT);
                 INSERT INTO files VALUES ('-200', 'C:\\Users\\admin\\AppData\\Roaming\\Lenovo\\LenovoAICCLoader.exe');
                 INSERT INTO processes VALUES ('h2', '-200', '1793172649076', '1789462945936');",
            )
            .unwrap();
        }
        let r = windows_timeline(&wid).unwrap();
        let items = r["items"].as_array().unwrap();
        // 首见 = proc_file_ctime（2026-09-15 落地）早于 proc_time（2026-10-28 运行）
        let hit = items
            .iter()
            .find(|it| it["path"].as_str().unwrap_or("").contains("LenovoAICCLoader"))
            .expect("EDR 进程路径应入落地时间线");
        assert_eq!(hit["firstSeen"].as_i64().unwrap(), 1789462945, "首见应取 proc_time/proc_file_ctime 较早者：{hit}");
        let _ = std::fs::remove_dir_all(&wdir);
        let _ = std::fs::remove_dir_all(&edir);
    }
}
