//! 主机取证时间线模块（Q6，plaso 输出接入）：psort.py 动态 CSV / JSONL →
//! 批次 data/forensics/<uuid>/forensics.db（forensics_event 表）。
//! CSV 按首行列名宽松映射（datetime/timestamp_desc/source_long/message/parser 等 + additional-fields 任意列
//! 收进 extra JSON）；timestamp_desc 保留 plaso 语义词汇（Q7 时间轴归并的横向合并依据）。

pub mod analysis;
pub mod db;
pub mod query;

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::io::BufRead as _;
use std::path::PathBuf;

pub fn forensics_dir() -> PathBuf {
    crate::data_dir().join("forensics")
}

const MAX_UPLOAD: u64 = 4 * 1024 * 1024 * 1024;

/// 统一事件模型（plaso 事件归一；未知列进 extra）
#[derive(Debug, Clone, serde::Serialize)]
pub struct ForensicEvent {
    /// unix 秒（plaso datetime 为 UTC）
    pub time: i64,
    /// timestamp_desc 语义标签（"Content Modification Time"/"Creation Time"...，46 个受控词汇）
    pub desc_kind: String,
    /// source_short（FILE/EVT/LOG...）
    pub source: String,
    /// parser 链（WinRegistry/Prefetch/...）
    pub parser: String,
    pub message: String,
    pub hostname: Option<String>,
    pub username: Option<String>,
    /// additional-fields 全量（JSON 字符串）
    pub extra: String,
}

/// plaso datetime 解析（ISO：2026-10-24T10:00:00.123456+00:00 或带空格变体/微秒 int）
fn parse_plaso_time(s: &str) -> i64 {
    let s = s.trim();
    if s.is_empty() || s == "-" {
        return 0;
    }
    if let Ok(us) = s.parse::<i64>() {
        // 纯数字：微秒纪元（l2t 风格）宽容按微秒换算
        return us / 1_000_000;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(s) {
        return dt.timestamp();
    }
    let with_tz = s.replacen(' ', "T", 1);
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&with_tz) {
        return dt.timestamp();
    }
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S"] {
        if let Ok(n) = chrono::NaiveDateTime::parse_from_str(s, fmt) {
            return n.and_utc().timestamp();
        }
    }
    0
}

/// 列名归一取值（plaso CSV 头 + JSON 键两用；大小写/常见别名宽容）
fn pick<'a>(map: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(v) = map.get(*k).and_then(Value::as_str) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// l2tcsv 的 date+time 双列拼接（EVD-05：pick 单取 date 列曾使整批 time=0 落 1970）。
/// l2t 规范 date=MM/DD/YYYY；同时宽容 ISO 与 DD/MM/YYYY；plaso 输出为 UTC，timezone 列偏移不采信
fn parse_l2t_datetime(d: &str, t: &str) -> i64 {
    let d = d.trim();
    let t = t.trim();
    let date = chrono::NaiveDate::parse_from_str(d, "%m/%d/%Y")
        .or_else(|_| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d"))
        .or_else(|_| chrono::NaiveDate::parse_from_str(d, "%d/%m/%Y"));
    let time = chrono::NaiveTime::parse_from_str(t, "%H:%M:%S%.f")
        .or_else(|_| chrono::NaiveTime::parse_from_str(t, "%H:%M:%S"));
    match (date, time) {
        (Ok(d), Ok(t)) => d.and_time(t).and_utc().timestamp(),
        _ => 0,
    }
}

/// 单事件行（列 map）→ ForensicEvent
fn row_to_event(cols: &serde_json::Map<String, Value>) -> Option<ForensicEvent> {
    // EVD-05：date+time 并存按 l2tcsv 拼接；否则走单列 datetime/timestamp 解析
    let time = match (pick(cols, &["date"]), pick(cols, &["time"])) {
        (Some(d), Some(t)) if !d.contains('T') => parse_l2t_datetime(d, t),
        _ => parse_plaso_time(pick(cols, &["datetime", "date", "time", "timestamp"]).unwrap_or("")),
    };
    let desc_kind = pick(cols, &["timestamp_desc", "timestamp_desc", "desc"]).unwrap_or("Unknown").to_string();
    let message = pick(cols, &["message", "display_name", "filename"]).unwrap_or("").to_string();
    if time == 0 && message.is_empty() {
        return None;
    }
    let parser = pick(cols, &["parser", "parser_chain"]).unwrap_or("-").to_string();
    let source = pick(cols, &["source", "source_short"]).unwrap_or("-").to_string();
    let known = ["datetime", "date", "time", "timezone", "timestamp", "timestamp_desc", "desc", "message", "display_name",
                 "filename", "parser", "parser_chain", "source", "source_short", "hostname", "computer_name", "username"];
    let mut extra = serde_json::Map::new();
    for (k, v) in cols {
        if !known.contains(&k.as_str()) && !v.is_null() {
            extra.insert(k.clone(), v.clone());
        }
    }
    Some(ForensicEvent {
        time,
        desc_kind,
        source,
        parser,
        message: message.chars().take(2000).collect(),
        hostname: pick(cols, &["hostname", "computer_name"]).map(String::from),
        username: pick(cols, &["username", "user_sid"]).map(String::from),
        extra: if extra.is_empty() { String::new() } else { Value::Object(extra).to_string() },
    })
}

/// RFC4180 增量记录状态机（GA-D1 流式化拆出）：逐字符喂入，记录完整时产出。
/// 引号内换行/逗号原样保留（EVD-06：按物理行切再逐行 split 会把含换行的引号字段撕成
/// 两条错位记录）；连续双引号转义经 pending_quote 单字符回看等价实现原 peekable 语义
#[derive(Default)]
struct CsvStateMachine {
    fields: Vec<String>,
    cur: String,
    in_quote: bool,
    pending_quote: bool,
}

impl CsvStateMachine {
    /// 喂入一个字符；恰在记录边界（引号外换行）返回完整记录
    fn feed_char(&mut self, c: char) -> Option<Vec<String>> {
        if self.in_quote {
            if self.pending_quote {
                self.pending_quote = false;
                if c == '"' {
                    self.cur.push('"');
                    return None;
                }
                self.in_quote = false; // 引号闭合，本字符按普通字符继续处理
            } else if c == '"' {
                self.pending_quote = true;
                return None;
            } else {
                self.cur.push(c);
                return None;
            }
        }
        match c {
            '"' => self.in_quote = true,
            ',' => self.fields.push(std::mem::take(&mut self.cur)),
            '\r' => {}
            '\n' => {
                self.fields.push(std::mem::take(&mut self.cur));
                return Some(std::mem::take(&mut self.fields));
            }
            _ => self.cur.push(c),
        }
        None
    }

    /// 输入结束：收尾无换行结尾的末条记录
    fn finish(&mut self) -> Option<Vec<String>> {
        self.pending_quote = false;
        if !self.cur.is_empty() || !self.fields.is_empty() {
            self.fields.push(std::mem::take(&mut self.cur));
            return Some(std::mem::take(&mut self.fields));
        }
        None
    }
}

fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut sm = CsvStateMachine::default();
    let mut out: Vec<Vec<String>> = Vec::new();
    for c in text.chars() {
        if let Some(rec) = sm.feed_char(c) {
            out.push(rec);
        }
    }
    if let Some(rec) = sm.finish() {
        out.push(rec);
    }
    out
}

/// 一条 CSV 记录 + 表头 → 事件；列数超出表头（错位）或无法成事件均返回 None（计 skipped）
fn csv_record_to_event(fields: &[String], headers: &[String]) -> Option<ForensicEvent> {
    if fields.len() > headers.len() {
        return None;
    }
    let mut cols = serde_json::Map::new();
    for (i, h) in headers.iter().enumerate() {
        if h.is_empty() {
            continue;
        }
        // 少于表头的尾截断行按前缀对齐补空（前缀列仍对位；换行撕裂已由状态机消除）
        cols.insert(h.clone(), Value::String(fields.get(i).cloned().unwrap_or_default()));
    }
    row_to_event(&cols)
}

/// 一行 JSONL → 事件（非对象行/无法成事件返回 None，计 skipped）
fn jsonl_line_to_event(line: &str) -> Option<ForensicEvent> {
    serde_json::from_str::<Value>(line)
        .ok()
        .filter(|v| v.is_object())
        .and_then(|v| row_to_event(v.as_object().unwrap()))
}

/// 物理行流（保留行尾 \n——CSV 状态机依赖行边界符；末行可无换行）。
/// 行级 decode_bytes 与整文件解码同义：UTF-8/GB18030 续字节均不含 \n
struct PhysicalLines<R: std::io::BufRead> {
    r: R,
}

impl<R: std::io::BufRead> PhysicalLines<R> {
    fn new(r: R) -> Self {
        Self { r }
    }
}

impl<R: std::io::BufRead> Iterator for PhysicalLines<R> {
    type Item = std::io::Result<String>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut buf = Vec::new();
        match self.r.read_until(b'\n', &mut buf) {
            Ok(0) => None,
            Ok(_) => Some(Ok(crate::services::middleware::detector::decode_bytes(&buf))),
            Err(e) => Some(Err(e)),
        }
    }
}

/// 首行形态判定（CSV 头 / JSON 对象；EVD-05：l2tcsv 头 date,time,timezone 无 "datetime" 也按 CSV 认）
fn looks_like_csv(first_line: &str, fname: &str) -> bool {
    let lower = fname.to_ascii_lowercase();
    let is_csv_hint = lower.ends_with(".csv") || lower.ends_with(".l2tcsv");
    let head_lower = first_line.to_lowercase();
    let looks_l2t = head_lower.contains("date") && head_lower.contains("time") && head_lower.contains("timezone");
    let looks_json = first_line.trim_start().starts_with('{');
    is_csv_hint || looks_l2t || (!looks_json && first_line.contains(',') && head_lower.contains("datetime"))
}

/// 文本内容 → 事件流：CSV（首行列名）/ JSONL 逐行对象；同一文件按内容形态自动分派。
/// 仅供测试与整文本场景；上传主路径走 process_with 的流式摄入（GA-D1）
pub fn parse_text(text: &str, fname: &str) -> (Vec<ForensicEvent>, u64) {
    let mut events = Vec::new();
    let mut skipped = 0u64;
    let first = text.lines().find(|l| !l.trim().is_empty()).unwrap_or_default();
    if looks_like_csv(first, fname) {
        // CSV：跨行引号状态机取记录（首条非空记录为表头），列数不符即计 skipped 留待人工
        let mut recs = csv_records(text)
            .into_iter()
            .filter(|r| !(r.len() == 1 && r[0].trim().is_empty()));
        let headers: Vec<String> = recs
            .next()
            .map(|r| r.into_iter().map(|h| h.trim().trim_matches('\u{feff}').to_string()).collect())
            .unwrap_or_default();
        for fields in recs {
            match csv_record_to_event(&fields, &headers) {
                Some(ev) => events.push(ev),
                None => skipped += 1,
            }
        }
    } else {
        // JSONL：逐行对象（宽容跳过非对象行）
        for line in text.lines() {
            match jsonl_line_to_event(line.trim_end_matches(['\r'])) {
                Some(ev) => events.push(ev),
                None => skipped += 1,
            }
        }
    }
    (events, skipped)
}

/// 上传编排：解压 → 逐文件解析 → 入库 → meta
pub fn process_with<F: FnMut(&str, u32, &str)>(src_path: &str, mut emit: F) -> Result<Value> {
    let src = std::path::Path::new(src_path);
    let meta = std::fs::metadata(src).with_context(|| format!("读取上传文件失败 {src_path}"))?;
    if !meta.is_file() {
        return Err(anyhow!("不是普通文件：{src_path}"));
    }
    if meta.len() > MAX_UPLOAD {
        return Err(anyhow!("文件超过 4GB 上限"));
    }
    let ext = src.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).unwrap_or_default();
    let orig_name = src.file_name().and_then(|n| n.to_str()).unwrap_or("upload").to_string();
    let batch_id = uuid::Uuid::new_v4().simple().to_string();
    let batch_dir = forensics_dir().join(&batch_id);
    std::fs::create_dir_all(&batch_dir)?;

    // GA-D4：失败清理守卫——任何 ? 提前返回/panic 时整体删除批次目录（不留幽灵批次；连接在守卫后声明，先于守卫释放）
    let batch_guard = crate::services::BatchDirGuard::new(batch_dir.clone());

    emit("decompress", 5, &format!("正在处理 {orig_name}"));
    let files: Vec<PathBuf> = match ext.as_str() {
        "zip" | "gz" => crate::services::middleware::archive::extract(src, &batch_dir)?,
        "txt" | "log" | "csv" | "json" | "jsonl" | "" => {
            vec![crate::services::middleware::archive::copy_plain(src, &batch_dir)?]
        }
        _ => return Err(anyhow!("不支持的文件类型 .{ext}（支持 zip/gz/csv/txt/log/json/jsonl）")),
    };
    if files.is_empty() {
        return Err(anyhow!("压缩包内没有文件"));
    }

    // 解析：逐文件流式摄入（GA-D1：整文件读 → 物理行流 + 增量 CSV 状态机，分块落库——
    // plaso CSV 可达 GB 级，整文件读入直接 OOM；入库保持文件/行自然序，时间范围改由库内 MIN/MAX 求得）
    const CHUNK: usize = 5000;
    let mut conn = db::create_for_import(&batch_dir)?;
    let mut chunk: Vec<ForensicEvent> = Vec::with_capacity(CHUNK);
    let mut file_reports = Vec::new();
    let mut total: u64 = 0;
    let mut skipped_total = 0u64;
    let mut by_parser = std::collections::BTreeMap::new();
    for (i, f) in files.iter().enumerate() {
        let fname = f.file_name().and_then(|n| n.to_str()).unwrap_or("?").to_string();
        emit("parse", 10 + (75 * i as u32) / files.len() as u32, &format!("正在解析 {fname}"));
        let file = std::fs::File::open(f).with_context(|| format!("读取 {fname} 失败"))?;
        let mut reader = std::io::BufReader::new(file);
        // 预读至首个非空物理行做形态判定（与 parse_text 同口径）；已读行按原序回灌，不丢不重
        let mut prefix: Vec<String> = Vec::new();
        let mut first_line = String::new();
        loop {
            let mut buf = Vec::new();
            if reader.read_until(b'\n', &mut buf).with_context(|| format!("读取 {fname} 失败"))? == 0 {
                break;
            }
            let text = crate::services::middleware::detector::decode_bytes(&buf);
            if first_line.is_empty() && !text.trim().is_empty() {
                first_line = text.trim_end_matches(['\r', '\n']).to_string();
            }
            prefix.push(text);
            if !first_line.is_empty() {
                break;
            }
        }
        let mut n = 0u64;
        let mut bad = 0u64;
        let lines = prefix
            .into_iter()
            .map(Ok)
            .chain(PhysicalLines::new(reader).map(|l| l.with_context(|| format!("读取 {fname} 失败"))));
        if looks_like_csv(&first_line, &fname) {
            // CSV：增量状态机喂物理行（含行尾 \n——记录边界），首条非空记录为表头
            let mut sm = CsvStateMachine::default();
            let mut headers: Vec<String> = Vec::new();
            let mut handle_record = |rec: Vec<String>| -> Result<()> {
                if rec.len() == 1 && rec[0].trim().is_empty() {
                    return Ok(()); // 空白行
                }
                if headers.is_empty() {
                    headers = rec.into_iter().map(|h| h.trim().trim_matches('\u{feff}').to_string()).collect();
                    return Ok(());
                }
                match csv_record_to_event(&rec, &headers) {
                    Some(ev) => {
                        n += 1;
                        *by_parser.entry(ev.parser.clone()).or_insert(0u64) += 1;
                        chunk.push(ev);
                        if chunk.len() >= CHUNK {
                            db::insert_events(&mut conn, &chunk)?;
                            chunk.clear();
                        }
                    }
                    None => bad += 1,
                }
                Ok(())
            };
            for line in lines {
                for c in line?.chars() {
                    if let Some(rec) = sm.feed_char(c) {
                        handle_record(rec)?;
                    }
                }
            }
            if let Some(rec) = sm.finish() {
                handle_record(rec)?;
            }
        } else {
            // JSONL：逐行对象（宽容跳过非对象行）
            for line in lines {
                match jsonl_line_to_event(line?.trim_end_matches(['\r', '\n'])) {
                    Some(ev) => {
                        n += 1;
                        *by_parser.entry(ev.parser.clone()).or_insert(0u64) += 1;
                        chunk.push(ev);
                        if chunk.len() >= CHUNK {
                            db::insert_events(&mut conn, &chunk)?;
                            chunk.clear();
                        }
                    }
                    None => bad += 1,
                }
            }
        }
        skipped_total += bad;
        total += n;
        file_reports.push(json!({ "file": fname, "events": n, "skippedLines": bad }));
    }
    if !chunk.is_empty() {
        db::insert_events(&mut conn, &chunk)?;
    }
    if total == 0 {
        return Err(anyhow!("未解析出任何事件（CSV 需首行列名含 datetime；采集示例：psort.py -w out.csv plaso.plaso --additional-fields hostname,username）"));
    }
    db::finalize(&conn)?;
    drop(conn);
    let (min_t, max_t) = {
        let c = db::open_readonly(&batch_dir)?;
        c.query_row(
            "SELECT MIN(time), MAX(time) FROM forensics_event WHERE time > 0",
            [],
            |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
        )
        .unwrap_or((0, 0))
    };
    let summary = json!({
        "id": batch_id,
        "name": orig_name,
        "uploadedAt": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "files": file_reports,
        "totalEvents": total,
        "byParser": by_parser,
        "skippedLines": skipped_total,
        "timeRange": [if min_t == i64::MAX { 0 } else { min_t }, max_t],
    });
    std::fs::write(batch_dir.join("meta.json"), serde_json::to_vec_pretty(&summary)?)?;
    log::info!("主机取证批次完成：{orig_name} → {batch_id}（{total} 条）");
    emit("done", 100, &format!("完成：入库 {total} 条"));
    batch_guard.commit();
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_with_quoted_and_extra_fields() {
        let csv = "datetime,timestamp_desc,source,source_long,message,parser,hostname,username,sha256_hash\n\
                   2026-10-24T10:00:00.123456+00:00,\"Content Modification Time\",FILE,NTFS FILE,\"File: C:\\\\Users\\\\pub\\\\x.exe [hash]\",\"filestat\",DESKTOP-1,user01,abc123\n\
                   2026-10-24 10:05:00,Creation Time,LOG,Prefetch,\"Prefetch: EVIL.EXE was executed - count 5\",PrefetchParser,DESKTOP-1,";
        let (evs, skipped) = parse_text(csv, "out.csv");
        assert_eq!(skipped, 0, "{evs:?}");
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].desc_kind, "Content Modification Time");
        assert!(evs[0].time > 0, "RFC3339 带微秒应解析");
        assert_eq!(evs[0].hostname.as_deref(), Some("DESKTOP-1"));
        assert!(evs[1].time > 0, "空格分隔无时区按 UTC");
        assert!(evs[1].message.contains("EVIL.EXE"));
        assert!(evs[1].parser.contains("Prefetch"));
        // 附加列进 extra
        assert!(evs[0].extra.contains("sha256_hash"));
        assert!(evs[0].extra.contains("abc123"));
    }

    #[test]
    fn jsonl_and_degenerate_inputs() {
        let jsonl = r#"{"datetime": "2026-10-24T11:00:00Z", "timestamp_desc": "Creation Time", "message": "Run 键写入", "parser": "WinRegistry/RunMRU", "hostname": "PC-2"}
{"datetime": "not-a-time", "timestamp_desc": "Unknown", "message": ""}"#;
        let (evs, skipped) = parse_text(jsonl, "x.jsonl");
        assert_eq!(evs.len(), 1, "无时间且无 message 的行跳过");
        assert_eq!(skipped, 1);
        assert!(evs[0].parser.contains("WinRegistry"));
        // 非 CSV 非 JSON 文本全跳过
        let (evs2, skipped2) = parse_text("plain text\nanother line\n", "x.txt");
        assert!(evs2.is_empty() && skipped2 == 2);
    }

    #[test]
    fn csv_splitter_quotes() {
        let recs = csv_records("a,\"b,c\",\"say \"\"hi\"\"\",d\r\nplain,2\n");
        assert_eq!(recs, vec![vec!["a", "b,c", "say \"hi\"", "d"], vec!["plain", "2"]]);
    }

    /// EVD-05：l2tcsv 双列时间（date=MM/DD/YYYY + time + timezone）不再整批 time=0
    #[test]
    fn l2tcsv_date_time_columns() {
        let csv = "date,time,timezone,MACB,source,source_long,description,parser,hostname,username\n\
                   10/24/2026,10:00:32,UTC,....B,FILE,NTFS FILE,$MFT entry 12345/1,filestat,DESKTOP-1,user01\n\
                   10/24/2026,11:30:00,UTC,..B.,LOG,Prefetch,Prefetch: EVIL.EXE - run count 3,PrefetchParser,DESKTOP-1,user01";
        let (evs, skipped) = parse_text(csv, "timeline.l2tcsv");
        assert_eq!(skipped, 0);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].time,
            chrono::NaiveDate::from_ymd_opt(2026, 10, 24).unwrap().and_hms_opt(10, 0, 32).unwrap().and_utc().timestamp(),
            "MM/DD/YYYY + HH:MM:SS 按 UTC 拼接");
        assert!(evs[1].time > evs[0].time);
        assert_eq!(evs[0].hostname.as_deref(), Some("DESKTOP-1"));
        // 头行含 date/time/timezone 即便无 .l2tcsv 扩展名也按 CSV 认（EVD-05 自动探测）
        let (evs2, _) = parse_text(csv, "timeline.txt");
        assert_eq!(evs2.len(), 2, "无扩展名 l2t 头也应识别");
    }

    /// EVD-06：引号字段内嵌换行只产生一条记录且列对位（旧实现按物理行切会撕成两条错位记录）
    #[test]
    fn csv_field_with_embedded_newline() {
        let csv = "datetime,timestamp_desc,message,parser,hostname\n\
                   2026-10-24T10:00:00Z,Content Modification Time,\"cmd: whoami\nwhoami: DESKTOP-1\\admin\nexit\",ShellCmds,DESKTOP-1\n\
                   2026-10-24T12:00:00Z,Creation Time,normal row,filestat,DESKTOP-1";
        let (evs, skipped) = parse_text(csv, "out.csv");
        assert_eq!(skipped, 0, "{evs:?}");
        assert_eq!(evs.len(), 2, "内嵌换行记录只算一条");
        assert!(evs[0].message.contains("whoami: DESKTOP-1\\admin"), "引号内换行保留：{}", evs[0].message);
        assert_eq!(evs[0].parser, "ShellCmds", "后续列不因内嵌换行错位");
        assert_eq!(evs[1].message, "normal row");
    }
}
