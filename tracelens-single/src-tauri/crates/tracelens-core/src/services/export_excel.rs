//! 通用 Excel 导出（rust_xlsxwriter）：JSON 对象数组 → xlsx
//! 输出 exe 同目录 reports/，单表上限 20 万行（超出截断并在末行标注）

use anyhow::Result;
use serde_json::Value;
use std::path::PathBuf;

const MAX_ROWS: usize = 200_000;

/// rows：JSON 对象数组；headers：列名（按顺序）；writer_key：从对象取值的键列表（与 headers 对齐）
pub fn export(name_prefix: &str, headers: &[&str], keys: &[&str], rows: &[Value]) -> Result<PathBuf> {
    // GA-F4：批次名来自上传文件名（敌意包可控）——净化后再拼输出路径（复用 report 的口径）
    let name_prefix = crate::services::report::sanitize_name(name_prefix);
    let dir = crate::app_dir().join("reports");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!(
        "{name_prefix}_{}.xlsx",
        chrono::Local::now().format("%Y%m%d_%H%M%S")
    ));
    export_to(&path, headers, keys, rows)?;
    Ok(path)
}

fn format_cell(key: &str, value: Option<&Value>) -> String {
    if key == "time" {
        return match value {
            Some(Value::Number(n)) => crate::services::excel_time(n.as_i64().unwrap_or(0)),
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    crate::services::EXCEL_UNKNOWN_TIME_TEXT.into()
                } else if let Ok(ts) = trimmed.parse::<i64>() {
                    crate::services::excel_time(ts)
                } else {
                    s.clone()
                }
            }
            _ => crate::services::EXCEL_UNKNOWN_TIME_TEXT.into(),
        };
    }
    match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

pub fn export_to(path: &std::path::Path, headers: &[&str], keys: &[&str], rows: &[Value]) -> Result<()> {
    let mut workbook = rust_xlsxwriter::Workbook::new();
    let ws = workbook.add_worksheet().set_name("TraceLens")?;
    // 表头加粗
    let bold = rust_xlsxwriter::Format::new().set_bold();
    for (c, h) in headers.iter().enumerate() {
        ws.write_with_format(0, c as u16, *h, &bold)?;
    }
    let mut written = 0usize;
    for (i, row) in rows.iter().enumerate().take(MAX_ROWS) {
        let r = (i + 1) as u32;
        for (c, k) in keys.iter().enumerate() {
            let cell = format_cell(k, row.get(*k));
            ws.write_string(r, c as u16, cell)?;
        }
        written += 1;
    }
    if rows.len() > MAX_ROWS {
        ws.write_string(
            (written + 1) as u32,
            0,
            format!("（共 {} 行，超出 {} 行上限已截断）", rows.len(), MAX_ROWS),
        )?;
    }
    workbook.save(path)?;
    log::info!("Excel 已导出：{path:?}（{written} 行）");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Read;

    #[test]
    fn export_creates_xlsx() {
        let rows = vec![
            json!({ "a": "x1", "b": 1 }),
            json!({ "a": "中文内容", "b": 22345 }),
        ];
        let path = export("单测导出", &["列A", "列B"], &["a", "b"], &rows).unwrap();
        assert!(path.is_file());
        assert!(path.extension().map(|e| e == "xlsx").unwrap_or(false));
        let meta = std::fs::metadata(&path).unwrap();
        assert!(meta.len() > 1000, "xlsx 应有实质内容");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn time_column_formats_valid_epoch_and_marks_undated() {
        let ts = 1700000000i64;
        let expected = crate::services::excel_time(ts);
        assert!(expected.starts_with("2023-11-1"), "应格式化为本地时间：{expected}");
        assert_eq!(format_cell("time", Some(&json!(ts))), expected);
        assert_eq!(format_cell("time", Some(&json!(0))), "未知时间");
        assert_eq!(format_cell("time", Some(&json!(-10))), "未知时间");
        assert_eq!(format_cell("time", Some(&Value::Null)), "未知时间");
        assert_eq!(format_cell("time", None), "未知时间");
        assert_eq!(format_cell("time", Some(&json!("0"))), "未知时间");
        assert_eq!(format_cell("time", Some(&json!("2026-01-02 03:04:05"))), "2026-01-02 03:04:05");
        // 非时间列的 0 保持原值
        assert_eq!(format_cell("status", Some(&json!(0))), "0");

        let dir = crate::testutil::TempRoot::new("tl-excel-time");
        let xlsx = dir.path().join("events.xlsx");
        let rows = vec![
            json!({ "time": ts, "summary": "dated" }),
            json!({ "time": 0, "summary": "undated" }),
        ];
        export_to(&xlsx, &["时间", "摘要"], &["time", "summary"], &rows).unwrap();
        let mut archive = zip::ZipArchive::new(std::fs::File::open(&xlsx).unwrap()).unwrap();
        let mut xml = String::new();
        for name in ["xl/sharedStrings.xml", "xl/worksheets/sheet1.xml"] {
            if let Ok(mut f) = archive.by_name(name) {
                let _ = f.read_to_string(&mut xml);
            }
        }
        assert!(xml.contains(&expected), "xlsx 应包含可读时间 {expected}");
        assert!(xml.contains("未知时间"), "xlsx 应对 time=0 写入「未知时间」");
        assert!(!xml.contains("1970-01-01"), "不得渲染成 1970 年");
    }
}
