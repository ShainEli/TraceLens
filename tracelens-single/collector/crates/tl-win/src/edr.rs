//! EDR（深信服）数据采集：探测 datasrvnew.db → 拷贝 → sqlite 读六表 → snapshots/edr.json。
//! 输出与 TraceLens edr 导入的"多键对象"格式完全一致（{"processes":[…],"cmds":[…],…}）。

use anyhow::Result;
use serde_json::{json, Map, Value};
use walkdir::WalkDir;

use crate::syshelp;

/// 已知六表（与平台 services/edr 已知表对齐；缺表不输出该键）
const KNOWN_TABLES: &[&str] = &["processes", "cmds", "files", "file_desc", "dns_operator", "net_connect_operator"];
const MAX_ROWS: usize = 50_000;

/// 采集入口：写 staging/snapshots/edr.json；返回 (六表行数, 找到的 db 路径)
pub fn collect(staging: &std::path::Path) -> Result<(u64, String)> {
    let Some(db) = locate_db() else {
        return Ok((0, String::new())); // 未装 EDR → empty
    };
    // 拷贝副本防锁（运行中的 sqlite 直接读会 busy）；GA-G4：symlink 不跟随（防取证包任意读）
    if !tl_core::is_plain_file(&db) {
        return Err(anyhow::anyhow!("datasrvnew.db 非普通文件（符号链接拒绝）"));
    }
    let tmp = staging.join("edr_tmp.db");
    std::fs::copy(&db, &tmp)?;
    let conn = match rusqlite::Connection::open_with_flags(&tmp, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(anyhow::anyhow!("打开 datasrvnew.db 失败：{e}"));
        }
    };
    let mut obj = Map::new();
    let mut total: u64 = 0;
    for table in KNOWN_TABLES {
        let rows = read_table(&conn, table);
        if rows.is_empty() {
            continue;
        }
        total += rows.len() as u64;
        obj.insert(table.to_string(), Value::Array(rows));
    }
    let _ = std::fs::remove_file(&tmp);
    if obj.is_empty() {
        return Ok((0, db.to_string_lossy().into_owned()));
    }
    let dst_dir = staging.join("snapshots");
    std::fs::create_dir_all(&dst_dir)?;
    std::fs::write(dst_dir.join("edr.json"), serde_json::to_vec(&Value::Object(obj))?)?;
    Ok((total, db.to_string_lossy().into_owned()))
}

/// 探测 datasrvnew.db：注册表 Uninstall（Sangfor/EDR 关键词）InstallLocation + 常见安装根
pub fn locate_db() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        let mut roots: Vec<std::path::PathBuf> = vec![
            std::path::PathBuf::from(r"C:\Program Files\Sangfor"),
            std::path::PathBuf::from(r"C:\Program Files (x86)\Sangfor"),
        ];
        // Uninstall InstallLocation（DisplayName 含 Sangfor/EDR）
        for view in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ] {
            for sub in syshelp::reg_subkeys(view) {
                let key = format!(r"{view}\{sub}");
                let Some(display) = syshelp::reg_string(&key, "DisplayName") else { continue };
                if !(display.to_ascii_lowercase().contains("sangfor") || display.to_ascii_lowercase().contains("edr")) {
                    continue;
                }
                if let Some(loc) = syshelp::reg_string(&key, "InstallLocation") {
                    if !loc.is_empty() {
                        roots.push(std::path::PathBuf::from(loc));
                    }
                }
            }
        }
        for root in roots {
            if !root.is_dir() {
                continue;
            }
            for e in WalkDir::new(&root).max_depth(4).into_iter().filter_map(|e| e.ok()) {
                if e.file_type().is_file() && e.file_name().to_string_lossy().eq_ignore_ascii_case("datasrvnew.db") {
                    return Some(e.path().to_path_buf());
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// SELECT * 读整表 → 行对象数组（列名保留原样；值宽松转换）
fn read_table(conn: &rusqlite::Connection, table: &str) -> Vec<Value> {
    // 表名来自内部白名单，无注入风险
    let sql = format!("SELECT * FROM {table}");
    let Ok(mut stmt) = conn.prepare(&sql) else { return Vec::new() };
    let cols: Vec<String> = stmt.column_names().iter().map(|c| c.to_string()).collect();
    let Ok(mut rows) = stmt.query([]) else { return Vec::new() };
    let mut out = Vec::new();
    while let Ok(Some(r)) = rows.next() {
        let mut obj = Map::new();
        for (i, col) in cols.iter().enumerate() {
            let v = match r.get_ref(i) {
                Ok(rusqlite::types::ValueRef::Null) => Value::Null,
                Ok(rusqlite::types::ValueRef::Integer(n)) => json!(n),
                Ok(rusqlite::types::ValueRef::Real(f)) => json!(f),
                Ok(rusqlite::types::ValueRef::Text(t)) => json!(String::from_utf8_lossy(t)),
                Ok(rusqlite::types::ValueRef::Blob(b)) => json!(format!("blob:{}B", b.len())),
                Err(_) => Value::Null,
            };
            obj.insert(col.clone(), v);
        }
        out.push(Value::Object(obj));
        if out.len() >= MAX_ROWS {
            break;
        }
    }
    out
}
