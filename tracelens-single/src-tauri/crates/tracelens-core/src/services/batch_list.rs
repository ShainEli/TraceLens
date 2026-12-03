//! 批次清单读取（五模块统一口径：批次目录枚举 + meta.json 读取 + uploadedAt 倒序）。
//! W0 自命令层下沉 core：report/customer 等服务复用，未来 Web server 直接可用。
//! 各模块空 meta 回退字段与原命令层实现保持一致（前端依赖 totalLogs/totalEvents/totalRows 键）。

use serde_json::{json, Value};

fn list_dir(root: &std::path::Path, fallback: impl Fn(&str) -> Value) -> Vec<Value> {
    let mut list = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return list;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let id = entry.file_name().to_string_lossy().into_owned();
        let meta = std::fs::read(dir.join("meta.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        list.push(meta.unwrap_or_else(|| fallback(&id)));
    }
    list.sort_by(|a, b| b["uploadedAt"].as_str().unwrap_or("").cmp(a["uploadedAt"].as_str().unwrap_or("")));
    list
}

pub fn middleware_list() -> Vec<Value> {
    list_dir(&crate::web_dir(), |id| json!({ "id": id, "name": id, "files": [], "totalLogs": 0 }))
}

pub fn windows_list() -> Vec<Value> {
    list_dir(&super::windows::upload::windows_dir(), |id| json!({ "id": id, "name": id, "files": [], "totalEvents": 0 }))
}

pub fn linux_list() -> Vec<Value> {
    list_dir(&super::linux::upload::linux_dir(), |id| json!({ "id": id, "name": id, "files": [], "totalEvents": 0 }))
}

pub fn database_list() -> Vec<Value> {
    list_dir(&super::database::upload::database_dir(), |id| json!({ "id": id, "name": id, "files": [], "totalEvents": 0 }))
}

pub fn edr_list() -> Vec<Value> {
    list_dir(&super::edr::import::edr_dir(), |id| json!({ "id": id, "name": id, "files": [], "totalRows": 0 }))
}
