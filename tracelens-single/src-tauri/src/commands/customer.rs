//! 目标管理命令层：客户 CRUD / 批次归属 / 多主机关联研判

use serde_json::json;

// ---------- 客户 CRUD ----------

#[tauri::command]
pub fn customer_list(q: Option<String>) -> Result<serde_json::Value, String> {
    let rows = crate::services::customer::list(q.as_deref().unwrap_or("")).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "data": rows }))
}

#[tauri::command]
pub fn customer_create(name: String, remark: String) -> Result<serde_json::Value, String> {
    let id = crate::services::customer::create(&name, &remark).map_err(|e| e.to_string())?;
    Ok(json!({ "id": id }))
}

#[tauri::command]
pub fn customer_update(id: i64, name: String, remark: String) -> Result<(), String> {
    crate::services::customer::update(id, &name, &remark).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn customer_delete(id: i64) -> Result<(), String> {
    crate::services::customer::delete(id).map_err(|e| e.to_string())
}

// ---------- 批次归属 ----------

#[tauri::command]
pub fn batch_assign_customer(
    module: String,
    batch_id: String,
    customer_id: Option<i64>,
) -> Result<(), String> {
    crate::services::customer::assign(&module, &batch_id, customer_id).map_err(|e| e.to_string())
}

/// P2-2：批量分配批次归属——一次提交多个 {module,batchId}，customer_id=None 解除。
/// 返回成功数与逐条错误（批次已删等），单条失败不中断。
#[tauri::command]
pub fn batch_assign_customer_bulk(
    items: Vec<serde_json::Value>,
    customer_id: Option<i64>,
) -> Result<serde_json::Value, String> {
    let mut ok = 0u32;
    let mut errors: Vec<String> = Vec::new();
    for it in &items {
        let module = it.get("module").and_then(|v| v.as_str()).unwrap_or_default();
        let batch_id = it.get("batchId").and_then(|v| v.as_str()).unwrap_or_default();
        if module.is_empty() || batch_id.is_empty() {
            errors.push(format!("非法条目：{it}"));
            continue;
        }
        match crate::services::customer::assign(module, batch_id, customer_id) {
            Ok(()) => ok += 1,
            Err(e) => errors.push(format!("{module}/{batch_id}: {e}")),
        }
    }
    Ok(serde_json::json!({ "assigned": ok, "errors": errors }))
}

#[tauri::command]
pub fn customer_batches(customer_id: i64) -> Result<serde_json::Value, String> {
    let rows = crate::services::customer::batches_of(customer_id).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "data": rows }))
}

#[tauri::command]
pub fn customer_map(module: String) -> Result<serde_json::Value, String> {
    crate::services::customer::map(&module).map_err(|e| e.to_string())
}

/// 各模块全部批次（含当前归属客户名），目标管理页分配下拉用
#[tauri::command]
pub fn customer_assignable(module: String) -> Result<serde_json::Value, String> {
    let list = crate::services::customer::module_batches(&module).map_err(|e| e.to_string())?;
    let map = crate::services::customer::map(&module).unwrap_or(json!({}));
    let rows: Vec<serde_json::Value> = list
        .into_iter()
        .map(|b| {
            let id = b["id"].as_str().unwrap_or_default().to_string();
            json!({
                "id": id,
                "name": b.get("name").cloned().unwrap_or(json!("")),
                "hostname": b.get("hostname").cloned().unwrap_or(serde_json::Value::Null),
                "uploadedAt": b.get("uploadedAt").cloned().unwrap_or(serde_json::Value::Null),
                "customer": map.get(&id).cloned().unwrap_or(serde_json::Value::Null),
            })
        })
        .collect();
    Ok(json!({ "data": rows }))
}

// ---------- 多主机关联研判 ----------

#[tauri::command]
pub async fn customer_correlate_analysis(
    customer_id: i64,
    model_type: String,
) -> Result<serde_json::Value, String> {
    let name = crate::services::customer::get(customer_id)
        .map_err(|e| e.to_string())?["name"]
        .as_str()
        .unwrap_or("客户")
        .to_string();
    let conclusion = crate::services::correlate::analyze(customer_id, &model_type)
        .await
        .map_err(|e| e.to_string())?;
    crate::commands::note::record_analysis(
        "correlate",
        &format!("customer:{customer_id}"),
        &name,
        &model_type,
        &conclusion,
    );
    Ok(json!({ "conclusion": conclusion }))
}
