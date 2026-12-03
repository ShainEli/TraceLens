//! 实体档案（E3）与横向移动图（E2）命令层

/// E3：IP/账号/主机实体档案；TI 已配置且 kind=ip 时叠加情报结论（可选，失败不影响本地画像）
#[tauri::command]
pub async fn entity_profile(kind: String, value: String) -> Result<serde_json::Value, String> {
    let (k, v) = (kind.clone(), value.clone());
    let mut r = tauri::async_runtime::spawn_blocking(move || crate::services::entity::profile(&k, &v))
        .await
        .map_err(|e| format!("实体档案任务失败：{e}"))?
        .map_err(|e| e.to_string())?;
    if kind == "ip" {
        if let Ok(Some(ti)) = crate::services::threat::query_ti(&value).await {
            r["ti"] = ti;
        }
    }
    Ok(r)
}

/// E2：跨主机横向移动图（customerId 过滤该客户归属批次；None=全部）
#[tauri::command]
pub fn movement_graph(customer_id: Option<i64>) -> Result<serde_json::Value, String> {
    crate::services::movement::graph(customer_id).map_err(|e| e.to_string())
}
