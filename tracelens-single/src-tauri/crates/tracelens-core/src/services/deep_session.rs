//! 客户范围的多主机调查会话：成员快照、线索、结论与完整工具轨迹持久化。
use anyhow::{bail, Result};
use serde_json::{json, Value};

fn session_path(customer: i64) -> Result<std::path::PathBuf> {
    if customer <= 0 {
        bail!("非法客户 ID");
    }
    Ok(crate::data_dir()
        .join("sessions")
        .join(format!("{customer}.json")))
}

pub fn load(customer: i64) -> Result<Value> {
    let path = session_path(customer)?;
    if !path.exists() {
        return Ok(Value::Null);
    }
    Ok(serde_json::from_reader(std::fs::File::open(path)?)?)
}

pub fn save(customer: i64, value: &Value) -> Result<()> {
    let path = session_path(customer)?;
    std::fs::create_dir_all(path.parent().unwrap())?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

pub fn build(customer: i64) -> Result<(Value, Vec<(String, String)>)> {
    build_for_customer(customer, false)
}

/// Web 使用显式归属的批次作为证据，派生引用不能自行授予访问权。
pub fn build_scoped(customer: i64) -> Result<(Value, Vec<(String, String)>)> {
    build_for_customer(customer, true)
}

fn build_for_customer(customer: i64, require_explicit_assignment: bool) -> Result<(Value, Vec<(String, String)>)> {
    let members = crate::services::customer::batches_of(customer)?;
    let mut scope = Vec::new();
    for b in &members {
        let module = b["module"].as_str().unwrap_or("");
        let id = b["batchId"].as_str().unwrap_or("");
        if ["windows", "linux", "middleware", "database", "edr"].contains(&module)
            && crate::services::safety::valid_batch_id(id)
        {
            scope.push((module.to_owned(), id.to_owned()));
        }
    }
    // 同一主机包的派生批次属于该会话，不能漏 EDR/中间件/数据库证据。
    for (m, id) in scope.clone().into_iter().filter(|_| !require_explicit_assignment) {
        let sub = match m.as_str() {
            "middleware" => "web",
            "database" => "db",
            s => s,
        };
        let dir = crate::data_dir().join(sub).join(id);
        if let Ok(meta) = std::fs::read(dir.join("meta.json"))
            .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(std::io::Error::other))
        {
            for (key, module) in [
                ("edrBatch", "edr"),
                ("dbBatch", "database"),
                ("middlewareBatch", "middleware"),
            ] {
                if let Some(id) = meta[key]
                    .as_str()
                    .filter(|id| crate::services::safety::valid_batch_id(id))
                {
                    let pair = (module.to_owned(), id.to_owned());
                    if !scope.contains(&pair) {
                        scope.push(pair);
                    }
                }
            }
        }
    }
    if scope.is_empty() {
        bail!("客户没有可研判的日志批次");
    }
    let mut rows = Vec::<String>::new();
    let mut missing = false;
    let nested_refs = regex::Regex::new(r"\[E\d+\]")?;
    for (module, id) in &scope {
        let sub = match module.as_str() {
            "middleware" => "web",
            "database" => "db",
            s => s,
        };
        let dir = crate::data_dir().join(sub).join(id);
        let meta: Value = serde_json::from_reader(std::fs::File::open(dir.join("meta.json"))?)?;
        let label = format!(
            "{module}/{id} 主机={} 批次={}",
            meta["hostname"].as_str().unwrap_or("未知"),
            meta["name"].as_str().unwrap_or("")
        );
        rows.push(format!(
            "{label} 覆盖={}（快照时间只证明采集时状态）",
            crate::services::format_time_range(&meta["timeRange"])
        ));
        let text = match module.as_str() {
            "windows" => {
                let fused = super::deep_analysis::build_fused_with_scope(
                    &dir, id, require_explicit_assignment.then_some(scope.as_slice()),
                )?;
                missing |= fused["edrMissing"].as_bool().unwrap_or(false);
                super::deep_analysis::render_fused(&fused)
            }
            "edr" => super::edr::analysis::local_evidence_full(&dir)?.1,
            "linux" => super::linux::analysis::build_evidence(&dir)?,
            "middleware" => super::middleware::auto_analysis::build_evidence(&dir)?,
            "database" => super::database::analysis::build_evidence(&dir)?,
            _ => format!("批次统计 {meta}"),
        };
        // 每个成员保底预算，避免一台大库挤走其他主机；采样范围明确写入证据。
        rows.push(format!(
            "{label} 摘要采样：最多 100 行，每行最多 1400 字符；原始批次可用只读工具续查"
        ));
        for line in text.lines().filter(|s| !s.trim().is_empty()).take(100) {
            rows.push(format!(
                "{label} {}",
                nested_refs
                    .replace_all(line, "")
                    .chars()
                    .take(1400)
                    .collect::<String>()
            ));
        }
    }
    Ok((
        json!({"sessionRows":rows,"members":scope,"edrMissing":missing,"customerId":customer}),
        scope,
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn coverage_time_range_is_human_readable_and_never_1970() {
        let both = crate::services::format_time_range(&json!([1775728025, 1775821808]));
        assert!(both.contains(" ~ "), "有效区间应带分隔符：{both}");
        assert!(!both.contains("1775728025") && !both.contains('['), "不得输出原始数组：{both}");

        let half = crate::services::format_time_range(&json!([0, 1775821808]));
        assert!(half.starts_with(crate::services::UNKNOWN_TIME_TEXT), "{half}");
        assert!(half.contains(" ~ ") && !half.contains("1970-01-01"), "{half}");

        assert_eq!(
            crate::services::format_time_range(&json!([0, 0])),
            crate::services::UNKNOWN_TIME_TEXT
        );
        assert_eq!(
            crate::services::format_time_range(&serde_json::Value::Null),
            crate::services::UNKNOWN_TIME_TEXT
        );
    }
}
