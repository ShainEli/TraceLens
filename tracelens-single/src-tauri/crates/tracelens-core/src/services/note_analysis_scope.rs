use rusqlite::{params, OptionalExtension, Result};
use serde_json::{json, Value};

type SourceBatches = Vec<(String, String)>;

pub fn analysis_save_for_customer(
    customer_id: i64,
    module: &str,
    batch_id: &str,
    batch_name: &str,
    model_type: &str,
    conclusion: &str,
    source_batches: &[(String, String)],
) -> Result<i64> {
    let conn = super::open()?;
    let source_batches = serde_json::to_string(source_batches)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    conn.execute(
        "INSERT INTO analysis_history
            (module,batch_id,batch_name,model_type,conclusion,customer_id,source_batches)
         VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![module, batch_id, batch_name, model_type, conclusion, customer_id, source_batches],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn analysis_scope(id: i64) -> Result<Option<(i64, SourceBatches)>> {
    let conn = super::open()?;
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT customer_id,source_batches FROM analysis_history
             WHERE id=?1 AND customer_id IS NOT NULL AND source_batches IS NOT NULL",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(row.and_then(|(customer, sources)| {
        serde_json::from_str(&sources).ok().map(|sources| (customer, sources))
    }))
}

pub fn analysis_scopes() -> Result<Vec<(i64, i64, SourceBatches)>> {
    let conn = super::open()?;
    let mut stmt = conn.prepare(
        "SELECT id,customer_id,source_batches FROM analysis_history
         WHERE customer_id IS NOT NULL AND source_batches IS NOT NULL",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, String>(2)?))
        })?
        .collect::<Result<Vec<_>>>()?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, customer, sources)| {
            serde_json::from_str(&sources)
                .ok()
                .map(|sources| (id, customer, sources))
        })
        .collect())
}

pub fn analysis_list_scoped(
    module: Option<&str>,
    page: i64,
    per_page: i64,
    allowed_ids: &[i64],
) -> Result<Value> {
    let conn = super::open()?;
    let scope = json!(allowed_ids).to_string();
    let total: i64 = conn.query_row(
        "SELECT count(*) FROM analysis_history
         WHERE (?1 IS NULL OR module=?1) AND id IN (SELECT value FROM json_each(?2))",
        params![module, scope],
        |row| row.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT id,module,batch_id,batch_name,model_type,created_at FROM analysis_history
         WHERE (?1 IS NULL OR module=?1) AND id IN (SELECT value FROM json_each(?2))
         ORDER BY id DESC LIMIT ?3 OFFSET ?4",
    )?;
    let rows = stmt
        .query_map(params![module, scope, per_page, page.saturating_sub(1).saturating_mul(per_page)], |row| {
            Ok(json!({
                "id":row.get::<_, i64>(0)?,
                "module":row.get::<_, String>(1)?,
                "batchId":row.get::<_, String>(2)?,
                "batchName":row.get::<_, String>(3)?,
                "modelType":row.get::<_, String>(4)?,
                "createdAt":row.get::<_, String>(5)?,
            }))
        })?
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({ "total": total, "data": rows }))
}

pub fn analysis_clear_scoped(module: Option<&str>, allowed_ids: &[i64]) -> Result<()> {
    super::open()?.execute(
        "DELETE FROM analysis_history
         WHERE (?1 IS NULL OR module=?1) AND id IN (SELECT value FROM json_each(?2))",
        params![module, json!(allowed_ids).to_string()],
    )?;
    Ok(())
}
