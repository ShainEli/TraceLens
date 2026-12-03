use rusqlite::{named_params, params, Result};
use serde::Serialize;

use super::{open, row_to_note, Note, COLS};

/// A Web caller's authorized note scope. Desktop operations keep their local APIs.
pub enum NoteAccess<'a> {
    Admin,
    Account {
        username: &'a str,
        customers: &'a [i64],
    },
}

impl NoteAccess<'_> {
    fn params(&self) -> (Option<&str>, String) {
        match self {
            Self::Admin => (None, "[]".into()),
            Self::Account { username, customers } => (
                Some(username),
                serde_json::to_string(customers).expect("integer IDs serialize"),
            ),
        }
    }
}

#[derive(Serialize)]
pub struct ScopedNote {
    #[serde(flatten)]
    note: Note,
    #[serde(rename = "customerId")]
    customer_id: Option<i64>,
}

// Ownership grants access only to private notes. Losing the customer grant also
// removes access to that customer's notes from their original authors.
const VISIBLE: &str = "(:owner IS NULL
    OR (customer_id IS NULL AND owner=:owner)
    OR customer_id IN (SELECT customer.id FROM customer JOIN json_each(:customers) AS granted
        ON customer.id=granted.value))";

pub fn list_notes_scoped(access: &NoteAccess<'_>, by_time: bool) -> Result<Vec<ScopedNote>> {
    let conn = open()?;
    let (owner, customers) = access.params();
    let order = if by_time { " ORDER BY attackTime DESC, id DESC" } else { " ORDER BY id" };
    let mut stmt = conn.prepare(&format!("SELECT {COLS}, customer_id FROM note WHERE {VISIBLE}{order}"))?;
    let rows = stmt.query_map(named_params! {":owner": owner, ":customers": customers}, |row| {
        Ok(ScopedNote { note: row_to_note(row)?, customer_id: row.get(7)? })
    })?.collect();
    rows
}

pub fn count_notes_scoped(access: &NoteAccess<'_>) -> Result<i64> {
    let (owner, customers) = access.params();
    open()?.query_row(
        &format!("SELECT COUNT(*) FROM note WHERE {VISIBLE}"),
        named_params! {":owner": owner, ":customers": customers},
        |row| row.get(0),
    )
}

pub fn list_customer_notes(customer_id: i64) -> Result<Vec<Note>> {
    let conn = open()?;
    let mut stmt = conn.prepare(&format!("SELECT {COLS} FROM note WHERE customer_id=?1 ORDER BY id"))?;
    let rows = stmt.query_map([customer_id], row_to_note)?.collect();
    rows
}

pub fn insert_note_scoped(note: &Note, username: &str, customer_id: Option<i64>) -> Result<Option<i64>> {
    let conn = open()?;
    let values = params![note.victim_host, note.attack_machine, note.attack_method, note.attack_time,
        note.ai_conclusion, note.manual_conclusion, username, customer_id];
    let columns = "INSERT INTO note
        (victimHost, attackMachine, attackMethod, attackTime, aiConclusion, manualConclusion, owner, customer_id)";
    let inserted = match customer_id {
        Some(_) => conn.execute(
            &format!("{columns} SELECT ?1,?2,?3,?4,?5,?6,?7,?8
                       WHERE EXISTS (SELECT 1 FROM customer WHERE id=?8)"),
            values,
        )?,
        None => conn.execute(&format!("{columns} VALUES (?1,?2,?3,?4,?5,?6,?7,?8)"), values)?,
    };
    Ok((inserted != 0).then(|| conn.last_insert_rowid()))
}

pub fn update_note_scoped(id: i64, note: &Note, customer_id: Option<i64>, access: &NoteAccess<'_>) -> Result<bool> {
    let (owner, customers) = access.params();
    let updated = open()?.execute(
        &format!("UPDATE note SET victimHost=:victim, attackMachine=:machine,
            attackMethod=:method, attackTime=:time, aiConclusion=:ai, manualConclusion=:manual
            WHERE id=:id AND {VISIBLE} AND (:customer IS NULL OR customer_id=:customer)"),
        named_params! {
            ":victim": note.victim_host, ":machine": note.attack_machine, ":method": note.attack_method,
            ":time": note.attack_time, ":ai": note.ai_conclusion, ":manual": note.manual_conclusion,
            ":id": id, ":owner": owner, ":customers": customers, ":customer": customer_id,
        },
    )?;
    Ok(updated != 0)
}

pub fn delete_note_scoped(id: i64, access: &NoteAccess<'_>) -> Result<bool> {
    let (owner, customers) = access.params();
    let deleted = open()?.execute(
        &format!("DELETE FROM note WHERE id=:id AND {VISIBLE}"),
        named_params! {":id": id, ":owner": owner, ":customers": customers},
    )?;
    Ok(deleted != 0)
}
