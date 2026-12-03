use rusqlite::{types::ValueRef, Connection};
use serde_json::{json, Value};
use std::{fs, io::Write, path::Path, process::Command};
use tracelens_core::services::edr::{import, query};

fn invoke(input: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tracelens-parser"))
        .arg("edr")
        .arg(input)
        .arg(output)
        .output()
        .unwrap()
}

fn read_ndjson(input: &str) -> Vec<Value> {
    input
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn sqlite_value(value: ValueRef<'_>) -> Value {
    match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(n) => json!(n),
        ValueRef::Real(n) => json!(n),
        ValueRef::Text(bytes) => json!(std::str::from_utf8(bytes).unwrap()),
        ValueRef::Blob(bytes) => json!({ "type": "blob", "bytes": bytes }),
    }
}

fn quote(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn assert_parity(
    input: &Path,
    output: &Path,
    evidence: &[(&str, &[u8])],
    source_for: impl Fn(&str, i64) -> &'static str,
) -> (Vec<Value>, Vec<Value>) {
    let run = invoke(input, output);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let progress = read_ndjson(&String::from_utf8(run.stdout).unwrap());
    assert_eq!(progress.first().unwrap()["stage"], "decompress");
    assert_eq!(progress.last().unwrap()["stage"], "done");
    assert_eq!(progress.last().unwrap()["percent"], 100);
    let manifest: Value =
        serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["schemaVersion"], 1);
    assert_eq!(manifest["module"], "edr");
    assert_eq!(manifest["eventsFile"], "edr.ndjson");
    assert!(!output.join("edr.db").exists());
    assert!(!output.join("meta.json").exists());
    assert!(!output.join("manifest.tmp").exists());
    let files = manifest["evidenceFiles"].as_array().unwrap();
    assert_eq!(files.len(), evidence.len());
    let mut expected_paths = Vec::new();
    for (name, expected) in evidence {
        let source = format!("evidence/{name}");
        assert!(files.contains(&json!(&source)), "{source}");
        assert_eq!(
            fs::read(output.join(&source)).unwrap().as_slice(),
            *expected
        );
        expected_paths.push(json!(source));
    }

    let classic = import::process(input.to_str().unwrap(), |_, _, _| {}).unwrap();
    for key in ["name", "timeRange", "totalRows"] {
        assert_eq!(manifest[key], classic[key], "{key}");
    }
    let mut reports = manifest["files"].as_array().unwrap().clone();
    for report in &mut reports {
        let source = report
            .as_object_mut()
            .unwrap()
            .remove("source_path")
            .unwrap();
        assert!(expected_paths.contains(&source), "{source}");
    }
    assert_eq!(&reports, classic["files"].as_array().unwrap());
    let conn =
        query::open_readonly(&import::edr_dir().join(classic["id"].as_str().unwrap())).unwrap();

    let rows = read_ndjson(&fs::read_to_string(output.join("edr.ndjson")).unwrap());
    assert_eq!(manifest["totalRows"].as_u64().unwrap() as usize, rows.len());
    let mut tables = manifest["tables"].as_array().unwrap().clone();
    tables.sort_by(|a, b| a["table"].as_str().cmp(&b["table"].as_str()));
    let classic_tables = query::tables(&conn).unwrap();
    assert_eq!(tables.len(), classic_tables.len());
    for (table, classic_table) in tables.iter().zip(&classic_tables) {
        let name = table["table"].as_str().unwrap();
        assert_eq!(table["table"], classic_table["table"]);
        assert_eq!(table["rows"], classic_table["rows"]);
        let mut schema = conn
            .prepare(&format!("PRAGMA table_info({})", quote(name)))
            .unwrap();
        let column_values = schema
            .query_map([], |row| {
                Ok(json!({ "name": row.get::<_, String>(1)?, "type": row.get::<_, String>(2)? }))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(table["columns"], json!(column_values), "{name}");
        let select = column_values
            .iter()
            .map(|col| quote(col["name"].as_str().unwrap()))
            .collect::<Vec<_>>()
            .join(",");
        let mut stmt = conn
            .prepare(&format!("SELECT {select} FROM {} ORDER BY id", quote(name)))
            .unwrap();
        let expected = stmt
            .query_map([], |row| {
                let values = (0..column_values.len())
                    .map(|index| row.get_ref(index).map(sqlite_value))
                    .collect::<Result<Vec<_>, _>>()?;
                let id = row.get::<_, i64>(0)?;
                Ok(json!({
                    "table": name,
                    "values": values,
                    "source_path": source_for(name, id),
                }))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let actual: Vec<Value> = rows
            .iter()
            .filter(|row| row["table"] == name)
            .cloned()
            .collect();
        assert_eq!(actual, expected, "{name}");
    }
    assert!(rows
        .iter()
        .all(|row| tables.iter().any(|table| row["table"] == table["table"])));
    (tables, rows)
}

#[test]
fn edr_matches_classic_json_sqlite_and_mixed_packages() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(tracelens_core::set_root_dir(tracelens_core::RootDir::new(
        tmp.path().join("classic")
    )));

    let json_input = tmp.path().join("inventory.json");
    let json_body = serde_json::to_vec(&json!({
        "commands": [
            { "hash": "cmd-a", "cmd_line": "inventory --list" },
            { "hash": "cmd-b", "cmd_line": null },
        ],
        "records": [
            { "owner": "分析员", "active": true, "score": 1.5 },
            { "owner": null, "details": { "site": "lab" } },
        ],
        "empty": [],
    }))
    .unwrap();
    fs::write(&json_input, &json_body).unwrap();
    let (tables, rows) = assert_parity(
        &json_input,
        &tmp.path().join("json-out"),
        &[("inventory.json", &json_body)],
        |_, _| "evidence/inventory.json",
    );
    assert_eq!(tables.len(), 2);
    assert_eq!(rows.len(), 4);
    assert!(rows
        .iter()
        .any(|row| row["table"] == "cmds" && row["values"] == json!([2, "cmd-b", null])));
    assert!(rows.iter().any(|row| row["table"] == "gen_records"
        && row["values"].as_array().unwrap().contains(&json!("1.5"))));

    let db_input = tmp.path().join("inventory.db");
    let conn = Connection::open(&db_input).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE cmds (cmd_line TEXT, hash TEXT);
         INSERT INTO cmds VALUES ('inventory --list', 'cmd-db');
         CREATE TABLE files (file_name TEXT, file BLOB, hash TEXT);
         INSERT INTO files VALUES ('sample.bin', x'00ffa9', 'bin');
         INSERT INTO files VALUES (NULL, NULL, 'missing');
         CREATE TABLE processes_create (id INTEGER PRIMARY KEY, c_time INTEGER, note REAL);
         INSERT INTO processes_create VALUES (17, 1710000000000, 1.25);
         CREATE TABLE users (hash TEXT, name TEXT);
         CREATE TABLE unrelated (label TEXT);
         INSERT INTO unrelated VALUES ('not imported');",
    )
    .unwrap();
    drop(conn);
    assert!(!db_input.with_extension("db-wal").exists());
    let db_output = tmp.path().join("sqlite-out");
    let db_body = fs::read(&db_input).unwrap();
    let (tables, rows) = assert_parity(
        &db_input,
        &db_output,
        &[("inventory.db", &db_body)],
        |_, _| "evidence/inventory.db",
    );
    assert_eq!(
        fs::read_dir(db_output.join("evidence")).unwrap().count(),
        1,
        "SQLite 只读归一化不应在证据目录产生旁文件"
    );
    assert_eq!(tables.len(), 4);
    assert_eq!(rows.len(), 4);
    assert!(tables
        .iter()
        .any(|table| table["table"] == "users" && table["rows"] == 0));
    assert!(rows.iter().any(|row| row["table"] == "files"
        && row["values"] == json!([1, "bin", {"type":"blob","bytes":[0,255,169]}, "sample.bin"])));
    assert!(rows.iter().any(|row| row["table"] == "processes_create"
        && row["values"] == json!([1, "1710000000000", "1.25"])));

    let archive = tmp.path().join("inventory.zip");
    let more = br#"{"records":[{"active":false,"details":"second","owner":"fixture","score":2}]}"#;
    let files: &[(&str, &[u8])] = &[
        ("a/inventory.json", &json_body),
        ("b/inventory.json", more),
        ("database/inventory.db", &db_body),
    ];
    let mut zip = zip::ZipWriter::new(fs::File::create(&archive).unwrap());
    for &(name, body) in files {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(body).unwrap();
    }
    zip.finish().unwrap();
    let (tables, rows) =
        assert_parity(
            &archive,
            &tmp.path().join("zip-out"),
            files,
            |name, id| match (name, id) {
                ("gen_records", 1 | 2) => "evidence/a/inventory.json",
                ("gen_records", _) => "evidence/b/inventory.json",
                _ => "evidence/database/inventory.db",
            },
        );
    assert_eq!(tables.len(), 5);
    assert_eq!(rows.len(), 7);
}

#[test]
fn invalid_edr_input_cleans_new_output_and_preserves_existing_output() {
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().join("output");
    let bad_json = tmp.path().join("bad.json");
    let bad_zip = tmp.path().join("bad.zip");
    let bad_db = tmp.path().join("bad.db");
    fs::write(&bad_json, b"not a JSON snapshot").unwrap();
    fs::write(&bad_zip, b"not a ZIP archive").unwrap();
    fs::write(&bad_db, b"not a SQLite database").unwrap();
    for input in [
        &bad_json,
        &bad_zip,
        &bad_db,
        &tmp.path().join("missing.db"),
        tmp.path(),
    ] {
        let run = invoke(input, &output);
        assert!(!run.status.success(), "{}", input.display());
        assert!(!output.exists(), "{}", input.display());
    }
    let valid = tmp.path().join("valid.json");
    fs::write(
        &valid,
        br#"[{"hash":"fixture","cmd_line":"inventory --list"}]"#,
    )
    .unwrap();
    fs::create_dir(&output).unwrap();
    fs::write(output.join("sentinel"), b"existing evidence").unwrap();
    assert!(!invoke(&valid, &output).status.success());
    assert_eq!(
        fs::read(output.join("sentinel")).unwrap(),
        b"existing evidence"
    );
    assert!(!output.join("manifest.json").exists());
}
