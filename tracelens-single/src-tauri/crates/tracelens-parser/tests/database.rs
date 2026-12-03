use serde_json::{json, Value};
use std::{fs, io::Write, path::Path, process::Command};
use tracelens_core::services::database::{db, upload};

fn invoke(input: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tracelens-parser"))
        .arg("database")
        .arg(input)
        .arg(output)
        .output()
        .unwrap()
}

fn write_package(path: &Path, files: &[(&str, &[u8])]) {
    let mut zip = zip::ZipWriter::new(fs::File::create(path).unwrap());
    for &(name, body) in files {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(body).unwrap();
    }
    zip.finish().unwrap();
}

fn read_ndjson(input: &str) -> Vec<Value> {
    input
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn take_source(row: &mut Value) -> Value {
    row.as_object_mut().unwrap().remove("source_path").unwrap()
}

#[test]
fn standalone_matches_classic_database_events_and_preserves_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(tracelens_core::set_root_dir(tracelens_core::RootDir::new(
        tmp.path().join("classic")
    )));
    let oracle = b"24-OCT-2026 19:00:00 * (CONNECT_DATA=(SERVICE_NAME=inventory)(CID=(PROGRAM=inventory-client)(HOST=workstation)(USER=analyst))) * (ADDRESS=(PROTOCOL=tcp)(HOST=192.0.2.10)(PORT=44312)) * establish * inventory * 0\r\n";
    let mysql = b"2026-10-24T11:16:30.194476Z 110 [Note] [MY-010926] [Server] Access denied for user 'reporter'@'192.0.2.20' (using password: YES)\n";
    let postgres = concat!(
        "2026-10-24 10:34:43.703 UTC [112] 192.0.2.30 reporter@inventory LOG:  statement: SELECT 1\r",
        "\tFROM status\r",
    );
    let aof = b"*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n";
    let notes = "普通取证记录\n".as_bytes();
    let binary = b"\0\x01\x02binary";
    let files: &[(&str, &[u8])] = &[
        ("oracle/listener.log", oracle),
        ("mysql/mysql-error.log", mysql),
        ("pg/postgresql.log", postgres.as_bytes()),
        ("redis/appendonly.aof.1.incr.aof", aof),
        (
            "notes/partial.log",
            br#"{"t":{"$date":"2026-10-24T12:00:00Z"},"msg":"connection accepted"}"#,
        ),
        ("notes/summary.txt", notes),
        ("notes/opaque.dmp", binary),
    ];
    let input = tmp.path().join("database.zip");
    write_package(&input, files);

    let output = tmp.path().join("output");
    let run = invoke(&input, &output);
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
    assert_eq!(manifest["module"], "database");
    assert_eq!(manifest["eventsFile"], "database.ndjson");
    assert!(manifest.get("id").is_none());
    assert!(manifest.get("uploadedAt").is_none());
    assert!(!output.join("db.db").exists());
    assert!(!output.join("meta.json").exists());
    assert!(!output.join("manifest.tmp").exists());

    let classic = upload::process_with(input.to_str().unwrap(), |_, _, _| {}).unwrap();
    for key in ["name", "parsers", "totalEvents", "bySource", "timeRange"] {
        assert_eq!(manifest[key], classic[key], "{key}");
    }
    assert_eq!(manifest["totalEvents"], 7);
    assert_eq!(
        manifest["bySource"],
        json!({"oracle_listener": 1, "mysql_error": 1, "postgresql": 1, "redis_aof": 1, "evidence": 3})
    );
    let time_range = manifest["timeRange"].as_array().unwrap();
    assert!(time_range[0].as_i64().unwrap() > 0);
    assert!(time_range[1].as_i64().unwrap() >= 1_792_840_590);

    let mut reports = manifest["files"].as_array().unwrap().clone();
    let evidence = manifest["evidenceFiles"].as_array().unwrap();
    let mut rows = read_ndjson(&fs::read_to_string(output.join("database.ndjson")).unwrap());
    assert_eq!(rows.len(), files.len());
    assert_eq!(reports.len(), files.len());
    assert_eq!(evidence.len(), files.len());
    for ((report, row), (relative, body)) in reports.iter_mut().zip(&mut rows).zip(files) {
        let path = format!("evidence/{relative}");
        assert_eq!(take_source(report), path);
        assert_eq!(take_source(row), path);
        assert!(evidence.contains(&json!(path)));
        assert_eq!(fs::read(output.join(&path)).unwrap(), *body);
    }
    assert_eq!(reports, *classic["files"].as_array().unwrap());
    assert!(reports[4]["hint"].as_str().unwrap().contains("MongoDB"));

    let batch_dir = upload::database_dir().join(classic["id"].as_str().unwrap());
    let conn = db::open_readonly(&batch_dir).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT json_object(
                'source',source,'kind',kind,'time',time,'ip',ip,'hostname',hostname,
                'user',user,'program',program,'service',service,'content',content,'summary',summary
             ) FROM database_event ORDER BY id",
        )
        .unwrap();
    let classic_rows: Vec<Value> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|row| serde_json::from_str(&row.unwrap()).unwrap())
        .collect();
    assert_eq!(rows, classic_rows);
    assert_eq!(rows[0]["kind"], "listener_connect");
    assert_eq!(rows[0]["hostname"], "workstation");
    assert_eq!(rows[0]["program"], "inventory-client");
    assert_eq!(rows[1]["kind"], "auth_failed");
    assert_eq!(rows[1]["ip"], "192.0.2.20");
    assert_eq!(rows[1]["time"], 1_792_840_590);
    assert_eq!(rows[2]["kind"], "statement");
    assert_eq!(rows[2]["service"], "inventory");
    assert_eq!(rows[2]["time"], 1_792_838_083);
    assert_eq!(rows[2]["content"], "SELECT 1\nFROM status");
    assert_eq!(rows[3]["kind"], "command");
    assert_eq!(rows[3]["time"], 0);
    assert_eq!(rows[3]["ip"], Value::Null);
    assert_eq!(rows[3]["content"], "SET key value");
    assert_eq!(rows[5]["kind"], "evidence_file");
    assert_eq!(rows[5]["content"], "普通取证记录\n");
    assert_eq!(rows[6]["content"], "");
}

#[test]
fn invalid_input_cleans_new_output_and_preserves_existing_output() {
    let tmp = tempfile::tempdir().unwrap();
    let output = tmp.path().join("output");
    let archive = tmp.path().join("database.zip");
    let unsupported = tmp.path().join("unsupported.aof");
    fs::write(&archive, b"not a zip archive").unwrap();
    fs::write(&unsupported, b"not a supported standalone input").unwrap();
    for input in [
        &archive,
        &unsupported,
        &tmp.path().join("missing.log"),
        tmp.path(),
    ] {
        let run = invoke(input, &output);
        assert!(!run.status.success(), "accepted {}", input.display());
        assert!(!output.exists());
    }

    write_package(&archive, &[]);
    assert!(!invoke(&archive, &output).status.success());
    assert!(!output.exists());

    write_package(
        &archive,
        &[("notes.txt", b"notes"), ("../marker.txt", b"marker")],
    );
    assert!(!invoke(&archive, &output).status.success());
    assert!(!output.exists());
    assert!(!tmp.path().join("marker.txt").exists());

    fs::create_dir(&output).unwrap();
    fs::write(output.join("sentinel"), b"keep").unwrap();
    write_package(&archive, &[("notes.txt", b"notes")]);
    assert!(!invoke(&archive, &output).status.success());
    assert_eq!(fs::read(output.join("sentinel")).unwrap(), b"keep");
    assert!(!output.join("manifest.json").exists());
}
