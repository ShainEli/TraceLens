use serde_json::{json, Value};
use std::{fs, io::Write, path::Path, process::Command};
use tracelens_core::services::windows::{db, upload};

fn make_host_package(path: &Path) {
    let mut zip = zip::ZipWriter::new(fs::File::create(path).unwrap());
    let files = [
        ("manifest.json", r#"{"spec":"tlsc/1","host":{"hostname":"WIN-TEST"},"files":[]}"#),
        ("events/win_task.jsonl", concat!(
            r#"{"ts":"2026-10-13T02:00:00Z","type":"win_task.definition","data":{"name":"Updater","command":"updater.exe"}}"#,
            "\n",
            r#"{"ts":null,"type":"collector.future_type","data":{}}"#,
        )),
        ("events/win_user_check.jsonl", r#"{"ts":null,"type":"win_user_check.account","data":{"user":"analyst","enabled":true}}"#),
        ("snapshots/sys_info.jsonl", r#"{"type":"sys_info.report","data":{"hostname":"WIN-TEST"}}"#),
        ("snapshots/edr.json", r#"{"processes":[{"hash":"abc","pid":1024,"proc_time":1760000000}]}"#),
        ("raw/mysql/error.log", "2026-01-01T00:00:00.000000Z 7 [ERROR] [MY-010926] [Server] Access denied for user 'analyst'@'192.0.2.1'"),
        ("raw_middleware/nginx/access.log", r#"192.0.2.1 - - [13/Oct/2026:02:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "curl""#),
    ];
    for (name, body) in files {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(body.as_bytes()).unwrap();
    }
    zip.finish().unwrap();
}

fn invoke(input: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tracelens-parser"))
        .arg("windows")
        .arg(input)
        .arg(output)
        .output()
        .unwrap()
}

#[test]
fn host_package_matches_legacy_event_rows_and_keeps_derived_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("host.zip");
    let output = tmp.path().join("output");
    make_host_package(&input);
    let result = invoke(&input, &output);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let progress: Vec<Value> = String::from_utf8(result.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(progress.last().unwrap()["stage"], "done");

    let manifest: Value =
        serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["schemaVersion"], 1);
    assert_eq!(manifest["hostname"], "WIN-TEST");
    assert_eq!(manifest["totalEvents"], 2);
    assert_eq!(
        manifest["unknownCodes"],
        json!([{"code":"collector.future_type","count":1}])
    );
    assert!(output.join("evidence/snapshots/sys_info.jsonl").is_file());
    assert_eq!(
        manifest["derivedSources"],
        json!([
            {"module":"middleware","sources":["evidence/raw_middleware/nginx/access.log"]},
            {"module":"database","sources":["evidence/raw/mysql/error.log"]},
            {"module":"edr","sources":["evidence/snapshots/edr.json"]},
        ])
    );
    assert!(!output.join("win.db").exists());

    let legacy_root = tmp.path().join("legacy");
    assert!(tracelens_core::set_root_dir(tracelens_core::RootDir::new(
        legacy_root
    )));
    tracelens_core::services::middleware::config_rules::ensure_db().unwrap();
    let legacy = upload::process_with(input.to_str().unwrap(), |_, _, _| {}).unwrap();
    for key in [
        "hostname",
        "totalEvents",
        "totalSkipped",
        "timeRange",
        "unknownCodes",
        "integrity",
    ] {
        assert_eq!(manifest[key], legacy[key], "{key}");
    }
    for key in ["middlewareBatch", "dbBatch", "edrBatch"] {
        assert!(legacy[key].is_string(), "{key}: {legacy}");
    }

    let conn =
        db::open_readonly(&upload::windows_dir().join(legacy["id"].as_str().unwrap())).unwrap();
    let mut statement = conn
        .prepare(
            "SELECT json_object('source_file',source_file,'record_id',record_id,'time',time,
                'event_id',event_id,'provider',provider,'channel',channel,'level',level,
                'login_type',login_type,'user',user,'ip',ip,'data_json',data_json,'summary',summary)
         FROM windows_event ORDER BY id",
        )
        .unwrap();
    let old_rows: Vec<Value> = statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|row| serde_json::from_str(&row.unwrap()).unwrap())
        .collect();

    let ndjson = fs::read_to_string(output.join(manifest["eventsFile"].as_str().unwrap())).unwrap();
    let rows: Vec<Value> = ndjson
        .lines()
        .map(|line| {
            let mut event: Value = serde_json::from_str(line).unwrap();
            let event = event.as_object_mut().unwrap();
            let source_path = event.remove("source_path").unwrap();
            assert!(output.join(source_path.as_str().unwrap()).is_file());
            event.remove("computer");
            json!(event)
        })
        .collect();
    assert_eq!(rows, old_rows);
}

#[test]
fn invalid_evtx_cleans_new_output_and_leaves_existing_output_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("invalid.evtx");
    let output = tmp.path().join("output");
    fs::write(&input, b"invalid").unwrap();

    let result = invoke(&input, &output);
    assert!(!result.status.success());
    assert!(!result.stderr.is_empty());
    assert!(!output.exists());

    fs::create_dir(&output).unwrap();
    fs::write(output.join("sentinel"), b"keep").unwrap();
    assert!(!invoke(&input, &output).status.success());
    assert_eq!(fs::read(output.join("sentinel")).unwrap(), b"keep");
}

#[test]
fn legacy_collector_json_uses_the_same_event_format() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("PowerShell.json");
    let output = tmp.path().join("output");
    fs::write(&input, r#"{"PowerShell":[{"EventId":"400","HostApplication":"powershell.exe -NoProfile","Time":"2026-10-13 21:39:48"}]}"#).unwrap();
    let result = invoke(&input, &output);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );

    let manifest: Value =
        serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["format"], "legacy");
    assert_eq!(manifest["totalEvents"], 1);
    let row: Value =
        serde_json::from_slice(&fs::read(output.join("windows.ndjson")).unwrap()).unwrap();
    assert_eq!(row["event_id"], 400);
    assert_eq!(row["source_file"], "PowerShell.json");
    assert_eq!(row["source_path"], "evidence/PowerShell.json");
    assert!(row["time"].as_i64().unwrap() > 0);
}
