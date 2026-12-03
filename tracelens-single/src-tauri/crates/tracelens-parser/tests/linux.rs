use serde_json::{json, Value};
use std::{fs, io::Write, path::Path, process::Command};
use tracelens_core::services::linux::{db, upload};

fn write_package(path: &Path, files: &[(&str, &[u8])]) {
    let mut zip = zip::ZipWriter::new(fs::File::create(path).unwrap());
    for &(name, body) in files {
        zip.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(body).unwrap();
    }
    zip.finish().unwrap();
}

fn invoke(input: &Path, output: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tracelens-parser"))
        .arg("linux")
        .arg(input)
        .arg(output)
        .output()
        .unwrap()
}

fn check_parity(input: &Path, output: &Path, source_paths: &[&str]) -> (Value, Vec<Value>) {
    let result = invoke(input, output);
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
    assert_eq!(progress.first().unwrap()["stage"], "decompress");
    assert_eq!(progress.last().unwrap()["stage"], "done");
    assert_eq!(progress.last().unwrap()["percent"], 100);

    let manifest: Value =
        serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["schemaVersion"], 1);
    assert_eq!(manifest["module"], "linux");
    assert_eq!(manifest["eventsFile"], "linux.ndjson");
    assert!(!output.join("manifest.tmp").exists());
    assert!(!output.join("linux.db").exists());
    assert!(manifest.get("id").is_none());
    let evidence = manifest["evidenceFiles"].as_array().unwrap();
    for path in evidence {
        let path = path.as_str().unwrap();
        assert!(path.starts_with("evidence/") && output.join(path).is_file());
    }

    let legacy = upload::process_with(input.to_str().unwrap(), |_, _, _| {}).unwrap();
    for key in [
        "name",
        "format",
        "hostname",
        "totalEvents",
        "totalSkipped",
        "timeRange",
        "bySource",
        "tlsc",
        "unknownCodes",
        "integrity",
    ] {
        assert_eq!(manifest[key], legacy[key], "{key}");
    }

    let conn =
        db::open_readonly(&upload::linux_dir().join(legacy["id"].as_str().unwrap())).unwrap();
    let mut distribution = conn
        .prepare("SELECT source, COUNT(*) FROM linux_event GROUP BY source ORDER BY 2 DESC")
        .unwrap();
    let old_distribution: Vec<Value> = distribution
        .query_map([], |row| {
            Ok(json!({"source": row.get::<_, String>(0)?, "count": row.get::<_, i64>(1)?}))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(manifest["bySource"], json!(old_distribution));

    let mut statement = conn
        .prepare(
            "SELECT json_object('source',source,'kind',kind,'time',time,'hostname',hostname,
                'user',user,'ip',ip,'path',path,'content',content,'summary',summary)
         FROM linux_event ORDER BY id",
        )
        .unwrap();
    let old_rows: Vec<Value> = statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|row| serde_json::from_str(&row.unwrap()).unwrap())
        .collect();
    let ndjson = fs::read_to_string(output.join("linux.ndjson")).unwrap();
    let mut rows: Vec<Value> = ndjson
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), source_paths.len());
    for (row, path) in rows.iter_mut().zip(source_paths) {
        let source_path = row.as_object_mut().unwrap().remove("source_path").unwrap();
        assert_eq!(source_path, *path);
        assert!(evidence.contains(&source_path));
    }
    assert_eq!(rows, old_rows);
    (manifest, rows)
}

#[test]
fn standalone_and_tlsc_match_legacy_sqlite_with_evidence_paths() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(tracelens_core::set_root_dir(tracelens_core::RootDir::new(
        tmp.path().join("legacy")
    )));
    tracelens_core::services::middleware::config_rules::ensure_db().unwrap();

    let input = tmp.path().join("result.linux");
    fs::write(
        &input,
        br#"{"HostInfo":[{"type":"Hostname","content":"linux-legacy"}],"UserLoginInfo":[{"hostname":"linux-legacy","type":"publickey","user":"analyst","path":"192.0.2.1","time":"2026-10-13T02:00:00Z","content":"SSH Login: Accepted"}]}"#,
    )
    .unwrap();
    let output = tmp.path().join("plain-output");
    let (manifest, rows) = check_parity(
        &input,
        &output,
        &["evidence/result.linux", "evidence/result.linux"],
    );
    assert_eq!(
        fs::read(output.join("evidence/result.linux")).unwrap(),
        fs::read(&input).unwrap()
    );
    assert_eq!(manifest["format"], "legacy");
    assert_eq!(manifest["hostname"], "linux-legacy");
    assert_eq!(manifest["totalSkipped"], 0);
    assert_eq!(manifest["derivedSources"], json!([]));
    assert_eq!(rows[0]["time"], 0);
    assert_eq!(rows[0]["user"], Value::Null);
    assert_eq!(rows[1]["ip"], "192.0.2.1");

    let edr = tmp.path().join("datasrvnew.db");
    rusqlite::Connection::open(&edr)
        .unwrap()
        .execute_batch("CREATE TABLE processes (hash INTEGER PRIMARY KEY, pid INTEGER); CREATE TABLE cmds (hash INTEGER PRIMARY KEY, cmd_line TEXT);")
        .unwrap();
    let edr_bytes = fs::read(edr).unwrap();
    let input = tmp.path().join("host.zip");
    write_package(
        &input,
        &[
            ("manifest.json", br#"{"spec":"tlsc/1","host":{"hostname":"LINUX-TEST"},"files":[{"path":"missing.txt","sha256":"not-present"}]}"#),
            ("events/ln_login.jsonl", br#"{"ts":"2026-10-13T02:00:00Z","type":"ln_login.ssh_ok","data":{"method":"publickey","user":"analyst","src_ip":"192.0.2.1","path":"192.0.2.1","line":"Accepted publickey"}}"#),
            ("events/ln_new.jsonl", concat!(
                r#"{"ts":null,"type":"ln_new.future_type","data":{"path":"/var/tmp/example"}}"#,
                "\n\ninvalid JSON\n{}\n",
            ).as_bytes()),
            ("raw/varlog/syslog", b"2026-10-13T02:01:00Z localhost daemon: connection from 192.0.2.4\n"),
            ("raw/varlog/audit/audit.log", b"type=EXECVE msg=audit(1791856920.001:1): argc=1 a0=6563686f\n"),
            ("raw/varlog/mysql/error.log", b"2026-01-01T00:00:00.000000Z 7 [ERROR] [MY-010926] [Server] Access denied for user 'analyst'@'192.0.2.1'"),
            ("raw_middleware/nginx/access.log", br#"192.0.2.1 - - [13/Oct/2026:02:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "curl""#),
            ("snapshots/ln_oracle.jsonl", br#"{"type":"ln_oracle.objects","data":{"owner":"APP","name":"EXAMPLE","object_type":"VIEW"}}"#),
            ("snapshots/edr/datasrvnew.db", &edr_bytes),
        ],
    );
    let (manifest, rows) = check_parity(
        &input,
        &tmp.path().join("tlsc-output"),
        &[
            "evidence/events/ln_login.jsonl",
            "evidence/events/ln_new.jsonl",
            "evidence/raw/varlog/syslog",
            "evidence/raw/varlog/audit/audit.log",
        ],
    );
    assert_eq!(manifest["format"], "tlsc");
    assert_eq!(manifest["hostname"], "LINUX-TEST");
    assert_eq!(manifest["totalSkipped"], 2);
    assert_eq!(manifest["integrity"]["checked"], 1);
    assert_eq!(
        manifest["integrity"]["mismatched"][0]["path"],
        "missing.txt"
    );
    assert_eq!(
        manifest["unknownCodes"],
        json!([{"code":"ln_new.future_type","count":1}])
    );
    let derived = manifest["derivedSources"].as_array().unwrap();
    assert_eq!(derived.len(), 3);
    for (module, sources) in [
        (
            "middleware",
            vec!["evidence/raw_middleware/nginx/access.log"],
        ),
        (
            "database",
            vec![
                "evidence/raw/varlog/mysql/error.log",
                "evidence/snapshots/ln_oracle.jsonl",
            ],
        ),
        ("edr", vec!["evidence/snapshots/edr/datasrvnew.db"]),
    ] {
        let actual = derived
            .iter()
            .find(|entry| entry["module"] == module)
            .unwrap()["sources"]
            .as_array()
            .unwrap();
        assert_eq!(actual.len(), sources.len());
        for path in sources {
            assert!(actual.contains(&json!(path)), "{module}: {path}");
        }
    }
    assert_eq!(rows[0]["ip"], "192.0.2.1");
    assert_eq!(rows[1]["time"], 0);
    assert_eq!(rows[1]["kind"], "future_type");
    assert_eq!(rows[2]["source"], "Syslog");
    assert_eq!(rows[2]["time"], 1791856860);
    assert_eq!(rows[3]["kind"], "auditd");
    assert_eq!(rows[3]["time"], 1791856920);
    assert!(rows[3]["content"].as_str().unwrap().contains("echo"));
}

#[test]
fn invalid_inputs_leave_no_result_and_existing_output_is_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("host.zip");
    let output = tmp.path().join("output");
    write_package(
        &input,
        &[("result.linux", b"{}"), ("../../marker.txt", b"marker")],
    );

    let result = invoke(&input, &output);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("marker.txt"));
    assert!(!output.exists());
    assert!(!tmp.path().join("marker.txt").exists());

    write_package(&input, &[("notes.txt", b"no collector evidence")]);
    assert!(!invoke(&input, &output).status.success());
    assert!(!output.exists());

    write_package(
        &input,
        &[(
            "manifest.json",
            br#"{"spec":"tlsc/1","host":{"hostname":"no-event-dir"}}"#,
        )],
    );
    let result = invoke(&input, &output);
    assert!(!result.status.success());
    assert!(!output.exists());

    let input = tmp.path().join("result.linux");
    fs::write(
        &input,
        br#"{"HostInfo":[{"type":"Hostname","content":"existing-output-test"}]}"#,
    )
    .unwrap();
    fs::create_dir(&output).unwrap();
    fs::write(output.join("sentinel"), b"keep").unwrap();
    assert!(!invoke(&input, &output).status.success());
    assert_eq!(fs::read(output.join("sentinel")).unwrap(), b"keep");
    assert!(!output.join("manifest.json").exists());
}
