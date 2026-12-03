use serde_json::{json, Value};
use std::{fs, io::Write, path::Path, process::Command};
use tracelens_core::services::middleware::{config_rules, db, upload};

fn invoke(input: &Path, output: &Path) -> std::process::Output {
    invoke_binary(
        Path::new(env!("CARGO_BIN_EXE_tracelens-parser")),
        input,
        output,
    )
}

fn invoke_binary(binary: &Path, input: &Path, output: &Path) -> std::process::Output {
    Command::new(binary)
        .arg("middleware")
        .arg(input)
        .arg(output)
        .output()
        .unwrap()
}

fn check_export(input: &Path, output: &Path) -> Value {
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
    assert_eq!(manifest["module"], "middleware");
    assert_eq!(manifest["accessFile"], "access.ndjson");
    assert_eq!(manifest["errorsFile"], "errors.ndjson");
    assert_eq!(manifest["ruleset"], "builtin-v1");
    assert!(manifest.get("id").is_none());
    assert!(!output.join("log.db").exists());
    assert!(!output.join("manifest.tmp").exists());
    manifest
}

fn read_ndjson(output: &Path, name: &str) -> Vec<Value> {
    fs::read_to_string(output.join(name))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn sqlite_rows(conn: &rusqlite::Connection, sql: &str) -> Vec<Value> {
    let mut stmt = conn.prepare(sql).unwrap();
    stmt.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|row| serde_json::from_str(&row.unwrap()).unwrap())
        .collect()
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

fn take_source(row: &mut Value) -> Value {
    row.as_object_mut().unwrap().remove("source_path").unwrap()
}

#[test]
fn frozen_rule_snapshot_changes_only_matching_files() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("sample.zip");
    write_package(&source, &[
        ("site/access.log", b"192.0.2.10 - - [13/Oct/2026:02:00:00 +0000] \"GET /plain HTTP/1.1\" 200 12 \"-\" \"example\"\n"),
        ("site/custom.log", b"TL#2026-10-13T02:00:01Z#192.0.2.12#GET#/custom-a#201\nTL#2026-10-13T02:00:02Z#192.0.2.13#POST#/custom-b#202\n"),
        ("site/error.log", b"startup\n[client 198.51.100.2:443] file unavailable\n"),
    ]);
    let baseline = check_export(&source, &tmp.path().join("baseline"));
    assert_eq!(baseline["totalLogs"], 1);
    assert_eq!(baseline["totalErrors"], 1);
    assert!(baseline.get("ruleVersion").is_none());

    let rule = r"^TL#(?P<time>[^#]+)#(?P<source_ip>[^#]+)#(?P<method>[^#]+)#(?P<uri>[^#]+)#(?P<status>\d{3})$";
    for (name, enabled, expected, expected_hash) in [
        (
            "off",
            false,
            1,
            "97758cddd398cacaeecf4f4370c64a25c68e1e693e204924e1a7182ba8d12f6a",
        ),
        (
            "on",
            true,
            3,
            "8b05d18f4442629a0c495b004e1bb18207ec6f6a9225188e6b7283ffd90c097e",
        ),
    ] {
        let output = tmp.path().join(name);
        let snapshot = tmp.path().join(format!("{name}.json"));
        let config = format!(
            r#"{{"rules":[{{"enabled":{enabled},"id":1,"middlewareType":"fixture","pattern":{},"timeFormat":"none"}}],"version":"fixture-v1"}}"#,
            serde_json::to_string(rule).unwrap()
        );
        fs::write(&snapshot, config).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_tracelens-parser"))
            .arg("middleware")
            .arg(&source)
            .arg(&output)
            .arg(&snapshot)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let manifest: Value =
            serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["totalLogs"], expected);
        assert_eq!(manifest["totalErrors"], 1);
        assert_eq!(manifest["ruleVersion"], "fixture-v1");
        assert_eq!(
            manifest["ruleset"],
            if enabled { "snapshot-v1" } else { "builtin-v1" }
        );
        assert_eq!(manifest["ruleSha256"], expected_hash);
        let reports = manifest["files"].as_array().unwrap();
        let selected: Vec<_> = reports
            .iter()
            .filter(|file| file.get("customRuleId").is_some())
            .collect();
        if enabled {
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0]["customRuleId"], 1);
            assert_eq!(selected[0]["rule"]["id"], 1);
            assert_eq!(selected[0]["parsed"], 2);
            assert_eq!(selected[0]["source_path"], "evidence/site/custom.log");
        } else {
            assert!(selected.is_empty());
        }
    }
}

#[test]
fn template_preview_compiles_and_trials_only_supplied_samples() {
    let request = tempfile::NamedTempFile::new().unwrap();
    serde_json::to_writer(request.as_file(), &json!({
        "template": r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent"#,
        "family":"nginx", "sampleLines":[
            r#"192.0.2.10 - - [13/Oct/2026:02:00:00 +0000] "GET /plain HTTP/1.1" 200 12"#,
            "malformed sample"]
    })).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_tracelens-parser"))
        .arg("middleware-template")
        .arg(request.path())
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let preview: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(preview["timeFormat"], "combined");
    assert_eq!(preview["middlewareType"], "nginx");
    assert_eq!(
        preview["sampleParseRate"],
        json!({"hit":1,"total":2,"rate":0.5})
    );
    assert!(preview["pattern"].as_str().unwrap().contains("source_ip"));
    assert!(!preview["previewSample"].as_str().unwrap().is_empty());
}

#[test]
fn standalone_matches_classic_rows_and_preserves_relative_provenance() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(tracelens_core::set_root_dir(tracelens_core::RootDir::new(
        tmp.path().join("legacy")
    )));
    config_rules::ensure_db().unwrap();

    let combined = "192.0.2.10 - - [13/Oct/2026:02:00:00 +0000] \"GET /目录 HTTP/1.1\" 200 12 \"-\" \"example agent\"\n";
    let w3c = concat!(
        "#Software: Microsoft Internet Information Services\r\n",
        "#Fields: date time c-ip cs-method cs-uri-stem sc-status\r\n",
        "2026-10-13 10:00:01 192.0.2.20 GET /first 200\r\n",
        "#Fields: date time c-ip s-port cs-method cs-uri-stem cs-uri-query sc-status sc-bytes cs-bytes time-taken\r\n",
        "2026-10-13 10:00:02 192.0.2.21 443 POST /second key=value 201 1024 36 8\r\n",
        "2026-10-13 10:00:03 short row\r\n",
    );
    let json_log = r#"{"time_iso8601":"2026-10-13T03:00:00Z","remote_addr":"192.0.2.30","request":"GET /data HTTP/1.1","status":204,"http_x_forwarded_for":"198.51.100.4, 192.0.2.30","http_referer":"https://example.invalid/","http_user_agent":"JSON client"}"#;
    let app_errors = b"startup\r\n[client 198.51.100.2:443] file unavailable\r\n";
    let unclaimed = b"plain notes\n";
    // Gzip of the ASCII fixture "ERROR retry\n".
    let gz_error = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0x73, 0x0d, 0x0a, 0xf2, 0x0f,
        0x52, 0x28, 0x4a, 0x2d, 0x29, 0xaa, 0xe4, 0x02, 0x00, 0x4d, 0xc1, 0x8b, 0x2d, 0x0c, 0x00,
        0x00, 0x00,
    ];
    let input = tmp.path().join("sites.zip");
    write_package(
        &input,
        &[
            ("edge/access.log", combined.as_bytes()),
            ("site/access.log", w3c.as_bytes()),
            ("json/access.log", json_log.as_bytes()),
            ("app/error.log", app_errors),
            ("rotated/error.log.gz", &gz_error),
            ("notes/misc.txt", unclaimed),
        ],
    );

    let output = tmp.path().join("output");
    let manifest = check_export(&input, &output);
    let classic = upload::process_with(input.to_str().unwrap(), |_, _, _| {}).unwrap();
    for key in [
        "name",
        "totalLines",
        "totalLogs",
        "totalErrors",
        "timeRange",
        "heuristic",
    ] {
        assert_eq!(manifest[key], classic[key], "{key}");
    }
    assert_eq!(manifest["totalLines"], 5);
    assert_eq!(manifest["totalLogs"], 4);
    assert_eq!(manifest["totalErrors"], 2);

    let expected_evidence: &[(&str, &[u8])] = &[
        ("evidence/edge/access.log", combined.as_bytes()),
        ("evidence/site/access.log", w3c.as_bytes()),
        ("evidence/json/access.log", json_log.as_bytes()),
        ("evidence/app/error.log", app_errors),
        ("evidence/rotated/error.log", b"ERROR retry\n"),
        ("evidence/notes/misc.txt", unclaimed),
    ];
    let evidence = manifest["evidenceFiles"].as_array().unwrap();
    let mut reports = manifest["files"].as_array().unwrap().clone();
    assert_eq!(evidence.len(), expected_evidence.len());
    assert_eq!(reports.len(), expected_evidence.len());
    for (report, (path, body)) in reports.iter_mut().zip(expected_evidence) {
        assert!(evidence.contains(&json!(path)));
        assert_eq!(take_source(report), *path);
        assert_eq!(fs::read(output.join(path)).unwrap(), *body);
    }
    assert_eq!(reports, *classic["files"].as_array().unwrap());
    assert_eq!(reports[5]["rule"], Value::Null);

    let batch_dir = tracelens_core::web_dir().join(classic["id"].as_str().unwrap());
    let conn = db::open_readonly(&batch_dir).unwrap();
    let mut access = read_ndjson(&output, "access.ndjson");
    let mut errors = read_ndjson(&output, "errors.ndjson");
    assert_eq!(access.len(), 4);
    assert_eq!(errors.len(), 2);
    for (row, source) in access.iter_mut().zip([
        "evidence/edge/access.log",
        "evidence/site/access.log",
        "evidence/site/access.log",
        "evidence/json/access.log",
    ]) {
        assert_eq!(take_source(row), source);
    }
    for (row, source) in errors
        .iter_mut()
        .zip(["evidence/app/error.log", "evidence/rotated/error.log"])
    {
        assert_eq!(take_source(row), source);
    }
    assert_eq!(
        access,
        sqlite_rows(
            &conn,
            "SELECT json_object(
                'time',时间,'source_ip',源IP,'source_port',源端口,'method',方法,
                'uri',CAST(URI AS TEXT),'status',状态码,'request_size',请求大小,
                'response_size',响应大小,'response_time',响应耗时,'refer',CAST(Refer AS TEXT),
                'user_agent',CAST(UserAgent AS TEXT),'middleware_type',中间件类型,'xff',CAST(XFF AS TEXT))
             FROM MiddlewareAccessLog ORDER BY id",
        )
    );
    assert_eq!(
        errors,
        sqlite_rows(
            &conn,
            "SELECT json_object('file',file,'line_no',line_no,'kind',kind,'ip',ip,'content',content)
             FROM MiddlewareErrorEvent ORDER BY id",
        )
    );
    assert_eq!(access[0]["uri"], "/目录");
    assert_eq!(access[2]["uri"], "/second?key=value");
    assert_eq!(access[2]["response_time"], 8);
    assert_eq!(access[3]["xff"], "198.51.100.4, 192.0.2.30");
    assert_eq!(errors[0]["line_no"], 2);
    assert_eq!(errors[0]["ip"], "198.51.100.2");

    let isolated_dir = tmp.path().join("standalone");
    fs::create_dir_all(isolated_dir.join("db")).unwrap();
    let config = isolated_dir.join("db/config.db");
    fs::copy(tracelens_core::db_dir().join("config.db"), &config).unwrap();
    rusqlite::Connection::open(&config)
        .unwrap()
        .execute("UPDATE middleware_rule SET enabled = 0", [])
        .unwrap();
    let original_config = fs::read(&config).unwrap();
    let binary = Path::new(env!("CARGO_BIN_EXE_tracelens-parser"));
    let isolated_binary = isolated_dir.join(binary.file_name().unwrap());
    fs::copy(binary, &isolated_binary).unwrap();
    let repeat = tmp.path().join("repeat");
    let result = invoke_binary(&isolated_binary, &input, &repeat);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    for file in ["manifest.json", "access.ndjson", "errors.ndjson"] {
        assert_eq!(
            fs::read(repeat.join(file)).unwrap(),
            fs::read(output.join(file)).unwrap()
        );
    }
    assert_eq!(fs::read(config).unwrap(), original_config);
}

#[test]
fn errors_only_input_is_a_successful_export() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("error.log");
    let body = b"INFO startup\nERROR example service unavailable\n";
    fs::write(&input, body).unwrap();
    let output = tmp.path().join("output");
    let manifest = check_export(&input, &output);
    assert_eq!(manifest["totalLogs"], 0);
    assert_eq!(manifest["totalErrors"], 1);
    assert_eq!(manifest["timeRange"], json!([0, 0]));
    assert!(read_ndjson(&output, "access.ndjson").is_empty());
    assert_eq!(read_ndjson(&output, "errors.ndjson").len(), 1);
    assert_eq!(fs::read(output.join("evidence/error.log")).unwrap(), body);
}

#[test]
fn unclaimed_input_is_preserved_with_zero_exported_rows() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("notes.txt");
    let body = b"plain notes\n";
    fs::write(&input, body).unwrap();
    let output = tmp.path().join("output");
    let manifest = check_export(&input, &output);
    assert_eq!(manifest["files"][0]["rule"], Value::Null);
    assert_eq!(manifest["files"][0]["parsed"], 0);
    assert_eq!(manifest["totalErrors"], 0);
    assert!(read_ndjson(&output, "access.ndjson").is_empty());
    assert!(read_ndjson(&output, "errors.ndjson").is_empty());
    assert_eq!(fs::read(output.join("evidence/notes.txt")).unwrap(), body);
}

#[test]
fn invalid_archives_leave_no_result_and_existing_output_is_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("archive.zip");
    let output = tmp.path().join("output");
    fs::write(&input, b"this is not a zip file").unwrap();
    assert!(!invoke(&input, &output).status.success());
    assert!(!output.exists());

    write_package(
        &input,
        &[
            ("valid/error.log", b"ERROR retry"),
            ("../marker.txt", b"marker"),
        ],
    );
    let result = invoke(&input, &output);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("marker.txt"));
    assert!(!output.exists());
    assert!(!tmp.path().join("marker.txt").exists());

    fs::create_dir(&output).unwrap();
    fs::write(output.join("sentinel"), b"keep").unwrap();
    write_package(&input, &[("error.log", b"ERROR retry")]);
    assert!(!invoke(&input, &output).status.success());
    assert_eq!(fs::read(output.join("sentinel")).unwrap(), b"keep");
    assert!(!output.join("manifest.json").exists());
}
