use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};
use tracelens_core::services::{database, edr, linux, middleware, windows};

fn write(root: &Path, relative: &str, data: impl AsRef<[u8]>) {
    let target = root.join(relative);
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(target, data).unwrap();
}

fn workbench(root: &Path, module: &str, operation: &str, args: Value) -> Value {
    let request = tempfile::NamedTempFile::new().unwrap();
    serde_json::to_writer(request.as_file(), &args).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tracelens-parser"))
        .args(["workbench", module])
        .arg(root)
        .arg(operation)
        .arg(request.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).lines().count(), 1);
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn scoped_trace_uses_selected_connections_and_pins_rules_and_native_row_ids() {
    let work = tempfile::tempdir().unwrap();
    let first = work.path().join("first");
    let second = work.path().join("second");
    let excluded = work.path().join("excluded");
    for (dir, id, marker) in [(&first, 105, "first-approved"), (&second, 133, "second-approved"),
                              (&excluded, 199, "outside-scope")] {
        fs::create_dir(dir).unwrap();
        let database = windows::db::create_for_import(dir).unwrap();
        database.execute(
            "INSERT INTO windows_event(id,time,event_id,summary,source_file) VALUES (?1,1790000102,1102,?2,'Security.evtx')",
            rusqlite::params![id, marker],
        ).unwrap();
    }
    let args = json!({"attackTime":1790000102,"windowHours":2,"batches":[
        {"module":"windows","batchId":"first-id","name":"first","directory":first},
        {"module":"windows","batchId":"second-id","name":"second","directory":second},
    ]});
    let snapshot = fs::read(first.join("win.db")).unwrap();
    let result = workbench(work.path(), "windows", "scoped_trace", args.clone());
    assert_eq!(result["status"], "ready");
    let report = &result["data"];
    assert_eq!(report["scanned"]["windows"], 2);
    assert_eq!(report["ruleSha256"].as_str().unwrap().len(), 64);
    let links = report["evidence"].as_array().unwrap();
    assert!(links.iter().any(|link| link["batch"] == "first-id" && link["rowId"] == "105"));
    assert!(links.iter().any(|link| link["batch"] == "second-id" && link["rowId"] == "133"));
    assert!(!report.to_string().contains("outside-scope"));
    assert_eq!(fs::read(first.join("win.db")).unwrap(), snapshot);
    let again = workbench(work.path(), "windows", "scoped_trace", args);
    assert_eq!(again["data"]["ruleSha256"], report["ruleSha256"]);
    assert_eq!(again["data"]["evidence"], report["evidence"]);
}

#[test]
fn governance_health_distinguishes_empty_missing_and_bad_diagnostics() {
    let batch = tempfile::tempdir().unwrap();
    let check = |module, meta| workbench(
        batch.path(), module, "health", json!({"batchId":"historical-batch","meta":meta}),
    );
    let damaged = check("windows", json!({"files":[{"file":"system.evtx","skipped":3}]}));
    assert_eq!(damaged["status"], "ready");
    assert_eq!(damaged["data"]["signals"][0]["kind"], "line_dropped");
    assert_eq!(damaged["data"]["signals"][0]["count"], 3);
    let clean = check("edr", json!({"files":[]}));
    assert_eq!(clean["status"], "ready");
    assert_eq!(clean["data"]["ok"], true);
    let missing = check("edr", json!({"name":"historical"}));
    assert_eq!(missing["status"], "unavailable");
    assert!(missing["data"]["ok"].is_null());
    assert_eq!(check("linux", json!({"files":true}))["status"], "corrupt");
    assert!(batch.path().read_dir().unwrap().next().is_none());
}

#[test]
fn governance_risk_uses_only_the_selected_sqlite_and_rules_snapshot() {
    let tree = tempfile::tempdir().unwrap();
    let projected = tree.path().join("projection");
    fs::create_dir(&projected).unwrap();
    let legacy = tree.path().join("legacy");
    fs::create_dir(&legacy).unwrap();
    let config_file = tree.path().join("config.db");
    let config = rusqlite::Connection::open(&config_file).unwrap();
    config.execute_batch(
        "CREATE TABLE trace_rule (name TEXT,title TEXT,module TEXT,attack_type TEXT,kill_chain TEXT,
          severity TEXT,mitre TEXT,matcher TEXT,enabled INTEGER);
         INSERT INTO trace_rule VALUES ('audit-case','Synthetic marker','database','','','高危','',
          '{\"text_regex\":\"trace-gov-fixture\"}',1);",
    ).unwrap();
    let probe = |path: &Path, module, meta| workbench(
        path, module, "risk", json!({"batchId":"historical-batch","meta":meta,"configDb":config_file}),
    );
    let time = 1_795_248_000;
    let meta = json!({"timeRange":[time,time]});
    assert_eq!(probe(&legacy, "database", meta.clone())["status"], "unavailable");
    let conn = database::db::create_for_import(&projected).unwrap();
    conn.execute(
        "INSERT INTO database_event(source,kind,time,ip,content,summary)
         VALUES ('synthetic','query',?1,'192.0.2.10','trace-gov-fixture','opaque')", [time],
    ).unwrap();
    drop(conn);
    let db = projected.join("db.db");
    let baseline = fs::read(&db).unwrap();
    fs::copy(&db, legacy.join("db.db")).unwrap();
    let positive = probe(&projected, "database", meta.clone());
    assert_eq!(positive["status"], "ready");
    assert_eq!(positive["data"]["risk"]["level"], "high");
    assert_eq!(positive["data"]["risk"]["types"][0]["id"], "audit-case");
    assert_eq!(positive, probe(&legacy, "database", meta.clone()));

    config.execute("UPDATE trace_rule SET enabled=0", []).unwrap();
    let rules_bytes = fs::read(&config_file).unwrap();
    let clean = probe(&projected, "database", meta.clone());
    assert_eq!(clean["data"]["risk"]["level"], "none");
    assert_ne!(clean["data"]["ruleSha256"], positive["data"]["ruleSha256"]);
    assert_eq!(fs::read(db).unwrap(), baseline);
    assert_eq!(fs::read(legacy.join("db.db")).unwrap(), baseline);
    assert_eq!(fs::read(&config_file).unwrap(), rules_bytes);
    write(&legacy, "db.db", "invalid SQLite");
    assert_eq!(probe(&legacy, "database", meta)["status"], "corrupt");
}

#[test]
fn windows_publication_preserves_payloads_and_distinguishes_snapshot_states() {
    let temp = tempfile::tempdir().unwrap();
    let batch = temp.path();
    write(
        batch,
        "manifest.json",
        r#"{"schemaVersion":1,"module":"windows","eventsFile":"windows.ndjson","evidenceFiles":["evidence/snapshots/sys_info.jsonl","evidence/snapshots/sys_netstat.jsonl","evidence/snapshots/sys_service.jsonl"]}"#,
    );
    write(
        batch,
        "evidence/manifest.json",
        r#"{"spec":"tlsc/1","files":[{"path":"snapshots/sys_service.jsonl"}],"collectors":[{"id":"win_ransom","status":"empty","items":0}]}"#,
    );
    write(
        batch,
        "evidence/snapshots/sys_info.jsonl",
        r#"{"type":"sys_info.report","data":{"hostname":"SYNTHETIC"}}"#,
    );
    write(
        batch,
        "evidence/snapshots/sys_netstat.jsonl",
        concat!(
            "{\"data\":{\"pid\":42,\"image\":\"client.exe\"}}\n",
            "{\"data\":{\"pid\":43,\"image\":\"client.exe\"}}\n"
        ),
    );

    let result = workbench(
        batch,
        "windows",
        "artifact",
        json!({"kind":"network","page":2,"perPage":1,"q":"CLIENT"}),
    );
    assert_eq!(result["status"], "ready");
    assert_eq!(result["sourcePath"], "evidence/snapshots/sys_netstat.jsonl");
    assert_eq!(
        result["data"],
        windows::artifacts::list(batch, "network", 2, 1, "CLIENT").unwrap()
    );
    let host = workbench(batch, "windows", "host_summary", json!({}));
    assert_eq!(
        host["data"],
        windows::host_summary::summarize(batch).unwrap()
    );
    assert_eq!(host["sourcePath"], "evidence/snapshots/sys_info.jsonl");

    for (kind, status) in [
        ("ransom", "empty"),
        ("service", "missing"),
        ("browser", "unavailable"),
    ] {
        let result = workbench(batch, "windows", "artifact_source", json!({"kind":kind}));
        assert_eq!(result["status"], status);
        assert!(result["sourcePath"].is_null());
        assert!(result["data"].is_null());
    }

    write(batch, "evidence/snapshots/sys_service.jsonl", "corrupt");
    let corrupt = workbench(
        batch,
        "windows",
        "artifact_source",
        json!({"kind":"service"}),
    );
    assert_eq!(corrupt["status"], "corrupt");
    assert_eq!(
        corrupt["sourcePath"],
        "evidence/snapshots/sys_service.jsonl"
    );

    write(
        batch,
        "evidence/snapshots/sys_browser.jsonl",
        r#"{"type":"sys_browser.visit","data":{"url":"https://example.invalid"}}"#,
    );
    let undeclared = workbench(
        batch,
        "windows",
        "artifact_source",
        json!({"kind":"browser"}),
    );
    assert_eq!(undeclared["status"], "corrupt");
    assert!(undeclared["sourcePath"].is_null());
}

#[test]
fn legacy_sqlite_stats_match_and_never_create_missing_database() {
    let temp = tempfile::tempdir().unwrap();
    let batch = temp.path();
    assert_eq!(
        workbench(batch, "windows", "stats", json!({}))["status"],
        "unavailable"
    );
    assert!(!batch.join("win.db").exists());
    let windows = windows::db::create_for_import(batch).unwrap();
    windows::db::finalize(&windows).unwrap();
    let win_stats = windows::query::stats(&windows).unwrap();
    drop(windows);
    assert_eq!(
        workbench(batch, "windows", "stats", json!({}))["data"],
        win_stats
    );

    let linux = linux::db::create_for_import(batch).unwrap();
    linux::db::finalize(&linux).unwrap();
    let linux_stats = linux::query::stats(&linux).unwrap();
    drop(linux);
    assert_eq!(
        workbench(batch, "linux", "stats", json!({}))["data"],
        linux_stats
    );
    write(batch, "linux.db", "not a SQLite database");
    assert_eq!(
        workbench(batch, "linux", "stats", json!({}))["status"],
        "corrupt"
    );
    assert_eq!(
        fs::read(batch.join("linux.db")).unwrap(),
        b"not a SQLite database"
    );
}

#[test]
fn middleware_and_database_inspection_preserve_classic_aggregates() {
    let temp = tempfile::tempdir().unwrap();
    let batch = temp.path();
    let conn = middleware::db::create_for_import(batch).unwrap();
    conn.execute_batch("INSERT INTO MiddlewareAccessLog (时间,源IP,方法,URI,状态码,UserAgent)
        VALUES (10,'192.0.2.1','GET',X'2f61',200,X'74657374'), (11,'192.0.2.1','POST',X'2f61',404,X'74657374');").unwrap();
    let stats = middleware::query::dashboard_stats(&conn).unwrap();
    let time_range = middleware::query::time_range_analysis(&conn).unwrap();
    let sessions = middleware::session::sessions(&conn, Some("192.0.2.1"), 1).unwrap();
    drop(conn);
    assert_eq!(
        workbench(batch, "middleware", "stats", json!({}))["data"],
        stats
    );
    assert_eq!(
        workbench(batch, "middleware", "time_range", json!({}))["data"],
        time_range
    );
    assert_eq!(
        workbench(
            batch,
            "middleware",
            "sessions",
            json!({"ip":"192.0.2.1","gapSec":1})
        )["data"],
        sessions
    );

    let conn = database::db::create_for_import(batch).unwrap();
    conn.execute_batch(
        "INSERT INTO database_event (source,kind,time,ip,user,content)
        VALUES ('mysql_error','auth_failed',0,'192.0.2.2','test','denied');",
    )
    .unwrap();
    let stats = database::query::stats(&conn).unwrap();
    drop(conn);
    assert_eq!(
        workbench(batch, "database", "stats", json!({}))["data"],
        stats
    );
    assert_eq!(workbench(batch, "db", "stats", json!({}))["data"], stats);
}

#[test]
fn edr_inspection_keeps_classic_payloads_and_exposes_actual_source_rows() {
    let temp = tempfile::tempdir().unwrap();
    let batch = temp.path();
    let conn = rusqlite::Connection::open(batch.join("edr.db")).unwrap();
    conn.execute_batch(r#"
        CREATE TABLE processes (id INTEGER PRIMARY KEY, hash TEXT, pid TEXT, p_path_hash TEXT, cmd_hash TEXT);
        CREATE TABLE files (hash TEXT, file TEXT, file_name TEXT);
        CREATE TABLE cmds (hash TEXT, cmd_line TEXT);
        CREATE TABLE gen_processes_create (des_hash TEXT, src_hash TEXT);
        CREATE TABLE dns_operator (id INTEGER PRIMARY KEY, src_hash TEXT, name TEXT, results TEXT, c_time TEXT);
        CREATE TABLE net_connect_operator (src_hash TEXT, dst_ip TEXT, dst_port TEXT, src_ip TEXT, src_port TEXT, c_time TEXT);
        INSERT INTO files VALUES ('file','/usr/bin/task','task'), ('file','/usr/bin/task','task');
        INSERT INTO cmds VALUES ('command','task --info');
        INSERT INTO processes VALUES (70,'parent','10',NULL,'command'), (85,'child','11','file',NULL),
            (91,'duplicate','20',NULL,NULL), (92,'duplicate','21',NULL,NULL);
        INSERT INTO gen_processes_create VALUES ('child','parent');
        INSERT INTO dns_operator VALUES (11,'parent','custom_name.test','192.0.2.1','0'),
            (27,'parent','customXname.test',NULL,NULL), (42,'parent','literal_name.test','192.0.2.2','0');
        INSERT INTO net_connect_operator (rowid,src_hash,dst_ip,dst_port,src_ip,src_port,c_time)
            VALUES (99,'parent','192.0.2.1','443','192.0.2.2','40001','0');
    "#).unwrap();

    let mut dns = workbench(
        batch,
        "edr",
        "dns_records",
        json!({"q":"_name","page":2,"perPage":1}),
    );
    assert_eq!(dns["status"], "ready");
    assert!(dns["sourcePath"].is_null());
    assert_eq!(dns["data"]["total"], 2);
    assert_eq!(
        dns["data"]["data"][0]
            .as_object_mut()
            .unwrap()
            .remove("rowId"),
        Some(json!(11))
    );
    assert_eq!(
        dns["data"],
        edr::query::dns_records(&conn, 2, 1, "_name").unwrap()
    );

    let mut network = workbench(batch, "edr", "net_connections", json!({}));
    assert_eq!(network["status"], "ready");
    assert_eq!(
        network["data"]["data"][0]
            .as_object_mut()
            .unwrap()
            .remove("rowId"),
        Some(json!(99))
    );
    assert_eq!(
        network["data"],
        edr::query::net_connections(&conn, 1, 50, "").unwrap()
    );

    let mut tree = workbench(batch, "edr", "process_tree", json!({}));
    assert_eq!(tree["status"], "ready");
    for node in tree["data"]["nodes"].as_array_mut().unwrap() {
        let expected = match node["meta"]["hash"].as_str().unwrap() {
            "parent" => Some(json!(70)),
            "child" => Some(json!(85)),
            "duplicate" => None,
            _ => panic!("unexpected process"),
        };
        assert_eq!(node.as_object_mut().unwrap().remove("rowId"), expected);
    }
    assert_eq!(tree["data"], edr::query::process_tree(&conn).unwrap());
}

#[test]
fn edr_inspection_distinguishes_missing_schema_and_empty_processes() {
    let temp = tempfile::tempdir().unwrap();
    let batch = temp.path();
    assert_eq!(
        workbench(batch, "edr", "process_tree", json!({}))["status"],
        "unavailable"
    );
    assert!(!batch.join("edr.db").exists());
    let conn = rusqlite::Connection::open(batch.join("edr.db")).unwrap();
    assert_eq!(
        workbench(batch, "edr", "process_tree", json!({}))["status"],
        "unavailable"
    );
    conn.execute_batch("CREATE TABLE processes (hash TEXT)")
        .unwrap();
    assert_eq!(
        workbench(batch, "edr", "process_tree", json!({}))["status"],
        "empty"
    );
    assert_eq!(
        workbench(batch, "edr", "dns_records", json!({}))["status"],
        "unavailable"
    );
}

#[test]
fn windows_supplements_use_explicit_databases_and_verified_snapshot_provenance() {
    let temp = tempfile::tempdir().unwrap();
    let batch = temp.path().join("A");
    let next = temp.path().join("B");
    write(
        &batch,
        "meta.json",
        r#"{"name":"before","edrBatch":"unavailable-global-link"}"#,
    );
    write(&next, "meta.json", r#"{"name":"after"}"#);
    write(
        &batch,
        "manifest.json",
        r#"{"schemaVersion":1,"module":"windows","eventsFile":"windows.ndjson","evidenceFiles":["evidence/snapshots/win_ransom.jsonl"]}"#,
    );
    write(
        &batch,
        "evidence/manifest.json",
        r#"{"spec":"tlsc/1","collectors":[{"id":"sys_process","status":"empty","items":0}],"files":[{"path":"snapshots/sys_service.jsonl"}]}"#,
    );
    write(
        &batch,
        "evidence/snapshots/win_ransom.jsonl",
        r#"{"type":"win_ransom.note","ts":"2026-10-13T02:00:01Z","data":{"path":"C:\\Temp\\READ_ME.txt","size":4,"mtime":"2026-10-13T02:00:01Z","mtime_ts":1791856801,"sha256":"fixture","content":"test"}}"#,
    );
    write(
        &next,
        "collected/process_info.json",
        r#"{"ProcessInfo":[{"PID":42,"Path":"C:\\Temp\\new.exe"}]}"#,
    );
    write(
        &next,
        "collected/Services.json",
        r#"{"Services":[{"Name":"new-service","Path":"C:\\Temp\\new.exe"}]}"#,
    );

    let paths = (
        temp.path().join("projection-a.db"),
        temp.path().join("projection-b.db"),
    );
    for (path, sql) in [
        (
            &paths.0,
            r#"INSERT INTO windows_event VALUES (17, 90, 7045, 'fixture', 'x', 'C:\Temp\sample.exe', NULL),
        (18, 95, 4688, 'fixture', 'x', 'D:\Other\sample.exe', NULL),(20, 100, 1, 'UserCheck', 'x', 'old account', 'old');"#,
        ),
        (
            &paths.1,
            "INSERT INTO windows_event VALUES (33,101,1,'UserCheck','x','new account','new');",
        ),
    ] {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch("CREATE TABLE windows_event(id INTEGER PRIMARY KEY, time INTEGER, event_id INTEGER, provider TEXT, source_file TEXT, summary TEXT, user TEXT)").unwrap();
        conn.execute_batch(sql).unwrap();
    }
    let edr = temp.path().join("authorized-edr.db");
    let data = rusqlite::Connection::open(&edr).unwrap();
    data.execute_batch(r#"CREATE TABLE processes (id INTEGER PRIMARY KEY, proc_time TEXT, proc_file_ctime TEXT, p_path_hash TEXT);
        CREATE TABLE files (hash TEXT, file TEXT); INSERT INTO files VALUES ('edr','D:\Temp\edr.exe');
        INSERT INTO processes VALUES (71,'125000','110000','edr'), (72,'130000','120000','edr');"#).unwrap();
    drop(data);

    let ransom = workbench(&batch, "windows", "ransom", json!({}));
    assert_eq!(ransom["status"], "ready");
    assert_eq!(ransom["sourcePath"], "evidence/snapshots/win_ransom.jsonl");
    assert_eq!(ransom["data"]["data"][0]["Content"], "test");
    assert_eq!(ransom["data"]["data"][0]["Sha256"], "fixture");
    assert_eq!(ransom["data"]["data"][0]["MtimeTs"], 1791856801);

    let fileline = workbench(
        &batch,
        "windows",
        "fileline",
        json!({"batchId":"batch-a", "eventDb":paths.0,"edrDb":edr}),
    );
    assert_eq!(fileline["status"], "ready");
    assert_eq!(fileline["data"]["batchId"], "batch-a");
    let items = fileline["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0]["firstSeen"], 90);
    assert_eq!(items[0]["sources"], json!(["7045 服务安装", "4688 命令行"]));
    assert_eq!(items[0]["provenance"], json!({"kind":"event","id":17}));
    assert_eq!(items[1]["firstSeen"], 110);
    assert_eq!(
        items[1]["provenance"],
        json!({"kind":"edr","table":"processes","id":71})
    );
    assert_eq!(
        items[2]["provenance"],
        json!({"kind":"artifact","artifactKind":"ransom"})
    );
    let without_edr = workbench(&batch, "windows", "fileline", json!({"eventDb":paths.0}));
    assert_eq!(without_edr["data"]["items"].as_array().unwrap().len(), 2);

    let diff = workbench(
        &batch,
        "windows",
        "diff_batches",
        json!({"otherDir":next,"eventDb":paths.0,"otherEventDb":paths.1}),
    );
    assert_eq!(diff["status"], "ready");
    let kinds = diff["data"]["kinds"].as_array().unwrap();
    assert_eq!(kinds[0]["statusA"], "empty");
    assert_eq!(kinds[0]["statusB"], "ready");
    assert_eq!(
        kinds[0]["added"][0]["provenance"]["sourcePath"],
        "collected/process_info.json"
    );
    assert_eq!(kinds[1]["statusA"], "missing");
    assert_eq!(kinds[1]["statusB"], "ready");
    assert_eq!(kinds[1]["addedCount"], 0);
    assert_eq!(kinds[1]["added"], json!([]));
    assert_eq!(
        kinds[2]["added"][0]["provenance"],
        json!({"kind":"event","id":33})
    );
    assert_eq!(
        kinds[2]["removed"][0]["provenance"],
        json!({"kind":"event","id":20})
    );
}

#[test]
fn linux_supplements_report_ransom_cover_and_suppress_incomplete_changes() {
    let temp = tempfile::tempdir().unwrap();
    let batch = temp.path().join("A");
    let next = temp.path().join("B");
    write(&batch, "meta.json", r#"{"name":"before"}"#);
    write(&next, "meta.json", r#"{"name":"after"}"#);
    write(
        &batch,
        "manifest.json",
        r#"{"spec":"tlsc/1","collectors":[{"id":"ln_process","status":"empty","items":0}],"files":[{"path":"snapshots/ln_ransom.jsonl"},{"path":"events/ln_startup.jsonl"}]}"#,
    );
    for (root, sql) in [
        (
            &batch,
            "INSERT INTO linux_event VALUES (10,'StartUpInfo',90,NULL,'old startup','old');",
        ),
        (
            &next,
            "INSERT INTO linux_event VALUES (42,'ProcessesInfo',90,'/tmp/new',NULL,'after');",
        ),
    ] {
        let conn = rusqlite::Connection::open(root.join("linux.db")).unwrap();
        conn.execute_batch("CREATE TABLE linux_event(id INTEGER PRIMARY KEY, source TEXT, time INTEGER, path TEXT, content TEXT, summary TEXT)").unwrap();
        conn.execute_batch(sql).unwrap();
    }
    assert_eq!(
        workbench(&batch, "linux", "ransom", json!({}))["status"],
        "missing"
    );
    assert_eq!(
        workbench(&next, "linux", "ransom", json!({}))["status"],
        "unavailable"
    );
    write(&batch, "snapshots/ln_ransom.jsonl", "bad JSON");
    assert_eq!(
        workbench(&batch, "linux", "ransom", json!({}))["status"],
        "corrupt"
    );
    write(
        &batch,
        "snapshots/ln_ransom.jsonl",
        r#"{"type":"ln_ransom.note","ts":"2026-10-13T02:00:01Z","data":{"path":"/tmp/note.txt","sha256":"fixture","mtime":"2026-10-13T02:00:01Z","content":"note"}}"#,
    );
    let ransom = workbench(&batch, "linux", "ransom", json!({}));
    assert_eq!(ransom["data"]["data"][0]["ts"], 1791856801);
    assert_eq!(ransom["data"]["data"][0]["content"], "note");
    assert_eq!(
        workbench(&batch, "linux", "artifact_source", json!({"kind":"ransom"}))["sourcePath"],
        "snapshots/ln_ransom.jsonl"
    );
    let diff = workbench(&batch, "linux", "diff_batches", json!({"otherDir":next}));
    let kinds = diff["data"]["kinds"].as_array().unwrap();
    assert_eq!(kinds[0]["statusA"], "empty");
    assert_eq!(kinds[0]["statusB"], "ready");
    assert_eq!(
        kinds[0]["added"][0]["provenance"],
        json!({"kind":"event","id":42})
    );
    assert_eq!(kinds[2]["statusA"], "ready");
    assert_eq!(kinds[2]["statusB"], "unavailable");
    assert_eq!(kinds[2]["removedCount"], 0);
}

#[test]
fn workbench_uses_real_legacy_and_linux_tls_sources() {
    let temp = tempfile::tempdir().unwrap();
    let win = temp.path().join("win");
    write(
        &win,
        "collector/NETWORK_CONNECTIONS.JSON",
        r#"{"Network":[{"ProcessName":"Client.exe"}]}"#,
    );
    assert_eq!(
        workbench(
            &win,
            "windows",
            "artifact_source",
            json!({"kind":"network"})
        )["sourcePath"],
        "collector/NETWORK_CONNECTIONS.JSON"
    );

    let linux = temp.path().join("linux");
    write(&linux, "meta.json", r#"{"hostname":"metadata-only"}"#);
    assert_eq!(
        workbench(&linux, "linux", "artifact_source", json!({"kind":"system"}))["status"],
        "unavailable"
    );
    write(
        &linux,
        "legacy/result.linux",
        r#"{"HostInfo":[{"type":"Hostname","content":"legacy-host"}],"ProcessesInfo":[{"pid":"1","content":"/init"},{"pid":"4","ppid":"1","content":"/worker"}]}"#,
    );
    assert_eq!(
        workbench(&linux, "linux", "artifact_source", json!({"kind":"system"}))["sourcePath"],
        "legacy/result.linux"
    );
    let legacy = workbench(&linux, "linux", "process_tree", json!({}));
    assert_eq!(legacy["sourcePath"], "legacy/result.linux");
    assert_eq!(legacy["data"]["nodes"][1]["ppid"], 1);

    write(
        &linux,
        "manifest.json",
        r#"{"schemaVersion":1,"module":"linux","eventsFile":"linux.ndjson","evidenceFiles":["evidence/events/ln_host.jsonl","evidence/events/ln_process.jsonl"]}"#,
    );
    write(&linux, "evidence/manifest.json", r#"{"spec":"tlsc/1"}"#);
    write(
        &linux,
        "evidence/events/ln_host.jsonl",
        r#"{"type":"ln_host.info","data":{"content":"tls-host"}}"#,
    );
    write(
        &linux,
        "evidence/events/ln_process.jsonl",
        r#"{"type":"ln_process.proc","data":{"pid":42,"exe":"/usr/bin/test"}}"#,
    );
    assert_eq!(
        workbench(&linux, "linux", "artifact_source", json!({"kind":"system"}))["sourcePath"],
        "evidence/events/ln_host.jsonl"
    );
    let tree = workbench(&linux, "linux", "process_tree", json!({}));
    assert_eq!(tree["status"], "ready");
    assert_eq!(tree["sourcePath"], "evidence/events/ln_process.jsonl");
    assert_eq!(tree["data"]["nodes"][0]["pid"], 42);
}

#[cfg(unix)]
#[test]
fn workbench_never_returns_external_symlink_as_source() {
    let batch = tempfile::tempdir().unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    fs::write(outside.path(), r#"{"Network":[{"ProcessName":"outside"}]}"#).unwrap();
    std::os::unix::fs::symlink(
        outside.path(),
        batch.path().join("network_connections.json"),
    )
    .unwrap();
    let result = workbench(
        batch.path(),
        "windows",
        "artifact",
        json!({"kind":"network"}),
    );
    assert_eq!(result["status"], "corrupt");
    assert!(result["data"].is_null());
    assert!(result["sourcePath"].is_null());
}
