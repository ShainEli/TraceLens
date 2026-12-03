#[cfg(unix)]
use serde_json::json;
use serde_json::Value;
use std::fs;
use std::path::Path;
use tl_core::testutil::TempRoot;
use tl_core::{Collector, Ctx, Status};
use tl_linux::collectors;
#[cfg(unix)]
use tl_linux::{config::Config, raw_logs::Sources};

fn executable() -> String {
    std::env::var("TL_TEST_GETLOGS").unwrap_or_else(|_| env!("CARGO_BIN_EXE_getlogs").into())
}
/// 临时根目录，离开作用域（含断言失败）时自动删除
fn root(tag: &str) -> TempRoot {
    TempRoot::new(&format!("tl-opt-{tag}"))
}
fn w(root: &Path, p: &str, v: impl AsRef<[u8]>) {
    let p = root.join(p);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, v).unwrap();
}
fn ctx(root: &Path) -> Ctx {
    let mut c = Ctx::real("test".into());
    c.root = root.into();
    c.real_root = false;
    c
}
fn rows(
    root: &Path,
    c: Ctx,
    collectors: Vec<Box<dyn Collector>>,
) -> (tl_core::RunResult, Vec<Value>) {
    let out = root.join("out");
    let result = tl_core::runner::run_all(&out, &c, collectors);
    let rows = result
        .files
        .iter()
        .filter(|f| f.path.ends_with("jsonl"))
        .flat_map(|f| {
            fs::read_to_string(out.join(&f.path))
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect::<Vec<Value>>()
        })
        .collect();
    (result, rows)
}
fn record(typ: i16, user: &str, ts: i32) -> Vec<u8> {
    let mut b = vec![0; 384];
    b[..2].copy_from_slice(&typ.to_le_bytes());
    b[44..44 + user.len()].copy_from_slice(user.as_bytes());
    b[76..85].copy_from_slice(b"192.0.2.1");
    b[340..344].copy_from_slice(&ts.to_le_bytes());
    b[344..348].copy_from_slice(&123456i32.to_le_bytes());
    b
}

#[test]
fn utmp_real_layout_rotated_and_damaged_tail() {
    let r = root("utmp");
    let success = (0..6)
        .flat_map(|_| record(7, "alice", 1790000000))
        .collect::<Vec<_>>();
    w(&r, "var/log/wtmp", &success);
    let failed = (0..12)
        .flat_map(|_| record(6, "bad", 1790000001))
        .collect::<Vec<_>>();
    let p = r.join("var/log/btmp.1.gz");
    {
        use std::io::Write;
        let mut z = flate2::write::GzEncoder::new(
            fs::File::create(p).unwrap(),
            flate2::Compression::default(),
        );
        z.write_all(&failed).unwrap();
        z.finish().unwrap();
    }
    w(&r, "var/log/wtmp.2", b"bad");
    let (result, v) = rows(
        &r,
        ctx(&r),
        vec![Box::new(collectors::login::LoginCollector)],
    );
    assert_eq!(
        v.iter()
            .filter(|v| v["type"] == "ln_login.wtmp_session")
            .count(),
        6
    );
    assert_eq!(
        v.iter()
            .filter(|v| v["type"] == "ln_login.btmp_failed")
            .count(),
        12
    );
    assert!(v
        .iter()
        .all(|v| v["ts"].as_str().unwrap().starts_with("2026-09")));
    assert_eq!(result.stats[0].status, Status::Degraded);
}

#[test]
fn history_latest_matching_and_custom_home() {
    let r = root("history");
    w(&r, "etc/passwd", "svc:x:1001:1001::/srv/svc:/bin/bash\n");
    let text = format!("{}#1790000001\nLATEST\n", "#1000000000\nold\n".repeat(5001));
    w(&r, "srv/svc/.bash_history", text);
    let mut c = ctx(&r);
    c.since = Some(1790000000);
    let (_, v) = rows(&r, c, vec![Box::new(collectors::history::HistoryCollector)]);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0]["data"]["line"], "LATEST");
    assert_eq!(v[0]["data"]["user"], "svc");
    assert!(!v[0]["ts"].is_null());
    let text = format!("{}LATEST\n", "old\n".repeat(5001));
    w(&r, "srv/svc/.bash_history", text);
    let (result, v) = rows(
        &r,
        ctx(&r),
        vec![Box::new(collectors::history::HistoryCollector)],
    );
    assert_eq!(v.len(), 5000);
    assert_eq!(v.last().unwrap()["data"]["line"], "LATEST");
    assert_eq!(result.stats[0].status, Status::Degraded);
}

#[test]
fn snapshot_and_dropin_survive_window() {
    let r = root("state");
    w(&r, "etc/passwd", "svc:x:1001:1001::/srv/svc:/bin/bash\n");
    w(&r, "proc/stat", "btime 1700000000\n");
    w(&r, "proc/123/comm", "worker\n");
    w(
        &r,
        "proc/123/stat",
        format!("123 (worker) S 1 {} 100 0\n", vec!["0"; 17].join(" ")),
    );
    w(
        &r,
        "etc/systemd/system/safe.service",
        "[Service]\nExecStart=/usr/bin/safe\n",
    );
    w(
        &r,
        "etc/systemd/system/safe.service.d/override.conf",
        "[Service]\nExecStart=/tmp/evil\n",
    );
    w(
        &r,
        "srv/svc/.config/systemd/user/persist.service",
        "[Service]\nExecStart=/tmp/user\n",
    );
    w(&r, "srv/svc/.ssh/authorized_keys", "ssh-rsa key\n");
    let mut c = ctx(&r);
    c.since = Some(1900000000);
    c.until = Some(1900000001);
    let (_, v) = rows(
        &r,
        c,
        vec![
            Box::new(collectors::process::ProcessCollector),
            Box::new(collectors::service::ServiceCollector),
            Box::new(collectors::authkeys::AuthKeysCollector),
        ],
    );
    assert!(v.iter().any(|v| v["data"]["pid"] == 123));
    assert!(v.iter().any(|v| v["data"]["line"]
        .as_str()
        .is_some_and(|s| s.contains("/tmp/evil"))));
    assert!(v.iter().any(|v| v["data"]["scope"] == "svc"));
    assert!(v.iter().any(|v| v["data"]["key_count"] == 1));
}

#[test]
#[cfg(unix)]
fn raw_config_recursive_components_containers_and_metadata() {
    let r = root("sources");
    let stage = r.join("out");
    fs::create_dir_all(&stage).unwrap();
    for (p, v) in [
        ("etc/nginx/nginx.conf", "main"),
        ("opt/tomcat9/conf/server.xml", "tomcat"),
        ("var/log/nginx/site/access.log.1", "web"),
        ("var/log/mysql/error.log", "mysql"),
        ("etc/redis/redis.conf", "logfile /data/redis/custom.log\n"),
        ("data/redis/custom.log", "redis"),
        ("etc/mongod.conf", "systemLog:\n  path: /data/mongo.log\n"),
        ("data/mongo.log", "mongo"),
        ("var/log/pods/ns_pod_uid/app/0.log", "cri"),
        (
            "var/lib/docker/containers/c/config.v2.json",
            r#"{"Name":"/test","Config":{"Image":"image"}}"#,
        ),
        ("var/lib/docker/containers/c/c-json.log", "docker"),
        (
            "etc/postgresql/16/main/postgresql.conf",
            "data_directory = '/data/pg'\nlog_directory = 'logs'\n",
        ),
        ("data/pg/logs/postgresql.csv", "postgres"),
        ("var/log/mail.log", "mail"),
        ("var/log/vsftpd.log", "ftp"),
    ] {
        w(&r, p, v);
    }
    let c = ctx(&r);
    let cfg = Config::default();
    let mut s = Sources::new(
        &c,
        &stage,
        &stage,
        tl_core::sink::RawBudget::new(cfg.limits.total_raw_bytes),
        &cfg,
    );
    s.defaults(true);
    tl_linux::component_logs::collect(&mut s);
    tl_linux::container_logs::collect(&mut s);
    s.write_metadata(&[]).unwrap();
    for needle in [
        "nginx.conf",
        "server.xml",
        "site/access.log.1",
        "error.log",
        "custom.log",
        "mongo.log",
        "0.log",
        "c-json.log",
        "postgresql.csv",
        "mail.log",
        "vsftpd.log",
        "linux-sources.json",
    ] {
        assert!(
            s.files.iter().any(|f| f.path.contains(needle)),
            "missing {needle}: {:?}",
            s.files.iter().map(|f| &f.path).collect::<Vec<_>>()
        );
    }
    use sha2::Digest;
    for f in s.files {
        let b = fs::read(stage.join(&f.path)).unwrap();
        assert_eq!(format!("{:x}", sha2::Sha256::digest(&b)), f.sha256);
        assert_eq!(b.len() as u64, f.bytes);
    }
}

#[test]
#[cfg(unix)]
fn raw_budget_and_extra_source_exclusion() {
    let r = root("budget");
    let stage = r.join("out");
    fs::create_dir_all(&stage).unwrap();
    w(&r, "data/logs/a.log", "aaaaaa");
    w(&r, "data/logs/b.log", "bbbbbb");
    w(&r, "data/logs/sub/c.log", "cccccc");
    let cfg:Config=serde_json::from_value(json!({"version":1,"limits":{"totalRawBytes":10},"extraSources":[{"id":"custom","kind":"log","paths":["/data/logs"],"recursive":true,"include":["*.log"],"maxBytes":10}]})).unwrap();
    cfg.validate().unwrap();
    let c = ctx(&r);
    let budget = tl_core::sink::RawBudget::new(10);
    let mut s = Sources::new(&c, &stage, &stage, budget.clone(), &cfg);
    s.extras();
    assert!(budget.used() <= 10);
    assert_eq!(s.files.len(), 1);
    assert_eq!(s.stats[0].status, Status::Degraded);
    s.begin("raw_extra");
    s.tree(&stage, "extra/output", 8, &["*".into()], 100, 100, None);
    s.end();
    assert_eq!(s.files.len(), 1);
}

#[test]
#[cfg(unix)]
fn links_permissions_and_bad_output_are_visible() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let r = root("safety");
    let stage = r.join("out");
    fs::create_dir_all(&stage).unwrap();
    w(&r, "etc/nginx/sites-available/site.conf", "safe");
    fs::create_dir_all(r.join("etc/nginx/sites-enabled")).unwrap();
    symlink(
        r.join("etc/nginx/sites-available/site.conf"),
        r.join("etc/nginx/sites-enabled/site.conf"),
    )
    .unwrap();
    w(&r, "secret", "secret");
    symlink(r.join("secret"), r.join("etc/nginx/sites-enabled/bad.conf")).unwrap();
    w(&r, "var/log/audit/audit.log", "audit");
    fs::set_permissions(r.join("var/log/audit"), fs::Permissions::from_mode(0o0)).unwrap();
    let c = ctx(&r);
    let cfg = Config::default();
    let mut s = Sources::new(
        &c,
        &stage,
        &stage,
        tl_core::sink::RawBudget::new(cfg.limits.total_raw_bytes),
        &cfg,
    );
    s.defaults(true);
    // 采集器已读完，立即恢复权限：之后的断言若失败，自动清理才删得掉这个目录
    fs::set_permissions(r.join("var/log/audit"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(s.files.iter().any(|f| f.path.ends_with("site.conf")));
    assert!(!s.files.iter().any(|f| f.path.ends_with("bad.conf")));
    assert!(s.stats.iter().any(|c| c.status == Status::Degraded));
    w(&r, "tmp/README_DECRYPT.txt", "pay");
    let bad = r.join("bad-output");
    fs::write(&bad, "blocked").unwrap();
    let result = tl_core::runner::run_all(
        &bad,
        &c,
        vec![Box::new(collectors::ransom::RansomCollector)],
    );
    assert_eq!(result.stats[0].status, Status::Failed);
    assert_eq!(result.stats[0].items, 0);
}

#[test]
fn utmp_single_record() {
    let b = record(7, "one", 1790000000);
    let rows = tl_linux::sysinfo::parse_wtmp(&b);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ts, 1790000000);
    assert_eq!(rows[0].host, "192.0.2.1");
}

#[test]
fn cli_rejects_bad_config_before_output_and_accepts_negative_offset() {
    let r = root("cli");
    let bad = r.join("bad.json");
    fs::write(&bad, r#"{"version":1,"extraSources":[],"unexpected":true}"#).unwrap();
    let out = r.join("not-created");
    let status = std::process::Command::new(executable())
        .args([
            "--config",
            bad.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(2));
    assert!(!out.exists());
    let status = std::process::Command::new(executable())
        .args([
            "--since",
            "2026-11-17T00:00:00-05:00",
            "--until",
            "2026-11-17T05:00:00Z",
            "--list",
        ])
        .output()
        .unwrap();
    assert!(status.status.success());
    let status = std::process::Command::new(executable())
        .args([
            "--since",
            "2026-11-18T00:00:00Z",
            "--until",
            "2026-11-17T00:00:00Z",
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(2));
    assert!(!out.exists());
}

#[test]
#[cfg(unix)]
fn journal_fallback_and_export_work_through_cli() {
    use std::os::unix::fs::PermissionsExt;
    let r = root("journal-cli");
    let bin = r.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let exe = bin.join("journalctl");
    let records = [
        json!({"SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"1","MESSAGE":"Accepted password for journal_fixture from 192.0.2.241 port 22 ssh2","__REALTIME_TIMESTAMP":"1794873600000000","__CURSOR":"one"}),
        json!({"SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"2","MESSAGE":"Invalid user journal_fixture from 192.0.2.242 port 22","__REALTIME_TIMESTAMP":"1794873601000000","__CURSOR":"two"}),
        json!({"SYSLOG_IDENTIFIER":"sudo","SYSLOG_PID":"3","MESSAGE":"journal_fixture : TTY=pts/0 ; USER=root ; COMMAND=/bin/id","__REALTIME_TIMESTAMP":"1794873602000000","__CURSOR":"three"}),
    ];
    let script=format!("#!/bin/sh\ncase \"$*\" in\n *--output=export*) printf '__CURSOR=fixture\\n__REALTIME_TIMESTAMP=1794873600000000\\nMESSAGE=fixture\\n\\n';;\n *) printf '%s\\n' '{}' '{}' '{}';;\nesac\n",records[0],records[1],records[2]);
    fs::write(&exe, script).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
    let config = r.join("config.json");
    fs::write(&config,json!({"version":1,"disabledSources":["raw_varlog","raw_conf","raw_history","raw_component_logs","raw_container_logs","raw_extra"]}).to_string()).unwrap();
    let output = r.join("out");
    let run = std::process::Command::new(executable())
        .env("PATH", &bin)
        .args([
            "--only",
            "ln_login",
            "--config",
            config.to_str().unwrap(),
            "--out",
            output.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let package = fs::read_dir(&output)
        .unwrap()
        .flatten()
        .find(|e| e.path().extension().is_some_and(|e| e == "zip"))
        .unwrap()
        .path();
    let mut zip = zip::ZipArchive::new(fs::File::open(package).unwrap()).unwrap();
    use std::io::Read;
    let mut log = String::new();
    zip.by_name("events/ln_login.jsonl")
        .unwrap()
        .read_to_string(&mut log)
        .unwrap();
    let rows = log
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v["data"]["user"] == "journal_fixture")
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().any(|v| v["type"] == "ln_login.invalid_user"));
    assert!(rows.iter().any(|v| v["type"] == "ln_login.sudo"));
    let mut export = String::new();
    zip.by_name("raw/journal/local.export")
        .unwrap()
        .read_to_string(&mut export)
        .unwrap();
    assert!(export.ends_with("\n\n"));
    assert!(export.contains("MESSAGE=fixture"));
    let mut meta = String::new();
    zip.by_name("metadata/linux-sources.json")
        .unwrap()
        .read_to_string(&mut meta)
        .unwrap();
    assert!(meta.contains("journal_export_derived"));
}

#[test]
#[cfg(unix)]
fn component_config_include_order_and_datadir_do_not_copy_database_files() {
    let r = root("components-config");
    let out = r.join("out");
    fs::create_dir_all(&out).unwrap();
    w(
        &r,
        "etc/my.cnf",
        "[mysqld]\nlog-error=/data/mysql/old.err\n!include /etc/mysql/final.cnf\n",
    );
    w(
        &r,
        "etc/mysql/final.cnf",
        "datadir=/data/mysql\nlog-error=/data/mysql/final.err\n",
    );
    w(&r, "data/mysql/final.err", "final");
    w(&r, "data/mysql/server.err", "implicit");
    w(&r, "data/mysql/ibdata1", "DATA_NOT_A_LOG");
    w(
        &r,
        "etc/vsftpd.conf",
        "vsftpd_log_file=/data/ftp/custom.log\nxferlog_file=/data/ftp/transfers\n",
    );
    w(&r, "data/ftp/custom.log", "FTP");
    w(&r, "data/ftp/transfers", "XFER");
    let c = ctx(&r);
    let cfg = Config::default();
    let mut s = Sources::new(
        &c,
        &out,
        &out,
        tl_core::sink::RawBudget::new(cfg.limits.total_raw_bytes),
        &cfg,
    );
    tl_linux::component_logs::collect(&mut s);
    for n in ["final.err", "server.err", "custom.log", "transfers"] {
        assert!(s.files.iter().any(|f| f.path.ends_with(n)), "missing {n}");
    }
    assert!(!s.files.iter().any(|f| f.path.contains("ibdata1")));
    assert!(!s
        .details
        .iter()
        .any(|d| d["origin"].as_str().is_some_and(|p| p.ends_with("old.err"))));
}

#[test]
#[cfg(unix)]
fn linked_systemd_unit_content_and_local_time_cli() {
    use std::os::unix::fs::symlink;
    let r = root("linked-unit");
    w(
        &r,
        "opt/example/persist.service",
        "[Service]\nExecStart=/tmp/linked_payload\n",
    );
    fs::create_dir_all(r.join("etc/systemd/system")).unwrap();
    symlink(
        r.join("opt/example/persist.service"),
        r.join("etc/systemd/system/linked.service"),
    )
    .unwrap();
    symlink("/dev/null", r.join("etc/systemd/system/masked.service")).unwrap();
    fs::create_dir_all(r.join("run/user/1000/systemd/units")).unwrap();
    symlink(
        "non-file-invocation",
        r.join("run/user/1000/systemd/units/invocation:test.service"),
    )
    .unwrap();
    let (result, rows) = rows_for_service(&r);
    assert!(result.stats[0]
        .reason
        .as_ref()
        .is_none_or(|s| !s.contains("invocation:")));
    assert!(rows.iter().any(|v| v["data"]["line"]
        .as_str()
        .is_some_and(|s| s.contains("linked_payload"))));
    assert!(rows.iter().any(|v| v["data"]["masked"] == true));
    for (tz, since, until) in [
        (
            "Asia/Shanghai",
            "2026-11-17 00:00:00",
            "2026-11-16T16:00:00Z",
        ),
        (
            "America/New_York",
            "2026-11-17 00:00:00",
            "2026-11-17T05:00:00Z",
        ),
    ] {
        let run = std::process::Command::new(executable())
            .env("TZ", tz)
            .args(["--since", since, "--until", until, "--list"])
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "{tz}: {}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
    let run = std::process::Command::new(executable())
        .env("TZ", "America/New_York")
        .args(["--since", "2026-03-08 02:30:00", "--list"])
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
}
#[cfg(unix)]
fn rows_for_service(r: &Path) -> (tl_core::RunResult, Vec<Value>) {
    let out = r.join("out");
    let result = tl_core::runner::run_all(
        &out,
        &ctx(r),
        vec![Box::new(collectors::service::ServiceCollector)],
    );
    let text = fs::read_to_string(out.join("events/ln_service.jsonl")).unwrap();
    let rows = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (result, rows)
}
