pub mod analysis;
pub mod collector_json;
pub mod db;
pub mod evtx_service;
pub mod query;
pub mod upload;
pub mod artifacts;
pub mod host_summary;
pub mod normalize;

use std::{borrow::Cow, path::Path};

fn evidence_root(batch_dir: &Path) -> Cow<'_, Path> {
    // The parser publishes its output manifest above the original collection files.
    super::snapshot::parser_evidence_root(batch_dir, "windows", "windows.ndjson")
}

#[cfg(test)]
mod tests {
    use super::{artifacts, host_summary};
    use serde_json::json;
    use std::{fs, path::Path};

    fn write(root: &Path, relative: &str, body: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn parser_manifest(root: &Path) {
        write(
            root,
            "manifest.json",
            r#"{"schemaVersion":1,"module":"windows","eventsFile":"windows.ndjson"}"#,
        );
    }

    #[test]
    fn inspection_reads_both_tlsc_layouts() {
        let temp = std::env::temp_dir().join(format!("tl-inspection-{}", uuid::Uuid::new_v4()));
        let _guard_temp = crate::testutil::TempRoot::adopt(temp.clone());
        let desktop = temp.join("desktop");
        let spring = temp.join("spring");
        parser_manifest(&spring);
        for (batch, evidence) in [
            (&spring, spring.join("evidence")),
            (&desktop, desktop.clone()),
        ] {
            write(
                &evidence,
                "manifest.json",
                r#"{"spec":"tlsc/1","collectors":[{"id":"win_ransom","status":"empty","items":0}],"files":[{"path":"snapshots/sys_service.jsonl"}]}"#,
            );
            write(
                &evidence,
                "snapshots/sys_info.jsonl",
                r#"{"type":"sys_info.report","data":{"hostname":"HOST01"}}"#,
            );
            write(
                &evidence,
                "events/win_user_check.jsonl",
                r#"{"type":"win_user_check.account","data":{"user":"analyst","role":"admin"}}"#,
            );
            write(
                &evidence,
                "snapshots/sys_netstat.jsonl",
                concat!(
                    r#"{"type":"sys_netstat.conn","data":{"image":"Client.exe","pid":42}}"#,
                    "\n",
                    r#"{"type":"sys_netstat.conn","data":{"image":"Client2.exe","pid":43}}"#,
                    "\n",
                    r#"{"type":"sys_netstat.conn","data":{"image":"Other.exe","pid":44}}"#,
                ),
            );
            write(
                &evidence,
                "snapshots/sys_process.jsonl",
                concat!(
                    r#"{"type":"sys_process.proc","data":{"pid":42,"name":"Client.exe"}}"#,
                    "\n",
                    r#"{"type":"sys_process.proc","data":{"pid":43,"ppid":42,"name":"Client2.exe"}}"#,
                ),
            );

            let host = host_summary::summarize(batch).unwrap();
            assert_eq!(host["source"], "tlsc");
            assert_eq!(host["hostname"], "HOST01");
            assert_eq!(host["users"][0]["name"], "analyst");

            let connections = artifacts::list(batch, "network", 2, 1, "cLIENT").unwrap();
            assert_eq!(connections["total"], 2);
            assert_eq!(connections["data"][0]["PID"], 43);
            assert_eq!(connections["file"], "snapshots/sys_netstat.jsonl");

            let tree = artifacts::process_tree(batch).unwrap();
            assert_eq!(tree["total"], 2);
            assert_eq!(tree["roots"], 1);
            assert_eq!(tree["nodes"][1]["ppid"], 42);

            let ransom = artifacts::list(batch, "ransom", 1, 20, "").unwrap();
            assert_eq!(ransom["total"], 0);
            assert_eq!(ransom["data"], json!([]));
            let unavailable = artifacts::list(batch, "browser", 1, 20, "").unwrap_err();
            assert!(unavailable.to_string().contains("该采集包可能不含此快照"));
            let missing = artifacts::list(batch, "service", 1, 20, "").unwrap_err();
            assert!(missing.to_string().contains("采集清单"));
            write(&evidence, "snapshots/sys_service.jsonl", "invalid JSONL");
            let corrupt = artifacts::list(batch, "service", 1, 20, "").unwrap_err();
            assert!(corrupt.to_string().contains("解析"));
        }
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn inspection_reads_both_legacy_layouts() {
        let temp = std::env::temp_dir().join(format!("tl-inspection-{}", uuid::Uuid::new_v4()));
        let _guard_temp = crate::testutil::TempRoot::adopt(temp.clone());
        let desktop = temp.join("desktop");
        let spring = temp.join("spring");
        parser_manifest(&spring);
        for (batch, evidence) in [
            (&spring, spring.join("evidence")),
            (&desktop, desktop.clone()),
        ] {
            write(
                &evidence,
                "host/collection/SystemInformation.json",
                r#"{"SystemInformation":[{"ComputerName":"OLDHOST"}]}"#,
            );
            write(
                &evidence,
                "host/collection/network_connections.json",
                r#"{"NetworkConnections":[{"ProcessName":"Legacy.exe"}]}"#,
            );
            write(
                &evidence,
                "host/collection/process_info.json",
                r#"{"ProcessInfo":[{"PID":1,"Name":"Legacy.exe"}]}"#,
            );

            let host = host_summary::summarize(batch).unwrap();
            assert_eq!(host["source"], "legacy");
            assert_eq!(host["hostname"], "OLDHOST");
            assert_eq!(
                artifacts::list(batch, "network", 1, 20, "legacy").unwrap()["total"],
                1
            );
            assert_eq!(artifacts::process_tree(batch).unwrap()["total"], 1);
            assert_eq!(
                artifacts::list(batch, "ransom", 1, 20, "").unwrap()["available"],
                false
            );
        }
        fs::remove_dir_all(temp).unwrap();
    }
}
