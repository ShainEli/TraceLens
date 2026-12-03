//! fscan 过滤器集成测试：导入 → 规则命中 → 明细查询 → 规则 CRUD

use tracelens_lib::services::scanner;

const FSCAN_TEXT: &str = r#"
192.168.187.12:22 open
192.168.187.12:80 open
[*] WebTitle http://192.168.187.12:80 [Title: Welcome to nginx]
[*] InfoScan 192.168.187.12:22 [SSH-2.0-OpenSSH_9.6]
[+] http://192.168.187.12:8080 poc-yaml-spring-actuator-heapdump
[+] 192.168.187.30:3306 Mysql:root/123456 弱口令
[+] 192.168.187.30:6379 Redis 未授权访问
{"path": "/actuator/heapdump", "status": 200}
some noise line
"#;

#[test]
fn scanner_pipeline() {
    // scanfilter.db 在 exe 同目录：前后都清理，避免历史残留干扰
    let cleanup = || {
        let p = tracelens_lib::db_dir().join("scanfilter.db");
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute("DELETE FROM scan_result WHERE task_id IN (SELECT id FROM scan_task WHERE task_name LIKE '集成测试%')", []).unwrap();
        c.execute("DELETE FROM scan_task WHERE task_name LIKE '集成测试%'", []).unwrap();
    };
    cleanup();

    let r = scanner::submit("集成测试任务", FSCAN_TEXT).expect("导入失败");
    assert_eq!(r["total"], 10);
    assert!(r["matched"].as_i64().unwrap() >= 4, "应命中：actuator poc / 弱口令 / 未授权 / WebTitle / InfoScan / path 行，实际 {}", r["matched"]);
    let task_id = r["taskId"].as_i64().unwrap();

    // 明细：过滤 "弱口令"
    let d = scanner::task_detail(task_id, 1, 50, "弱口令").unwrap();
    assert_eq!(d["total"], 1);
    let row = &d["data"][0];
    assert!(row["content"].as_str().unwrap().contains("123456"));
    assert_eq!(row["ruleName"], "弱口令/爆破成功");

    // path 抽取：通过自定义关键字规则命中 JSON 行后抽取 path
    let path_rule = scanner::create_rule(&serde_json::json!({
        "ruleName": "测试-path", "ruleType": "keyword", "pattern": "\"path\"", "enabled": true
    }))
    .unwrap();
    let r2 = scanner::submit("集成测试任务2", FSCAN_TEXT).unwrap();
    let d2 = scanner::task_detail(r2["taskId"].as_i64().unwrap(), 1, 50, "actuator").unwrap();
    assert!(d2["data"].as_array().unwrap().iter().any(|x| x["path"].as_str() == Some("/actuator/heapdump")));

    // 任务列表
    let list = scanner::list_tasks(1, 10, "集成测试").unwrap();
    assert_eq!(list["total"], 2);

    // 规则 CRUD：关键字规则命中 → 禁用 → 编辑 → 删除
    let id = scanner::create_rule(&serde_json::json!({
        "ruleName": "测试-noise", "ruleType": "keyword", "pattern": "noise line", "enabled": true
    }))
    .unwrap();
    let r3 = scanner::submit("集成测试任务3", FSCAN_TEXT).unwrap();
    let d3 = scanner::task_detail(r3["taskId"].as_i64().unwrap(), 1, 50, "noise").unwrap();
    assert_eq!(d3["total"], 1);
    scanner::toggle_rule(id, false).unwrap();
    scanner::edit_rule(id, &serde_json::json!({ "ruleName": "测试-noise", "ruleType": "keyword", "pattern": "no such thing", "enabled": false })).unwrap();
    scanner::delete_rule(id).unwrap();
    scanner::delete_rule(path_rule).unwrap();

    // 清理测试任务
    cleanup();
}
