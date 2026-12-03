//! config.db 规则库 —— 内置 6 条系统默认中间件解析规则
//! （nginx/tomcat/apache(含中文月份)/iis 的标准访问日志格式）

use rusqlite::Connection;

pub fn open() -> rusqlite::Result<Connection> {
    let p = crate::db_dir().join("config.db");
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let conn = Connection::open(&p)?;
    // GA-C2：写并发等待（与 trace_rule 共库，规则编辑与溯源打标载入并发时不再立刻 SQLITE_BUSY）
    conn.execute_batch("PRAGMA busy_timeout=10000;")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS middleware_rule (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            name            TEXT    NOT NULL UNIQUE,
            middleware_type TEXT    NOT NULL,
            pattern         TEXT    NOT NULL,
            field_map       TEXT    NOT NULL DEFAULT '{}',
            time_format     TEXT    NOT NULL DEFAULT 'none',
            detect_keyword  TEXT,
            priority        INTEGER NOT NULL DEFAULT 100,
            enabled         INTEGER NOT NULL DEFAULT 1,
            is_system       INTEGER NOT NULL DEFAULT 0,
            description     TEXT,
            created_at      TEXT    NOT NULL,
            updated_at      TEXT    NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_mrule_enabled_pri ON middleware_rule(enabled, priority ASC);",
    )?;
    Ok(conn)
}

pub fn ensure_db() -> rusqlite::Result<()> {
    let conn = open()?;
    migrate(&conn)?;
    log::info!("config.db 已就绪：{:?}", crate::db_dir().join("config.db"));
    Ok(())
}

/// (名称, 中间件类型, 正则, 时间格式, 探测关键字, 优先级, 描述)
/// uri 组 `[^"]+?` 非贪婪吃到引号内最近的 ` HTTP/`：接受绝对 URI（http://…，恰为扫描器流量）
/// 与未编码空格 URI（注入 payload 常见，实测 nginx 包 365 行攻击流量曾被 `[^"\s]+` 丢弃）；无尾部 `$`（逐行探测下锚定无意义）。
/// 第三字段（remote_user）放宽为 `(?P<user>\S+)`：设备爆破流量常见 `- admin` 等非 `-` 用户名
/// （ident 第二字段仍锚定 `-`，vhost 端口前缀不会被误当 source_ip）；method 放宽大小写（畸形客户端小写 post）。
/// 分隔符一律 `\s+`：自定义 log_format 的空值变量（如 $gzip_ratio）会输出空串、在行内留下连续空格空槽，
/// 字面单空格分隔会整批失配（实测 access(1).zip 188k 行 0 入库）；引号内 referer/UA 用 `[^"]*` 原样保留不受影响。
/// 引号后 `(?:\S*\D\S*\s+)?` 可选段容让请求与状态码之间的自定义 token（如 $http_host 域名、
/// $gzip_ratio 小数；健康检查 HTTP/1.0 无 Host 头时为空即空槽）——token 须含非数字字符，
/// 纯 3 位数字的 status/response_size 不会被误吃，Tomcat 双尺寸行仍由 Tomcat 规则认领。
const DEFAULT_RULES: &[(&str, &str, &str, &str, Option<&str>, i64, &str)] = &[
    ("Nginx Combined", "nginx",
     r#"^(?P<source_ip>\S+)\s+-\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Za-z]+)\s+(?P<uri>[^"]+?)\s+HTTP/\d+\.\d+"\s+(?:\S*\D\S*\s+)?(?P<status>\d{3})\s+(?P<response_size>\d+|-)\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)""#,
     "combined", None, 1, "nginx combined：IP 时间 方法 URI 状态 响应大小 Referer UA（Apache combined 同构，由本规则代收；容忍空值变量空槽与尾部自定义字段）"),
    ("Tomcat Combined", "tomcat",
     r#"^(?P<source_ip>[\d.:a-fA-F]+)\s+-\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Za-z]+)\s+(?P<uri>[^"]+?)\s+HTTP/\d+\.\d+"\s+(?:\S*\D\S*\s+)?(?P<status>\d{3})\s+(?P<response_size>\d+|-)\s+(?P<request_size>\d+|-)\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)""#,
     "combined", Some("catalina"), 2, "tomcat combined：含请求/响应大小（缺省记为 -）"),
    ("Apache Common", "apache",
     r#"^(?P<source_ip>\S+)\s+-\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Za-z]+)\s+(?P<uri>[^"]+?)\s+HTTP/\d+\.\d+"\s+(?:\S*\D\S*\s+)?(?P<status>\d{3})\s+(?P<response_size>\d+|-)"#,
     "combined", None, 3, "apache common：无 Referer/UA（WebLogic access.log 同构格式由本规则代收）"),
    ("Apache/Tomcat vhost 前缀", "apache",
     r#"^\S+:\d+\s+(?P<source_ip>\S+)\s+-\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Za-z]+)\s+(?P<uri>[^"]+?)\s+HTTP/\d+\.\d+"\s+(?:\S*\D\S*\s+)?(?P<status>\d{3})\s+(?P<response_size>\d+|-)(\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?"#,
     "combined", None, 3, "vhost %v:%p 前缀格式（common 与 combined 兼容），前缀组不入库"),
    ("Apache Common (中文月份)", "apache",
     r#"^(?P<source_ip>\S+)\s+-\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Za-z]+)\s+(?P<uri>[^"]+?)\s+HTTP/\d+\.\d+"\s+(?:\S*\D\S*\s+)?(?P<status>\d{3})\s+(?P<response_size>\d+|-)"#,
     "chinese_combined", Some("六月"), 3, "apache common（中文月份）：chinese_combined，关键字轮优先选中"),
    ("IIS W3C（动态列）", "iis",
     r#"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} "#,
     "iis_w3c", Some("#Fields:"), 4, "IIS W3C：按 #Fields: 指令动态建列映射（适配各版本列序/缺列，取代写死正则）"),
    ("JSON 访问日志", "json",
     r#"^\{.*"(request|method|uri|path|url|RequestMethod|RequestPath|ClientHost)""#,
     "json_access", None, 5, "JSON 行访问日志（nginx escape=json / k8s ingress / Traefik）：结构化键别名映射入库存查；时间不可解析行跳过；探测样本 JSON 行占多数才认领（防混排误抢）"),
    ("结构化 KV 访问日志", "kv",
     r#"(?i)(src_ip|remote_addr|client_ip)="[^"]*".*\b(status|http_method|request_method)="[^"]*""#,
     "kv_access", None, 5, "A-16：结构化 key=\"value\" 访问日志（Splunk / 部分 nginx 导出：src_ip/http_method/uri_path/status/http_user_agent）；键别名映射入库；指纹不足/时间不可解析行跳过"),
    // ---- A6.3：数据库/缓存服务日志规则（非访问日志，按行独立解析；消息文本落 URI 列存查）----
    ("MySQL 错误日志", "mysql",
     r#"^(?P<time>\d{4}-\d{2}-\d{2}T[\d:.]+Z?)(?:\s+\d+)?\s+\[(?P<level>\w+)\][^@]*(?:@'?(?P<source_ip>[\d.]+)'?)?(?P<uri>.*)$"#,
     "none", Some("[Note] [Warning]"), 6, "MySQL 8 错误日志（ISO8601 时间戳；Access denied 等连接类事件携带客户端 IP；慢查询日志时间与 IP 跨行分离，非本引擎能力，走错误日志抽取）"),
    ("PostgreSQL 标准日志", "postgresql",
     r#"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})[.\d]*\s+\S+\s+\[\d+\]\s+\w+:\s*(?:.*?host=(?P<source_ip>[\d.]+).*?)?(?P<uri>.*)$"#,
     "none", Some("LOG:"), 7, "PostgreSQL stderr 日志（log_line_prefix 默认；connection received/host= 行携带客户端 IP）"),
    ("Redis 日志", "redis",
     r#"^\d+:[MSCX] (?P<time>\d{2} \w{3} \d{4} \d{2}:\d{2}:\d{2})\.\d+\s*[#*.\-]?\s*(?P<uri>.*)$"#,
     "none", None, 8, "Redis 服务日志（pid:角色 时间 级别#*. 消息；连接类事件含客户端地址）"),
];

pub(crate) fn builtin_rules() -> Vec<super::parser::MatchedRule> {
    let mut rules: Vec<_> = DEFAULT_RULES.iter().enumerate().map(
        |(index, &(name, middleware_type, pattern, time_format, keyword, priority, _))| {
            super::parser::MatchedRule {
                id: index as i64 + 1,
                name: name.into(),
                middleware_type: middleware_type.into(),
                pattern: pattern.into(),
                field_map: "{}".into(),
                time_format: time_format.into(),
                detect_keyword: keyword.map(str::to_owned),
                priority,
                enabled: true,
            }
        },
    ).collect();
    rules.sort_by_key(|rule| rule.priority);
    rules
}

/// 建库种子 + 已装机增量迁移（幂等）：
/// ① INSERT OR IGNORE 全部系统规则（新装机种子、已装机补齐新规则如 W3C 动态列）；
/// ② 按名覆盖系统规则 pattern 为最新版——旧 pattern 为实测死规则/丢数据（`$` 锚定、uri 不收绝对 URI、
///    IIS 尾部 `...` 通配吃掉状态码），覆盖利大于弊（明示取舍）；用户自定义 is_system=0 规则永不触碰；
/// ③ 禁用两条旧 IIS 写死正则规则（从未可用）。
fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    let now = chrono::Local::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    for (name, ty, pattern, tf, kw, pri, desc) in DEFAULT_RULES {
        conn.execute(
            "INSERT OR IGNORE INTO middleware_rule
             (name, middleware_type, pattern, field_map, time_format, detect_keyword, priority, enabled, is_system, description, created_at, updated_at)
             VALUES (?1,?2,?3,'{}',?4,?5,?6,1,1,?7,?8,?8)",
            rusqlite::params![name, ty, pattern, tf, kw, pri, desc, now],
        )?;
        conn.execute(
            // GA-D9：仅覆盖用户未改过的系统规则（updated_at=created_at 即从未编辑）——
            // 此前按名覆盖 pattern 会把用户的正则修正悄悄回滚成种子版
            "UPDATE middleware_rule SET pattern=?2, updated_at=?3
             WHERE name=?1 AND is_system=1 AND updated_at = created_at",
            rusqlite::params![name, pattern, now],
        )?;
    }
    conn.execute(
        "UPDATE middleware_rule SET enabled=0, updated_at=?1
         WHERE name IN ('IIS 8/10 W3C','IIS 7 W3C') AND is_system=1",
        rusqlite::params![now],
    )?;
    Ok(())
}

pub fn list(page: i64, per_page: i64, q: &str) -> rusqlite::Result<serde_json::Value> {
    let conn = open()?;
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM middleware_rule WHERE name LIKE ?1 ESCAPE '\\'",
        rusqlite::params![crate::services::fts::like_pattern(q)],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT id, name, middleware_type, pattern, field_map, time_format, detect_keyword, priority, enabled, is_system, description
         FROM middleware_rule WHERE name LIKE ?1 ESCAPE '\\' ORDER BY priority ASC LIMIT ?2 OFFSET ?3",
    )?;
    let rows = stmt
        .query_map(
            rusqlite::params![crate::services::fts::like_pattern(q), per_page, (page - 1) * per_page],
            |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
                    "middlewareType": r.get::<_, String>(2)?, "pattern": r.get::<_, String>(3)?,
                    "fieldMap": r.get::<_, String>(4)?, "timeFormat": r.get::<_, String>(5)?,
                    "detectKeyword": r.get::<_, Option<String>>(6)?, "priority": r.get::<_, i64>(7)?,
                    "enabled": r.get::<_, i64>(8)? != 0, "isSystem": r.get::<_, i64>(9)? != 0,
                    "description": r.get::<_, Option<String>>(10)?,
                }))
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(serde_json::json!({ "total": total, "data": rows }))
}

pub fn create(rule: &serde_json::Value) -> rusqlite::Result<i64> {
    let conn = open()?;
    let now = chrono::Local::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    conn.execute(
        "INSERT INTO middleware_rule (name, middleware_type, pattern, field_map, time_format, detect_keyword, priority, enabled, is_system, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,0,?9,?9)",
        rusqlite::params![
            rule["name"].as_str().unwrap_or(""),
            rule["middlewareType"].as_str().unwrap_or(""),
            rule["pattern"].as_str().unwrap_or(""),
            rule["fieldMap"].as_str().unwrap_or("{}"),
            rule["timeFormat"].as_str().unwrap_or("none"),
            rule["detectKeyword"].as_str(),
            rule["priority"].as_i64().unwrap_or(100),
            rule["enabled"].as_bool().unwrap_or(true) as i64,
            now,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn edit(id: i64, rule: &serde_json::Value) -> rusqlite::Result<()> {
    let conn = open()?;
    let now = chrono::Local::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    conn.execute(
        "UPDATE middleware_rule SET name=?1, middleware_type=?2, pattern=?3, field_map=?4, time_format=?5, detect_keyword=?6, priority=?7, enabled=?8, updated_at=?9 WHERE id=?10",
        rusqlite::params![
            rule["name"].as_str().unwrap_or(""),
            rule["middlewareType"].as_str().unwrap_or(""),
            rule["pattern"].as_str().unwrap_or(""),
            rule["fieldMap"].as_str().unwrap_or("{}"),
            rule["timeFormat"].as_str().unwrap_or("none"),
            rule["detectKeyword"].as_str(),
            rule["priority"].as_i64().unwrap_or(100),
            rule["enabled"].as_bool().unwrap_or(true) as i64,
            now,
            id,
        ],
    )?;
    Ok(())
}

pub fn delete(id: i64) -> rusqlite::Result<()> {
    let conn = open()?;
    let is_system: i64 =
        conn.query_row("SELECT is_system FROM middleware_rule WHERE id=?1", [id], |r| r.get(0))?;
    if is_system == 1 {
        return Err(rusqlite::Error::InvalidParameterName(
            "系统规则不可删除（可禁用或编辑）".into(),
        ));
    }
    conn.execute("DELETE FROM middleware_rule WHERE id=?1", [id])?;
    Ok(())
}

pub fn toggle(id: i64, enabled: bool) -> rusqlite::Result<()> {
    let conn = open()?;
    let now = chrono::Local::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    conn.execute(
        "UPDATE middleware_rule SET enabled=?1, updated_at=?2 WHERE id=?3",
        rusqlite::params![enabled as i64, now, id],
    )?;
    Ok(())
}
