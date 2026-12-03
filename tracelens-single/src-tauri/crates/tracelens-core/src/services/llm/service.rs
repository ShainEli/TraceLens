//! LLM 服务层 —— model.db（llm_platform / llm_config 表）

use rusqlite::Connection;

pub struct PlatformConfig {
    pub platform_name: String,
    pub api_key: String,
    pub base_url: String,
    pub model: String,
}

fn open() -> rusqlite::Result<Connection> {
    let p = crate::db_dir().join("model.db");
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let conn = Connection::open(&p)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS llm_platform (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            platform_name TEXT NOT NULL,
            api_key TEXT,
            base_url TEXT,
            model TEXT,
            secret_key TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(platform_name)
        );
        CREATE TABLE IF NOT EXISTS llm_config (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL UNIQUE,
            value TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );",
    )?;
    Ok(conn)
}

/// 供其他服务（如威胁情报）访问 model.db
pub fn open_model_db() -> rusqlite::Result<Connection> {
    open()
}

/// reqwest 客户端构造：LLM 走严格校验；内网自签 TI 网关可显式开启 insecure
/// GA-B2：连接超时 10s + 禁跟随重定向（TI 网关带 bearer_auth，3xx 挪主机不跟随、显式报错）
pub fn client_http_builder(insecure: bool) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .connect_timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none());
    if insecure {
        b = b.danger_accept_invalid_certs(true);
    }
    Ok(b.build()?)
}

pub fn ensure_db() -> rusqlite::Result<()> {
    open().map(|_| ())
}

pub fn all_platforms() -> rusqlite::Result<Vec<PlatformConfig>> {
    let conn = open()?;
    let mut stmt = conn.prepare("SELECT platform_name, api_key, base_url, model FROM llm_platform")?;
    let rows = stmt
        .query_map([], |r| {
            Ok(PlatformConfig {
                platform_name: r.get(0)?,
                api_key: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                base_url: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                model: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// 按平台名取配置（自动研判时前端传 modelType = 平台名）
pub fn platform_by_name(name: &str) -> rusqlite::Result<Option<PlatformConfig>> {
    let conn = open()?;
    let mut stmt =
        conn.prepare("SELECT platform_name, api_key, base_url, model FROM llm_platform WHERE platform_name=?1")?;
    let mut rows = stmt.query_map([name], |r| {
        Ok(PlatformConfig {
            platform_name: r.get(0)?,
            api_key: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
            base_url: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            model: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        })
    })?;
    match rows.next() {
        Some(r) => Ok(Some(r?)),
        None => Ok(None),
    }
}

pub fn save_config(config: &serde_json::Value) -> rusqlite::Result<()> {
    let conn = open()?;
    if let Some(platforms) = config["platforms"].as_array() {
        for p in platforms {
            // SEC-03 约定：apiKey 留空 = 保持原值（前端编辑时不再回传明文，见 get_all_platforms 掩码）
            conn.execute(
                "INSERT INTO llm_platform (platform_name, api_key, base_url, model)
                 VALUES (?1,?2,?3,?4)
                 ON CONFLICT(platform_name) DO UPDATE SET
                    api_key=CASE WHEN ?2='' THEN llm_platform.api_key ELSE ?2 END,
                    base_url=?3, model=?4, updated_at=CURRENT_TIMESTAMP",
                rusqlite::params![
                    p["platformName"].as_str().unwrap_or(""),
                    p["apiKey"].as_str().unwrap_or(""),
                    p["baseUrl"].as_str().unwrap_or(""),
                    p["model"].as_str().unwrap_or(""),
                ],
            )?;
        }
    }
    if let Some(kv) = config["extra"].as_object() {
        for (k, v) in kv {
            // GA-B4：ti_* 为 TI 专属键（save_ti_config 单独写），前端 extra 不得越权覆盖 TI 端点与密钥
            if k.starts_with("ti_") {
                continue;
            }
            conn.execute(
                "INSERT INTO llm_config (key, value) VALUES (?1,?2)
                 ON CONFLICT(key) DO UPDATE SET value=?2, updated_at=CURRENT_TIMESTAMP",
                rusqlite::params![k, v.to_string()],
            )?;
        }
    }
    Ok(())
}

pub fn load_config() -> rusqlite::Result<serde_json::Value> {
    let conn = open()?;
    let mut cfg = serde_json::json!({});
    {
        let mut stmt = conn.prepare("SELECT platform_name, api_key, base_url, model FROM llm_platform")?;
        let platforms: Vec<_> = stmt
            .query_map([], |r| {
                Ok(serde_json::json!({
                    "platformName": r.get::<_, String>(0)?,
                    "apiKey": r.get::<_, Option<String>>(1)?,
                    "baseUrl": r.get::<_, Option<String>>(2)?,
                    "model": r.get::<_, Option<String>>(3)?,
                }))
            })?
            .collect::<Result<_, _>>()?;
        cfg["platforms"] = serde_json::Value::Array(platforms);
    }
    Ok(cfg)
}

pub fn delete_platform(name: &str) -> rusqlite::Result<()> {
    let conn = open()?;
    conn.execute("DELETE FROM llm_platform WHERE platform_name=?1", [name])?;
    Ok(())
}
