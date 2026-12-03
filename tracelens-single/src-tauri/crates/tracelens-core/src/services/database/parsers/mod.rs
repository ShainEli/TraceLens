//! 数据库/组件日志解析器工厂（M16 工厂模式扩展点）。
//! 扩展方式：为新数据库或新场景（挖矿/后门/爆破溯源）实现 [`SourceParser`]，
//! 并在 [`registry`] 注册——上传编排会自动按 `detect` 认领文件并走该解析器入库；
//! 未被认领的文件走证据文件登记（evidence_file，保全+全文可检索）。

mod ftp;
mod mongodb;
mod mysql;
mod oracle;
mod postgres;
mod redis;
mod smtp;

use serde::Serialize;
use std::sync::OnceLock;

/// 统一事件模型（对齐 linux_event 风格；source/kind 维度为后续 MySQL/Redis 等同族扩展预留）
#[derive(Debug, Clone, Serialize)]
pub struct DatabaseEvent {
    /// 源标识：oracle_listener / oracle_alert / evidence / mysql_general / mysql_error / postgresql / redis_log / redis_aof / mongodb_log / mongodb_audit / vsftpd / postfix
    pub source: String,
    /// listener_connect / listener_error / alert_ora / evidence_file / connect / auth_failed / query / statement / connection / event / warn / command
    pub kind: String,
    /// unix 秒（无时间线索时为 0）
    pub time: i64,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    pub user: Option<String>,
    /// 客户端程序（CONNECT_DATA CID.PROGRAM）——扫描器/脚本识别的核心字段
    pub program: Option<String>,
    /// 服务名（SERVICE_NAME；MySQL/PG 为库名）
    pub service: Option<String>,
    /// 原始行/证据内容（证据保全，截断后入库）
    pub content: String,
    /// 人读摘要（含 retcode→失败含义映射）
    pub summary: String,
}

pub trait SourceParser: Send + Sync {
    /// 源标识（存 database_event.source）
    fn source(&self) -> &'static str;
    /// 展示名
    fn name(&self) -> &'static str;
    /// 文件认领：按文件名与解码样本判断（先具体后宽泛，注册顺序即优先级）
    fn detect(&self, fname: &str, sample: &str) -> bool;
    /// 逐文件解析（行迭代器——GA-D1/R2 流式：免单文件整集驻留；解析器为顺序状态机）
    fn parse(&self, fname: &str, lines: &mut dyn Iterator<Item = String>) -> Vec<DatabaseEvent>;
}

/// 解析器注册表（新增数据库/场景在此追加一行；注册顺序即优先级，先具体后宽泛）
fn registry() -> &'static Vec<Box<dyn SourceParser>> {
    static REG: OnceLock<Vec<Box<dyn SourceParser>>> = OnceLock::new();
    REG.get_or_init(|| {
        vec![
            Box::new(oracle::ListenerParser),
            Box::new(oracle::AlertParser),
            Box::new(mysql::GeneralParser),
            Box::new(mysql::ErrorParser),
            Box::new(postgres::PostgresParser),
            Box::new(redis::RedisLogParser),
            Box::new(redis::RedisAofParser),
            Box::new(mongodb::MongoLogParser),
            Box::new(mongodb::MongoAuditParser),
            Box::new(ftp::VsftpdParser),
            Box::new(smtp::PostfixParser),
        ]
    })
}

/// 工厂入口：取第一个认领该文件的解析器
pub fn pick(fname: &str, sample: &str) -> Option<&'static dyn SourceParser> {
    registry().iter().map(|b| b.as_ref()).find(|p| p.detect(fname, sample))
}

/// 跨模块路由探测：目录内是否存在数据库解析器认领的日志（误传到 Windows/Linux/中间件页的
/// 数据库日志转数据库管线解析）。每文件取前 256KB 样本（与上传认领同口径），跳过
/// evtx/TLSC 保留文件；≤200 文件、单文件 ≥8 字节才判定。
pub fn database_claim(dir: &std::path::Path) -> bool {
    const SAMPLE: u64 = 256 * 1024;
    for entry in walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .take(200)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".evtx") || name == "manifest.json" || name.ends_with(".db") {
            continue;
        }
        let Ok(mut f) = std::fs::File::open(entry.path()) else { continue };
        use std::io::Read;
        let mut buf = Vec::with_capacity(8192);
        if f.by_ref().take(SAMPLE).read_to_end(&mut buf).is_err() || buf.len() < 8 {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        let sample = crate::services::middleware::detector::decode_bytes(&buf);
        if pick(&fname, &sample).is_some() {
            return true;
        }
    }
    false
}

/// 已注册解析器清单（meta 记录用）
pub fn names() -> Vec<(&'static str, &'static str)> {
    registry().iter().map(|p| (p.source(), p.name())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factory_dispatches_by_signature() {
        let listener = "listener.log";
        let sample = "19-OCT-2026 16:57:31 * (CONNECT_DATA=(SERVICE_NAME=orcl)) * establish * orcl * 0";
        assert_eq!(pick(listener, sample).map(|p| p.source()), Some("oracle_listener"));
        // 文件名不明显时按内容认领
        assert_eq!(pick("trace1.log", sample).map(|p| p.source()), Some("oracle_listener"));
        // alert：文件名前缀或 ORA- 特征（且非 listener）
        assert_eq!(pick("alert_orcl.log", "ORA-00600: internal error").map(|p| p.source()), Some("oracle_alert"));
        assert_eq!(pick("x.log", "TNS-12514 ORA-00108").map(|p| p.source()), Some("oracle_alert"));
        // 均不认领 → None（走证据文件登记）
        assert!(pick("readme.txt", "hello world 123").is_none());
    }

    #[test]
    fn factory_dispatches_d1_parsers() {
        // MySQL general：id 右对齐 → " Query\t"（字面 \tQuery\t 永不匹配，D1 实测教训）
        let g = "Time  Id Command\n2026-01-01T00:00:00Z\t  1 Query\tSELECT 1";
        assert_eq!(pick("general.log", g).map(|p| p.source()), Some("mysql_general"));
        assert_eq!(pick("x.log", g).map(|p| p.source()), Some("mysql_general"));
        // MySQL error：[MY-xxxxx] 签名
        let e = "2026-01-01T00:00:00Z 0 [System] [MY-010116] [Server] starting";
        assert_eq!(pick("error.log", e).map(|p| p.source()), Some("mysql_error"));
        assert_eq!(pick("x.log", e).map(|p| p.source()), Some("mysql_error"));
        // PostgreSQL：`LEVEL:␣␣` 双空格锚定
        let pg = "2026-01-01 00:00:00.000 UTC [1] 172.20.0.66 postgres@postgres LOG:  statement: SELECT 1";
        assert_eq!(pick("postgresql.log", pg).map(|p| p.source()), Some("postgresql"));
        assert_eq!(pick("x.log", pg).map(|p| p.source()), Some("postgresql"));
        // Redis 日志 / AOF（RESP 帧流）
        let rl = "1:C 24 Oct 2026 10:13:29.392 * Redis version=7.4.11";
        assert_eq!(pick("redis.log", rl).map(|p| p.source()), Some("redis_log"));
        let aof = "*2\r\n$6\r\nSELECT\r\n$1\r\n0\r\n";
        assert_eq!(pick("appendonly.aof.1.incr.aof", aof).map(|p| p.source()), Some("redis_aof"));
        assert_eq!(pick("appendonly.aof.manifest", "file appendonly.aof.1.base.rdb seq 1 type b").map(|p| p.source()), None);
    }

    #[test]
    fn factory_dispatches_m19_parsers() {
        // MongoDB mongod.log / audit
        let md = r#"{"t":{"$date":"2026-10-25T02:00:00.123+00:00"},"s":"I","c":"NETWORK","id":22943,"ctx":"listener","msg":"connection accepted","attr":{"remote":"1.2.3.4:5"}}"#;
        assert_eq!(pick("mongod.log", md).map(|p| p.source()), Some("mongodb_log"));
        assert_eq!(pick("x.log", md).map(|p| p.source()), Some("mongodb_log"));
        let audit = r#"{"atype":"authenticate","ts":{"$date":"2026-10-25T02:00:01.000+00:00"},"remote":{"ip":"1.2.3.4"}}"#;
        assert_eq!(pick("audit.log", audit).map(|p| p.source()), Some("mongodb_audit"));
        // vsftpd
        let vs = "Sun Oct 25 18:00:01 2026 [pid 9] [ftpuser] FAIL LOGIN: Client \"172.20.0.66\"";
        assert_eq!(pick("vsftpd.log", vs).map(|p| p.source()), Some("vsftpd"));
        assert_eq!(pick("x.log", vs).map(|p| p.source()), Some("vsftpd"));
        // postfix
        let pf = "Oct 25 18:00:02 mail postfix/smtpd[100]: warning: h[1.2.3.4]: SASL LOGIN authentication failed";
        assert_eq!(pick("mail.log", pf).map(|p| p.source()), Some("postfix"));
        assert_eq!(pick("x.log", pf).map(|p| p.source()), Some("postfix"));
    }

    /// 跨模块路由探测：目录含数据库日志即认领；普通中间件访问日志不误抢
    #[test]
    fn database_claim_dir_level() {
        let dir = std::env::temp_dir().join(format!("tl_db_claim_{}", std::process::id()));
        let _guard_dir = crate::testutil::TempRoot::adopt(dir.clone());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!database_claim(&dir), "空目录不认领");
        std::fs::write(
            dir.join("access.log"),
            "1.2.3.4 - - [25/Oct/2026:10:00:00 +0800] \"GET / HTTP/1.1\" 200 612",
        )
        .unwrap();
        assert!(!database_claim(&dir), "普通访问日志不认领");
        std::fs::write(
            dir.join("listener.log"),
            "19-OCT-2026 16:57:31 * (CONNECT_DATA=(SERVICE_NAME=orcl)) * establish * orcl * 0",
        )
        .unwrap();
        assert!(database_claim(&dir), "目录含数据库日志即认领");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
