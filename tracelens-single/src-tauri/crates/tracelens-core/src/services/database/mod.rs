//! 数据库日志模块（M16）：Oracle listener/alert 硬解析 + 证据文件保全 → 入库 → 查询/统计 → LLM 研判。
//! 解析器走工厂模式（parsers/mod.rs）：新数据库（MySQL/Redis/MongoDB/PG…）或新场景（挖矿/后门/爆破溯源）
//! 实现 SourceParser 并注册即可接入 上传→识别→解析→入库→统计→研判 全链路。
pub mod analysis;
pub mod db;
pub mod normalize;
pub mod parsers;
pub mod query;
pub mod upload;
