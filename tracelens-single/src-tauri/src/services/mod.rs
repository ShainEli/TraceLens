//! 桌面 app 服务门面：tracelens-core 全量再导出 + 桌面专属事件适配器。
//! core 内不得出现 Tauri 依赖；emit（AppHandle 主线程投递）仅存在于 app 侧，
//! 经 [`crate::services::EventSink`]（core 定义）注入给 core 服务。
pub mod emit;
pub use tracelens_core::services::*;
