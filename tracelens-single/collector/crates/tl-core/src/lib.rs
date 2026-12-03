//! TLSC（TraceLens Collection Bundle）规范核心库。
//! 采集端（tl-linux / tl-win）产出与平台端（TraceLens tlsc.rs）消费共用此处的
//! 类型码表与 envelope 语义，保证两端同步演进（单一事实源）。

pub mod manifest;
#[cfg(feature = "pack")]
pub mod pack;
pub mod runner;
pub mod safety;
pub mod schema;
pub mod sink;
#[cfg(any(test, feature = "test-util"))]
pub mod testutil;
pub mod timefmt;

pub use manifest::{CollectorStat, FileStat, HostInfo, Manifest, RunInfo, Status, ToolInfo};
pub use runner::{Collector, Ctx, Outcome, RunResult};
pub use safety::is_plain_file;
pub use sink::{Category, ShardWriter};

pub const TOOL_NAME: &str = "tl-collector";
