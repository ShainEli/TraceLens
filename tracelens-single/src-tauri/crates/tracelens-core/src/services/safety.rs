//! 路径与输入安全单一事实源（审计 R1）。
//! 此前「批次 ID 白名单」散在 6 个命令层 batch_dir + 2 个服务层校验、「zip 条目名校验」
//! 在 archive/batch_meta 各一套——同一约束多处手写必然漂移（SEC-01 即为反例），
//! 收敛到本模块，各处只做薄包装。copy_limited 仍属 middleware/archive（唯一消费者）。

use std::path::{Component, Path, PathBuf};

/// 批次 ID 白名单：非空、≤64、ASCII 字母数字与连字符（批次 ID 直接拼进批次目录路径，防穿越）
pub fn valid_batch_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// 拒绝绝对路径与 `..` 路径段（zip-slip 防护），返回压缩包内的安全相对路径。
/// 条目名含 `\` 一律拒绝：zip 规范仅 `/` 为分隔符，`\` 在 Windows 会被当分隔符
/// 解析出 `db\..\evil` 穿越形态——显式拒绝使各平台判定一致（Unix components() 不认 `\`）
pub fn safe_entry_name(name: &str) -> Option<PathBuf> {
    if name.contains('\\') {
        return None;
    }
    let mut out = PathBuf::new();
    for c in Path::new(name).components() {
        match c {
            Component::Normal(seg) => out.push(seg),
            _ => return None, // CurDir 容忍掉，其余（..、盘符根）一律拒绝
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}
