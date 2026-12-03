//! 采集端文件源安全检查（GA-G4）。

/// 源路径是否为普通文件（不跟随符号链接/reparse point）。
///
/// 被入侵主机可在日志/配置目录植入指向任意文件的 symlink（/etc/shadow、SAM、他人 profile），
/// 采集器若按跟随语义拷贝即把敏感原件带进取证包——分析机侧等价于任意文件读取通道。
/// `symlink_metadata` 不跟随链接：symlink/junction 自身的 file_type 不是普通文件，据此拒绝；
/// 普通文件返回真实长度语义不变。walkdir/read_dir 默认不进入符号链接目录，
/// 中间路径的目录级链接天然不在枚举内；根目录本身为链接属运维配置选择，不在此拦截。
pub fn is_plain_file(path: &std::path::Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(m) => m.is_file(),
        Err(_) => false,
    }
}
