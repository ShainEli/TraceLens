//! 测试辅助：自动清理的临时根目录 / 临时路径。
//!
//! 仅在启用 `test-util` 特性（依赖方把它列为 dev-dependency）或编译本 crate 自己的测试时才编译，
//! 生产构建里没有这段代码。与采集器 `tl_core::testutil`（COL-09）同构。

use std::ops::Deref;
use std::path::{Path, PathBuf};

/// 系统临时目录下的一次性根目录：离开作用域（包括断言失败展开）时自动删除。
/// 此前各处测试手工创建、成功时才删除，中途失败就在 `%TEMP%`、`/tmp` 留下目录。
pub struct TempRoot(PathBuf);

impl TempRoot {
    /// 建 `<tag>-<进程号>`，同名残留先清掉（与采集器同款）。
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// 接管一个已创建的路径（目录或单个文件），不改动其命名与创建逻辑，只在离开作用域时清理。
    /// 用于保留既有测试的目录名 / 临时文件路径，最小化改动。
    pub fn adopt(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

/// 解引用到 `PathBuf`：`&root` 可直接传给要 `&Path` 的接口。
/// 注意 `root.clone()` 得到的是 `PathBuf`，不是另一个守卫。
impl Deref for TempRoot {
    type Target = PathBuf;

    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

/// 让 `&root` 也能传给 `std::fs::*` 这类泛型 `AsRef<Path>` 接口（Deref 不覆盖泛型约束）。
impl AsRef<Path> for TempRoot {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        // 目录与单文件都兼容：先按目录删，再按文件删，均忽略错误
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::TempRoot;

    /// 守卫自身的行为：离开作用域即删除；断言失败展开时同样删除
    #[test]
    fn temp_root_is_removed_on_scope_exit_and_on_panic() {
        let after_scope = {
            let root = TempRoot::new("tl-core-testutil-scope");
            let path = root.to_path_buf();
            assert!(path.is_dir());
            path
        };
        assert!(!after_scope.exists(), "离开作用域后目录应被删除");

        let expected = std::env::temp_dir().join(format!("tl-core-testutil-panic-{}", std::process::id()));
        let unwind = std::panic::catch_unwind(|| {
            let _root = TempRoot::new("tl-core-testutil-panic");
            assert_eq!(_root.path(), expected);
            assert!(expected.is_dir());
            std::panic::resume_unwind(Box::new("模拟断言失败"));
        });
        assert!(unwind.is_err(), "闭包应以展开方式退出");
        assert!(!expected.exists(), "断言失败展开后目录也应被删除");
    }

    /// adopt 接管单个文件：离开作用域即删除
    #[test]
    fn adopt_removes_a_single_file_on_scope_exit() {
        let file = std::env::temp_dir().join(format!("tl-core-testutil-file-{}.txt", std::process::id()));
        std::fs::write(&file, b"x").unwrap();
        {
            let _guard = TempRoot::adopt(file.clone());
            assert!(file.is_file());
        }
        assert!(!file.exists(), "离开作用域后文件应被删除");
    }
}
