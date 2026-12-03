//! 测试辅助：自动清理的临时根目录。
//!
//! 仅在启用 `test-util` 特性（依赖方把它列为 dev-dependency）或编译本 crate 自己的测试时才编译，
//! 生产构建里没有这段代码。

use std::ops::Deref;
use std::path::{Path, PathBuf};

/// 系统临时目录下的一次性根目录：离开作用域（包括断言失败展开）时自动删除。
/// 此前各处测试手工创建、成功时才删除，中途失败就在 `%TEMP%`、`/tmp` 留下目录
pub struct TempRoot(PathBuf);

impl TempRoot {
    /// 建 `<tag>-<进程号>`，同名残留先清掉
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

/// 解引用到 `PathBuf`：`&root` 可直接传给要 `&Path` 的接口。
/// 注意 `root.clone()` 得到的是 `PathBuf`，不是另一个守卫
impl Deref for TempRoot {
    type Target = PathBuf;

    fn deref(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::TempRoot;

    /// 守卫自身的行为：离开作用域即删除；断言失败展开时同样删除
    #[test]
    fn temp_root_is_removed_on_scope_exit_and_on_panic() {
        let after_scope = {
            let root = TempRoot::new("tl-testutil-scope");
            let path = root.to_path_buf();
            assert!(path.is_dir());
            path
        };
        assert!(!after_scope.exists(), "离开作用域后目录应被删除");

        // resume_unwind 会展开栈但不触发 panic 钩子，测试输出里不会出现假的失败信息
        let expected = std::env::temp_dir().join(format!("tl-testutil-panic-{}", std::process::id()));
        let unwind = std::panic::catch_unwind(|| {
            let _root = TempRoot::new("tl-testutil-panic");
            assert_eq!(_root.path(), expected);
            assert!(expected.is_dir());
            std::panic::resume_unwind(Box::new("模拟断言失败"));
        });
        assert!(unwind.is_err(), "闭包应以展开方式退出");
        assert!(!expected.exists(), "断言失败展开后目录也应被删除");
    }
}
