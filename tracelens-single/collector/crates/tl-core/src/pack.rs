//! 打包：staging 目录 → .tlsc.zip（deflate，路径取相对包根）。

use std::fs::File;
use std::io;

use anyhow::Context;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

/// 将 dir 打包为 zip_path（覆盖已存在文件）
pub fn pack(dir: &std::path::Path, zip_path: &std::path::Path) -> anyhow::Result<()> {
    let file =
        File::create(zip_path).with_context(|| format!("创建包文件失败 {}", zip_path.display()))?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .large_file(true);

    let zip_identity = std::fs::canonicalize(zip_path)?;
    for entry in WalkDir::new(dir).sort_by_file_name().into_iter() {
        let entry = entry.context("遍历 staging 失败，拒绝静默漏打包")?;
        if std::fs::canonicalize(entry.path()).is_ok_and(|p| p == zip_identity) {
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(dir)
            .expect("walkdir entry under root")
            .to_string_lossy()
            .replace('\\', "/");
        // GA-G8 约定：staging 根下 tmp- 前缀目录为采集器瞬态工作区（浏览器库副本等），
        // 采集器收尾正常自清；异常残留（panic 路径）也不进取证包
        if rel
            .split('/')
            .next()
            .is_some_and(|seg| seg.starts_with("tmp-"))
        {
            continue;
        }
        zip.start_file(rel.as_str(), opts)
            .with_context(|| format!("写入 zip 条目失败 {rel}"))?;
        let mut f = File::open(entry.path())?;
        io::copy(&mut f, &mut zip)?;
    }
    zip.finish().context("收尾 zip 失败")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempRoot;

    #[test]
    fn pack_dir_to_zip() {
        let dir = TempRoot::new("tl-core-pack");
        std::fs::create_dir_all(dir.join("events")).unwrap();
        std::fs::write(dir.join("manifest.json"), "{}").unwrap();
        std::fs::write(dir.join("events/x.jsonl"), "{\"a\":1}\n").unwrap();
        // GA-G8：tmp- 瞬态目录不打包
        std::fs::create_dir_all(dir.join("tmp-browser-1")).unwrap();
        std::fs::write(dir.join("tmp-browser-1/History"), b"transient").unwrap();

        let zip_path = dir.join("out.zip");
        pack(&dir, &zip_path).unwrap();
        let f = zip::ZipArchive::new(File::open(&zip_path).unwrap()).unwrap();
        let names: Vec<String> = f.file_names().map(|s| s.to_string()).collect();
        assert!(names.contains(&"manifest.json".to_string()));
        assert!(names.contains(&"events/x.jsonl".to_string()));
        assert!(
            names.iter().all(|n| !n.starts_with("tmp-")),
            "瞬态目录不应入包：{names:?}"
        );
    }
}
