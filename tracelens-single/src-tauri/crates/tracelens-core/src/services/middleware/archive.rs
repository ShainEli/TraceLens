//! 解压上传的中间件日志压缩包（zip / gz），产出普通日志文件列表

use anyhow::{anyhow, Context, Result};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// 单文件解压上限 8GB / 整包累计上限 32GB，防御压缩炸弹
const MAX_SINGLE: u64 = 8 * 1024 * 1024 * 1024;
const MAX_TOTAL: u64 = 32 * 1024 * 1024 * 1024;

/// 拒绝绝对路径与 `..` 路径段（zip-slip 防护）——实现收敛至 services::safety（R1）
fn safe_entry_name(name: &str) -> Option<PathBuf> {
    crate::services::safety::safe_entry_name(name)
}

fn copy_limited<R: Read>(mut r: R, dest: &Path, total: &mut u64) -> Result<u64> {
    let mut f = fs::File::create(dest).with_context(|| format!("创建文件失败 {dest:?}"))?;
    let mut buf = [0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        written += n as u64;
        *total += n as u64;
        if written > MAX_SINGLE || *total > MAX_TOTAL {
            return Err(anyhow!("解压体积超出上限（疑似压缩炸弹），已中止"));
        }
        std::io::Write::write_all(&mut f, &buf[..n])?;
    }
    Ok(written)
}

/// 解压 src（zip/gz）到 dest 目录，返回产出的文件列表
pub fn extract(src: &Path, dest: &Path) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(dest)?;
    let ext = src
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "zip" => extract_zip(src, dest),
        "gz" => extract_gz(src, dest),
        _ => Err(anyhow!("不支持的压缩包类型：.{ext}（支持 zip/gz）")),
    }
}

/// 解压前直接跳过的噪声条目：macOS 打包元数据（__MACOSX/、.DS_Store、AppleDouble ._*
/// 与 .gitignore），不落盘不进文件列表
fn is_noise_entry(name: &str) -> bool {
    if name.starts_with("__MACOSX/") || name.starts_with("__MACOSX\\") {
        return true;
    }
    match name.rsplit(['/', '\\']).next() {
        Some(base) => {
            base == ".DS_Store" || base == ".gitignore" || base.starts_with("._") || base.is_empty()
        }
        None => true,
    }
}

/// 解压条目数上限（GA-D3：zip 条目洪水防护——与体积上限同口径的炸弹防线）
const MAX_ENTRIES: usize = 20_000;

fn extract_zip(src: &Path, dest: &Path) -> Result<Vec<PathBuf>> {
    let f = fs::File::open(src)?;
    let mut archive = zip::ZipArchive::new(f)?;
    let mut out_files = Vec::new();
    let mut total = 0u64;
    // GA-D3：Windows 文件系统大小写不敏感 + 尾点归一——'a.log' 与 'A.log'/'a.log.' 会静默覆盖，
    // file_reports 却仍列两条（证据清单与实际不符）。冲突时改名保全部证据并告警
    let mut used_keys = HashSet::new();
    for i in 0..archive.len() {
        if out_files.len() >= MAX_ENTRIES {
            return Err(anyhow!("压缩包条目数超出上限 {MAX_ENTRIES}（疑似压缩炸弹），已中止"));
        }
        let mut entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        if is_noise_entry(&name) {
            continue;
        }
        let rel = safe_entry_name(&name).ok_or_else(|| anyhow!("压缩包内非法路径：{name}"))?;
        let rel = {
            let mut final_rel = rel.clone();
            let mut n = 2u32;
            loop {
                if used_keys.insert(entry_key(&final_rel)) {
                    break;
                }
                let stem = final_rel.file_stem().and_then(|s| s.to_str()).unwrap_or("file").to_string();
                let ext = final_rel.extension().and_then(|e| e.to_str()).map(|e| format!(".{e}")).unwrap_or_default();
                final_rel = final_rel.with_file_name(format!("{stem} ({n}){ext}"));
                n += 1;
            }
            if final_rel != rel {
                log::warn!("压缩包内同名条目（大小写/尾点冲突）：{} → {}", rel.display(), final_rel.display());
            }
            final_rel
        };
        let out_path = dest.join(&rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        copy_limited(&mut entry, &out_path, &mut total)?;
        // zip 内嵌 .gz 轮转文件（如 web-access.log.03.gz）再解一层：深度=1，解出文件不再二次解
        if rel
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("gz"))
            .unwrap_or(false)
        {
            match gunzip_one(&rel, dest, &mut total, &mut used_keys) {
                Ok(inner) => out_files.push(inner),
                Err(e) => {
                    // 内层 gz 损坏：保留原件进列表（后续探测自然跳过），不拖垮整个包
                    log::warn!("嵌套 gz 解压失败，保留原件 {name:?}：{e}");
                    out_files.push(out_path);
                }
            }
        } else {
            out_files.push(out_path);
        }
    }
    Ok(out_files)
}

fn entry_key(path: &Path) -> String {
    path.to_string_lossy().trim_end_matches(['.', ' ']).to_lowercase()
}

/// 将 path（*.gz）原地解压为去 .gz 后缀的同目录文件并删除原件；重名追加序号
fn gunzip_one(
    rel: &Path,
    dest: &Path,
    total: &mut u64,
    used_keys: &mut HashSet<String>,
) -> Result<PathBuf> {
    let path = dest.join(rel);
    let stem = rel.with_extension("");
    let mut target_rel = stem.clone();
    let mut n = 1u32;
    while used_keys.contains(&entry_key(&target_rel)) || dest.join(&target_rel).exists() {
        target_rel = PathBuf::from(format!("{}.{n}", stem.display()));
        n += 1;
    }
    let target = dest.join(&target_rel);
    let decoder = flate2::read::GzDecoder::new(fs::File::open(&path)?);
    if let Err(error) = copy_limited(decoder, &target, total)
        .and_then(|_| fs::remove_file(path).map_err(Into::into))
    {
        if target.exists() {
            fs::remove_file(&target)?;
        }
        return Err(error);
    }
    used_keys.insert(entry_key(&target_rel));
    Ok(target)
}

fn extract_gz(src: &Path, dest: &Path) -> Result<Vec<PathBuf>> {
    let f = fs::File::open(src)?;
    let mut decoder = flate2::read::GzDecoder::new(f);
    // xxx.log.gz → xxx.log；无原名的极端情况用压缩包主干命名
    let stem = src.file_stem().and_then(|s| s.to_str()).unwrap_or("upload");
    let out_path = dest.join(stem);
    let mut total = 0u64;
    copy_limited(&mut decoder, &out_path, &mut total)?;
    Ok(vec![out_path])
}

/// 普通文本日志直接复制进批次目录（与解压产物统一处理）
pub fn copy_plain(src: &Path, dest: &Path) -> Result<PathBuf> {
    fs::create_dir_all(dest)?;
    let name = src
        .file_name()
        .ok_or_else(|| anyhow!("无法取得文件名 {src:?}"))?;
    let out = dest.join(name);
    fs::copy(src, &out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{extract, is_noise_entry, safe_entry_name};
    use std::fs;

    #[test]
    fn rejects_traversal() {
        assert!(safe_entry_name("../../etc/passwd").is_none());
        assert!(safe_entry_name("/abs/path").is_none());
        assert!(safe_entry_name(r"C:\windows\system32").is_none());
        assert!(safe_entry_name("").is_none());
    }

    #[test]
    fn accepts_normal() {
        assert_eq!(safe_entry_name("access.log").unwrap(), std::path::Path::new("access.log"));
        assert_eq!(
            safe_entry_name("logs/2026/access.log").unwrap(),
            std::path::Path::new("logs/2026/access.log")
        );
    }

    #[test]
    fn noise_entries_filtered() {
        assert!(is_noise_entry("__MACOSX/logs/._access.log"));
        assert!(is_noise_entry("logs/.DS_Store"));
        assert!(is_noise_entry("logs/._web-error.log"));
        assert!(is_noise_entry(".gitignore"));
        assert!(!is_noise_entry("logs/access.log"));
        assert!(!is_noise_entry("logs/gz.zip")); // ._ 前缀是噪声，普通文件不是
    }

    #[test]
    fn zip_with_nested_gz_and_noise() {
        let dir = std::env::temp_dir().join(format!("tracelens_arch_{}", std::process::id()));
        let _guard_dir = crate::testutil::TempRoot::adopt(dir.clone());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("pkg.zip");
        {
            use std::io::Write;
            let f = std::fs::File::create(&zip_path).unwrap();
            let mut zip = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            // 嵌套 gz：apache2 包的 web-access.log.03.gz 场景
            let inner = b"1.2.3.4 - - [13/Oct/2026:21:30:00 +0800] \"GET /a HTTP/1.1\" 200 10\n";
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(inner).unwrap();
            let gz = enc.finish().unwrap();
            zip.start_file("logs/access.log.03.gz", opts).unwrap();
            zip.write_all(&gz).unwrap();
            // 噪声条目
            zip.start_file("__MACOSX/logs/._access.log", opts).unwrap();
            zip.write_all(b"junk").unwrap();
            zip.start_file("logs/.DS_Store", opts).unwrap();
            zip.write_all(b"junk").unwrap();
            zip.finish().unwrap();
        }
        let out = dir.join("x");
        let files = extract(&zip_path, &out).unwrap();
        assert_eq!(files.len(), 1, "噪声条目应被过滤，仅剩解出的 .log：{files:?}");
        let extracted = &files[0];
        assert!(extracted.to_string_lossy().ends_with("access.log.03"), "{extracted:?}");
        let content = fs::read_to_string(extracted).unwrap();
        assert!(content.contains("GET /a"), "嵌套 gz 应解出一层");
        assert!(!out.join("logs").join("access.log.03.gz").exists(), "gz 原件应被移除");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reserves_nested_gzip_outputs_and_discards_incomplete_expansions() {
        use std::io::Write;

        let dir = std::env::temp_dir().join(format!("tracelens_arch_{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let _guard = crate::services::BatchDirGuard::new(dir.clone());
        let input = dir.join("pkg.zip");
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"rotated log").unwrap();
        let gzip = enc.finish().unwrap();
        let mut corrupt = gzip.clone();
        let checksum = corrupt.len() - 8;
        corrupt[checksum] ^= 1;

        let mut zip = zip::ZipWriter::new(fs::File::create(&input).unwrap());
        let opts = zip::write::SimpleFileOptions::default();
        for (name, bytes) in [
            ("logs/access.log.gz", gzip.as_slice()),
            ("logs/access.log", b"current log"),
            ("logs/corrupt.log.gz", corrupt.as_slice()),
        ] {
            zip.start_file(name, opts).unwrap();
            zip.write_all(bytes).unwrap();
        }
        drop(zip.finish().unwrap());

        let out = dir.join("out");
        let files = extract(&input, &out).unwrap();
        assert_eq!(files.len(), 3);
        assert_eq!(files[0], out.join("logs/access.log"));
        assert_eq!(fs::read(&files[0]).unwrap(), b"rotated log");
        assert_ne!(files[0], files[1]);
        assert_eq!(fs::read(&files[1]).unwrap(), b"current log");
        assert_eq!(files[2], out.join("logs/corrupt.log.gz"));
        assert_eq!(fs::read(&files[2]).unwrap(), corrupt);
        assert!(!out.join("logs/corrupt.log").exists());
    }
}
