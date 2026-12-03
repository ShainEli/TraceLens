//! 批次备注（A6.1）与数据目录备份/还原（A6.2）。
//! 备注：写各批次目录 meta.json 的 remark 字段（列表接口直接回读 meta，前端零后端改动）；
//! 备份：db/ + data/ 打包单 zip（绿色便携定位：现场换机带回）；还原：校验 zip 结构后整体替换，
//! 旧目录先改名 .bak_<ts> 保全，还原后提示重启应用（SQLite 连接与规则缓存需重建）。

use anyhow::{anyhow, Result};
use serde_json::json;

/// 模块名 → 批次根目录（memshell 无 meta.json 结构，不参与备注）
fn module_dir(module: &str) -> Option<std::path::PathBuf> {
    let sub = match module {
        "middleware" => "web",
        "windows" => "windows",
        "linux" => "linux",
        "database" => "db",
        "edr" => "edr",
        _ => return None,
    };
    Some(crate::data_dir().join(sub))
}

/// 批次 ID 白名单校验（防路径穿越，与其他批次命令同口径）
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub fn set_remark(module: &str, batch_id: &str, remark: &str) -> Result<()> {
    let remark = remark.to_string();
    meta_update(module, batch_id, move |meta| {
        meta["remark"] = json!(remark);
    })
}

/// GA-C1：meta.json 读-改-写统一入口——进程内互斥串行 + 写 tmp 后 rename 原子落盘。
/// 此前 risk 线程（meta.risk）与批次备注/重扫各自整文件覆盖，并发时可能互相丢更新或写半截
/// （rename 同目录下原子替换，崩溃不留半截 meta）。
pub fn meta_update<F: FnOnce(&mut serde_json::Value)>(module: &str, batch_id: &str, f: F) -> Result<()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = module_dir(module).ok_or_else(|| anyhow!("未知模块：{module}"))?;
    if !valid_id(batch_id) {
        return Err(anyhow!("非法批次 ID"));
    }
    let meta_path = dir.join(batch_id).join("meta.json");
    if !meta_path.is_file() {
        return Err(anyhow!("批次不存在：{batch_id}"));
    }
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path)?).map_err(|e| anyhow!("meta.json 解析失败：{e}"))?;
    f(&mut meta);
    let tmp = meta_path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&meta)?)?;
    std::fs::rename(&tmp, &meta_path)?;
    Ok(())
}

/// 备份 db/ + data/ → backups/数据备份_<时间戳>.zip；返回路径与统计
pub fn backup() -> Result<serde_json::Value> {
    backup_into(&crate::app_dir())
}

/// 可注入根目录版（测试用）：备份 <root>/db + <root>/data → <root>/backups
pub fn backup_into(root: &std::path::Path) -> Result<serde_json::Value> {
    // GA-D6：文件名带毫秒（秒级同名会覆盖上一份）+ .part 写完 rename（中断不留半截备份被误还原）
    let now = chrono::Local::now();
    let stamp = now.format("%Y%m%d_%H%M%S_%3f");
    let backup_dir = root.join("backups");
    std::fs::create_dir_all(&backup_dir)?;
    let final_path = backup_dir.join(format!("数据备份_{stamp}.zip"));
    let part_path = backup_dir.join(format!("数据备份_{stamp}.zip.part"));

    let file = std::fs::File::create(&part_path)?;
    let mut zip = zip::ZipWriter::new(std::io::BufWriter::new(file));
    let mut count = 0u64;
    for (root, prefix) in [(root.join("db"), "db"), (root.join("data"), "data")] {
        if !root.is_dir() {
            continue;
        }
        for entry in walkdir::WalkDir::new(&root).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(&root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if rel.is_empty() {
                continue;
            }
            zip.start_file(
                format!("{prefix}/{rel}"),
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated),
            )?;
            std::io::copy(&mut std::fs::File::open(entry.path())?, &mut zip)?;
            count += 1;
        }
    }
    zip.finish()?;
    std::fs::rename(&part_path, &final_path)?;
    let bytes = std::fs::metadata(&final_path)?.len();
    log::info!("数据备份完成：{}（{count} 文件）", final_path.display());
    Ok(json!({ "path": final_path, "files": count, "bytes": bytes }))
}

/// 备份条目名校验：首段必须是 db/data，其余只允许 Normal 段；
/// 拒绝 `..`/绝对路径/盘符/ADS 冒号/反斜杠（components() 在 Windows 把 \ 当分隔符，Prefix/RootDir/ParentDir/CurDir
/// 均不通过 Normal 匹配；\ 显式拒绝使 Unix 与 Windows 判定一致——SEC-01 的 db\..\ 形态）
fn valid_backup_entry(name: &str) -> bool {
    if name.contains(':') {
        return false; // 冒号 = 盘符或 NTFS ADS，备份内不应出现（反斜杠由 safe_entry_name 统一拒绝）
    }
    // 段校验委托 safety::safe_entry_name（R1 单一实现：Normal-only + 拒 \），再限定首段 db/data
    crate::services::safety::safe_entry_name(name)
        .and_then(|p| p.components().next().and_then(|c| c.as_os_str().to_str()).map(|f| f == "db" || f == "data"))
        .unwrap_or(false)
}

/// 还原：校验 zip 内全部条目位于 db/ 或 data/ 前缀（zip-slip 防护）→ 旧目录改名保全 → 解压覆盖
pub fn restore(zip_path: &str) -> Result<serde_json::Value> {
    restore_into(&crate::app_dir(), zip_path)
}

/// 可注入根目录版（测试用）
pub fn restore_into(root: &std::path::Path, zip_path: &str) -> Result<serde_json::Value> {
    let src = std::path::Path::new(zip_path);
    if !src.is_file() {
        return Err(anyhow!("备份文件不存在：{zip_path}"));
    }
    let file = std::fs::File::open(src)?;
    let mut archive = zip::ZipArchive::new(std::io::BufReader::new(file))?;
    // 预检：全部条目经 components() 只放行 Normal 段（zip-slip 防护，与 middleware/archive.rs 同口径；
    // SEC-01：Windows 下 \ 同为分隔符，仅按 '/' 切段的字符串检查会被 db/\..\ evil 形态绕过）
    for i in 0..archive.len() {
        let name = archive.by_index(i)?.name().to_string();
        if !valid_backup_entry(&name) {
            return Err(anyhow!("备份包含越界条目：{name}（仅允许 db/ 与 data/ 前缀）"));
        }
    }
    // 旧目录保全
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    for sub in ["db", "data"] {
        let dir = root.join(sub);
        if dir.exists() {
            let bak = root.join(format!("{sub}_bak_{stamp}"));
            std::fs::rename(&dir, &bak)?;
        }
    }
    std::fs::create_dir_all(root.join("db"))?;
    std::fs::create_dir_all(root.join("data"))?;
    let mut count = 0u64;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let dest = root.join(&name);
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut out = std::fs::File::create(&dest)?;
        std::io::copy(&mut entry, &mut out)?;
        count += 1;
    }
    log::info!("数据还原完成：{zip_path}（{count} 文件），请重启应用使配置生效");
    Ok(json!({ "files": count, "restartRequired": true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_restore_roundtrip_and_safety() {
        let root = std::env::temp_dir().join(format!("tracelens_bk_{}", std::process::id()));
        let _guard_root = crate::testutil::TempRoot::adopt(root.clone());
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("db")).unwrap();
        std::fs::create_dir_all(root.join("data/web/abc")).unwrap();
        std::fs::write(root.join("db/note.db"), b"note").unwrap();
        std::fs::write(root.join("data/web/abc/meta.json"), br#"{"id":"abc"}"#).unwrap();

        let r = backup_into(&root).unwrap();
        assert_eq!(r["files"].as_u64().unwrap(), 2);

        // 备份还原往返：新根（模拟换机）
        let root2 = std::env::temp_dir().join(format!("tracelens_bk2_{}", std::process::id()));
        let _guard_root2 = crate::testutil::TempRoot::adopt(root2.clone());
        let _ = std::fs::remove_dir_all(&root2);
        std::fs::create_dir_all(&root2).unwrap();
        let zip_path = r["path"].as_str().unwrap().to_string();
        let rr = restore_into(&root2, &zip_path).unwrap();
        assert_eq!(rr["files"].as_u64().unwrap(), 2);
        assert_eq!(std::fs::read(root2.join("db/note.db")).unwrap(), b"note");
        assert!(root2.join("data/web/abc/meta.json").is_file());

        // zip-slip 防护：含越界条目的 zip 拒绝还原
        let evil = root.join("evil.zip");
        {
            let f = std::fs::File::create(&evil).unwrap();
            let mut z = zip::ZipWriter::new(std::io::BufWriter::new(f));
            z.start_file("../evil.txt", zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut z, b"x").unwrap();
            z.finish().unwrap();
        }
        assert!(restore_into(&root2, evil.to_str().unwrap()).is_err(), "越界条目应被拒绝");

        // SEC-01：反斜杠形态的越界条目同样拒绝（Windows 分隔符；db/ 前缀 + split('/') 无 ".." 段的旧检查会放行）
        let evil2 = root.join("evil2.zip");
        {
            let f = std::fs::File::create(&evil2).unwrap();
            let mut z = zip::ZipWriter::new(std::io::BufWriter::new(f));
            z.start_file("db/\\..\\..\\..\\evil.txt", zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut z, b"x").unwrap();
            z.finish().unwrap();
        }
        assert!(restore_into(&root2, evil2.to_str().unwrap()).is_err(), "反斜杠越界条目应被拒绝");
        assert!(!root2.join("evil.txt").exists(), "任何形态都不应落盘到根外");
        // 合法嵌套条目仍放行（components 白名单不误伤）
        let good = root.join("good.zip");
        {
            let f = std::fs::File::create(&good).unwrap();
            let mut z = zip::ZipWriter::new(std::io::BufWriter::new(f));
            z.start_file("data/web/abc/meta.json", zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut z, br#"{"id":"abc"}"#).unwrap();
            z.finish().unwrap();
        }
        assert!(restore_into(&root2, good.to_str().unwrap()).is_ok(), "合法条目应放行");

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
    }
}
