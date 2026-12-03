//! sys_browser：浏览器历史 + 下载记录（Chrome/Edge 同构 sqlite + Firefox places，拷贝后 rusqlite 只读）

use anyhow::Result;
use serde_json::json;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::syshelp;

pub struct BrowserCollector;

const MAX_VISITS: i64 = 20_000;

impl Collector for BrowserCollector {
    fn id(&self) -> &'static str {
        "sys_browser"
    }

    fn category(&self) -> tl_core::Category {
        tl_core::Category::Snapshots
    }

    /// 快照行（sys_browser.visit / sys_browser.download）写入 staging 临时目录外的固定分片；
    /// sqlite 拷贝落在 staging 下 browser_tmp/（打包时随包，便于复查）
    fn run(&self, ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let _ = ctx;
        let mut items: u64 = 0;
        let mut degraded: Option<String> = None;
        // GA-G8：浏览器库副本暂存放 run 级 staging 内并带随机后缀（原 %TEMP%/tl-win-browser-{pid}
        // 可预测，同用户恶意进程可预置 reparse point 劫持拷贝落点）；单级 create_dir——
        // 父目录由 runner 保证存在，失败即显式报错不静默
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_dir = out.out_dir().join(format!("tmp-browser-{}-{nonce:x}", std::process::id()));
        std::fs::create_dir(&tmp_dir)?;

        for (user, home) in syshelp::user_profiles() {
            let local = home.join(r"AppData\Local");
            let roaming = home.join(r"AppData\Roaming");
            // Chrome / Edge（同构）
            for (browser, data_dir) in [
                ("Chrome", local.join(r"Google\Chrome\User Data")),
                ("Edge", local.join(r"Microsoft\Edge\User Data")),
            ] {
                if !data_dir.is_dir() {
                    continue;
                }
                if let Ok(rd) = std::fs::read_dir(&data_dir) {
                    for e in rd.filter_map(|e| e.ok()).filter(|e| e.path().join("History").is_file()) {
                        let profile = e.file_name().to_string_lossy().into_owned();
                        match read_chromium(&e.path().join("History"), &tmp_dir, browser, &user, &profile, out, &mut items) {
                            Ok(()) => {}
                            Err(err) => degraded = Some(format!("{browser}/{profile}: {err}")),
                        }
                    }
                }
            }
            // Firefox places.sqlite
            let ff = roaming.join(r"Mozilla\Firefox\Profiles");
            if ff.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&ff) {
                    for e in rd.filter_map(|e| e.ok()).filter(|e| e.path().join("places.sqlite").is_file()) {
                        let profile = e.file_name().to_string_lossy().into_owned();
                        match read_firefox(&e.path().join("places.sqlite"), &tmp_dir, &user, &profile, out, &mut items) {
                            Ok(()) => {}
                            Err(err) => degraded = Some(format!("Firefox/{profile}: {err}")),
                        }
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);

        Ok(match degraded {
            Some(d) => Outcome::degraded(items, d),
            None => Outcome::ok(items),
        })
    }
}

/// Chrome/Edge History：visits（urls 表）+ downloads
fn read_chromium(
    history: &std::path::Path,
    tmp_dir: &std::path::Path,
    browser: &str,
    user: &str,
    profile: &str,
    out: &mut ShardWriter,
    items: &mut u64,
) -> Result<()> {
    let tag = format!("{}_{}_{}", browser, user, profile).replace(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_', "-");
    let copy = tmp_dir.join(format!("{tag}_History"));
    if !tl_core::is_plain_file(history) {
        anyhow::bail!("History 非普通文件（符号链接跳过，GA-G4）");
    }
    std::fs::copy(history, &copy)?;
    let conn = rusqlite::Connection::open_with_flags(&copy, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    // 访问记录
    {
        let mut stmt = conn.prepare(
            "SELECT url, title, last_visit_time, visit_count FROM urls WHERE last_visit_time > 0 ORDER BY last_visit_time DESC LIMIT ?1",
        )?;
        let mut rows = stmt.query([MAX_VISITS])?;
        while let Some(r) = rows.next()? {
            let url: String = r.get(0)?;
            let title: String = r.get::<_, Option<String>>(1)?.unwrap_or_default();
            let chrome_us: i64 = r.get(2)?;
            let visits: i64 = r.get(3)?;
            let ts = syshelp::chrome_time_to_unix(chrome_us);
            *items += 1;
            out.emit(
                ts.map(timefmt::fmt_unix).as_deref(),
                "sys_browser.visit",
                &json!({ "browser": browser, "user": user, "profile": profile, "url": url, "title": title, "visit_count": visits }),
            )?;
        }
    }
    // 下载记录（downloads 表：新版本 tab_url/target_path/start_time）
    if let Ok(mut stmt) = conn.prepare("SELECT target_path, tab_url, start_time FROM downloads WHERE start_time > 0 ORDER BY start_time DESC LIMIT 5000") {
        if let Ok(mut rows) = stmt.query([]) {
            while let Ok(Some(r)) = rows.next() {
                let target: String = r.get::<_, Option<String>>(0)?.unwrap_or_default();
                let url: String = r.get::<_, Option<String>>(1)?.unwrap_or_default();
                let chrome_us: i64 = r.get(2)?;
                let ts = syshelp::chrome_time_to_unix(chrome_us);
                *items += 1;
                out.emit(
                    ts.map(timefmt::fmt_unix).as_deref(),
                    "sys_browser.download",
                    &json!({ "browser": browser, "user": user, "url": url, "target_path": target }),
                )?;
            }
        }
    }
    let _ = std::fs::remove_file(&copy);
    Ok(())
}

/// Firefox places.sqlite：moz_places 访问记录
fn read_firefox(
    places: &std::path::Path,
    tmp_dir: &std::path::Path,
    user: &str,
    profile: &str,
    out: &mut ShardWriter,
    items: &mut u64,
) -> Result<()> {
    let tag = format!("Firefox_{user}_{profile}").replace(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_', "-");
    let copy = tmp_dir.join(format!("{tag}_places"));
    if !tl_core::is_plain_file(places) {
        anyhow::bail!("places.sqlite 非普通文件（符号链接跳过，GA-G4）");
    }
    std::fs::copy(places, &copy)?;
    let conn = rusqlite::Connection::open_with_flags(&copy, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare(
        "SELECT url, title, last_visit_date, visit_count FROM moz_places WHERE last_visit_date IS NOT NULL AND last_visit_date > 0 ORDER BY last_visit_date DESC LIMIT ?1",
    )?;
    let mut rows = stmt.query([MAX_VISITS])?;
    while let Some(r) = rows.next()? {
        let url: String = r.get(0)?;
        let title: String = r.get::<_, Option<String>>(1)?.unwrap_or_default();
        let us: i64 = r.get(2)?;
        let visits: i64 = r.get(3)?;
        // Firefox 为 1970 纪元微秒
        let ts = (us > 0).then(|| us / 1_000_000);
        *items += 1;
        out.emit(
            ts.map(timefmt::fmt_unix).as_deref(),
            "sys_browser.visit",
            &json!({ "browser": "Firefox", "user": user, "profile": profile, "url": url, "title": title, "visit_count": visits }),
        )?;
    }
    let _ = std::fs::remove_file(&copy);
    Ok(())
}
