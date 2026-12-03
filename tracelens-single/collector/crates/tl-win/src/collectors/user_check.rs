//! win_user_check：本地账户检查（NetUserEnum + 属组 + 启用状态 + 最近登录；
//! 克隆/隐藏账户检测需 SYSTEM 读 SAM，M3 提供）

use anyhow::Result;
use serde_json::json;
use tl_core::timefmt;
use tl_core::{Collector, Ctx, Outcome, ShardWriter};

use crate::syshelp;

pub struct UserCheckCollector;

impl Collector for UserCheckCollector {
    fn id(&self) -> &'static str {
        "win_user_check"
    }

    fn run(&self, _ctx: &Ctx, out: &mut ShardWriter) -> Result<Outcome> {
        let mut items: u64 = 0;
        #[cfg(windows)]
        let degraded: Option<String>;
        #[cfg(not(windows))]
        let degraded: Option<String>;

        #[cfg(windows)]
        {
            use windows::Win32::NetworkManagement::NetManagement::{
                NetApiBufferFree, NetUserEnum, FILTER_NORMAL_ACCOUNT,
                UF_ACCOUNTDISABLE, USER_INFO_0, USER_INFO_2, MAX_PREFERRED_LENGTH,
            };

            unsafe {
                let mut buf: *mut u8 = std::ptr::null_mut();
                let mut read = 0u32;
                let mut total = 0u32;
                let rc = NetUserEnum(None, 0, FILTER_NORMAL_ACCOUNT, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, None);
                if rc != 0 {
                    anyhow::bail!("NetUserEnum 失败：{rc}");
                }
                let list = std::slice::from_raw_parts(buf as *const USER_INFO_0, read as usize);
                let mut names: Vec<String> = Vec::with_capacity(read as usize);
                for u in list {
                    let name = syshelp::wide_to_string(std::slice::from_raw_parts(u.usri0_name.as_ptr(), u.usri0_name.len()));
                    if name.is_empty() {
                        continue;
                    }
                    names.push(name.clone());
                    // 详情（flags/last_logon/comment）
                    let (enabled, last_logon, comment) = user_detail(&name);
                    // 本地组（Administrators 判定管理员权限）
                    let groups = local_groups(&name);
                    let is_admin = groups.iter().any(|g| g.eq_ignore_ascii_case("Administrators"));
                    items += 1;
                    out.emit(
                        last_logon.map(timefmt::fmt_unix).as_deref(),
                        "win_user_check.account",
                        &json!({
                            "user": name, "enabled": enabled, "groups": groups.join(","),
                            "role": if is_admin { "admin" } else { "user" },
                            "comment": comment, "last_logon_ts": last_logon,
                        }),
                    )?;
                }
                let _ = NetApiBufferFree(Some(buf as *const core::ffi::c_void));

                // 隐藏账户检测：ProfileList（RID≥1000 的本地账户 profile）与 NetUserEnum 名单差集。
                // NetUserEnum 不返回以 $ 结尾的账户（被视为机器账户）——差集即隐藏账户痕迹。
                const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
                for sid in syshelp::reg_subkeys(PROFILES) {
                    if !sid.starts_with("S-1-5-21-") {
                        continue;
                    }
                    let Some(rid) = sid.rsplit('-').next().and_then(|r| r.parse::<u32>().ok()) else { continue };
                    if rid < 1000 {
                        continue;
                    }
                    let sub = format!(r"{PROFILES}\{sid}");
                    let Some(profile) = syshelp::reg_string(&sub, "ProfileImagePath") else { continue };
                    let base = profile.rsplit(['\\', '/']).next().unwrap_or_default().to_string();
                    if names.iter().any(|n| n.eq_ignore_ascii_case(&base)) {
                        continue;
                    }
                    items += 1;
                    out.emit(None, "win_user_check.hidden_account", &json!({
                        "sid": sid, "profile": profile, "rid": rid,
                        "line": format!("⚠ 隐藏账户痕迹：SID {sid}（rid {rid}）profile={profile}（不在用户枚举中）"),
                    }))?;
                }

                // 克隆账户检测：SAM Users\<RID>\F 块偏移 0x30 的写入 RID 与自身 RID 不符 → 克隆。
                // SAM 键仅 SYSTEM 可读，管理员通常也不行——读不到时保留降级标注。
                const SAM_USERS: &str = r"SAM\SAM\Domains\Account\Users";
                if syshelp::reg_key_exists(SAM_USERS) {
                    for rid_key in syshelp::reg_subkeys(SAM_USERS) {
                        let Some(rid) = sam_rid(&rid_key) else { continue };
                        let sub = format!(r"{SAM_USERS}\{rid_key}");
                        let Some(f) = syshelp::reg_binary(&sub, "F") else { continue };
                        if f.len() < 0x34 {
                            continue;
                        }
                        let f_rid = u32::from_le_bytes([f[0x30], f[0x31], f[0x32], f[0x33]]);
                        if f_rid != 0 && f_rid != rid {
                            items += 1;
                            out.emit(None, "win_user_check.clone_detected", &json!({
                                "rid": rid, "cloned_from_rid": f_rid,
                                "line": format!("⚠ 克隆账户：rid {rid} 的 F 块指向 rid {f_rid}"),
                            }))?;
                        }
                    }
                    degraded = None;
                } else {
                    degraded = Some("SAM 克隆检测不可读（需 SYSTEM）；隐藏账户已按 ProfileList 差集检测".into());
                }
            }

            unsafe fn user_detail(name: &str) -> (bool, Option<i64>, String) {
                use windows::Win32::NetworkManagement::NetManagement::NetUserGetInfo;
                let wname = syshelp::to_wide(name);
                let mut buf: *mut u8 = std::ptr::null_mut();
                if NetUserGetInfo(None, windows::core::PCWSTR(wname.as_ptr()), 2, &mut buf) != 0 {
                    return (true, None, String::new());
                }
                let info = &*(buf as *const USER_INFO_2);
                // UF_ACCOUNTDISABLE = 0x0002
                let enabled = !info.usri2_flags.contains(UF_ACCOUNTDISABLE);
                let last_logon = (info.usri2_last_logon > 0).then(|| info.usri2_last_logon as i64);
                let comment = syshelp::wide_to_string(std::slice::from_raw_parts(info.usri2_comment.as_ptr(), info.usri2_comment.len()));
                let _ = NetApiBufferFree(Some(buf as *const core::ffi::c_void));
                (enabled, last_logon, comment)
            }

            unsafe fn local_groups(name: &str) -> Vec<String> {
                use windows::Win32::NetworkManagement::NetManagement::{NetUserGetLocalGroups, LOCALGROUP_USERS_INFO_0, LG_INCLUDE_INDIRECT};
                let wname = syshelp::to_wide(name);
                let mut buf: *mut u8 = std::ptr::null_mut();
                let mut read = 0u32;
                let mut total = 0u32;
                let rc = NetUserGetLocalGroups(
                    None,
                    windows::core::PCWSTR(wname.as_ptr()),
                    0,
                    LG_INCLUDE_INDIRECT,
                    &mut buf,
                    MAX_PREFERRED_LENGTH,
                    &mut read,
                    &mut total,
                );
                if rc != 0 {
                    return Vec::new();
                }
                let list = std::slice::from_raw_parts(buf as *const LOCALGROUP_USERS_INFO_0, read as usize);
                let out = list
                    .iter()
                    .map(|g| syshelp::wide_to_string(std::slice::from_raw_parts(g.lgrui0_name.as_ptr(), g.lgrui0_name.len())))
                    .collect();
                let _ = NetApiBufferFree(Some(buf as *const core::ffi::c_void));
                out
            }
        }

        #[cfg(not(windows))]
        {
            degraded = Some("win_user_check 仅 Windows 平台".into());
        }

        Ok(match degraded {
            Some(d) => Outcome::degraded(items, d),
            None => Outcome::ok(items),
        })
    }
}

/// SAM 账户子键名 → RID：固定 8 位十六进制（`000001F4` → 500）。
/// `Names` 等非 RID 键返回 None。此前按十进制解析，真实的键名一个都认不出，
/// 克隆检测实际上从不检查任何账户
#[cfg(any(windows, test))]
fn sam_rid(key: &str) -> Option<u32> {
    if key.len() != 8 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(key, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::sam_rid;

    /// 实机回归：SAM 的账户子键名是 8 位十六进制 RID，按十进制解析时一个账户都认不出
    #[test]
    fn sam_rid_keys_are_hex() {
        assert_eq!(sam_rid("000001F4"), Some(500)); // Administrator
        assert_eq!(sam_rid("000001F5"), Some(501)); // Guest
        assert_eq!(sam_rid("000003E8"), Some(1000)); // 首个普通账户
        assert_eq!(sam_rid("000003e8"), Some(1000));
        assert_eq!(sam_rid("Names"), None);
        assert_eq!(sam_rid("1F4"), None, "不足 8 位");
        assert_eq!(sam_rid("0000001G"), None, "非十六进制字符");
        assert_eq!(sam_rid(""), None);
    }
}
