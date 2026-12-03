//! Win32 辅助层：注册表读取 / 宽字符串 / 提权判定 / 用户 profile 枚举 / 编码探测。
//! cfg(windows) 门控，非 Windows 平台（CI 编译检查）提供空实现。

/// 是否以管理员令牌运行
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elev = TOKEN_ELEVATION::default();
            let mut ret = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elev as *mut _ as *mut core::ffi::c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elev.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// UTF-16 缓冲（含 NUL 截断）→ String
pub fn wide_to_string(w: &[u16]) -> String {
    let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..end])
}

/// String → UTF-16 NUL 结尾缓冲
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// VARIANT 宽松取串（BSTR/整数/布尔；其余类型忽略）—— WMI 查询结果字段取值共用
#[cfg(windows)]
pub fn variant_to_string(v: &windows::Win32::System::Variant::VARIANT) -> String {
    let (vt, inner) = unsafe { (v.Anonymous.Anonymous.vt.0, &v.Anonymous.Anonymous.Anonymous) };
    unsafe { match vt {
        8 => {
            // VT_BSTR（ManuallyDrop<BSTR>）
            let b: &windows::core::BSTR = std::mem::transmute(&inner.bstrVal);
            b.to_string()
        }
        3 => inner.lVal.to_string(),     // VT_I4
        19 => (inner.boolVal.0 != 0).to_string(), // VT_BOOL
        23 => inner.ulVal.to_string(),   // VT_UI4
        _ => String::new(),
    } }
}

/// 带外字符串封装：一次性取值
#[cfg(windows)]
pub fn hstring(s: &str) -> windows::core::HSTRING {
    windows::core::HSTRING::from(s)
}

// ---------- 注册表（均读 HKLM；返回码 0 = 成功） ----------

#[cfg(windows)]
fn open_hklm(subkey: &str) -> Option<windows::Win32::System::Registry::HKEY> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegOpenKeyExW, HKEY_LOCAL_MACHINE, KEY_READ};
    let sub = to_wide(subkey);
    let mut hkey = HKEY_LOCAL_MACHINE;
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(sub.as_ptr()), None, KEY_READ, &mut hkey) };
    if rc.0 != 0 {
        return None;
    }
    Some(hkey)
}

#[cfg(windows)]
fn close_key(hkey: windows::Win32::System::Registry::HKEY) {
    use windows::Win32::System::Registry::RegCloseKey;
    let _ = unsafe { RegCloseKey(hkey) };
}

/// REG_SZ / REG_EXPAND_SZ 读取
#[cfg(windows)]
pub fn reg_string(subkey: &str, value: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegQueryValueExW, REG_VALUE_TYPE};
    let hkey = open_hklm(subkey)?;
    let name = to_wide(value);
    let mut ty = REG_VALUE_TYPE(0);
    let mut len = 0u32;
    unsafe {
        let rc = RegQueryValueExW(hkey, PCWSTR(name.as_ptr()), None, Some(&mut ty), None, Some(&mut len));
        if rc.0 != 0 || len == 0 || len % 2 != 0 {
            close_key(hkey);
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let rc = RegQueryValueExW(hkey, PCWSTR(name.as_ptr()), None, Some(&mut ty), Some(buf.as_mut_ptr()), Some(&mut len));
        close_key(hkey);
        if rc.0 != 0 || !matches!(ty, windows::Win32::System::Registry::REG_SZ | windows::Win32::System::Registry::REG_EXPAND_SZ) {
            return None;
        }
        let words: Vec<u16> = buf[..len as usize].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(wide_to_string(&words))
    }
}

/// REG_DWORD 读取
#[cfg(windows)]
pub fn reg_dword(subkey: &str, value: &str) -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::RegQueryValueExW;
    let hkey = open_hklm(subkey)?;
    let name = to_wide(value);
    let mut v = 0u32;
    let mut len = 4u32;
    unsafe {
        let rc = RegQueryValueExW(hkey, PCWSTR(name.as_ptr()), None, None, Some((&mut v as *mut u32) as *mut u8), Some(&mut len));
        close_key(hkey);
        if rc.0 != 0 {
            return None;
        }
        Some(v)
    }
}

/// 子键枚举（返回相对名）
#[cfg(windows)]
pub fn reg_subkeys(subkey: &str) -> Vec<String> {
    use windows::Win32::System::Registry::RegEnumKeyExW;
    let mut out = Vec::new();
    let Some(hkey) = open_hklm(subkey) else { return out };
    unsafe {
        let mut buf = [0u16; 256];
        for i in 0.. {
            let mut len = buf.len() as u32;
            if RegEnumKeyExW(hkey, i, Some(windows::core::PWSTR(buf.as_mut_ptr())), &mut len, None, None, None, None).0 != 0 {
                break;
            }
            out.push(wide_to_string(&buf[..len as usize]));
        }
    }
    close_key(hkey);
    out
}

/// 键最后写入时间 → unix 秒
#[cfg(windows)]
pub fn reg_key_mtime(subkey: &str) -> Option<i64> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Registry::RegQueryInfoKeyW;
    let hkey = open_hklm(subkey)?;
    let mut ft = FILETIME::default();
    unsafe {
        let rc = RegQueryInfoKeyW(hkey, None, None, None, None, None, None, None, None, None, None, Some(&mut ft as *mut FILETIME));
        close_key(hkey);
        if rc.0 != 0 {
            return None;
        }
    }
    let full = ((ft.dwHighDateTime as i64) << 32) | ft.dwLowDateTime as i64;
    filetime_to_unix(full)
}

// ---------- 通用 ----------

/// C:\Users 下真实用户目录（排除 Public/Default 等模板；返回 (目录名, 完整路径)）
pub fn user_profiles() -> Vec<(String, std::path::PathBuf)> {
    let root = std::path::PathBuf::from(r"C:\Users");
    let skip = ["Public", "Default", "Default User", "All Users", "desktop.ini"];
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.filter_map(|e| e.ok()).filter(|e| e.path().is_dir()) {
            let name = e.file_name().to_string_lossy().into_owned();
            if !skip.contains(&name.as_str()) {
                out.push((name, e.path()));
            }
        }
    }
    out
}

/// 文本解码：UTF-16LE BOM / UTF-8 BOM / 原样 UTF-8 lossy；
/// GA-G9：无 BOM 的 UTF-16LE 嗅探——计划任务 XML 常见无 BOM 形态，原 lossy 解出
/// `C\0o\0m\0` 型乱码导致 <Command> 提取恒空；ASCII 以 2 字节 LE 编码时奇数位恒 0x00，
/// 以此判形（保守阈值，误判后果只是换一种 lossy）
pub fn decode_maybe_utf16(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let words: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&words);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if looks_like_utf16le_no_bom(bytes) {
        let words: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&words);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// 无 BOM UTF-16LE 判定：前 4KB 按 2 字节配对，奇数位（LE 高字节）NUL 占比 ≥60% 且样本 ≥16 对。
/// UTF-8 ASCII/中文与 GB18030 的奇数字节均非 NUL，不误判；纯 CJK 的无 BOM UTF-16 会漏判
/// （保守取向，lossy 兜底仍可用）——XML 头部必有 ASCII 标记故该场景实际不出现
fn looks_like_utf16le_no_bom(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(4096)];
    let mut pairs = 0usize;
    let mut nul_hi = 0usize;
    for c in head.chunks_exact(2) {
        pairs += 1;
        if c[1] == 0 {
            nul_hi += 1;
        }
    }
    pairs >= 16 && nul_hi * 10 >= pairs * 6
}

/// Chrome/Edge 时间（1601 纪元微秒）→ unix 秒
pub fn chrome_time_to_unix(us: i64) -> Option<i64> {
    (us > 0).then(|| us / 1_000_000 - 11_644_473_600)
}

/// FILETIME（1601 纪元 100ns）→ unix 秒；1970 年前视为无效（非标准布局里的垃圾值、旧工具哨兵），
/// 返回 None 而不是负数——TLSC 约定缺失时间为 null，禁止 1641 年这类语法合法的假时间
pub fn filetime_to_unix(ft: i64) -> Option<i64> {
    // 先看与纪元的差值是否为负：直接做整数除法会把纪元前不足 1 秒的值截断成第 0 秒
    let delta = ft.checked_sub(116_444_736_000_000_000)?;
    (delta >= 0).then_some(delta / 10_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_variants() {
        assert_eq!(decode_maybe_utf16("hello".as_bytes()), "hello");
        let utf16: Vec<u8> = [0xFF, 0xFE].iter().copied().chain("hi".encode_utf16().flat_map(|c| c.to_le_bytes())).collect();
        assert_eq!(decode_maybe_utf16(&utf16), "hi");
        let bom: Vec<u8> = [0xEF, 0xBB, 0xBF].iter().copied().chain("x".bytes()).collect();
        assert_eq!(decode_maybe_utf16(&bom), "x");
    }

    /// GA-G9：无 BOM 的 UTF-16LE（计划任务 XML 常见形态）按嗅探正确解码；
    /// UTF-8 中文与纯 ASCII 不误判
    #[test]
    fn decode_utf16le_without_bom_sniffed() {
        let xml = r#"<?xml version="1.0"?><Task><Actions><Exec><Command>C:\x\a.exe</Command></Exec></Actions></Task>"#;
        let le: Vec<u8> = xml.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        assert!(!le.starts_with(&[0xFF, 0xFE]), "测试前提：无 BOM");
        let decoded = decode_maybe_utf16(&le);
        assert!(decoded.contains(r"C:\x\a.exe"), "应嗅探为 UTF-16LE：{decoded:?}");
        // 误判方向：UTF-8 中文（GB18030 同理奇数字节非 NUL）与纯 ASCII 保持原样
        assert_eq!(decode_maybe_utf16("中文内容正常 UTF-8".as_bytes()), "中文内容正常 UTF-8");
        assert_eq!(decode_maybe_utf16("plain ascii text here".as_bytes()), "plain ascii text here");
        // 样本过少不猜（<16 对）
        let tiny: Vec<u8> = "ab".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        assert_eq!(decode_maybe_utf16(&tiny), "a\0b\0");
    }

    #[test]
    fn time_conversions() {
        let unix = 1_791_928_800_i64;
        assert_eq!(chrome_time_to_unix((unix + 11_644_473_600) * 1_000_000), Some(unix));
        assert_eq!(filetime_to_unix((unix + 11_644_473_600) * 10_000_000), Some(unix));
        assert_eq!(chrome_time_to_unix(0), None);
        assert_eq!(filetime_to_unix(0), None);
    }
}

// ---------- M3：取证辅助（lnk 目标 / prefetch / HKCU） ----------

/// .lnk 本地目标路径提取：扫 UTF-16LE 盘符串（盘符:\... 形态，取最长候选）
pub fn lnk_target(bytes: &[u8]) -> Option<String> {
    let words: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let mut best: Option<String> = None;
    let mut i = 0;
    while i + 1 < words.len() {
        if matches!(words[i], 65..=90 | 97..=122) && words[i + 1] == b':' as u16 {
            let start = i;
            let mut j = i;
            while j < words.len() && is_path_char(words[j]) {
                j += 1;
            }
            let len = j - start;
            if len >= 6 && best.as_ref().map_or(true, |b| b.chars().count() < len) {
                best = Some(String::from_utf16_lossy(&words[start..j]));
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    best
}

fn is_path_char(c: u16) -> bool {
    (c >= 0x20 && c != 0x7F) || c == 9
}

/// 当前用户 HKCU 字符串读取（autorun 的 HKCU Run 键）
#[cfg(windows)]
pub fn reg_cu_string(subkey: &str, value: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegOpenKeyExW, RegQueryValueExW, HKEY_CURRENT_USER, KEY_READ, REG_VALUE_TYPE};
    let sub = to_wide(subkey);
    let mut hkey = HKEY_CURRENT_USER;
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sub.as_ptr()), None, KEY_READ, &mut hkey).0 != 0 {
            return None;
        }
        let name = to_wide(value);
        let mut ty = REG_VALUE_TYPE(0);
        let mut len = 0u32;
        if RegQueryValueExW(hkey, PCWSTR(name.as_ptr()), None, Some(&mut ty), None, Some(&mut len)).0 != 0 || len == 0 || len % 2 != 0 {
            let _ = windows::Win32::System::Registry::RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let ok = RegQueryValueExW(hkey, PCWSTR(name.as_ptr()), None, Some(&mut ty), Some(buf.as_mut_ptr()), Some(&mut len)).0 == 0;
        let _ = windows::Win32::System::Registry::RegCloseKey(hkey);
        if !ok {
            return None;
        }
        let words: Vec<u16> = buf[..len as usize].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Some(wide_to_string(&words))
    }
}

/// Prefetch（SCCA）基础解析：可执行名 + 运行次数 + 最近运行时间（v30/v31，字段失败置 None 不断行）
pub fn parse_prefetch(bytes: &[u8]) -> Option<PrefetchInfo> {
    if bytes.len() < 0x98 || (&bytes[0..4] != b"SCCA" && &bytes[4..8] != b"SCCA") {
        return None;
    }
    // CRS-06：u32at 越界索引改 get（恶意/截断 .pf 曾在 v31 的 0xD0 偏移处 panic——152 字节即可触发）
    let u32at = |off: usize| -> Option<u32> {
        let b = bytes.get(off..off + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let i64at = |off: usize| -> Option<i64> { Some(i64::from_le_bytes(bytes.get(off..off + 8)?.try_into().ok()?)) };
    let standard = &bytes[4..8] == b"SCCA";
    let version = u32at(if standard { 0 } else { 0x0C })?;
    let name_words: Vec<u16> = bytes[0x10..0x4C].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let exe = wide_to_string(&name_words);
    if exe.is_empty() {
        return None;
    }
    let (last_run, run_count) = match version {
        // 字段越界（文件过短）时降级：last_run=None / run_count=0，不整文件失败
        30 => (filetime_to_unix(i64at(0x80)?), u32at(if standard { 0xD0 } else { 0x90 }).unwrap_or(0).min(65_535)),
        31 => (filetime_to_unix(i64at(0x80)?), u32at(0xD0).unwrap_or(0).min(65_535)),
        _ => return None,
    };
    Some(PrefetchInfo { exe, last_run, run_count: run_count as u32 })
}

#[derive(Debug, Clone, PartialEq)]
pub struct PrefetchInfo {
    pub exe: String,
    pub last_run: Option<i64>,
    pub run_count: u32,
}

/// MAM 压缩件的签名：`MAM\x04` + 4 字节原始长度 + XPRESS Huffman 流（Windows 10+ 的 Prefetch 常见形态）
pub const MAM_SIGNATURE: &[u8; 4] = b"MAM\x04";

/// 原始长度上限：真实的 Prefetch 远不足 1 MiB；声明长度直接决定内存分配，
/// 被篡改的头部不得触发超大分配
pub const MAM_MAX_PLAIN: usize = 16 * 1024 * 1024;

/// 解压 MAM 件，返回 (明文, 声明长度)。
/// 纯 Rust 解码，不走系统接口：RtlDecompressBufferEx 在部分 Windows 版本上会原生崩溃
/// （访问冲突不受 panic 隔离保护），上层压缩 API 也并非处处导出。
pub fn decompress_mam(bytes: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let size = u32::from_le_bytes(
        bytes
            .get(4..8)
            .ok_or_else(|| "MAM 头被截断".to_string())?
            .try_into()
            .expect("切片恰为 4 字节"),
    ) as usize;
    if size == 0 || size > MAM_MAX_PLAIN {
        return Err(format!("MAM 原始长度异常：{size}"));
    }
    let plain = xpress_huffman::decompress(&bytes[8..], size)
        .map_err(|error| format!("XPRESS Huffman 解压失败：{error}"))?;
    Ok((plain, size))
}

/// 读取一个 Prefetch 件（明文或 MAM 压缩），返回 (解析结果, 是否解压不完整)。
/// - 明文件直接解析；不是可识别的 Prefetch 时为 Ok((None, false))
/// - 压缩件先解压再解析；头被截断、长度异常或解码失败为 Err
/// - 解压产出比声明长度短 4 KiB 以上视为不完整（件在读取时被改写，或数据损坏）：
///   头部字段仍可参考，原件由调用方保全
pub fn decode_prefetch(bytes: &[u8]) -> Result<(Option<PrefetchInfo>, bool), String> {
    if !bytes.starts_with(MAM_SIGNATURE) {
        return Ok((parse_prefetch(bytes), false));
    }
    let (plain, declared) = decompress_mam(bytes)?;
    let incomplete = declared.saturating_sub(plain.len()) > 4096;
    Ok((parse_prefetch(&plain), incomplete))
}

#[cfg(test)]
mod m3_tests {
    use super::*;

    #[test]
    fn lnk_target_extraction() {
        let target: Vec<u8> = r"C:\Tools\x.exe".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let mut bytes = vec![0x4C, 0x00, 0x01, 0x14];
        bytes.extend_from_slice(&target);
        bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        assert_eq!(lnk_target(&bytes).as_deref(), Some(r"C:\Tools\x.exe"));
        assert!(lnk_target(b"no path here").is_none());
    }

    #[test]
    fn prefetch_parse_scca() {
        let mut b = vec![0u8; 0x98];
        b[0..4].copy_from_slice(b"SCCA");
        b[0x0C..0x10].copy_from_slice(&30u32.to_le_bytes());
        let name: Vec<u8> = "CMD.EXE".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        b[0x10..0x10 + name.len()].copy_from_slice(&name);
        let ft = (1_791_928_800_i64 + 11_644_473_600) * 10_000_000;
        b[0x80..0x88].copy_from_slice(&ft.to_le_bytes());
        b[0x90..0x94].copy_from_slice(&7u32.to_le_bytes());
        let pf = parse_prefetch(&b).unwrap();
        assert_eq!(pf.exe, "CMD.EXE");
        assert_eq!(pf.run_count, 7);
        assert_eq!(pf.last_run, Some(1_791_928_800));
        assert!(parse_prefetch(b"not pf").is_none());
        // Windows 原生布局：version@0，SCCA@4，v30 run_count@0xD0。
        let mut standard = vec![0u8; 0xD4];
        standard[..4].copy_from_slice(&30u32.to_le_bytes());
        standard[4..8].copy_from_slice(b"SCCA");
        standard[0x10..0x10+name.len()].copy_from_slice(&name);
        standard[0x80..0x88].copy_from_slice(&ft.to_le_bytes());
        standard[0xD0..0xD4].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(parse_prefetch(&standard).unwrap().run_count,9);
        assert!(parse_prefetch(b"MAM\x04compressed").is_none());
    }

    /// CRS-06：152 字节 + v31（run_count 在 0xD0，需 212 字节）曾在直接索引处 panic；现降级为 0 不崩溃
    #[test]
    fn prefetch_short_v31_no_panic() {
        let mut b = vec![0u8; 0x98];
        b[0..4].copy_from_slice(b"SCCA");
        b[0x0C..0x10].copy_from_slice(&31u32.to_le_bytes());
        let name: Vec<u8> = "SHORT.EXE".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        b[0x10..0x10 + name.len()].copy_from_slice(&name);
        let pf = parse_prefetch(&b).expect("字段越界应降级而非整文件失败");
        assert_eq!(pf.exe, "SHORT.EXE");
        assert_eq!(pf.run_count, 0, "越界字段降级为 0");
        assert_eq!(pf.last_run, None, "FILETIME 缺失为 None");
    }

    /// 合成的 v30 标准 Prefetch 件（版本@0、SCCA@4）：CMD.EXE ×9，最近运行 2026-10-13
    fn standard_prefetch() -> Vec<u8> {
        let mut bytes = vec![0u8; 0xD4];
        bytes[..4].copy_from_slice(&30u32.to_le_bytes());
        bytes[4..8].copy_from_slice(b"SCCA");
        let name: Vec<u8> = "CMD.EXE".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        bytes[0x10..0x10 + name.len()].copy_from_slice(&name);
        let filetime = (1_791_928_800_i64 + 11_644_473_600) * 10_000_000;
        bytes[0x80..0x88].copy_from_slice(&filetime.to_le_bytes());
        bytes[0xD0..0xD4].copy_from_slice(&9u32.to_le_bytes());
        bytes
    }

    /// 合成的 XPRESS Huffman 流（单块）：512 个符号都用 9 位等长码，码字即符号序号，
    /// 最高位在前写入 16 位小端字流。解码器按字依次读入、字内先高字节后低字节
    /// （字节顺序 1、0、3、2…），并以「字节游标未到末尾」为循环条件，故末尾补 8 个零字节。
    /// 位序已对解码器逐位实测；码字用 u16 生成——u8 右移 8 位在 release 构建里按位宽取模
    fn literal_stream(plain: &[u8]) -> Vec<u8> {
        let mut stream = vec![0x99u8; 256]; // 每字节两个 4 位码长，9 = 0b1001
        let bits: Vec<bool> = plain
            .iter()
            .flat_map(|byte| (0..9).rev().map(move |shift| ((u16::from(*byte) >> shift) & 1) == 1))
            .collect();
        let mut packed = vec![0u8; bits.len().div_ceil(16) * 2 + 8];
        for (index, bit) in bits.iter().enumerate() {
            let (word, position) = (index / 16, index % 16);
            packed[word * 2 + usize::from(position < 8)] |= u8::from(*bit) << (7 - position % 8);
        }
        stream.extend(packed);
        stream
    }

    /// 给明文包上 MAM 头（签名 + 声明长度）与合成的压缩流
    fn mam(plain: &[u8], declared: u32) -> Vec<u8> {
        let mut bytes = b"MAM\x04".to_vec();
        bytes.extend_from_slice(&declared.to_le_bytes());
        bytes.extend(literal_stream(plain));
        bytes
    }

    /// 实机回归：Windows 10+ 的 Prefetch 多为 MAM（XPRESS Huffman）压缩，此前一律解不开
    /// （373 个件 0 条执行记录）
    #[test]
    fn mam_compressed_prefetch_is_decoded() {
        let plain = standard_prefetch();
        let (parsed, incomplete) = decode_prefetch(&mam(&plain, plain.len() as u32)).expect("MAM 应能解压");
        assert!(!incomplete);
        let pf = parsed.expect("解压后应是 SCCA");
        assert_eq!((pf.exe.as_str(), pf.run_count, pf.last_run), ("CMD.EXE", 9, Some(1_791_928_800)));
        // 明文 Prefetch 不经压缩，原路径不变
        let (parsed, incomplete) = decode_prefetch(&plain).unwrap();
        assert_eq!((parsed, incomplete), (Some(pf), false));
        // 更长的明文（触发多次补字）也能逐字节解回
        let long: Vec<u8> = (0..7000u32).map(|index| (index * 7 % 251) as u8).collect();
        let (bytes, declared) = decompress_mam(&mam(&long, long.len() as u32)).unwrap();
        assert_eq!((bytes, declared), (long, 7000));
    }

    /// 头被截断、声明长度被篡改或流不完整：给出明确结果，不 panic、不按声明长度盲目分配
    #[test]
    fn broken_mam_is_handled_without_panic() {
        let plain = standard_prefetch();
        let mut truncated = mam(&plain, plain.len() as u32);
        truncated.truncate(280);
        assert!(matches!(decode_prefetch(&truncated), Ok((None, _)) | Err(_)));
        assert!(decode_prefetch(b"MAM\x04").is_err());
        assert!(decode_prefetch(&mam(&plain, 0)).is_err());
        assert!(decode_prefetch(&mam(&plain, u32::MAX)).is_err());
        // 解压产出远短于声明：标记为不完整，头部字段仍可解析
        let (parsed, incomplete) = decode_prefetch(&mam(&plain, plain.len() as u32 + 8192)).unwrap();
        assert!(incomplete);
        assert!(parsed.is_some());
    }

    /// 实机回归：非标准布局的 UserAssist 条目带着 1641/1700 年的 FILETIME，
    /// 此前被换算成负的 unix 秒、写进包里成为语法合法的假时间
    #[test]
    fn filetime_before_1970_is_invalid() {
        let unix = 1_791_928_800_i64;
        let epoch = 116_444_736_000_000_000_i64;
        assert_eq!(filetime_to_unix(epoch + unix * 10_000_000), Some(unix));
        assert_eq!(filetime_to_unix(epoch), Some(0));
        assert_eq!(filetime_to_unix(epoch - 1), None);
        assert_eq!(filetime_to_unix(epoch - unix * 10_000_000), None);
        assert_eq!(filetime_to_unix(-1), None);
    }
}

/// REG_BINARY 读取（SAM F 块等）
#[cfg(windows)]
pub fn reg_binary(subkey: &str, value: &str) -> Option<Vec<u8>> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::RegQueryValueExW;
    let hkey = open_hklm(subkey)?;
    let name = to_wide(value);
    let mut len = 0u32;
    unsafe {
        if RegQueryValueExW(hkey, PCWSTR(name.as_ptr()), None, None, None, Some(&mut len)).0 != 0 || len == 0 {
            close_key(hkey);
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let ok = RegQueryValueExW(hkey, PCWSTR(name.as_ptr()), None, None, Some(buf.as_mut_ptr()), Some(&mut len)).0 == 0;
        close_key(hkey);
        ok.then(|| buf)
    }
}

/// 键是否可打开（区分"拒绝访问"与"不存在/空"）
#[cfg(windows)]
pub fn reg_key_exists(subkey: &str) -> bool {
    open_hklm(subkey).map(|k| {
        close_key(k);
        true
    }).unwrap_or(false)
}

/// HKCU 子键枚举
#[cfg(windows)]
pub fn reg_cu_subkeys(subkey: &str) -> Vec<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY_CURRENT_USER, KEY_READ};
    let mut out = Vec::new();
    let sub = to_wide(subkey);
    unsafe {
        let mut hkey = HKEY_CURRENT_USER;
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sub.as_ptr()), None, KEY_READ, &mut hkey).0 != 0 {
            return out;
        }
        let mut buf = [0u16; 512];
        for i in 0.. {
            let mut len = buf.len() as u32;
            if RegEnumKeyExW(hkey, i, Some(windows::core::PWSTR(buf.as_mut_ptr())), &mut len, None, None, None, None).0 != 0 {
                break;
            }
            out.push(wide_to_string(&buf[..len as usize]));
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

/// HKCU REG_BINARY 读取
#[cfg(windows)]
pub fn reg_cu_binary(subkey: &str, value: &str) -> Option<Vec<u8>> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_CURRENT_USER, KEY_READ};
    let sub = to_wide(subkey);
    let mut hkey = HKEY_CURRENT_USER;
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sub.as_ptr()), None, KEY_READ, &mut hkey).0 != 0 {
            return None;
        }
        let name = to_wide(value);
        let mut len = 0u32;
        if RegQueryValueExW(hkey, PCWSTR(name.as_ptr()), None, None, None, Some(&mut len)).0 != 0 || len == 0 {
            let _ = RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let ok = RegQueryValueExW(hkey, PCWSTR(name.as_ptr()), None, None, Some(buf.as_mut_ptr()), Some(&mut len)).0 == 0;
        let _ = RegCloseKey(hkey);
        ok.then_some(buf)
    }
}

/// ROT13（UserAssist 键名解码）
pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => ((c as u8) + 13) as char,
            'n'..='z' | 'N'..='Z' => ((c as u8) - 13) as char,
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod m4_tests {
    use super::*;

    #[test]
    fn rot13_roundtrip() {
        assert_eq!(rot13(&rot13("Any ASCII 123")), "Any ASCII 123");
        assert_eq!(rot13("abc"), "nop");
        assert_eq!(rot13("NZ"), "AM");
    }
}
