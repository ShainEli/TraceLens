//! Export retained events through Windows Event Log, including relocated channels.

use std::path::Path;
#[cfg(windows)]
use tl_core::manifest::Status;
use tl_core::manifest::{CollectorStat, FileStat};

#[cfg(windows)]
const CHANNELS: &[&str] = &[
    "Security",
    "System",
    "Application",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-WinRM/Operational",
    "Microsoft-Windows-Bits-Client/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Windows PowerShell",
    "Microsoft-Windows-PowerShell/Operational",
    "Microsoft-Windows-PowerShell/Admin",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-TerminalServices-ClientActiveXCore/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-Sysmon/Operational",
    "PowerShellCore/Operational",
    "Microsoft-Windows-CodeIntegrity/Operational",
    "Microsoft-Windows-AppLocker/EXE and DLL",
    "Microsoft-Windows-AppLocker/MSI and Script",
    "Microsoft-Windows-AppLocker/Packaged app-Deployment",
    "Microsoft-Windows-AppLocker/Packaged app-Execution",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-WindowsUpdateClient/Operational",
    "Microsoft-Windows-SMBServer/Operational",
    "Microsoft-Windows-SMBServer/Audit",
    "Microsoft-Windows-GroupPolicy/Operational",
    "Microsoft-Windows-OpenSSH/Operational",
    "Directory Service",
    "DNS Server",
    "DFS Replication",
];

#[cfg(windows)]
pub fn collect(staging: &Path) -> anyhow::Result<(CollectorStat, Vec<FileStat>)> {
    use std::{fs, os::windows::ffi::OsStrExt};
    use windows::core::{HRESULT, PCWSTR};
    use windows::Win32::Foundation::ERROR_EVT_CHANNEL_NOT_FOUND;
    use windows::Win32::System::EventLog::{EvtExportLog, EvtExportLogChannelPath};

    let start = std::time::Instant::now();
    let dir = std::path::absolute(staging.join("raw/evtx"))?;
    fs::create_dir_all(&dir)?;
    let mut files = Vec::new();
    let mut empty = Vec::new();
    let mut absent = Vec::new();
    let mut errors = Vec::new();
    for &channel in CHANNELS {
        let name = format!("{}.evtx", channel.replace('/', "%4"));
        let path = dir.join(&name);
        let channel_wide = tl_win::syshelp::to_wide(channel);
        let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let result = unsafe {
            EvtExportLog(
                None,
                PCWSTR(channel_wide.as_ptr()),
                PCWSTR::null(),
                PCWSTR(path_wide.as_ptr()),
                EvtExportLogChannelPath.0,
            )
        };
        match result {
            Ok(()) => match describe_export(&path, &name) {
                Ok((file, count)) => {
                    if count == 0 {
                        empty.push(channel);
                    }
                    files.push(file);
                    continue;
                }
                Err(error) => errors.push(format!("{channel}: {error:#}")),
            },
            Err(error)
                if error.code() == HRESULT::from_win32(ERROR_EVT_CHANNEL_NOT_FOUND.0)
                    && !matches!(channel, "Security" | "System" | "Application") =>
            {
                absent.push(channel);
            }
            Err(error) => errors.push(format!("{channel}: {error}")),
        }
        // Never zip an incomplete or unverified export.
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }

    let status = match (files.len() == empty.len(), errors.is_empty()) {
        (true, true) => Status::Empty,
        (_, false) if files.is_empty() => Status::Failed,
        (_, false) => Status::Degraded,
        (false, true) => Status::Ok,
    };
    if !absent.is_empty() {
        errors.push(format!("通道不存在：{}", absent.join(", ")));
    }
    if !empty.is_empty() {
        errors.push(format!("导出零事件：{}", empty.join(", ")));
    }
    Ok((
        CollectorStat {
            id: "raw_evtx".into(),
            status,
            reason: (!errors.is_empty()).then(|| errors.join("; ")),
            items: files.len() as u64,
            ms: start.elapsed().as_millis() as u64,
        },
        files,
    ))
}

#[cfg(windows)]
fn describe_export(path: &Path, name: &str) -> anyhow::Result<(FileStat, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::System::EventLog::*;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut value = EVT_VARIANT::default();
    let mut used = 0;
    let count = unsafe {
        let handle = EvtOpenLog(None, PCWSTR(wide.as_ptr()), EvtOpenFilePath.0)?;
        let result = EvtGetLogInfo(
            handle,
            EvtLogNumberOfLogRecords,
            std::mem::size_of_val(&value) as u32,
            Some(&mut value),
            &mut used,
        );
        let _ = EvtClose(handle);
        result?;
        anyhow::ensure!(
            value.Type == EvtVarTypeUInt64.0 as u32,
            "unexpected EVTX record count type"
        );
        value.Anonymous.UInt64Val
    };
    let mut file = std::fs::File::open(path)?;
    let mut hash = <sha2::Sha256 as sha2::Digest>::new();
    let bytes = std::io::copy(&mut file, &mut hash)?;
    Ok((
        FileStat {
            path: format!("raw/evtx/{name}"),
            sha256: format!("{:x}", sha2::Digest::finalize(hash)),
            bytes,
            lines: 0,
        },
        count,
    ))
}

#[cfg(not(windows))]
pub fn collect(_: &Path) -> anyhow::Result<(CollectorStat, Vec<FileStat>)> {
    anyhow::bail!("EVTX 通道导出仅支持 Windows")
}
