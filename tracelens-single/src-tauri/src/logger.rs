//! fern 日志初始化 —— logs/app.log

pub fn init() -> Result<(), fern::InitError> {
    let logs_dir = crate::app_dir().join("logs");
    let _ = std::fs::create_dir_all(&logs_dir);
    fern::Dispatch::new()
        .format(|out, message, record| {
            out.finish(format_args!(
                "{} [{}] {}",
                humantime::format_rfc3339_seconds(std::time::SystemTime::now()),
                record.level(),
                message
            ))
        })
        .level(log::LevelFilter::Info)
        .chain(std::io::stdout())
        .chain(fern::log_file(crate::app_dir().join("logs").join("app.log"))?)
        .apply()?;
    log::info!("日志系统初始化成功");
    Ok(())
}
