use tl_core::Outcome;

pub fn outcome(items: u64, mut reasons: Vec<String>) -> Outcome {
    if reasons.is_empty() {
        return Outcome::ok(items);
    }
    let total = reasons.len();
    reasons.truncate(20);
    Outcome::degraded(
        items,
        format!(
            "{}（问题共 {total} 项；详情最多展示 20 项）",
            reasons.join("; ")
        ),
    )
}

pub fn read(path: &std::path::Path, problems: &mut Vec<String>) -> Option<String> {
    use std::io::Read;
    let read = (|| -> std::io::Result<Vec<u8>> {
        let meta = std::fs::metadata(path)?;
        if !meta.is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let f = options.open(path)?;
        if !f.metadata()?.is_file() {
            return Err(std::io::Error::other("not a regular file"));
        }
        let mut b = Vec::new();
        f.take(128 * 1024 * 1024 + 1).read_to_end(&mut b)?;
        if b.len() > 128 * 1024 * 1024 {
            return Err(std::io::Error::other("文本读取超 128MiB，需原件保全"));
        }
        Ok(b)
    })();
    match read {
        Ok(b) => Some(String::from_utf8_lossy(&b).into_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            problems.push(format!("{}: {e}", path.display()));
            None
        }
    }
}

pub fn entries(path: &std::path::Path, problems: &mut Vec<String>) -> Vec<std::fs::DirEntry> {
    match std::fs::read_dir(path) {
        Ok(rd) => {
            let mut out = Vec::new();
            for e in rd {
                match e {
                    Ok(e) => out.push(e),
                    Err(e) => problems.push(format!("{}: {e}", path.display())),
                }
            }
            out.sort_by_key(|e| e.file_name());
            out
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(e) => {
            problems.push(format!("{}: {e}", path.display()));
            vec![]
        }
    }
}
