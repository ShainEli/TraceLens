//! Bounded local commands: no shell, bounded pipes, deadlines and process-group cleanup.
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

pub struct Capture {
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub problem: Option<String>,
}

pub fn capture(cmd: Command, seconds: u64, cap: u64) -> std::io::Result<Capture> {
    run(cmd, Duration::from_secs(seconds), cap, None, Vec::new())
}

pub fn run(
    mut cmd: Command,
    timeout: Duration,
    cap: u64,
    path: Option<&Path>,
    input: Vec<u8>,
) -> std::io::Result<Capture> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let file = path.map(std::fs::File::create).transpose()?;
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let mut stdin = child.stdin.take().unwrap();
    let input_thread = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let overflow = Arc::new(AtomicBool::new(false));
    let flag = overflow.clone();
    let out_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut file = file;
        let mut written = 0u64;
        let mut buf = [0u8; 32768];
        loop {
            let n = stdout.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let keep = (cap.saturating_sub(written) as usize).min(n);
            if let Some(f) = &mut file {
                f.write_all(&buf[..keep])?;
            } else {
                out.extend_from_slice(&buf[..keep]);
            }
            written += keep as u64;
            if keep < n {
                flag.store(true, Ordering::SeqCst);
            }
        }
        if let Some(f) = &mut file {
            f.flush()?;
        }
        Ok(out)
    });
    let err_thread = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = stderr.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let keep = n.min(65536usize.saturating_sub(out.len()));
            out.extend_from_slice(&buf[..keep]);
        }
        Ok(out)
    });
    let started = Instant::now();
    let mut status = None;
    let mut problem = None;
    loop {
        if status.is_none() {
            status = child.try_wait()?;
        }
        if started.elapsed() >= timeout || overflow.load(Ordering::SeqCst) {
            problem = Some(if overflow.load(Ordering::SeqCst) {
                format!("输出达到 {cap} 字节上限")
            } else {
                format!("命令超时 {}ms", timeout.as_millis())
            });
            #[cfg(unix)]
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        if status.is_some()
            && out_thread.is_finished()
            && err_thread.is_finished()
            && input_thread.is_finished()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = input_thread.join();
    let stdout = out_thread
        .join()
        .map_err(|_| std::io::Error::other("stdout reader panic"))??;
    let stderr = String::from_utf8_lossy(
        &err_thread
            .join()
            .map_err(|_| std::io::Error::other("stderr reader panic"))??,
    )
    .into_owned();
    if problem.is_none() {
        if let Some(s) = status {
            if !s.success() {
                problem = Some(format!(
                    "退出 {s}: {}",
                    stderr.chars().take(512).collect::<String>()
                ));
            }
        }
    }
    Ok(Capture {
        stdout,
        stderr,
        problem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(unix)]
    fn timeout_cleans_inherited_pipes_and_large_output() {
        let mut c = Command::new("sh");
        c.args(["-c", "sleep 10 & wait"]);
        let start = Instant::now();
        assert!(run(c, Duration::from_millis(100), 1024, None, vec![])
            .unwrap()
            .problem
            .unwrap()
            .contains("超时"));
        assert!(start.elapsed() < Duration::from_secs(3));
        let mut c = Command::new("sh");
        c.args(["-c", "yes x"]);
        let out = capture(c, 2, 1000).unwrap();
        assert_eq!(out.stdout.len(), 1000);
        assert!(out.problem.is_some());
        assert!(capture(Command::new("true"), 1, 1000)
            .unwrap()
            .problem
            .is_none());
    }
}
