//! Runs the few helper programs sysd needs, always the same way: absolute
//! path, fixed arguments, clean environment, no standard input and a time
//! limit. Output is captured up to a limit.

use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Most output kept from one stream of a helper.
const MAX_OUTPUT: u64 = 1024 * 1024;

/// What a helper printed, and whether it succeeded.
#[derive(Debug, Clone, Default)]
pub struct Output {
    pub success: bool,
    /// Exit status; `None` if a signal ended it.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// The last non-empty line of the error output (or of the normal
    /// output), shortened: the part worth showing.
    pub fn last_line(&self) -> String {
        [&self.stderr, &self.stdout]
            .into_iter()
            .flat_map(|s| s.lines().rev())
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("no output")
            .chars()
            .filter(|c| !c.is_control())
            .take(300)
            .collect()
    }

    /// Turns a failed exit status into an error with the last line.
    pub fn ok(self, what: &str) -> io::Result<Self> {
        if self.success {
            Ok(self)
        } else {
            Err(io::Error::other(format!("{what}: {}", self.last_line())))
        }
    }
}

fn command(program: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(program);
    c.args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    c
}

fn wait(child: &mut Child, limit: Duration) -> io::Result<ExitStatus> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn collect(stream: Option<impl Read + Send + 'static>) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    if let Some(s) = stream {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut s = s.take(MAX_OUTPUT);
            let _ = s.read_to_end(&mut buf);
            let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
            // Keep draining, so the helper never blocks on a full pipe.
            let _ = io::copy(&mut s.into_inner(), &mut io::sink());
        });
    }
    rx
}

/// Runs a program to its end and returns its output. An error means it
/// could not be started or ran out of time.
pub fn run(program: &Path, args: &[&str], limit: Duration) -> io::Result<Output> {
    let mut child = command(program, args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", program.display())))?;
    let out = collect(child.stdout.take());
    let err = collect(child.stderr.take());
    let status = wait(&mut child, limit)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", program.display())))?;
    // A grandchild may still hold the pipe; do not wait for it for long.
    let grace = Duration::from_secs(2);
    Ok(Output {
        success: status.success(),
        code: status.code(),
        stdout: out.recv_timeout(grace).unwrap_or_default(),
        stderr: err.recv_timeout(grace).unwrap_or_default(),
    })
}

/// Like [`run`], but hands each line of the normal output to `on_line` as it
/// is printed. For long jobs that report progress.
pub fn run_with_progress(
    program: &Path,
    args: &[&str],
    limit: Duration,
    mut on_line: impl FnMut(&str),
) -> io::Result<Output> {
    let mut child = command(program, args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", program.display())))?;
    let err = collect(child.stderr.take());
    let (tx, rx) = mpsc::channel::<String>();
    if let Some(s) = child.stdout.take() {
        std::thread::spawn(move || {
            for line in BufReader::new(s.take(MAX_OUTPUT)).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
    }
    let started = Instant::now();
    let mut stdout = String::new();
    loop {
        let left = limit.saturating_sub(started.elapsed());
        match rx.recv_timeout(left) {
            Ok(line) => {
                on_line(&line);
                stdout.push_str(&line);
                stdout.push('\n');
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("{}: timed out", program.display()),
                ));
            }
        }
    }
    let status = wait(&mut child, limit.saturating_sub(started.elapsed()))?;
    Ok(Output {
        success: status.success(),
        code: status.code(),
        stdout,
        stderr: err.recv_timeout(Duration::from_secs(2)).unwrap_or_default(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SH: &str = "/bin/sh";

    fn sh(script: &str, limit: Duration) -> io::Result<Output> {
        run(Path::new(SH), &["-c", script], limit)
    }

    #[test]
    fn captures_output_and_status() {
        let o = sh(
            "echo out; echo first >&2; echo last >&2; exit 3",
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(!o.success);
        assert_eq!(o.code, Some(3));
        assert_eq!(o.stdout, "out\n");
        assert_eq!(o.last_line(), "last");
        assert!(o.ok("helper").unwrap_err().to_string().contains("last"));
        assert!(sh("true", Duration::from_secs(5)).unwrap().ok("x").is_ok());
    }

    #[test]
    fn stops_a_helper_that_hangs() {
        let t = Instant::now();
        let e = sh("sleep 30", Duration::from_millis(200)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(5));
        let e = run_with_progress(
            Path::new(SH),
            &["-c", "echo x; sleep 30"],
            Duration::from_millis(200),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(run(Path::new("/nonexistent"), &[], Duration::from_secs(1)).is_err());
    }

    #[test]
    fn large_output_does_not_block() {
        let o = sh(
            "dd if=/dev/zero bs=65536 count=64 2>/dev/null | tr '\\0' a",
            Duration::from_secs(20),
        )
        .unwrap();
        assert!(o.success);
        assert_eq!(o.stdout.len() as u64, MAX_OUTPUT);
    }

    #[test]
    fn progress_lines_arrive_one_by_one() {
        let mut seen = Vec::new();
        let o = run_with_progress(
            Path::new(SH),
            &["-c", "echo '  0% Installing'; echo ' 40% Copying'; exit 0"],
            Duration::from_secs(5),
            |l| seen.push(l.to_owned()),
        )
        .unwrap();
        assert!(o.success);
        assert_eq!(seen, ["  0% Installing", " 40% Copying"]);
    }
}
