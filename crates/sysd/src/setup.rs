//! The setup code: proof that whoever creates the first administrator holds
//! the device (plan section 4.5).
//!
//! `ruddi-sysd provision` draws the code at the first start and shows it on
//! the console and in `setup-code.txt` on the boot selection partition.
//! `ruddi-apid` asks sysd to compare it, and tells sysd when an
//! administrator exists; then every copy of the code is removed.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use ruddi_common::fsutil;

use crate::collect::SysRoot;

/// On the boot selection partition.
pub const BOOTSEL_FILE: &str = "setup-code.txt";
/// Shown by agetty above the login prompt.
pub const ISSUE_FILE: &str = "/run/issue.d/50-ruddi.issue";
/// The program that serves the setup page. Without it a code is no use.
const API_PROGRAM: &str = "/usr/bin/ruddi-apid";

/// No 0/O, 1/I/L and U: codes are read from a screen and typed by hand.
const ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_CHARS: usize = 8;

/// Wrong codes allowed before the first pause.
const FREE_TRIES: u32 = 5;
const FIRST_PAUSE: Duration = Duration::from_secs(60);
const LONGEST_PAUSE: Duration = Duration::from_secs(900);

/// Where the setup state lives in `/data`.
#[derive(Debug, Clone)]
pub struct Files {
    /// `/data/secrets/setup-code`, 0600.
    pub code: PathBuf,
    /// `/data/state/setup-done`: an administrator exists.
    pub done: PathBuf,
    /// `/data/api/provision.json`: an administrator from `provision.toml`
    /// that apid has not taken over yet.
    pub admin: PathBuf,
}

impl Files {
    pub fn new(data_dir: &Path) -> Self {
        use ruddi_common::paths;
        Self {
            code: data_dir.join(paths::SECRETS_SUBDIR).join("setup-code"),
            done: data_dir.join(paths::STATE_SUBDIR).join("setup-done"),
            admin: data_dir.join(paths::API_SUBDIR).join("provision.json"),
        }
    }

    pub fn is_done(&self) -> bool {
        self.done.exists()
    }

    pub fn read_code(&self) -> Option<String> {
        let bytes = fsutil::read_limited(&self.code, 64).ok()?;
        let code = String::from_utf8(bytes).ok()?.trim().to_owned();
        (normalise(&code).len() == CODE_CHARS).then_some(code)
    }
}

/// Whether this image has the web setup at all.
pub fn has_web_setup(root: &SysRoot) -> bool {
    root.path(API_PROGRAM).exists()
}

/// A new code, `XXXX-XXXX`: about 39 bits, far beyond what the pauses
/// between wrong tries let anyone guess.
pub fn new_code() -> io::Result<String> {
    let mut code = String::with_capacity(CODE_CHARS + 1);
    while code.len() < CODE_CHARS + 1 {
        let mut raw = [0u8; 32];
        rustix::rand::getrandom(&mut raw, rustix::rand::GetRandomFlags::empty())?;
        // Bytes at or above the largest multiple of the alphabet size are
        // dropped, so every character is equally likely.
        let limit = 256 / ALPHABET.len() * ALPHABET.len();
        for b in raw.map(usize::from).into_iter().filter(|b| *b < limit) {
            if code.len() == CODE_CHARS / 2 {
                code.push('-');
            }
            if let Some(c) = ALPHABET.get(b % ALPHABET.len())
                && code.len() < CODE_CHARS + 1
            {
                code.push(char::from(*c));
            }
        }
    }
    Ok(code)
}

/// Case, spaces and hyphens do not matter.
fn normalise(code: &str) -> Vec<u8> {
    code.bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
        .map(|b| b.to_ascii_uppercase())
        .collect()
}

fn same(a: &[u8], b: &[u8]) -> bool {
    // Every byte is looked at, so the time tells nothing about the code.
    a.len() == b.len() && a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

/// The text above the login prompt. agetty replaces `\n` by the host name.
/// It has `\4` for the address too, but shows 127.0.1.1 without a network.
pub fn issue_text(code: Option<&str>, address: Option<Ipv4Addr>) -> String {
    let (open, note) = match address {
        Some(a) => (format!("http://{a} or http://\\n.local"), ""),
        None => (
            "http://\\n.local".to_owned(),
            "No network address yet. Check the cable or the Wi-Fi settings.\n\n",
        ),
    };
    match code {
        Some(code) => format!(
            "\nThis device is not set up yet. Open {open} in a web browser\n\
             on the same network and enter this setup code:\n\n    {code}\n\n{note}"
        ),
        None => format!(
            "\nWeb interface: {open}\n\n{note}\
             Administrators can sign in here with the same user name and password.\n\n"
        ),
    }
}

/// The address to show: the first that other devices can reach.
pub fn shown_address(all: &[IpAddr]) -> Option<Ipv4Addr> {
    all.iter().find_map(|a| match a {
        IpAddr::V4(a) if !a.is_loopback() && !a.is_link_local() => Some(*a),
        _ => None,
    })
}

/// The file on the boot selection partition, with line ends for any PC.
pub fn bootsel_text(code: &str, hostname: &str) -> String {
    format!(
        "RuDDI OS setup code: {code}\r\n\r\n\
         Open http://{hostname}.local in a web browser on the same network and enter\r\n\
         this code to create the administrator account. This file is removed when\r\n\
         the setup is finished.\r\n"
    )
}

/// Writes the console text; missing directory included. RAM only. False if
/// it is there already.
pub fn write_issue(
    root: &SysRoot,
    code: Option<&str>,
    address: Option<Ipv4Addr>,
) -> io::Result<bool> {
    let text = issue_text(code, address);
    let path = root.path(ISSUE_FILE);
    if std::fs::read(&path).is_ok_and(|old| old == text.as_bytes()) {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, text)?;
    Ok(true)
}

/// Counts wrong codes and makes the next try wait.
#[derive(Debug, Default)]
struct Limiter {
    wrong: u32,
    until: Option<Instant>,
}

impl Limiter {
    fn wait(&self, now: Instant) -> Option<Duration> {
        self.until
            .and_then(|u| u.checked_duration_since(now))
            .filter(|d| !d.is_zero())
    }

    fn failed(&mut self, now: Instant) {
        self.wrong = self.wrong.saturating_add(1);
        if let Some(extra) = self.wrong.checked_sub(FREE_TRIES) {
            let pause = FIRST_PAUSE.saturating_mul(1 << extra.min(8));
            self.until = Some(now + pause.min(LONGEST_PAUSE));
        }
    }
}

/// The answer to `check_setup_code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    Valid,
    Wrong,
    /// Too many wrong codes: wait this many seconds.
    Wait(u64),
}

#[derive(Debug)]
pub struct Setup {
    files: Files,
    limiter: Mutex<Limiter>,
}

impl Setup {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            files: Files::new(data_dir),
            limiter: Mutex::default(),
        }
    }

    pub fn files(&self) -> &Files {
        &self.files
    }

    /// The first administrator must still be created with the code.
    pub fn code_required(&self) -> bool {
        !self.files.is_done() && !self.files.admin.exists()
    }

    pub fn check(&self, code: &str) -> Checked {
        self.check_at(code, Instant::now())
    }

    fn check_at(&self, code: &str, now: Instant) -> Checked {
        let mut limiter = self.limiter.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(d) = limiter.wait(now) {
            return Checked::Wait(d.as_secs().max(1));
        }
        let right = self
            .files
            .read_code()
            .filter(|_| self.code_required())
            .is_some_and(|c| same(&normalise(&c), &normalise(code)));
        if right {
            // Kept valid until `finish`: creating the account may still fail.
            *limiter = Limiter::default();
            Checked::Valid
        } else {
            limiter.failed(now);
            Checked::Wrong
        }
    }

    /// An administrator exists. Returns false if that was known already.
    pub fn finish(&self) -> io::Result<bool> {
        let was_pending = !self.files.is_done();
        if was_pending {
            fsutil::write_atomic(&self.files.done, b"", 0o600)?;
        }
        match std::fs::remove_file(&self.files.code) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(was_pending)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn setup(code: Option<&str>) -> (tempfile::TempDir, Setup) {
        let dir = tempfile::tempdir().unwrap();
        for d in ["secrets", "state", "api"] {
            std::fs::create_dir(dir.path().join(d)).unwrap();
        }
        let s = Setup::new(dir.path());
        if let Some(c) = code {
            std::fs::write(&s.files.code, c).unwrap();
        }
        (dir, s)
    }

    #[test]
    fn codes_look_right_and_differ() {
        let all: std::collections::HashSet<String> =
            (0..200).map(|_| new_code().unwrap()).collect();
        assert_eq!(all.len(), 200);
        for c in &all {
            assert_eq!(c.len(), 9, "{c}");
            assert_eq!(c.as_bytes().get(4), Some(&b'-'));
            assert!(normalise(c).iter().all(|b| ALPHABET.contains(b)));
        }
        let used: std::collections::HashSet<char> = all
            .iter()
            .flat_map(|c| c.chars())
            .filter(|c| *c != '-')
            .collect();
        assert_eq!(used.len(), ALPHABET.len());
    }

    #[test]
    fn the_console_shows_only_addresses_that_work() {
        let all = |l: &[&str]| {
            l.iter()
                .map(|a| a.parse().unwrap())
                .collect::<Vec<IpAddr>>()
        };
        assert_eq!(
            shown_address(&all(&["127.0.0.1", "::1", "169.254.7.7"])),
            None
        );
        let lan = shown_address(&all(&["127.0.0.1", "fd00::5", "192.168.1.5", "10.0.0.2"]));
        assert_eq!(lan, Some(Ipv4Addr::new(192, 168, 1, 5)));

        let text = issue_text(Some("ABCD-2345"), lan);
        assert!(
            text.contains("Open http://192.168.1.5 or http://\\n.local in"),
            "{text}"
        );
        assert!(text.contains("ABCD-2345") && !text.contains("No network"));
        let text = issue_text(Some("ABCD-2345"), None);
        assert!(text.contains("Open http://\\n.local in"), "{text}");
        assert!(text.contains("ABCD-2345") && text.contains("No network address yet."));
        assert!(!issue_text(None, lan).contains("setup"));
    }

    #[test]
    fn compares_without_fuss() {
        let (_d, s) = setup(Some("ABCD-2345\n"));
        assert!(s.code_required());
        for ok in ["ABCD-2345", "abcd2345", " ab cd 23 45 "] {
            assert_eq!(s.check(ok), Checked::Valid, "{ok}");
        }
        for bad in ["ABCD-2346", "ABCD-234", "", "ABCD-23455"] {
            assert_eq!(s.check(bad), Checked::Wrong, "{bad}");
        }
    }

    #[test]
    fn wrong_codes_make_the_next_one_wait() {
        let (_d, s) = setup(Some("ABCD-2345"));
        let t = Instant::now();
        for _ in 0..FREE_TRIES {
            assert_eq!(s.check_at("X", t), Checked::Wrong);
        }
        // Also the right code has to wait.
        assert_eq!(s.check_at("ABCD-2345", t), Checked::Wait(60));
        let t = t + FIRST_PAUSE;
        assert_eq!(s.check_at("X", t), Checked::Wrong);
        assert_eq!(s.check_at("X", t), Checked::Wait(120));
        let mut t = t;
        for _ in 0..12 {
            t += LONGEST_PAUSE;
            assert_eq!(s.check_at("X", t), Checked::Wrong);
        }
        assert_eq!(s.check_at("X", t), Checked::Wait(900));
        t += LONGEST_PAUSE;
        assert_eq!(s.check_at("ABCD-2345", t), Checked::Valid);
        assert_eq!(s.check_at("X", t), Checked::Wrong, "count starts again");
    }

    #[test]
    fn no_code_is_never_valid() {
        let (_d, s) = setup(None);
        assert!(s.code_required());
        assert_eq!(s.check(""), Checked::Wrong);
        std::fs::write(&s.files.code, "").unwrap();
        assert_eq!(s.check(""), Checked::Wrong);
    }

    #[test]
    fn finishing_removes_the_code() {
        let (_d, s) = setup(Some("ABCD-2345"));
        assert!(s.finish().unwrap());
        assert!(!s.files.code.exists());
        assert!(!s.code_required());
        assert_eq!(s.check("ABCD-2345"), Checked::Wrong);
        assert!(!s.finish().unwrap());
    }

    #[test]
    fn an_admin_from_the_file_needs_no_code() {
        let (_d, s) = setup(Some("ABCD-2345"));
        std::fs::write(&s.files.admin, "{}").unwrap();
        assert!(!s.code_required());
        assert_eq!(s.check("ABCD-2345"), Checked::Wrong);
    }

    #[test]
    fn texts() {
        assert!(issue_text(Some("ABCD-2345"), None).contains("    ABCD-2345\n"));
        assert!(!issue_text(None, None).contains("setup"));
        let t = bootsel_text("ABCD-2345", "ruddi");
        assert!(t.contains("ABCD-2345") && t.contains("http://ruddi.local"));
        assert!(!t.replace("\r\n", "").contains('\n'));
    }
}
