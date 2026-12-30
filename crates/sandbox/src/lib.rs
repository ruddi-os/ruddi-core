//! Every daemon gives up the rights it does not need before it handles its
//! first packet (plan section 7.2, `docs/sandbox.md`).
//!
//! The unit files already limit what a service can see. This is the second
//! wall, and it does not depend on them: the process tells the kernel
//! (Landlock) which directories and which kinds of connections it uses.
//! After that not even a daemon that was taken over can get more.
//!
//! Two properties of Landlock shape how this is used:
//!
//! - Rules belong to the file or directory that a path names now. For a file
//!   that is replaced by a rename, allow its directory.
//! - Rules apply to the calling thread and the threads it starts later.
//!   [`Sandbox::enter`] therefore comes before the first `spawn` and before
//!   the tokio runtime.
//!
//! Sockets and files that are open already stay usable.

use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access as _, AccessFs, AccessNet, BitFlags, PathBeneath, PathFd, Ruleset,
    RulesetAttr as _, RulesetCreatedAttr as _, RulesetStatus, Scope,
};
use rustix::thread::{CapabilitySet, CapabilitySets};

/// What the rules are written for: kernel 6.12, which the image runs. An
/// older kernel enforces what it knows.
const TARGET: ABI = ABI::V6;

/// How much of what was asked for the kernel enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    Full,
    /// An older kernel: files are limited, some of the rest is not.
    Partial,
    /// The kernel has no Landlock. Only the unit file protects.
    None,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the process has {0} threads already, the others would stay free")]
    Threads(usize),
    #[error("Landlock: {0}")]
    Landlock(#[from] landlock::RulesetError),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// The files and connections one process may use. Nothing is allowed at the
/// start. Paths that do not exist are left out.
#[derive(Debug, Default)]
#[must_use = "nothing is limited until `enter`"]
pub struct Sandbox {
    read: Vec<PathBuf>,
    write: Vec<PathBuf>,
    execute: Vec<PathBuf>,
    connect_tcp: bool,
}

impl Sandbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reading a file, or everything below a directory.
    pub fn read(mut self, path: impl Into<PathBuf>) -> Self {
        self.read.push(path.into());
        self
    }

    /// Reading a file that gets replaced by a rename, so its directory.
    pub fn read_replaced(self, file: &Path) -> Self {
        self.read(directory_of(file))
    }

    /// Reading and writing everything below a directory, including new
    /// files, directories and sockets.
    pub fn write(mut self, dir: impl Into<PathBuf>) -> Self {
        self.write.push(dir.into());
        self
    }

    /// The same for the directory of a file.
    pub fn write_beside(self, file: &Path) -> Self {
        self.write(directory_of(file))
    }

    /// Reading and running programs below a directory.
    pub fn execute(mut self, dir: impl Into<PathBuf>) -> Self {
        self.execute.push(dir.into());
        self
    }

    /// Opening TCP connections, to any port. Without this only connections
    /// that arrive on an open listener are possible. New listeners are
    /// never allowed.
    pub fn connect_tcp(mut self) -> Self {
        self.connect_tcp = true;
        self
    }

    /// Gives up everything that was not allowed, for good. Must come before
    /// the process starts its first thread.
    ///
    /// A failure is logged and the daemon goes on: a home without DNS is
    /// worse than a daemon that only its unit file limits. The image test
    /// checks that the real thing is in force.
    pub fn enter(self) {
        match self.try_enter() {
            Ok(Protection::Full) => tracing::info!("sandboxed"),
            Ok(Protection::Partial) => {
                tracing::info!("sandboxed as far as this kernel can");
            }
            Ok(Protection::None) => {
                tracing::warn!("not sandboxed: the kernel has no Landlock");
            }
            Err(e) => tracing::warn!("not sandboxed: {e}"),
        }
    }

    /// Like [`Sandbox::enter`], and says how it went.
    pub fn try_enter(self) -> Result<Protection, Error> {
        let threads = std::fs::read_dir("/proc/self/task")?.count();
        if threads != 1 {
            return Err(Error::Threads(threads));
        }
        self.restrict_thread()
    }

    /// Limits the calling thread and what it starts from now on.
    fn restrict_thread(self) -> Result<Protection, Error> {
        // Binding is handled and never allowed; connecting is only handled
        // when it is to be refused.
        let mut net = BitFlags::from(AccessNet::BindTcp);
        if !self.connect_tcp {
            net |= AccessNet::ConnectTcp;
        }
        let mut rules = Ruleset::default()
            .handle_access(AccessFs::from_all(TARGET))?
            .handle_access(net)?
            // Abstract sockets have no file permissions, and signals to
            // programs of the same user need no other right.
            .scope(Scope::from_all(TARGET))?
            .create()?;
        let read = AccessFs::ReadFile | AccessFs::ReadDir;
        let write = read
            | AccessFs::WriteFile
            | AccessFs::Truncate
            | AccessFs::MakeReg
            | AccessFs::MakeDir
            | AccessFs::MakeSock
            | AccessFs::RemoveFile
            | AccessFs::RemoveDir;
        for (paths, access) in [
            (&self.read, read),
            (&self.write, write),
            (&self.execute, read | AccessFs::Execute),
        ] {
            for path in paths {
                let fd = match PathFd::new(path) {
                    Ok(fd) => fd,
                    Err(e) => {
                        tracing::debug!(path = %path.display(), "left out of the sandbox: {e}");
                        continue;
                    }
                };
                let access = if path.is_dir() {
                    access
                } else {
                    access & AccessFs::from_file(TARGET)
                };
                rules = rules.add_rule(PathBeneath::new(fd, access))?;
            }
        }
        Ok(match rules.restrict_self()?.ruleset {
            RulesetStatus::FullyEnforced => Protection::Full,
            RulesetStatus::PartiallyEnforced => Protection::Partial,
            RulesetStatus::NotEnforced => Protection::None,
        })
    }
}

/// The directory that holds `file`; `.` for a bare name.
fn directory_of(file: &Path) -> PathBuf {
    match file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Gives up all capabilities, for the calling thread and the ones it starts
/// later. For a daemon that needed one only to open its sockets. Its unit
/// file has to allow `capset`.
pub fn drop_capabilities() -> std::io::Result<()> {
    let has = rustix::thread::capabilities(None)?;
    if (has.effective | has.permitted | has.inheritable).is_empty() {
        return Ok(());
    }
    let none = CapabilitySets {
        effective: CapabilitySet::empty(),
        permitted: CapabilitySet::empty(),
        inheritable: CapabilitySet::empty(),
    };
    Ok(rustix::thread::set_capabilities(None, none)?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::io::ErrorKind::PermissionDenied;
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::net::UnixListener;

    use super::*;

    /// Runs `test` in a thread of its own, limited by `sandbox`: Landlock
    /// works per thread, so the test runner stays free.
    fn limited(sandbox: Sandbox, test: impl FnOnce() + Send) {
        std::thread::scope(|s| {
            s.spawn(|| match sandbox.restrict_thread().unwrap() {
                Protection::Full => test(),
                other => eprintln!("skipped: this kernel gives {other:?} protection"),
            })
            .join()
            .unwrap();
        });
    }

    fn denied<T>(r: std::io::Result<T>) {
        match r {
            Ok(_) => panic!("should not be allowed"),
            Err(e) => assert_eq!(e.kind(), PermissionDenied, "{e}"),
        }
    }

    #[test]
    fn only_the_named_directories() {
        let dir = tempfile::tempdir().unwrap();
        let at = |p: &str| dir.path().join(p);
        for d in ["ro", "rw", "secret"] {
            std::fs::create_dir(at(d)).unwrap();
            std::fs::write(at(d).join("old"), b"1").unwrap();
        }
        let sandbox = Sandbox::new()
            .read_replaced(&at("ro/old"))
            .write_beside(&at("rw/old"))
            .read(at("missing"));
        limited(sandbox, || {
            // Read-only: the file that is there and one renamed in later.
            assert_eq!(std::fs::read(at("ro/old")).unwrap(), b"1");
            denied(std::fs::write(at("ro/old"), b"2"));
            denied(std::fs::write(at("ro/new"), b"2"));
            denied(std::fs::remove_file(at("ro/old")));
            // What the daemons do with their own files.
            std::fs::write(at("rw/tmp"), b"2").unwrap();
            std::fs::rename(at("rw/tmp"), at("rw/old")).unwrap();
            std::fs::File::open(at("rw")).unwrap().sync_all().unwrap();
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(at("rw/old"))
                .unwrap();
            f.set_len(0).unwrap();
            drop(UnixListener::bind(at("rw/sock")).unwrap());
            std::fs::remove_file(at("rw/sock")).unwrap();
            // Everything else.
            denied(std::fs::read(at("secret/old")));
            denied(std::fs::read_dir(at("secret")));
            denied(std::fs::rename(at("rw/old"), at("secret/new")));
            denied(std::os::unix::fs::symlink("/etc", at("rw/link")));
            denied(std::fs::read_dir("/"));
            denied(std::process::Command::new("/bin/true").status());
        });
    }

    #[test]
    fn a_file_replaced_by_rename_needs_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config");
        std::fs::write(&file, b"1").unwrap();
        limited(Sandbox::new().read(&file), || {
            assert_eq!(std::fs::read(&file).unwrap(), b"1");
        });
        std::fs::write(dir.path().join("new"), b"2").unwrap();
        std::fs::rename(dir.path().join("new"), &file).unwrap();
        limited(Sandbox::new().read_replaced(&file), || {
            assert_eq!(std::fs::read(&file).unwrap(), b"2");
        });
    }

    #[test]
    fn connections() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        limited(Sandbox::new(), || {
            denied(TcpStream::connect(addr));
            denied(TcpListener::bind("127.0.0.1:0"));
            // UDP is not limited by this kernel interface.
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        });
        limited(Sandbox::new().connect_tcp(), || {
            TcpStream::connect(addr).unwrap();
            // A listener that was open before goes on.
            listener.accept().unwrap();
            denied(TcpListener::bind("127.0.0.1:0"));
        });
    }

    #[test]
    fn programs_need_the_right_to_run() {
        limited(
            Sandbox::new()
                .execute("/usr")
                .execute("/lib")
                .execute("/bin")
                .read("/etc"),
            || {
                assert!(
                    std::process::Command::new("/bin/true")
                        .status()
                        .unwrap()
                        .success()
                );
            },
        );
    }

    /// The test runner has several threads, which is the mistake this
    /// guards against.
    #[test]
    fn refuses_when_other_threads_run() {
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        std::thread::scope(|s| {
            s.spawn(move || stopped.recv());
            assert!(matches!(Sandbox::new().try_enter(), Err(Error::Threads(n)) if n > 1));
            drop(stop);
        });
    }

    #[test]
    fn capabilities_go_for_good() {
        std::thread::spawn(|| {
            drop_capabilities().unwrap();
            drop_capabilities().unwrap();
            let now = rustix::thread::capabilities(None).unwrap();
            assert!(now.effective.is_empty() && now.permitted.is_empty());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn directory_of_a_bare_name() {
        assert_eq!(directory_of(Path::new("dnsd.toml")), Path::new("."));
        assert_eq!(
            directory_of(Path::new("/run/ruddi/dnsd.toml")),
            Path::new("/run/ruddi")
        );
    }
}
