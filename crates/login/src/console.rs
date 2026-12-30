//! The login prompt on the device's own screen, and on a serial line.
//! `agetty` shows the text above it, asks for the name and starts this.

use std::io;
use std::time::Duration;

use crate::gate::{CONSOLE, Gate, Passed, Refusal};
use crate::{Paths, session, tty};

/// After these `agetty` starts over with a clean screen.
const ROUNDS: usize = 5;
const LIMIT: Duration = Duration::from_secs(60);

/// A development image lets root in without a password: its field in
/// `/etc/shadow` is empty. In a release it is `*`.
fn open_root(paths: &Paths) -> bool {
    std::fs::read_to_string(&paths.shadow).is_ok_and(|text| {
        text.lines()
            .filter_map(|l| l.strip_prefix("root:"))
            .any(|rest| rest.split(':').next() == Some(""))
    })
}

pub fn run(paths: &Paths, name: Option<String>) -> io::Result<()> {
    let gate = Gate::new(paths, CONSOLE);
    let mut first = name;
    for _ in 0..ROUNDS {
        let typed = match first.take() {
            Some(n) => n,
            None => match tty::ask("\nUser name: ", true, LIMIT)? {
                Some(n) => n,
                None => return Ok(()),
            },
        };
        let name = typed.trim().to_lowercase();
        if name.is_empty() {
            continue;
        }
        if name == "root" && open_root(paths) {
            return Err(session::shell(&name, None));
        }
        let Some(password) = tty::ask("Password: ", false, LIMIT)? else {
            return Ok(());
        };
        let passed = match gate.password(&name, &password) {
            Ok(Passed::Complete) => true,
            Ok(Passed::NeedsCode) => session::ask_code(&gate, &name)?,
            Err(Refusal::Wrong) => {
                tty::say("The user name or the password is wrong.");
                false
            }
            Err(e) => {
                tty::say(&e.to_string());
                false
            }
        };
        if passed {
            return Err(session::shell(&name, None));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn root_is_open_only_in_development_images() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths {
            shadow: dir.path().join("shadow"),
            ..Paths::default()
        };
        assert!(!open_root(&paths), "no file");
        for (line, open) in [
            ("root::19000:0:99999:7:::", true),
            ("root:*:19000:0:99999:7:::", false),
            ("root:!:19000::::::", false),
            ("root:$6$x$y:19000::::::", false),
            ("daemon::19000::::::\nroot:*:1::::::", false),
            ("toor::1::::::", false),
        ] {
            std::fs::write(&paths.shadow, line).unwrap();
            assert_eq!(open_root(&paths), open, "{line}");
        }
    }
}
