//! Asking questions on a terminal.

use std::io::{self, IsTerminal as _, Write as _};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::stdio::stdin;
use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};

/// More than any name, password or code.
const MAX_LINE: usize = 1024;

/// Puts the terminal back as it was.
struct Quiet(Termios);

impl Quiet {
    /// Stops showing what is typed. `None` if this is not a terminal.
    fn new() -> io::Result<Option<Self>> {
        if !io::stdin().is_terminal() {
            return Ok(None);
        }
        let before = tcgetattr(stdin())?;
        let mut quiet = before.clone();
        quiet.local_modes &= !(LocalModes::ECHO | LocalModes::ECHOE | LocalModes::ECHOK);
        // The Enter that ends the line still moves on to the next one.
        quiet.local_modes |= LocalModes::ECHONL | LocalModes::ICANON | LocalModes::ISIG;
        // Drops what was typed before the question.
        tcsetattr(stdin(), OptionalActions::Flush, &quiet)?;
        Ok(Some(Self(before)))
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        let _ = tcsetattr(stdin(), OptionalActions::Now, &self.0);
    }
}

pub fn say(text: &str) {
    let mut out = io::stderr().lock();
    let _ = writeln!(out, "{text}");
}

/// One line of input. `None` at the end of the input, after `limit` without
/// an answer, or for a line that is too long.
pub fn ask(question: &str, show: bool, limit: Duration) -> io::Result<Option<String>> {
    let _quiet = if show { None } else { Quiet::new()? };
    let mut out = io::stderr().lock();
    out.write_all(question.as_bytes())?;
    out.flush()?;
    drop(out);
    let limit = Timespec::try_from(limit).map_err(io::Error::other)?;
    let mut line = Vec::new();
    loop {
        let mut fds = [PollFd::from_borrowed_fd(stdin(), PollFlags::IN)];
        if poll(&mut fds, Some(&limit))? == 0 {
            return Ok(None);
        }
        // Byte by byte: what follows the line belongs to the shell.
        let mut byte = [0u8];
        match (rustix::io::read(stdin(), &mut byte)?, byte) {
            (0, _) => return Ok(None),
            (_, [b'\n']) => break,
            (_, [b]) if line.len() < MAX_LINE => line.push(b),
            _ => return Ok(None),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}
