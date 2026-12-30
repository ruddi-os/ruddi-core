//! Who signed in, for the journal. Standard error is the person's screen.

use std::os::unix::net::UnixDatagram;

const SOCKETS: [&str; 2] = ["/run/systemd/journal/dev-log", "/dev/log"];

/// Facility authpriv.
const AUTH: u8 = 10 << 3;

fn send(severity: u8, text: &str) {
    let line = format!(
        "<{}>ruddi-login[{}]: {text}",
        AUTH | severity,
        std::process::id()
    );
    if let Ok(socket) = UnixDatagram::unbound() {
        // A full journal must not keep anybody out.
        let _ = socket.set_nonblocking(true);
        let _ = SOCKETS
            .iter()
            .any(|to| socket.send_to(line.as_bytes(), to).is_ok());
    }
}

pub fn info(text: &str) {
    send(6, text);
}

pub fn warning(text: &str) {
    send(4, text);
}
