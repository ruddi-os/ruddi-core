//! The diagnostics bundle: one text with what a helper needs to see.
//!
//! It is made to be sent to somebody else, so it holds no passwords and no
//! list of what people looked up: `ruddi-dnsd` does not log questions, the
//! Wi-Fi passphrase and keys are not in the config, and what the config says
//! about people (client names, addresses, rules) is left out. The system log
//! is included as it is; it can hold addresses and the Wi-Fi network's name.

use std::time::Duration;

use toml_edit::{DocumentMut, Item, Table, Value};

use crate::exec;
use crate::state::State;

/// The reply must fit in one frame (1 MiB) also after JSON escaping.
const MAX_BUNDLE: usize = 600 * 1024;
const MAX_LOG: usize = 400 * 1024;
const MAX_PART: usize = 32 * 1024;
const LIMIT: Duration = Duration::from_secs(20);

/// Config entries that are replaced by `"(removed)"`, by their last name.
const PRIVATE: [&str; 16] = [
    "ssid",
    "authorized_keys",
    "clients",
    "exclude_clients",
    "exclude_domains",
    "rules",
    "records",
    "forwarders",
    "hosts",
    "url",
    "mac",
    "username",
    "password",
    "passphrase",
    "token",
    "secret",
];

fn redact(table: &mut Table) {
    let names: Vec<String> = table.iter().map(|(k, _)| k.to_owned()).collect();
    for name in names {
        let Some(item) = table.get_mut(&name) else {
            continue;
        };
        if name == "upstreams" {
            if let Some(list) = item.as_array_mut() {
                for v in list.iter_mut() {
                    if let Some(shown) = v.as_str().map(upstream_shown) {
                        let decor = v.decor().clone();
                        *v = Value::from(shown);
                        *v.decor_mut() = decor;
                    }
                }
            }
            continue;
        }
        if PRIVATE.contains(&name.as_str()) {
            let empty = match &*item {
                Item::Value(v) => {
                    v.as_str() == Some("") || v.as_array().is_some_and(toml_edit::Array::is_empty)
                }
                Item::ArrayOfTables(a) => a.is_empty(),
                _ => false,
            };
            if !empty {
                *item = toml_edit::value("(removed)");
            }
            continue;
        }
        match item {
            Item::Table(t) => redact(t),
            Item::ArrayOfTables(a) => a.iter_mut().for_each(redact),
            Item::Value(v) => redact_value(v),
            Item::None => {}
        }
    }
}

/// An upstream as the support file shows it: the server, not the path of a
/// DoH address, which some providers make personal (an id of the account).
/// `/dns-query`, the usual path, stays.
fn upstream_shown(upstream: &str) -> String {
    let Some(rest) = upstream.strip_prefix("https://") else {
        return upstream.to_owned();
    };
    let (address, name) = rest
        .split_once('#')
        .map_or((rest, None), |(a, n)| (a, Some(n)));
    let (server, path) = address.split_once('/').unwrap_or((address, ""));
    let server = server.rsplit_once('@').map_or(server, |(_, host)| host);
    let path = if path.is_empty() || path == "dns-query" {
        path
    } else {
        "(removed)"
    };
    let mut shown = format!("https://{server}/{path}");
    if path.is_empty() {
        shown.pop();
    }
    if let Some(name) = name {
        shown.push('#');
        shown.push_str(name);
    }
    shown
}

/// The same for tables written in one line, `{ ... }` and `[{ ... }]`.
fn redact_value(value: &mut Value) {
    match value {
        Value::InlineTable(t) => {
            let mut table = std::mem::take(t).into_table();
            redact(&mut table);
            *t = table.into_inline_table();
        }
        Value::Array(a) => a.iter_mut().for_each(redact_value),
        _ => {}
    }
}

/// The config without what is private.
pub fn redacted_config(doc: &DocumentMut) -> String {
    let mut doc = doc.clone();
    redact(doc.as_table_mut());
    doc.to_string()
}

/// Keeps the end of a text, from the start of a line.
fn tail(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    let rest = text.get(start..).unwrap_or_default();
    rest.split_once('\n').map_or(rest, |(_, after)| after)
}

fn section(out: &mut String, title: &str, body: &str, max: usize) {
    out.push_str(&format!("\n===== {title} =====\n"));
    let shown = tail(body.trim_end(), max);
    if shown.len() < body.trim_end().len() {
        out.push_str("(beginning left out)\n");
    }
    out.extend(
        shown
            .chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\t')),
    );
    out.push('\n');
}

/// Collects the bundle. Blocking; takes some seconds on a small board.
pub fn collect(state: &State) -> String {
    let tools = &state.settings.tools;
    let root = &state.settings.sysroot;
    let pretty = |v: serde_json::Result<String>| v.unwrap_or_else(|e| e.to_string());
    let run = |program: &std::path::Path, args: &[&str]| match exec::run(program, args, LIMIT) {
        Ok(o) if o.stdout.trim().is_empty() => o.stderr,
        Ok(o) => o.stdout,
        Err(e) => e.to_string(),
    };
    let mut out = format!(
        "RuDDI OS diagnostics\nmade at {} (unix time)\n\
         Passwords, keys and DNS history are not in this file. It does hold\n\
         addresses, and the log can hold the name of your Wi-Fi network.\n\
         Read it before you share it.\n",
        ruddi_common::unix_now()
    );
    let mut add = |title: &str, body: String, max: usize| section(&mut out, title, &body, max);
    add(
        "status",
        pretty(serde_json::to_string_pretty(&state.status())),
        MAX_PART,
    );
    add(
        "diagnostics",
        pretty(serde_json::to_string_pretty(&state.diagnostics())),
        MAX_PART,
    );
    add(
        "updates",
        pretty(serde_json::to_string_pretty(&state.update_status())),
        MAX_PART,
    );
    for file in [
        ruddi_common::paths::BUILD_CONF,
        "/proc/cmdline",
        "/proc/mounts",
    ] {
        add(file, root.read(file).unwrap_or_default(), MAX_PART);
    }
    add("config", state.redacted_config(), 2 * MAX_PART);
    add(
        "failed units",
        run(&tools.systemctl, &["--failed", "--no-pager", "--plain"]),
        MAX_PART,
    );
    add(
        "network",
        run(
            &tools.networkctl,
            &["status", "--all", "--no-pager", "--lines=0"],
        ),
        MAX_PART,
    );
    let log = |boot: &str| {
        run(
            &tools.journalctl,
            &["--no-pager", "--output=short-iso", "--lines=4000", boot],
        )
    };
    add("log of this start", log("--boot=0"), MAX_LOG);
    if out.len() > MAX_BUNDLE {
        out = format!("(beginning left out)\n{}", tail(&out, MAX_BUNDLE));
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn private_settings_are_left_out() {
        let doc: DocumentMut = r#"
schema = 1
[system]
hostname = "pi"
[network.wifi]
enabled = true
ssid = "Family Smith"
[ssh]
authorized_keys = ["ssh-ed25519 AAAA me@laptop"]
[dns]
upstreams = ["192.0.2.53"]
[[dns.clients]]
name = "Lisa's phone"
[[dns.rules]]
value = "secret.example"
[[dns.lists]]
name = "one"
url = "https://user:pass@example.org/list"
[update]
url = ""
[dhcp]
hosts = [{ mac = "02:00:00:00:00:01", name = "bedroom-tv" }]
[[dhcp.scopes]]
name = "lan"
"#
        .parse()
        .unwrap();
        let text = redacted_config(&doc);
        for gone in [
            "Smith",
            "laptop",
            "Lisa",
            "secret.example",
            "pass",
            "02:00",
            "bedroom",
        ] {
            assert!(!text.contains(gone), "{gone}: {text}");
        }
        for kept in [
            "hostname = \"pi\"",
            "192.0.2.53",
            "enabled = true",
            "url = \"\"",
        ] {
            assert!(text.contains(kept), "{kept}: {text}");
        }
        text.parse::<DocumentMut>().unwrap();

        let doc: DocumentMut = "[dns]\nupstreams = [\"tls://9.9.9.9#dns.quad9.net\", \
            \"https://1.1.1.2/dns-query#security.cloudflare-dns.com\", \
            \"https://dns.example/abc123personal#dns.example\", \"https://u:pw@[2001:db8::1]/x?id=7\"]\n"
            .parse()
            .unwrap();
        let text = redacted_config(&doc);
        assert!(
            !text.contains("abc123personal") && !text.contains("id=7") && !text.contains("pw"),
            "{text}"
        );
        for kept in [
            "\"tls://9.9.9.9#dns.quad9.net\"",
            "\"https://1.1.1.2/dns-query#security.cloudflare-dns.com\"",
            "\"https://dns.example/(removed)#dns.example\"",
            "\"https://[2001:db8::1]/(removed)\"",
        ] {
            assert!(text.contains(kept), "{kept}: {text}");
        }
        text.parse::<DocumentMut>().unwrap();

        let doc: DocumentMut = "[dns]\nlists = [{ name = \"one\", url = \"https://u:pass@x\" }]\n\
            other = { url = \"https://u:pass@y\", kept = [1, 2] }\n"
            .parse()
            .unwrap();
        let text = redacted_config(&doc);
        assert!(!text.contains("pass") && text.contains("name = \"one\""));
        assert!(text.contains("kept = [1, 2]"), "{text}");
        text.parse::<DocumentMut>().unwrap();
    }

    #[test]
    fn long_parts_keep_their_end() {
        let text: String = (0..1000).map(|i| format!("line ä {i}\n")).collect();
        let t = tail(&text, 100);
        assert!(t.len() <= 100 && t.starts_with("line ä ") && t.ends_with("999\n"));
        let mut out = String::new();
        section(&mut out, "x", &text, 100);
        assert!(out.contains("(beginning left out)"));
        let mut out = String::new();
        section(&mut out, "x", "a\u{1b}[31mb\n", 100);
        assert!(out.contains("a[31mb\n"));
    }
}
