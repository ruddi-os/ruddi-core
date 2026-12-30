//! Commands for `ruddi-sysd`, except updates.

use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use clap::Subcommand;
use ruddi_common::client::{Client, ClientError};
use ruddi_common::config::MAX_CONFIG_BYTES;
use ruddi_common::diag::Severity;
use ruddi_common::proto::{Command, ErrorReply, Reply, Secret, StatusReport};
use ruddi_common::{fsutil, paths};

use crate::Context;
use crate::text::{clean, duration, mib, when};

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCmd {
    /// Print the current config.toml, or save it to a file.
    #[command(visible_alias = "export")]
    Show { file: Option<PathBuf> },
    /// Validate a file without applying it.
    Check {
        /// `-` for standard input.
        file: PathBuf,
    },
    /// Validate and store a file as the next config generation.
    #[command(visible_alias = "import")]
    Apply {
        /// `-` for standard input.
        file: PathBuf,
        /// Refuse if the config changed since this generation.
        #[arg(long)]
        base_generation: Option<u64>,
        /// Read a new Wi-Fi passphrase from the first line of standard input.
        /// It is stored apart from the config and never shown again.
        #[arg(long)]
        wifi_passphrase_stdin: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum NetworkCmd {
    /// Keep the network settings applied last. Without this, a network
    /// change is undone after `network.confirm_secs` (default 2 minutes).
    Confirm,
}

const QUICK: Duration = Duration::from_secs(15);

/// One question to sysd. `Err(code)`: sysd refused, and said so already.
pub(crate) fn ask(ctx: &Context, command: Command) -> Result<Result<Reply, ExitCode>> {
    ask_for(ctx, command, QUICK)
}

fn ask_for(ctx: &Context, command: Command, patience: Duration) -> Result<Result<Reply, ExitCode>> {
    let mut client = Client::connect(&ctx.socket, patience)?;
    match client.call(command) {
        Ok(reply) => Ok(Ok(reply)),
        Err(ClientError::Refused(e)) => {
            refused(ctx, &e)?;
            Ok(Err(ExitCode::FAILURE))
        }
        Err(e) => Err(e.into()),
    }
}

fn refused(ctx: &Context, e: &ErrorReply) -> Result<()> {
    if ctx.json {
        println!("{}", serde_json::to_string_pretty(e)?);
        return Ok(());
    }
    eprintln!("ruddictl: {}", clean(&e.message));
    for p in &e.problems {
        eprintln!("  {}", clean(&p.to_string()));
    }
    Ok(())
}

pub(crate) fn print_json(reply: &impl serde::Serialize) -> Result<ExitCode> {
    println!("{}", serde_json::to_string_pretty(reply)?);
    Ok(ExitCode::SUCCESS)
}

/// Sends a command and prints its reply.
pub(crate) fn simple(ctx: &Context, command: Command) -> Result<ExitCode> {
    let reply = match ask(ctx, command)? {
        Ok(r) => r,
        Err(code) => return Ok(code),
    };
    if ctx.json {
        return print_json(&reply);
    }
    print_reply(&mut std::io::stdout().lock(), reply)
}

/// A command whose reply is only "accepted".
pub(crate) fn accepted(ctx: &Context, command: Command, done: &str) -> Result<ExitCode> {
    match ask(ctx, command)? {
        Ok(reply) if ctx.json => print_json(&reply),
        Ok(Reply::Accepted) => {
            println!("{done}");
            Ok(ExitCode::SUCCESS)
        }
        Ok(_) => bail!("unexpected answer from ruddi-sysd"),
        Err(code) => Ok(code),
    }
}

fn read_config_file(file: &Path) -> Result<String> {
    let bytes = if file == Path::new("-") {
        let mut bytes = Vec::new();
        std::io::stdin()
            .lock()
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut bytes)
            .context("reading standard input")?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
            bail!("the config is larger than {MAX_CONFIG_BYTES} bytes");
        }
        bytes
    } else {
        fsutil::read_limited(file, MAX_CONFIG_BYTES)
            .with_context(|| format!("reading {}", file.display()))?
    };
    String::from_utf8(bytes).context("the file is not UTF-8")
}

fn read_passphrase() -> Result<Secret> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprint!("Wi-Fi passphrase (shown as you type): ");
    }
    let mut line = String::new();
    stdin
        .lock()
        .read_line(&mut line)
        .context("reading the passphrase")?;
    let line = line.trim_end_matches(['\n', '\r']).to_owned();
    if line.is_empty() {
        bail!("no passphrase on standard input");
    }
    Ok(Secret(line))
}

pub(crate) fn config(ctx: &Context, c: ConfigCmd) -> Result<ExitCode> {
    match c {
        ConfigCmd::Show { file: None } => simple(ctx, Command::GetConfig {}),
        ConfigCmd::Show { file: Some(file) } => match ask(ctx, Command::GetConfig {})? {
            Ok(Reply::Config(c)) => {
                std::fs::write(&file, &c.text)
                    .with_context(|| format!("writing {}", file.display()))?;
                println!(
                    "Config generation {} saved to {}. Passwords and the Wi-Fi passphrase \
                     are not in it.",
                    c.generation,
                    file.display()
                );
                Ok(ExitCode::SUCCESS)
            }
            Ok(_) => bail!("unexpected answer from ruddi-sysd"),
            Err(code) => Ok(code),
        },
        ConfigCmd::Check { file } => simple(
            ctx,
            Command::CheckConfig {
                text: read_config_file(&file)?,
            },
        ),
        ConfigCmd::Apply {
            file,
            base_generation,
            wifi_passphrase_stdin,
        } => {
            if wifi_passphrase_stdin && file == Path::new("-") {
                bail!("the config and the passphrase cannot both come from standard input");
            }
            simple(
                ctx,
                Command::ApplyConfig {
                    text: read_config_file(&file)?,
                    base_generation,
                    wifi_passphrase: if wifi_passphrase_stdin {
                        Some(read_passphrase()?)
                    } else {
                        None
                    },
                },
            )
        }
    }
}

pub(crate) fn setup(ctx: &Context) -> Result<ExitCode> {
    let reply = match ask(ctx, Command::SetupStatus {})? {
        Ok(r) => r,
        Err(code) => return Ok(code),
    };
    if ctx.json {
        return print_json(&reply);
    }
    let Reply::SetupStatus { code_required } = reply else {
        bail!("unexpected answer from ruddi-sysd");
    };
    if !code_required {
        println!("The first setup is done.");
        return Ok(ExitCode::SUCCESS);
    }
    if !Path::new(crate::account::API_PROGRAM).exists() {
        println!("This system has no web interface, so there is nothing to set up.");
        return Ok(ExitCode::SUCCESS);
    }
    println!("This device is not set up yet. Open its address in a web browser.");
    // Only root can read it, and root owns the device anyway.
    let file = Path::new(paths::DATA_DIR)
        .join(paths::SECRETS_SUBDIR)
        .join("setup-code");
    match fsutil::read_limited(&file, 64) {
        Ok(b) => println!("Setup code: {}", clean(String::from_utf8_lossy(&b).trim())),
        Err(_) => println!("The setup code is on the device's screen."),
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn bundle(ctx: &Context, file: Option<&Path>) -> Result<ExitCode> {
    let reply = match ask_for(ctx, Command::DiagnosticsBundle {}, Duration::from_secs(120))? {
        Ok(r) => r,
        Err(code) => return Ok(code),
    };
    if ctx.json && file.is_none() {
        return print_json(&reply);
    }
    let Reply::DiagnosticsBundle { text } = reply else {
        bail!("unexpected answer from ruddi-sysd");
    };
    match file {
        Some(f) => {
            std::fs::write(f, &text).with_context(|| format!("writing {}", f.display()))?;
            println!("Diagnostics saved to {}.", f.display());
        }
        None => print!("{}", clean(&text)),
    }
    Ok(ExitCode::SUCCESS)
}

fn print_reply(out: &mut impl Write, reply: Reply) -> Result<ExitCode> {
    match reply {
        Reply::Pong { protocol, version } => {
            writeln!(out, "ruddi-sysd {version} (protocol {protocol})")?
        }
        Reply::Status(s) => print_status(out, &s)?,
        Reply::Diagnostics(d) => {
            if d.active.is_empty() {
                writeln!(out, "No problems found.")?;
            }
            for diag in &d.active {
                let sev = match diag.severity {
                    Severity::Error => "ERROR",
                    Severity::Warning => "WARN ",
                    Severity::Info => "INFO ",
                };
                writeln!(
                    out,
                    "{sev} {} (since {})",
                    clean(&diag.message),
                    when(diag.since)
                )?;
            }
        }
        Reply::Config(c) => {
            if !c.problems.is_empty() {
                eprintln!("note: config loaded from {:?} because:", c.source);
                for p in &c.problems {
                    eprintln!("  {}", clean(p));
                }
            }
            write!(out, "{}", c.text)?;
        }
        Reply::ConfigCheck { ok: true, .. } => writeln!(out, "Config is valid.")?,
        Reply::ConfigCheck {
            ok: false,
            problems,
        } => {
            writeln!(out, "Config has errors:")?;
            for p in &problems {
                writeln!(out, "  {}", clean(&p.to_string()))?;
            }
            return Ok(ExitCode::FAILURE);
        }
        Reply::ConfigApplied {
            generation,
            confirm_within_secs,
        } => {
            writeln!(out, "Config stored as generation {generation}.")?;
            if let Some(secs) = confirm_within_secs {
                writeln!(
                    out,
                    "The network settings changed. Check that you can still reach the device, \
                     then run `ruddictl network confirm` within {secs} seconds, or the previous \
                     network settings come back."
                )?;
            }
        }
        Reply::NetworkConfirmed { was_pending: true } => {
            writeln!(out, "Network settings confirmed.")?
        }
        Reply::NetworkConfirmed { was_pending: false } => {
            writeln!(out, "No network change was waiting for confirmation.")?
        }
        Reply::TimeSaved { unix } => writeln!(out, "Time saved ({}).", when(unix))?,
        // The commands with these replies print them themselves.
        other => writeln!(out, "{}", serde_json::to_string_pretty(&other)?)?,
    }
    Ok(ExitCode::SUCCESS)
}

fn print_status(out: &mut impl Write, s: &StatusReport) -> std::io::Result<()> {
    writeln!(out, "RuDDI OS core {} (protocol {})", s.version, s.protocol)?;
    let or = |v: &Option<String>, none: &str| clean(v.as_deref().unwrap_or(none));
    writeln!(out, "Model:       {}", or(&s.model, "unknown"))?;
    writeln!(out, "Profile:     {:?}", s.profile)?;
    writeln!(out, "Boot slot:   {}", or(&s.boot_slot, "-"))?;
    writeln!(out, "Uptime:      {}", duration(s.uptime_secs))?;
    writeln!(out, "Clock:       {} ({:?})", when(s.unix_time), s.clock)?;
    writeln!(
        out,
        "Config:      generation {} ({:?})",
        s.config_generation, s.config_source
    )?;
    if let Some(m) = s.memory {
        writeln!(
            out,
            "Memory:      {} MiB available of {} MiB, swap {} MiB used",
            mib(m.available_bytes),
            mib(m.total_bytes),
            mib(m.swap_total_bytes.saturating_sub(m.swap_free_bytes))
        )?;
    }
    if let Some(d) = s.data {
        writeln!(
            out,
            "Data:        {} MiB free of {} MiB",
            mib(d.free_bytes),
            mib(d.total_bytes)
        )?;
    }
    if let Some(p) = s.network_pending {
        writeln!(
            out,
            "Network:     change waiting for confirmation, undone in {} s",
            p.remaining_secs
        )?;
    }
    writeln!(out, "Diagnostics: {} active", s.active_diagnostics)
}
