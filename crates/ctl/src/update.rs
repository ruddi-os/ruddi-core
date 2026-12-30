//! `ruddictl update`: slots and releases.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use clap::{Subcommand, ValueEnum};
use ruddi_common::config;
use ruddi_common::proto::{Command, Reply};
use ruddi_common::sysreq::{SlotInfo, UpdateOutcome, UpdatePhase, UpdateStatusReport};
use ruddi_common::updateconfig::UpdateMode;

use crate::Context;
use crate::sysd::{ask, print_json};
use crate::text::{clean, mib, when};

#[derive(Debug, Subcommand)]
pub(crate) enum UpdateCmd {
    /// Both system slots, the newest release, and past updates.
    #[command(visible_alias = "slots")]
    Status,
    /// Ask the update server for a new release now.
    Check,
    /// Install the newest release, or a bundle file, and restart into it.
    /// If the new release does not work, the device goes back by itself.
    Install {
        /// A signed bundle (.raucb) on this device, in /data or /run.
        bundle: Option<PathBuf>,
        /// Accept a bundle that is not newer than the running release.
        #[arg(long, requires = "bundle")]
        allow_downgrade: bool,
        /// Required: confirms the restart.
        #[arg(long)]
        yes: bool,
    },
    /// Restart into the release in the other slot (the previous one).
    GoBack {
        /// Required: confirms the restart.
        #[arg(long)]
        yes: bool,
    },
    /// Show or change whether new releases install by themselves.
    Mode { mode: Option<Mode> },
    /// Hide the notice about a failed or rolled back update.
    Dismiss,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum Mode {
    /// Install new releases at night and restart into them (the default).
    Automatic,
    /// Look for new releases at night and show them. You install them.
    Manual,
    /// Do not look for new releases.
    Off,
}

pub(crate) fn run(ctx: &Context, c: UpdateCmd) -> Result<ExitCode> {
    match c {
        UpdateCmd::Status => {
            let reply = match ask(ctx, Command::UpdateStatus {})? {
                Ok(r) => r,
                Err(code) => return Ok(code),
            };
            if ctx.json {
                return print_json(&reply);
            }
            let Reply::UpdateStatus(s) = reply else {
                bail!("unexpected answer from ruddi-sysd");
            };
            print_status(&mut std::io::stdout().lock(), &s)?;
            Ok(ExitCode::SUCCESS)
        }
        UpdateCmd::Check => {
            if let Some(code) = start(ctx, Command::UpdateCheck {})? {
                return Ok(code);
            }
            let Some(s) = follow(ctx)? else {
                return Ok(ExitCode::SUCCESS);
            };
            match (&s.last_check, &s.available) {
                (Some(c), _) if !c.ok => {
                    eprintln!("ruddictl: {}", clean(&c.message));
                    return Ok(ExitCode::FAILURE);
                }
                (Some(_), Some(a)) => {
                    println!("Release {} is available.", clean(&a.version));
                    println!("Install it with `ruddictl update install --yes`.");
                }
                (Some(_), None) => println!("This is the newest release."),
                (None, _) => {
                    let why = s.message.as_deref().unwrap_or("the check did not run");
                    eprintln!("ruddictl: {}", clean(why));
                    return Ok(ExitCode::FAILURE);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        UpdateCmd::Install {
            bundle,
            allow_downgrade,
            yes,
        } => {
            if !yes {
                bail!("the device restarts after the install; add --yes to confirm");
            }
            let bundle = bundle.map(bundle_path).transpose()?;
            install(
                ctx,
                Command::UpdateInstall {
                    bundle,
                    allow_downgrade,
                },
            )
        }
        UpdateCmd::GoBack { yes } => {
            if !yes {
                bail!("the device restarts into the other slot; add --yes to confirm");
            }
            install(ctx, Command::UpdateGoBack {})
        }
        UpdateCmd::Mode { mode: None } => {
            let reply = match ask(ctx, Command::UpdateStatus {})? {
                Ok(r) => r,
                Err(code) => return Ok(code),
            };
            if ctx.json {
                return print_json(&reply);
            }
            let Reply::UpdateStatus(s) = reply else {
                bail!("unexpected answer from ruddi-sysd");
            };
            println!("{}", mode_text(s.mode));
            Ok(ExitCode::SUCCESS)
        }
        UpdateCmd::Mode { mode: Some(mode) } => set_mode(ctx, mode),
        UpdateCmd::Dismiss => crate::sysd::accepted(ctx, Command::UpdateDismiss {}, "Done."),
    }
}

fn mode_text(mode: UpdateMode) -> &'static str {
    match mode {
        UpdateMode::Install => "Automatic: new releases install at night.",
        UpdateMode::Check => {
            "Manual: new releases are shown; install them with `ruddictl update install --yes`."
        }
        UpdateMode::Off => "Off: the device does not look for new releases.",
    }
}

fn set_mode(ctx: &Context, mode: Mode) -> Result<ExitCode> {
    let (value, mode) = match mode {
        Mode::Automatic => ("install", UpdateMode::Install),
        Mode::Manual => ("check", UpdateMode::Check),
        Mode::Off => ("off", UpdateMode::Off),
    };
    let now = match ask(ctx, Command::GetConfig {})? {
        Ok(Reply::Config(c)) => c,
        Ok(_) => bail!("unexpected answer from ruddi-sysd"),
        Err(code) => return Ok(code),
    };
    let mut doc = config::parse(&now.text)
        .context("the settings of the device cannot be read")?
        .doc;
    // Only this value changes: comments and everything else stay.
    let update = doc
        .entry("update")
        .or_insert_with(toml_edit::table)
        .as_table_like_mut()
        .context("the settings of the device cannot be read")?;
    match update.get_mut("mode").and_then(|i| i.as_value_mut()) {
        Some(old) => {
            let decor = old.decor().clone();
            *old = value.into();
            *old.decor_mut() = decor;
        }
        None => {
            update.insert("mode", toml_edit::value(value));
        }
    }
    let command = Command::ApplyConfig {
        text: doc.to_string(),
        base_generation: Some(now.generation),
        wifi_passphrase: None,
    };
    match ask(ctx, command)? {
        Ok(reply) if ctx.json => print_json(&reply),
        Ok(Reply::ConfigApplied { .. }) => {
            println!("{}", mode_text(mode));
            Ok(ExitCode::SUCCESS)
        }
        Ok(_) => bail!("unexpected answer from ruddi-sysd"),
        Err(code) => Ok(code),
    }
}

/// sysd has its own private `/tmp` and needs the whole path.
fn bundle_path(p: PathBuf) -> Result<String> {
    let full = p
        .canonicalize()
        .with_context(|| format!("reading {}", p.display()))?;
    if full.starts_with("/tmp") || full.starts_with("/var/tmp") {
        bail!("move the bundle to /data first; services cannot see /tmp");
    }
    full.into_os_string()
        .into_string()
        .map_err(|_| anyhow::anyhow!("the path is not UTF-8"))
}

/// Starts a job. `Some(code)`: nothing more to do.
fn start(ctx: &Context, command: Command) -> Result<Option<ExitCode>> {
    match ask(ctx, command)? {
        Ok(reply) if ctx.json => print_json(&reply).map(Some),
        Ok(Reply::Accepted) => Ok(None),
        Ok(_) => bail!("unexpected answer from ruddi-sysd"),
        Err(code) => Ok(Some(code)),
    }
}

fn install(ctx: &Context, command: Command) -> Result<ExitCode> {
    if let Some(code) = start(ctx, command)? {
        return Ok(code);
    }
    match follow(ctx)? {
        None => {
            println!("See the result with `ruddictl update status` after the restart.");
            Ok(ExitCode::SUCCESS)
        }
        Some(s) => {
            let why = s.message.as_deref().unwrap_or("nothing was installed");
            println!("{}", clean(why));
            // No newer release is a result, not a failure.
            let fine = s.available.is_none() && s.last_check.is_some_and(|c| c.ok);
            Ok(if fine {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    }
}

/// Shows the progress of a job until it ends. `None`: the device restarts.
fn follow(ctx: &Context) -> Result<Option<Box<UpdateStatusReport>>> {
    let mut shown = String::new();
    loop {
        let s = match ask(ctx, Command::UpdateStatus {}) {
            Ok(Ok(Reply::UpdateStatus(s))) => s,
            Ok(_) => bail!("unexpected answer from ruddi-sysd"),
            // The restart has begun.
            Err(_) if shown.starts_with("Restarting") => return Ok(None),
            Err(e) => return Err(e),
        };
        if matches!(s.phase, UpdatePhase::Idle | UpdatePhase::Ready) {
            return Ok(Some(s));
        }
        let mut line = match (&s.message, s.phase) {
            (Some(m), _) => clean(m),
            (None, UpdatePhase::Checking) => "Asking the update server.".into(),
            (None, _) => "Working.".into(),
        };
        if let Some(p) = s.percent.filter(|p| *p > 0) {
            line.push_str(&format!(" {} %", p / 10 * 10));
        }
        if line != shown {
            println!("{line}");
            shown = line;
        }
        if s.phase == UpdatePhase::Rebooting {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn release(slot: &SlotInfo) -> String {
    let version = slot.version.as_deref().unwrap_or("release unknown");
    match &slot.build {
        Some(b) => clean(&format!("{version} (build {b})")),
        None => clean(version),
    }
}

fn print_status(out: &mut impl Write, s: &UpdateStatusReport) -> std::io::Result<()> {
    if s.current.slot.is_empty() {
        // Otherwise the line "Now" says why.
        if s.message.is_none() {
            writeln!(out, "Slots:       not read yet, ask again in a moment")?;
        }
    } else {
        writeln!(
            out,
            "Slot {}:      {}, running",
            s.current.slot,
            release(&s.current)
        )?;
    }
    if let Some(o) = &s.other {
        let state = if o.bootable {
            "can be started"
        } else {
            "cannot be started"
        };
        writeln!(out, "Slot {}:      {}, {state}", o.slot, release(o))?;
    }
    if s.phase != UpdatePhase::Idle || s.message.is_some() {
        let text = s
            .message
            .clone()
            .unwrap_or_else(|| format!("{:?}", s.phase));
        writeln!(out, "Now:         {}", clean(&text))?;
    }
    let mode = match s.mode {
        UpdateMode::Install => "installs new releases at night",
        UpdateMode::Check => "no, shows new releases for you to install",
        UpdateMode::Off => "off",
    };
    writeln!(out, "Automatic:   {mode}, channel {}", s.channel.as_str())?;
    if !s.configured {
        writeln!(
            out,
            "Server:      none; install releases with `ruddictl update install FILE`"
        )?;
    }
    match &s.available {
        Some(a) => {
            write!(out, "Available:   {}", clean(&a.version))?;
            if a.security {
                write!(out, ", security fix")?;
            }
            if let Some(b) = a.size_bytes {
                write!(out, ", {} MiB", mib(b))?;
            }
            if a.failed_before {
                write!(out, ", skipped at night (left or failed before)")?;
            }
            writeln!(out)?;
            if !a.summary.is_empty() {
                writeln!(out, "             {}", clean(&a.summary))?;
            }
            if let Some(u) = &a.notes_url {
                writeln!(out, "             {}", clean(u))?;
            }
        }
        None if s.last_check.as_ref().is_some_and(|c| c.ok) => {
            writeln!(out, "Available:   nothing newer")?;
        }
        None => {}
    }
    if let Some(c) = &s.last_check {
        let result = if c.ok {
            "ok".to_owned()
        } else {
            clean(&c.message)
        };
        writeln!(out, "Last check:  {}, {result}", when(c.at))?;
    }
    if let Some(t) = s.next_check_at {
        writeln!(out, "Next check:  {}", when(t))?;
    }
    if !s.history.is_empty() {
        writeln!(out, "History:")?;
    }
    for h in &s.history {
        let what = match h.outcome {
            UpdateOutcome::Committed => "installed",
            UpdateOutcome::RolledBack => "did not work, went back",
            UpdateOutcome::Failed => "not installed",
        };
        write!(
            out,
            "  {}  {} -> {}: {what}",
            when(h.at),
            clean(&h.from_version),
            clean(&h.version)
        )?;
        match &h.reason {
            Some(r) => writeln!(out, " ({})", clean(r))?,
            None => writeln!(out)?,
        }
    }
    Ok(())
}
