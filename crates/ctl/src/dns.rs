//! `ruddictl dns`: the control socket of `ruddi-dnsd`.

use std::io::Write;
use std::net::IpAddr;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Result, bail};
use clap::Subcommand;
use ruddi_common::dnsctl::{
    self, CallError, Command, Explanation, LookupResult, MAX_PAUSE_SECS, Pause, PauseState, Reply,
    Status,
};

use crate::Context;
use crate::sysd::{accepted, print_json};
use crate::text::{clean, duration, parse_secs, when};

#[derive(Debug, Subcommand)]
pub(crate) enum DnsCmd {
    /// Counters, pauses, lists, cache and upstream resolvers.
    Status,
    /// Stop blocking for a while.
    Pause {
        /// How long, for example 30s, 5m or 2h. Without it: until `resume`.
        #[arg(value_parser = parse_secs)]
        time: Option<u32>,
        /// Only for this group; without it for every client.
        #[arg(long)]
        group: Option<String>,
    },
    /// Block again.
    Resume {
        /// End the pause of this group; without it the one for everyone.
        #[arg(long)]
        group: Option<String>,
    },
    /// Find out which list or rule blocks a name.
    #[command(visible_alias = "why")]
    Explain {
        name: String,
        /// As a member of this group (default: `default`).
        #[arg(long, conflicts_with = "client")]
        group: Option<String>,
        /// As this client address.
        #[arg(long)]
        client: Option<IpAddr>,
    },
    /// Look a name up.
    Lookup {
        name: String,
        /// A, AAAA, MX, TXT, ...
        #[arg(name = "type", default_value = "A")]
        qtype: String,
        /// Ask this upstream directly, as written in the config.
        #[arg(long)]
        via: Option<String>,
    },
    /// Empty the answer cache.
    Flush,
    /// Download the block lists now.
    RefreshLists,
}

pub(crate) fn run(ctx: &Context, c: DnsCmd) -> Result<ExitCode> {
    let command = match c {
        DnsCmd::Status => Command::Status {},
        DnsCmd::Pause { time, group } => {
            if time.is_some_and(|t| t > MAX_PAUSE_SECS) {
                bail!(
                    "the longest pause is {}; leave the time out to pause until \
                     `ruddictl dns resume`",
                    duration(u64::from(MAX_PAUSE_SECS))
                );
            }
            Command::Pause { group, secs: time }
        }
        DnsCmd::Resume { group } => Command::Resume { group },
        DnsCmd::Explain {
            name,
            group,
            client,
        } => Command::Explain {
            name,
            group,
            client,
        },
        DnsCmd::Lookup { name, qtype, via } => Command::Lookup {
            name,
            qtype: qtype.to_ascii_uppercase(),
            via,
        },
        DnsCmd::Flush => Command::FlushCache {},
        DnsCmd::RefreshLists => {
            return accepted(
                ctx,
                ruddi_common::proto::Command::RefreshLists {},
                "The lists are being downloaded. See `ruddictl dns status`.",
            );
        }
    };
    let reply = match dnsctl::call(&ctx.dns_socket, command, Duration::from_secs(20)) {
        Ok(r) => r,
        Err(CallError::Refused(e)) if ctx.json => {
            return print_json(&e).map(|_| ExitCode::FAILURE);
        }
        Err(e) => return Err(e.into()),
    };
    if ctx.json {
        return print_json(&reply);
    }
    let out = &mut std::io::stdout().lock();
    match reply {
        Reply::Status(s) => print_status(out, &s)?,
        Reply::Paused(p) => print_pauses(out, &p)?,
        Reply::Explained(e) => print_explanation(out, &e)?,
        Reply::Looked(l) => print_lookup(out, &l)?,
        Reply::Flushed { entries } => writeln!(out, "{entries} answers removed from the cache.")?,
        _ => bail!("unexpected answer from ruddi-dnsd"),
    }
    Ok(ExitCode::SUCCESS)
}

fn until(p: &Pause) -> String {
    match p.remaining_secs {
        // Rounded up: right after `pause 5m` it says 5 minutes, not 4.
        Some(s) if s > 60 => format!("for {} more", duration(u64::from(s).next_multiple_of(60))),
        Some(s) => format!("for {s} s more"),
        None => "until resumed".into(),
    }
}

fn print_pauses(out: &mut impl Write, p: &PauseState) -> std::io::Result<()> {
    match &p.global {
        Some(g) => writeln!(out, "Blocking is paused for everyone, {}.", until(g))?,
        None => writeln!(out, "Blocking is on.")?,
    }
    for g in &p.groups {
        writeln!(
            out,
            "Blocking is paused for group {}, {}.",
            clean(&g.group),
            until(&g.pause)
        )?;
    }
    Ok(())
}

fn print_status(out: &mut impl Write, s: &Status) -> std::io::Result<()> {
    writeln!(
        out,
        "ruddi-dnsd {}, started {}",
        clean(&s.version),
        when(s.started)
    )?;
    print_pauses(out, &s.pause)?;
    let c = &s.counters;
    writeln!(
        out,
        "Queries:     {} ({} blocked, {} from cache, {} forwarded, {} local, {} failed)",
        c.queries, c.blocked, c.cached, c.forwarded, c.local, c.servfail
    )?;
    if c.rate_limited + c.refused > 0 {
        writeln!(
            out,
            "Refused:     {} over the rate limit, {} not allowed",
            c.rate_limited, c.refused
        )?;
    }
    writeln!(
        out,
        "Cache:       {} of {} answers",
        s.cache.entries, s.cache.capacity
    )?;
    writeln!(out, "Upstreams:")?;
    for u in &s.upstreams {
        let state = if u.healthy { "ok" } else { "DOWN" };
        write!(out, "  {state:<5}{}", clean(&u.upstream))?;
        if let Some(z) = &u.zone {
            write!(out, " for {}", clean(z))?;
        }
        if let Some(ms) = u.latency_ms {
            write!(out, ", {ms} ms")?;
        }
        match &u.last_error {
            Some(e) if !u.healthy => writeln!(out, " ({})", clean(e))?,
            _ => writeln!(out)?,
        }
    }
    writeln!(out, "Lists:")?;
    if s.lists.is_empty() {
        writeln!(out, "  none")?;
    }
    for l in &s.lists {
        write!(
            out,
            "  {:<5} {}, {} entries",
            if l.enabled { l.kind.as_str() } else { "off" },
            clean(&l.name),
            l.entries
        )?;
        if let Some(t) = l.last_success {
            write!(out, ", from {}", when(t))?;
        }
        match &l.last_error {
            Some(e) => writeln!(out, " (last download failed: {})", clean(e))?,
            None => writeln!(out)?,
        }
    }
    Ok(())
}

fn print_explanation(out: &mut impl Write, e: &Explanation) -> std::io::Result<()> {
    let name = clean(&e.name);
    let by = e
        .decided_by
        .as_deref()
        .map(|b| format!(" by {}", clean(b)))
        .unwrap_or_default();
    match e.verdict.as_str() {
        "blocked" => writeln!(out, "{name} is blocked{by}.")?,
        "allowed" => writeln!(out, "{name} is allowed{by}.")?,
        "not_listed" => writeln!(out, "{name} is not blocked: nothing matches it.")?,
        "local" => writeln!(out, "{name} is answered by this device{by}.")?,
        "paused" => writeln!(
            out,
            "{name} is not blocked now, because blocking is paused."
        )?,
        other => writeln!(out, "{name}: {}{by}", clean(other))?,
    }
    if !e.groups.is_empty() {
        writeln!(out, "Checked for: {}", clean(&e.groups.join(", ")))?;
    }
    if !e.matches.is_empty() {
        writeln!(out, "Matches:")?;
    }
    for m in &e.matches {
        let source = match (&m.list, m.rule_id) {
            (Some(l), _) => format!("list {}", clean(l)),
            (None, Some(id)) => format!("rule {id}"),
            (None, None) => clean(&m.source),
        };
        writeln!(
            out,
            "  {:<6}{source}: {}{}, groups {}{}",
            clean(&m.action),
            clean(&m.pattern),
            if m.subtree { " and subdomains" } else { "" },
            clean(&m.groups.join(", ")),
            if m.applies { "" } else { " (does not apply)" }
        )?;
    }
    Ok(())
}

fn print_lookup(out: &mut impl Write, l: &LookupResult) -> std::io::Result<()> {
    for a in &l.answers {
        writeln!(out, "{}", clean(a))?;
    }
    if l.answers.is_empty() {
        writeln!(out, "No records.")?;
    }
    write!(
        out,
        "{} from {} in {} ms",
        clean(&l.rcode),
        clean(&l.via),
        l.latency_ms
    )?;
    match &l.ede {
        Some(e) => writeln!(out, " ({})", clean(e)),
        None => writeln!(out),
    }
}
