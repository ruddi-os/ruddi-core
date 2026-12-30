//! When to serve a scope: the interface is there, has a link and an address
//! in the subnet, and no other DHCP server answers. A second server on a
//! home network hands out wrong gateways and duplicate addresses, so this
//! one looks first and stays silent when it finds one.
//!
//! No I/O: the daemon reports links, time and offers, and sends a DISCOVER
//! when told to.

use std::net::Ipv4Addr;

use ruddi_common::dhcpconfig::Mac;
use ruddi_common::dhcpproto::ScopeState;

use crate::leases::{Ms, Now};

const SECOND: Ms = 1000;
const MINUTE: Ms = 60 * SECOND;

/// A check sends a DISCOVER at these times and collects offers until the
/// end. Some servers ping an address for three seconds before offering it.
const DISCOVERS: [Ms; 3] = [0, 2 * SECOND, 4 * SECOND];
const CHECK_TIME: Ms = 6 * SECOND;
/// Checks this long after serving starts. A server found by one of these
/// was there first (a switch port may pass nothing in its first 30 s), so
/// this one stops again.
const FIRST_CHECKS: [Ms; 4] = [30 * SECOND, 2 * MINUTE, 5 * MINUTE, 10 * MINUTE];
/// Checks after that.
const LATER_CHECKS: Ms = 30 * MINUTE;
/// The same while another server is around.
const CONFLICT_CHECKS: Ms = 5 * MINUTE;
/// While silent because of another server. It must be gone for several
/// checks in a row: a router that restarts is away for a minute or two.
const RETRY: Ms = MINUTE;
const CLEAN_CHECKS: u32 = 3;
/// Shortest time between checks caused by what clients say.
const SIGHTING_PAUSE: Ms = MINUTE;
/// New attempt after the sockets could not be opened.
const FAILED_RETRY: Ms = 10 * SECOND;

/// A usable link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Up {
    /// Name and index of the interface.
    pub device: String,
    pub index: u32,
    pub mac: Mac,
    pub server_ip: Ipv4Addr,
    /// Link changes the kernel counted: a new cable may lead to another
    /// network.
    pub carrier_changes: u64,
}

/// What the daemon sees of the scope's interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    NoInterface,
    NoLink,
    NoAddress,
    Up(Up),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The link is not up, or the sockets failed.
    Down,
    /// First check on a new link.
    Checking,
    /// Silent because of another server, for this many clean checks so far.
    Silent { clean: u32 },
    /// `step`: the next of [`FIRST_CHECKS`].
    Serving { since: Ms, step: usize },
}

#[derive(Debug)]
struct Check {
    started: Ms,
    sent: usize,
    found: Vec<Ipv4Addr>,
    /// Asked for by the administrator: one clean check is enough.
    asked: bool,
}

#[derive(Debug)]
pub struct Guard {
    ignore_others: bool,
    link: Link,
    phase: Phase,
    check: Option<Check>,
    next_check: Ms,
    /// Failed to open sockets, until this time.
    failed: Option<Ms>,
    /// Found by the last check.
    others: Vec<Ipv4Addr>,
    /// There was another server since this one last served.
    wary: bool,
    last_check: Option<Now>,
    state: ScopeState,
    /// Unix seconds.
    since: u64,
}

impl Guard {
    pub fn new(ignore_others: bool, now: Now) -> Self {
        Self {
            ignore_others,
            link: Link::NoInterface,
            phase: Phase::Down,
            check: None,
            next_check: now.mono,
            failed: None,
            others: Vec::new(),
            wary: false,
            last_check: None,
            state: ScopeState::NoInterface,
            since: now.unix,
        }
    }

    pub fn set_ignore_others(&mut self, now: Now, ignore: bool) {
        if self.ignore_others == ignore {
            return;
        }
        self.ignore_others = ignore;
        if self.phase != Phase::Down {
            // Decide again with the new rule.
            self.phase = Phase::Checking;
            self.start_check(now, true);
        }
        self.update_state(now);
    }

    /// Reports the current link; does nothing when it has not changed.
    pub fn on_link(&mut self, now: Now, link: Link) {
        if link == self.link {
            return;
        }
        self.link = link;
        self.failed = None;
        self.restart(now);
    }

    fn restart(&mut self, now: Now) {
        self.check = None;
        self.phase = match self.link {
            // A server was here before the link went down. It may be a
            // router that is still starting.
            Link::Up(_) if self.wary && !self.ignore_others => Phase::Silent { clean: 0 },
            Link::Up(_) => Phase::Checking,
            _ => Phase::Down,
        };
        if self.phase != Phase::Down {
            self.start_check(now, false);
        }
        self.update_state(now);
    }

    /// The sockets could not be opened.
    pub fn on_failure(&mut self, now: Now) {
        self.check = None;
        self.phase = Phase::Down;
        self.failed = Some(now.mono + FAILED_RETRY);
        self.update_state(now);
    }

    fn start_check(&mut self, now: Now, asked: bool) {
        self.check = Some(Check {
            started: now.mono,
            sent: 0,
            found: Vec::new(),
            asked,
        });
    }

    /// The administrator wants a check now.
    pub fn check_now(&mut self, now: Now) {
        if self.phase != Phase::Down {
            self.start_check(now, true);
        }
    }

    /// A client mentioned another server. Its word alone changes nothing.
    pub fn on_sighting(&mut self, now: Now) {
        let recent = self
            .last_check
            .is_some_and(|t| now.mono - t.mono < SIGHTING_PAUSE);
        if self.phase != Phase::Down && self.check.is_none() && !recent && !self.ignore_others {
            self.start_check(now, false);
        }
    }

    /// Another server answered our DISCOVER.
    pub fn on_offer(&mut self, server: Ipv4Addr) {
        if let Some(c) = &mut self.check
            && !c.found.contains(&server)
            && c.found.len() < 8
        {
            c.found.push(server);
        }
    }

    pub fn next_timer(&self) -> Option<Ms> {
        if let Some(t) = self.failed {
            return Some(t);
        }
        if self.phase == Phase::Down {
            return None;
        }
        Some(match &self.check {
            Some(c) => c.started + DISCOVERS.get(c.sent).copied().unwrap_or(CHECK_TIME),
            None => self.next_check,
        })
    }

    /// Does what is due. True: send a DISCOVER now.
    pub fn on_timer(&mut self, now: Now) -> bool {
        if self.failed.is_some_and(|t| t <= now.mono) {
            self.failed = None;
            self.restart(now);
        }
        if self.phase == Phase::Down {
            return false;
        }
        if self.check.is_none() && self.next_check <= now.mono {
            self.start_check(now, false);
        }
        let Some(c) = &mut self.check else {
            return false;
        };
        if DISCOVERS
            .get(c.sent)
            .is_some_and(|t| c.started + t <= now.mono)
        {
            c.sent += 1;
            return true;
        }
        if c.sent >= DISCOVERS.len() && c.started + CHECK_TIME <= now.mono {
            self.finish_check(now);
        }
        false
    }

    fn finish_check(&mut self, now: Now) {
        let Some(c) = self.check.take() else { return };
        let had_others = !self.others.is_empty();
        self.others = c.found;
        self.others.sort_unstable();
        self.last_check = Some(now);
        let clean = self.others.is_empty();
        let start = Phase::Serving {
            since: now.mono,
            step: 0,
        };
        self.phase = match self.phase {
            Phase::Down => Phase::Down,
            _ if self.ignore_others => match self.phase {
                Phase::Serving { since, step } => Phase::Serving {
                    since,
                    step: step + 1,
                },
                _ => start,
            },
            Phase::Checking if clean => start,
            Phase::Checking => Phase::Silent { clean: 0 },
            Phase::Silent { clean: n } if clean => {
                if c.asked || n + 1 >= CLEAN_CHECKS {
                    start
                } else {
                    Phase::Silent { clean: n + 1 }
                }
            }
            Phase::Silent { .. } => Phase::Silent { clean: 0 },
            Phase::Serving { step, .. } if !clean && step < FIRST_CHECKS.len() => {
                Phase::Silent { clean: 0 }
            }
            Phase::Serving { since, step } => {
                // A check for another reason does not use up a step.
                let due = FIRST_CHECKS
                    .get(step)
                    .is_none_or(|t| since + t <= c.started);
                Phase::Serving {
                    since,
                    step: if due { step + 1 } else { step },
                }
            }
        };
        self.wary = !self.is_serving();
        self.next_check = match self.phase {
            Phase::Serving { since, step } => match FIRST_CHECKS.get(step) {
                Some(t) => (since + t).max(now.mono + SECOND),
                None if clean => now.mono + LATER_CHECKS,
                None => now.mono + CONFLICT_CHECKS,
            },
            _ => now.mono + RETRY,
        };
        if !clean {
            if !had_others {
                tracing::warn!(servers = ?self.others, serving = self.is_serving(),
                    "another DHCP server answers on this network");
            }
        } else if had_others {
            tracing::info!("the other DHCP server no longer answers");
        }
        self.update_state(now);
    }

    fn is_serving(&self) -> bool {
        matches!(self.phase, Phase::Serving { .. })
    }

    fn update_state(&mut self, now: Now) {
        let state = match (&self.link, self.phase) {
            (Link::NoInterface, _) => ScopeState::NoInterface,
            (Link::NoLink, _) => ScopeState::NoLink,
            (Link::NoAddress, _) => ScopeState::NoAddress,
            (Link::Up(_), Phase::Down) => ScopeState::Failed,
            (_, Phase::Checking) => ScopeState::Checking,
            (_, Phase::Silent { .. }) => {
                if self.others.is_empty() {
                    ScopeState::Checking
                } else {
                    ScopeState::OtherServer
                }
            }
            (_, Phase::Serving { .. }) => ScopeState::Active,
        };
        if state != self.state {
            self.state = state;
            self.since = now.unix;
        }
    }

    /// The link to use, unless the sockets just failed.
    pub fn up(&self) -> Option<&Up> {
        match &self.link {
            Link::Up(u) if self.phase != Phase::Down => Some(u),
            _ => None,
        }
    }

    /// A check is running: offers of other servers matter.
    pub fn is_checking(&self) -> bool {
        self.check.is_some()
    }

    /// Whether to serve, and then whether to turn down unknown clients
    /// (they may belong to another server).
    pub fn serving(&self) -> Option<bool> {
        match self.phase {
            Phase::Serving { step, .. } => {
                Some(step >= FIRST_CHECKS.len() && self.others.is_empty() && !self.ignore_others)
            }
            _ => None,
        }
    }

    pub fn state(&self) -> ScopeState {
        self.state
    }

    pub fn since(&self) -> u64 {
        self.since
    }

    pub fn others(&self) -> &[Ipv4Addr] {
        &self.others
    }

    /// Unix seconds.
    pub fn last_check(&self) -> Option<u64> {
        self.last_check.map(|t| t.unix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    fn at(mono: Ms) -> Now {
        Now {
            mono,
            unix: 1_800_000_000 + u64::try_from(mono / 1000).unwrap_or(0),
        }
    }

    fn up(changes: u64) -> Link {
        Link::Up(Up {
            device: "eth0".into(),
            index: 2,
            mac: Mac([2, 0, 0, 0, 0, 2]),
            server_ip: Ipv4Addr::new(192, 168, 1, 2),
            carrier_changes: changes,
        })
    }

    /// Runs until `end`. The other server is there while `other(time)`.
    /// Returns the number of DISCOVERs sent.
    fn run(g: &mut Guard, t: &mut Ms, end: Ms, other: impl Fn(Ms) -> bool) -> u32 {
        let mut sent = 0;
        while let Some(next) = g.next_timer().filter(|n| *n <= end) {
            assert!(next >= *t, "timer in the past");
            *t = next;
            if g.on_timer(at(*t)) {
                sent += 1;
                if other(*t) {
                    g.on_offer(ROUTER);
                }
            }
        }
        *t = end;
        sent
    }

    fn started(ignore: bool) -> (Guard, Ms) {
        let mut g = Guard::new(ignore, at(0));
        assert_eq!(g.state(), ScopeState::NoInterface);
        assert_eq!(g.next_timer(), None);
        g.on_link(at(0), up(1));
        assert_eq!(g.state(), ScopeState::Checking);
        (g, 0)
    }

    #[test]
    fn serves_a_quiet_network_after_one_check() {
        let (mut g, mut t) = started(false);
        assert_eq!(run(&mut g, &mut t, 5_999, |_| false), 3);
        assert_eq!(g.serving(), None);
        run(&mut g, &mut t, 6_000, |_| false);
        assert_eq!(g.serving(), Some(false));
        assert_eq!(g.state(), ScopeState::Active);
        // Four more checks, then it is sure.
        assert_eq!(run(&mut g, &mut t, 11 * MINUTE, |_| false), 12);
        assert_eq!(g.serving(), Some(true));
        // One check every half an hour.
        assert_eq!(run(&mut g, &mut t, 101 * MINUTE, |_| false), 9);
        assert_eq!(g.since(), at(6_000).unix);
    }

    #[test]
    fn stays_silent_while_the_router_serves() {
        let (mut g, mut t) = started(false);
        run(&mut g, &mut t, 60 * MINUTE, |_| true);
        assert_eq!(g.state(), ScopeState::OtherServer);
        assert_eq!(g.others(), [ROUTER]);
        assert_eq!(g.serving(), None);
        // A restart of the router (two minutes) changes nothing, not even
        // when the link goes down with it.
        run(&mut g, &mut t, 62 * MINUTE, |_| false);
        assert_eq!(g.serving(), None);
        g.on_link(at(t), Link::NoLink);
        assert_eq!((g.state(), g.next_timer()), (ScopeState::NoLink, None));
        g.on_link(at(t), up(3));
        run(&mut g, &mut t, 64 * MINUTE, |_| false);
        assert_eq!(g.serving(), None);
        run(&mut g, &mut t, 70 * MINUTE, |_| true);
        assert_eq!(g.state(), ScopeState::OtherServer);
        // Turned off for good.
        run(&mut g, &mut t, 74 * MINUTE, |_| false);
        assert_eq!(g.state(), ScopeState::Active);
    }

    #[test]
    fn the_administrator_does_not_have_to_wait() {
        let (mut g, mut t) = started(false);
        run(&mut g, &mut t, 10_000, |_| true);
        assert_eq!(g.state(), ScopeState::OtherServer);
        g.check_now(at(t));
        run(&mut g, &mut t, 17_000, |_| false);
        assert_eq!(g.state(), ScopeState::Active);
        assert!(g.others().is_empty());
    }

    #[test]
    fn a_slow_switch_port_hides_the_router_at_first() {
        let (mut g, mut t) = started(false);
        run(&mut g, &mut t, 60 * MINUTE, |t| t > 25_000);
        assert_eq!(g.state(), ScopeState::OtherServer);
    }

    #[test]
    fn a_later_server_does_not_stop_this_one() {
        let (mut g, mut t) = started(false);
        run(&mut g, &mut t, 20 * MINUTE, |_| false);
        assert_eq!(g.serving(), Some(true));
        g.on_sighting(at(t));
        assert!(g.is_checking());
        run(&mut g, &mut t, 21 * MINUTE, |_| true);
        // It keeps serving, but turns nobody down any more.
        assert_eq!(g.state(), ScopeState::Active);
        assert_eq!(g.serving(), Some(false));
        assert_eq!(g.others(), [ROUTER]);
        run(&mut g, &mut t, 27 * MINUTE, |_| false);
        assert_eq!(g.serving(), Some(true));
    }

    #[test]
    fn sightings_are_limited() {
        let (mut g, mut t) = started(false);
        run(&mut g, &mut t, 20 * MINUTE, |_| false);
        let mut sent = 0;
        for _ in 0..600 {
            g.on_sighting(at(t));
            let end = t + 1000;
            sent += run(&mut g, &mut t, end, |_| false);
        }
        assert!(sent <= 3 * 10, "{sent}");
    }

    #[test]
    fn two_servers_on_purpose() {
        let (mut g, mut t) = started(true);
        run(&mut g, &mut t, 60 * MINUTE, |_| true);
        assert_eq!(g.state(), ScopeState::Active);
        assert_eq!(g.serving(), Some(false), "never turns clients down");
        g.set_ignore_others(at(t), false);
        run(&mut g, &mut t, 61 * MINUTE, |_| true);
        assert_eq!(g.state(), ScopeState::OtherServer);
    }

    #[test]
    fn socket_failure_is_retried() {
        let (mut g, mut t) = started(false);
        g.on_failure(at(t));
        assert_eq!(g.state(), ScopeState::Failed);
        assert!(g.up().is_none());
        run(&mut g, &mut t, 9_999, |_| false);
        assert!(g.up().is_none());
        run(&mut g, &mut t, 10_000, |_| false);
        assert!(g.up().is_some());
        run(&mut g, &mut t, 20_000, |_| false);
        assert_eq!(g.state(), ScopeState::Active);
    }

    #[test]
    fn a_new_cable_is_a_new_network() {
        let (mut g, mut t) = started(false);
        run(&mut g, &mut t, 20 * MINUTE, |_| false);
        g.on_link(at(t), up(1));
        assert_eq!(g.state(), ScopeState::Active);
        g.on_link(at(t), up(3));
        assert_eq!((g.state(), g.serving()), (ScopeState::Checking, None));
    }
}
