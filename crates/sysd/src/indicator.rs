//! The status LED and the reset button: what a person can see and do at the
//! device itself, without a screen (plan section 4.5).
//!
//! While all is well the green activity LED is left alone and shows card
//! activity, as on any Raspberry Pi. Anything else is a blink pattern
//! (`docs/provisioning.md` has the table for users).

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ruddi_common::config::StatusLed;
use ruddi_common::diag::Severity;
use ruddi_common::sysreq::UpdatePhase;
use ruddi_sys::gpio::Button;

use crate::collect::SysRoot;
use crate::state::State;

/// The activity LED's names on current and older kernels.
const LEDS: [&str; 2] = ["ACT", "led0"];
/// How long the button must be held for a factory reset.
pub const HOLD: Duration = Duration::from_secs(10);
/// How often the button is read, and the LED looked at.
const BUTTON_TICK: Duration = Duration::from_millis(100);
const LED_TICK: Duration = Duration::from_secs(2);

/// What the LED tells, most important first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// Held long enough: letting go now resets the device.
    ResetArmed,
    /// The reset button is down.
    ButtonDown,
    /// Do not cut the power: an update is being written or checked.
    Updating,
    /// Something needs attention (an active error).
    Unhealthy,
    /// The last update did not work; the previous release runs.
    RolledBack,
    /// Waiting for the first administrator.
    Setup,
    /// All is well: card activity.
    Normal,
    /// `status_led = "off"`.
    Dark,
}

impl Signal {
    /// Milliseconds on, off, on, off, ...; empty: no pattern.
    fn steps(self) -> &'static [u32] {
        match self {
            Signal::ResetArmed => &[50, 50],
            Signal::ButtonDown => &[500, 100],
            Signal::Updating => &[125, 125],
            Signal::Unhealthy => &[150, 200, 150, 200, 150, 1000],
            Signal::RolledBack => &[150, 200, 150, 1000],
            Signal::Setup => &[1000, 1000],
            Signal::Normal | Signal::Dark => &[],
        }
    }
}

/// Which signal fits the state of the device.
pub fn signal(
    setting: StatusLed,
    phase: UpdatePhase,
    worst: Option<Severity>,
    rolled_back: bool,
    setup: bool,
) -> Signal {
    if setting == StatusLed::Off {
        return Signal::Dark;
    }
    match phase {
        UpdatePhase::Installing | UpdatePhase::Rebooting | UpdatePhase::Verifying => {
            return Signal::Updating;
        }
        UpdatePhase::Idle | UpdatePhase::Checking | UpdatePhase::Ready => {}
    }
    if worst == Some(Severity::Error) {
        Signal::Unhealthy
    } else if rolled_back {
        Signal::RolledBack
    } else if setup {
        Signal::Setup
    } else {
        Signal::Normal
    }
}

/// The LED class device. Missing on boards without one: then `set` does
/// nothing.
#[derive(Debug)]
pub struct Led {
    dir: Option<PathBuf>,
    /// The trigger the LED had at start, put back for `Normal`.
    usual: String,
    shown: Signal,
}

/// The active trigger in `none timer [mmc0] pattern`.
fn active_trigger(text: &str) -> Option<&str> {
    text.split_whitespace()
        .find_map(|t| t.strip_prefix('[')?.strip_suffix(']'))
}

impl Led {
    pub fn open(root: &SysRoot) -> Self {
        let dir = LEDS
            .iter()
            .map(|n| root.path(&format!("/sys/class/leds/{n}")))
            .find(|d| d.join("trigger").exists());
        let usual = dir
            .as_ref()
            .and_then(|d| std::fs::read_to_string(d.join("trigger")).ok())
            .and_then(|t| active_trigger(&t).map(str::to_owned))
            // sysd was restarted while it showed a pattern: the card
            // activity trigger is the kernel's default on every Pi.
            .filter(|t| !["pattern", "timer", "none"].contains(&t.as_str()))
            .unwrap_or_else(|| "mmc0".into());
        Self {
            dir,
            usual,
            shown: Signal::Normal,
        }
    }

    /// Shows a signal. Only writes when it changes.
    pub fn set(&mut self, signal: Signal) {
        if self.shown == signal {
            return;
        }
        self.shown = signal;
        if let Err(e) = self.write(signal) {
            tracing::debug!(error = %e, ?signal, "could not set the status LED");
        }
    }

    fn write(&self, signal: Signal) -> io::Result<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let put = |name: &str, value: &str| std::fs::write(dir.join(name), value);
        let steps = signal.steps();
        let (Some(on), Some(off)) = (steps.first(), steps.get(1)) else {
            return if signal == Signal::Dark {
                put("trigger", "none")?;
                put("brightness", "0")
            } else {
                put("trigger", &self.usual)
            };
        };
        let has_pattern = std::fs::read_to_string(dir.join("trigger"))?
            .split_whitespace()
            .any(|t| t.trim_matches(['[', ']']) == "pattern");
        if has_pattern {
            let max = std::fs::read_to_string(dir.join("max_brightness"))?;
            put("trigger", "pattern")?;
            put("pattern", &pattern(steps, max.trim()))
        } else {
            // Kernels without the pattern trigger: plain blinking.
            put("trigger", "timer")?;
            put("delay_on", &on.to_string())?;
            put("delay_off", &off.to_string())
        }
    }
}

/// `brightness milliseconds` pairs. The trigger fades from each value to the
/// next one, so every step is followed by a jump of zero milliseconds.
fn pattern(steps: &[u32], max: &str) -> String {
    let mut out = String::new();
    for (i, ms) in steps.iter().enumerate() {
        let (now, next) = if i % 2 == 0 { (max, "0") } else { ("0", max) };
        out.push_str(&format!("{now} {ms} {now} 0 {next} 0 "));
    }
    out.trim_end().to_owned()
}

/// Turns button readings into a decision.
///
/// The reset happens when the button is let go after [`HOLD`], never while
/// it is down, and only if it was seen up first. So a line that is stuck
/// low, a shorted pin or an add-on board cannot erase the device.
#[derive(Debug, Default)]
pub struct Press {
    seen_up: bool,
    down_since: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pressed {
    No,
    Down,
    /// Held long enough.
    Armed,
    /// Let go after that: reset.
    Reset,
}

/// Held for longer than this is not a finger.
const STUCK: Duration = Duration::from_secs(60);

impl Press {
    pub fn read(&mut self, down: bool, now: Instant) -> Pressed {
        if !down {
            self.seen_up = true;
            let held = self
                .down_since
                .take()
                .map(|t| now.saturating_duration_since(t));
            return if held.is_some_and(|h| (HOLD..STUCK).contains(&h)) {
                Pressed::Reset
            } else {
                Pressed::No
            };
        }
        if !self.seen_up {
            return Pressed::No;
        }
        let since = *self.down_since.get_or_insert(now);
        let held = now.saturating_duration_since(since);
        if held >= STUCK {
            Pressed::No
        } else if held >= HOLD {
            Pressed::Armed
        } else {
            Pressed::Down
        }
    }
}

/// Starts the thread that drives both.
pub fn spawn(state: Arc<State>) {
    let spawned = std::thread::Builder::new()
        .name("indicator".into())
        .spawn(move || run(&state));
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "no status LED and reset button");
    }
}

fn run(state: &State) {
    let mut led = Led::open(&state.settings.sysroot);
    let mut line = 0u8;
    let mut button: Option<Button> = None;
    let mut press = Press::default();
    let mut looked: Option<Instant> = None;
    let mut calm = Signal::Normal;
    loop {
        let now = Instant::now();
        if looked.is_none_or(|t| now.duration_since(t) >= LED_TICK) {
            looked = Some(now);
            let system = state.system_config();
            calm = state.led_signal(system.status_led);
            if system.reset_button_gpio != line {
                line = system.reset_button_gpio;
                press = Press::default();
                button = open_button(line);
            }
        }
        let pressed = match button.as_ref().map(Button::is_down) {
            Some(Ok(down)) => press.read(down, now),
            Some(Err(e)) => {
                tracing::error!(error = %e, "the reset button cannot be read; ignoring it");
                button = None;
                Pressed::No
            }
            None => Pressed::No,
        };
        led.set(match pressed {
            Pressed::No => calm,
            Pressed::Down => Signal::ButtonDown,
            Pressed::Armed | Pressed::Reset => Signal::ResetArmed,
        });
        if pressed == Pressed::Reset {
            tracing::warn!("factory reset asked for with the button");
            match state.factory_reset(false) {
                Ok(()) => state.reboot(),
                Err(e) => tracing::error!(error = %e, "factory reset failed"),
            }
        }
        std::thread::sleep(if button.is_some() {
            BUTTON_TICK
        } else {
            LED_TICK
        });
    }
}

fn open_button(line: u8) -> Option<Button> {
    if line == 0 {
        return None;
    }
    match Button::open(line, "ruddi-reset") {
        Ok(b) => {
            tracing::info!(gpio = line, "factory reset button ready");
            Some(b)
        }
        Err(e) => {
            tracing::error!(gpio = line, error = %e, "the reset button cannot be used");
            None
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn most_important_signal_wins() {
        let s = |phase, worst, back, setup| signal(StatusLed::Status, phase, worst, back, setup);
        let idle = UpdatePhase::Idle;
        assert_eq!(s(idle, None, false, false), Signal::Normal);
        assert_eq!(s(idle, None, false, true), Signal::Setup);
        assert_eq!(
            s(idle, Some(Severity::Warning), false, false),
            Signal::Normal
        );
        assert_eq!(
            s(idle, Some(Severity::Warning), true, false),
            Signal::RolledBack
        );
        assert_eq!(
            s(idle, Some(Severity::Error), true, true),
            Signal::Unhealthy
        );
        assert_eq!(
            s(UpdatePhase::Verifying, Some(Severity::Error), true, true),
            Signal::Updating
        );
        assert_eq!(
            signal(StatusLed::Off, UpdatePhase::Installing, None, true, true),
            Signal::Dark
        );
    }

    fn fake_led(triggers: &str) -> (tempfile::TempDir, Led) {
        let dir = tempfile::tempdir().unwrap();
        let led = dir.path().join("sys/class/leds/ACT");
        std::fs::create_dir_all(&led).unwrap();
        std::fs::write(led.join("trigger"), triggers).unwrap();
        std::fs::write(led.join("max_brightness"), "255\n").unwrap();
        let l = Led::open(&SysRoot::new(dir.path()));
        (dir, l)
    }

    fn get(d: &tempfile::TempDir, name: &str) -> String {
        std::fs::read_to_string(d.path().join("sys/class/leds/ACT").join(name)).unwrap()
    }

    #[test]
    fn shows_a_pattern_and_gives_the_led_back() {
        let (d, mut led) = fake_led("none timer [mmc0] pattern\n");
        led.set(Signal::Normal);
        assert_eq!(
            get(&d, "trigger"),
            "none timer [mmc0] pattern\n",
            "untouched"
        );
        // The fake file is overwritten; the kernel would keep the list.
        led.set(Signal::Setup);
        assert_eq!(get(&d, "trigger"), "pattern");
        assert_eq!(get(&d, "pattern"), "255 1000 255 0 0 0 0 1000 0 0 255 0");
        led.set(Signal::Normal);
        assert_eq!(get(&d, "trigger"), "mmc0");
        led.set(Signal::Dark);
        assert_eq!(get(&d, "trigger"), "none");
        assert_eq!(get(&d, "brightness"), "0");
    }

    #[test]
    fn plain_blinking_without_the_pattern_trigger() {
        let (d, mut led) = fake_led("none [mmc0] timer\n");
        led.set(Signal::Updating);
        assert_eq!(get(&d, "trigger"), "timer");
        assert_eq!(get(&d, "delay_on"), "125");
        assert_eq!(get(&d, "delay_off"), "125");
    }

    #[test]
    fn a_restart_of_sysd_does_not_keep_the_pattern() {
        let (d, mut led) = fake_led("none mmc0 timer [pattern]\n");
        led.set(Signal::Setup);
        led.set(Signal::Normal);
        assert_eq!(get(&d, "trigger"), "mmc0");
    }

    #[test]
    fn no_led_is_fine() {
        let dir = tempfile::tempdir().unwrap();
        let mut led = Led::open(&SysRoot::new(dir.path()));
        led.set(Signal::Setup);
    }

    fn at(t: Instant, secs: u64) -> Instant {
        t + Duration::from_secs(secs)
    }

    #[test]
    fn holding_and_letting_go_resets() {
        let t = Instant::now();
        let mut p = Press::default();
        assert_eq!(p.read(false, t), Pressed::No);
        assert_eq!(p.read(true, at(t, 1)), Pressed::Down);
        assert_eq!(p.read(true, at(t, 10)), Pressed::Down);
        assert_eq!(p.read(true, at(t, 11)), Pressed::Armed);
        assert_eq!(p.read(false, at(t, 12)), Pressed::Reset);
        assert_eq!(p.read(false, at(t, 13)), Pressed::No);
        // A short press does nothing.
        assert_eq!(p.read(true, at(t, 20)), Pressed::Down);
        assert_eq!(p.read(false, at(t, 25)), Pressed::No);
    }

    #[test]
    fn a_stuck_line_never_resets() {
        let t = Instant::now();
        // Low from the start.
        let mut p = Press::default();
        for s in 0..100 {
            assert_eq!(p.read(true, at(t, s)), Pressed::No);
        }
        assert_eq!(p.read(false, at(t, 100)), Pressed::No);
        // Low for a long time later on.
        assert_eq!(p.read(true, at(t, 101)), Pressed::Down);
        assert_eq!(p.read(true, at(t, 200)), Pressed::No);
        assert_eq!(p.read(false, at(t, 201)), Pressed::No);
    }
}
