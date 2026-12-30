//! Turns raw readings into diagnostics, with hysteresis so that a value
//! hovering around a threshold does not make messages flap.

use std::collections::BTreeMap;

use ruddi_common::config::{DiagnosticsConfig, Source};
use ruddi_common::diag::{DiagId, Diagnostic, Severity};
use ruddi_common::proto::Readings;

/// Extra facts the rules need besides the readings.
#[derive(Debug, Clone, Copy)]
pub struct Context {
    pub uptime_secs: u64,
    pub config_source: Source,
    /// `/data` is mounted read-write and holds the config directory.
    pub data_writable: bool,
    /// Unix time when an unconfirmed network change was last undone.
    pub network_reverted_at: Option<u64>,
    /// Unix time when `/data` was last made again.
    pub data_recreated_at: Option<u64>,
}

/// How long the "network change undone" message stays up.
pub const NETWORK_REVERTED_SHOW_SECS: u64 = 24 * 3600;
/// How long the "data partition made again" message stays up.
pub const DATA_RECREATED_SHOW_SECS: u64 = 7 * 24 * 3600;

/// How long a condition must hold before it is raised, and be absent
/// before it is cleared.
#[derive(Debug, Clone, Copy)]
struct Hold {
    raise: u64,
    clear: u64,
}

#[derive(Debug, Default)]
struct Slot {
    active: Option<Diagnostic>,
    true_since: Option<u64>,
    false_since: Option<u64>,
}

#[derive(Debug, Default)]
pub struct Engine {
    slots: BTreeMap<DiagId, Slot>,
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Active diagnostics, most severe first.
    pub fn active(&self) -> Vec<Diagnostic> {
        let mut v: Vec<Diagnostic> = self
            .slots
            .values()
            .filter_map(|s| s.active.clone())
            .collect();
        v.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));
        v
    }

    fn update(&mut self, now: u64, id: DiagId, cond: Option<(Severity, String)>, hold: Hold) {
        let slot = self.slots.entry(id).or_default();
        match cond {
            Some((severity, message)) => {
                slot.false_since = None;
                let since = *slot.true_since.get_or_insert(now);
                if let Some(active) = slot.active.as_mut() {
                    active.severity = severity;
                    active.message = message;
                } else if now.saturating_sub(since) >= hold.raise {
                    slot.active = Some(Diagnostic {
                        id,
                        severity,
                        since: now,
                        message,
                    });
                }
            }
            None => {
                slot.true_since = None;
                if slot.active.is_some() {
                    let since = *slot.false_since.get_or_insert(now);
                    if now.saturating_sub(since) >= hold.clear {
                        slot.active = None;
                        slot.false_since = None;
                    }
                }
            }
        }
    }

    /// Takes over findings from other parts of sysd. `owned` are all the ids
    /// that part can report: those not in `found` are over.
    pub fn report(
        &mut self,
        now: u64,
        owned: &[DiagId],
        found: Vec<(DiagId, Severity, String)>,
        hold_secs: u64,
    ) {
        let hold = Hold {
            raise: hold_secs,
            clear: 0,
        };
        for id in owned {
            let cond = found
                .iter()
                .find(|(i, _, _)| i == id)
                .map(|(_, s, m)| (*s, m.clone()));
            self.update(now, *id, cond, hold);
        }
    }

    /// Evaluates every rule against one sample.
    pub fn evaluate(&mut self, cfg: &DiagnosticsConfig, ctx: Context, r: &Readings) {
        let now = r.at;
        let sustained = Hold {
            raise: cfg.hold_secs,
            clear: cfg.hold_secs,
        };
        let immediate = Hold { raise: 0, clear: 0 };

        let config = match ctx.config_source {
            Source::Current => None,
            Source::Previous => Some((
                Severity::Warning,
                "The config file was damaged; the previous version is in use. Review and save the settings.".into(),
            )),
            Source::Defaults => Some((
                Severity::Error,
                "No usable config was found; default settings are in effect. Restore a backup or run the setup again.".into(),
            )),
        };
        self.update(now, DiagId::ConfigFallback, config, immediate);

        let data = (!ctx.data_writable).then(|| {
            (
                Severity::Error,
                "The data partition is missing or read-only, so settings and statistics cannot be saved. The SD card may be failing.".into(),
            )
        });
        self.update(now, DiagId::DataUnavailable, data, immediate);

        let reverted = ctx
            .network_reverted_at
            .filter(|t| now.saturating_sub(*t) < NETWORK_REVERTED_SHOW_SECS)
            .map(|_| {
                (
                    Severity::Warning,
                    "A network change was not confirmed in time, so the previous network settings were restored. Check the settings and apply them again.".into(),
                )
            });
        self.update(now, DiagId::NetworkReverted, reverted, immediate);

        let clock = (r.clock_synced == Some(false)
            && ctx.uptime_secs >= cfg.clock_unsynced_grace_secs)
            .then(|| {
                (
                    Severity::Warning,
                    "The clock has not been synchronised by NTP. Check that the NTP servers are reachable.".into(),
                )
            });
        self.update(now, DiagId::ClockNotSynced, clock, immediate);

        // The hwmon alarm only shows the current state; keep the message for
        // an hour after the last dip because brief drops still corrupt SD cards.
        let uv = (r.under_voltage == Some(true)).then(|| {
            (
                Severity::Error,
                "Under-voltage detected. Use a proper power supply: low voltage causes crashes and SD card corruption.".into(),
            )
        });
        self.update(
            now,
            DiagId::UnderVoltage,
            uv,
            Hold {
                raise: 0,
                clear: 3600,
            },
        );

        let temp = r
            .temperature_c
            .filter(|t| *t >= f32::from(cfg.temperature_high_c))
            .map(|t| {
                (
                    Severity::Warning,
                    format!("The processor is at {t:.0} °C and may be throttled. Improve cooling."),
                )
            });
        self.update(now, DiagId::HighTemperature, temp, sustained);

        let slow = (r.throttled == Some(true)).then(|| {
            (
                Severity::Warning,
                "The firmware has slowed the processor down because of heat or a weak power supply.".into(),
            )
        });
        self.update(
            now,
            DiagId::Throttled,
            slow,
            Hold {
                raise: 0,
                clear: cfg.hold_secs,
            },
        );

        let recreated = ctx
            .data_recreated_at
            .filter(|t| now.saturating_sub(*t) < DATA_RECREATED_SHOW_SECS)
            .map(|_| {
                (
                    Severity::Warning,
                    "The data partition was damaged and had to be made again. The settings were kept as far as they could be read; statistics are gone. Check the settings, and replace the SD card if this happens again.".into(),
                )
            });
        self.update(now, DiagId::DataRecreated, recreated, immediate);

        let data = r.data.and_then(|d| {
            if d.total_bytes == 0 {
                return None;
            }
            let pct = d.free_bytes.saturating_mul(100) / d.total_bytes;
            (pct < u64::from(cfg.data_free_min_percent)).then(|| {
                let sev = if pct < 5 { Severity::Error } else { Severity::Warning };
                (sev, format!("Only {pct}% of the data partition is free. Reduce history retention or use a larger card."))
            })
        });
        self.update(
            now,
            DiagId::DataSpaceLow,
            data,
            Hold {
                raise: 0,
                clear: cfg.hold_secs,
            },
        );

        let swap = r.memory.and_then(|m| {
            let used = m.swap_total_bytes.saturating_sub(m.swap_free_bytes);
            let pct = used.saturating_mul(100) / m.total_bytes.max(1);
            (pct >= u64::from(cfg.swap_high_percent)).then(|| {
                (Severity::Warning, format!("Swap use has stayed at {pct}% of RAM. A blocklist may be too large for this board."))
            })
        });
        self.update(now, DiagId::SwapHigh, swap, sustained);

        let pressure = r.pressure.filter(|p| p.some_avg60 >= cfg.memory_pressure_high).map(|p| {
            (Severity::Warning, format!("Memory pressure is high ({:.0}% of time stalled). The board is short of RAM.", p.some_avg60))
        });
        self.update(now, DiagId::MemoryPressure, pressure, sustained);

        #[allow(clippy::cast_precision_loss)]
        let load = r
            .load
            .filter(|l| l.avg5 >= cfg.load_high_per_cpu * l.cpus.max(1) as f32)
            .map(|l| {
                (
                    Severity::Warning,
                    format!(
                        "The system load is high ({:.1} over 5 minutes on {} CPUs).",
                        l.avg5, l.cpus
                    ),
                )
            });
        self.update(now, DiagId::HighLoad, load, sustained);

        // Counted since boot; stays raised until the next boot.
        let storage = (r.storage_errors.count > 0).then(|| {
            (
                Severity::Error,
                format!(
                    "The kernel reported {} storage I/O error(s). The SD card may be failing: back up the config and replace the card.",
                    r.storage_errors.count
                ),
            )
        });
        self.update(
            now,
            DiagId::StorageErrors,
            storage,
            Hold {
                raise: 0,
                clear: u64::MAX,
            },
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use ruddi_common::proto::{DiskReading, MemoryReading, StorageErrors};

    fn ctx() -> Context {
        Context {
            uptime_secs: 10_000,
            config_source: Source::Current,
            data_writable: true,
            network_reverted_at: None,
            data_recreated_at: None,
        }
    }

    #[test]
    fn network_revert_notice_shows_for_a_day() {
        let mut e = Engine::new();
        let cfg = DiagnosticsConfig::default();
        let at = 1_800_000_000;
        let c = Context {
            network_reverted_at: Some(at),
            ..ctx()
        };
        let r = |t| Readings {
            at: t,
            ..Readings::default()
        };
        e.evaluate(&cfg, c, &r(at + 10));
        assert!(e.active().iter().any(|d| d.id == DiagId::NetworkReverted));
        e.evaluate(&cfg, c, &r(at + NETWORK_REVERTED_SHOW_SECS + 1));
        assert!(!e.active().iter().any(|d| d.id == DiagId::NetworkReverted));
    }

    #[test]
    fn reports_from_other_parts_come_and_go() {
        let mut e = Engine::new();
        let owned = [DiagId::ServiceDown, DiagId::UpdateFailed];
        let down = || vec![(DiagId::ServiceDown, Severity::Error, "down".to_owned())];
        e.report(100, &owned, down(), 60);
        assert!(e.active().is_empty(), "not for a short restart");
        e.report(160, &owned, down(), 60);
        assert_eq!(ids(&e), vec![DiagId::ServiceDown]);
        e.report(190, &owned, vec![], 60);
        assert!(e.active().is_empty());
        // Ids that this part does not own are ignored.
        e.report(
            200,
            &owned,
            vec![(DiagId::HighLoad, Severity::Info, "x".into())],
            0,
        );
        assert!(e.active().is_empty());
    }

    #[test]
    fn missing_data_partition_is_an_error() {
        let mut e = Engine::new();
        let c = Context {
            data_writable: false,
            ..ctx()
        };
        e.evaluate(&DiagnosticsConfig::default(), c, &base(0));
        assert_eq!(ids(&e), vec![DiagId::DataUnavailable]);
        e.evaluate(&DiagnosticsConfig::default(), ctx(), &base(30));
        assert!(e.active().is_empty());
    }

    fn base(at: u64) -> Readings {
        Readings {
            at,
            clock_synced: Some(true),
            ..Readings::default()
        }
    }

    fn ids(e: &Engine) -> Vec<DiagId> {
        e.active().iter().map(|d| d.id).collect()
    }

    #[test]
    fn healthy_system_has_no_diagnostics() {
        let mut e = Engine::new();
        e.evaluate(&DiagnosticsConfig::default(), ctx(), &base(100));
        assert!(e.active().is_empty());
    }

    #[test]
    fn sustained_conditions_wait_for_hold() {
        let cfg = DiagnosticsConfig {
            hold_secs: 300,
            ..DiagnosticsConfig::default()
        };
        let mut e = Engine::new();
        let hot = |at| Readings {
            temperature_c: Some(85.0),
            ..base(at)
        };
        e.evaluate(&cfg, ctx(), &hot(0));
        e.evaluate(&cfg, ctx(), &hot(299));
        assert!(e.active().is_empty());
        e.evaluate(&cfg, ctx(), &hot(300));
        assert_eq!(ids(&e), vec![DiagId::HighTemperature]);
        // Cooling down: still shown until the clear hold passes.
        e.evaluate(&cfg, ctx(), &base(400));
        assert_eq!(ids(&e), vec![DiagId::HighTemperature]);
        e.evaluate(&cfg, ctx(), &base(700));
        assert!(e.active().is_empty());
    }

    #[test]
    fn flapping_does_not_raise() {
        let cfg = DiagnosticsConfig {
            hold_secs: 300,
            ..DiagnosticsConfig::default()
        };
        let mut e = Engine::new();
        for t in 0..20 {
            let r = if t % 2 == 0 {
                Readings {
                    temperature_c: Some(85.0),
                    ..base(t * 60)
                }
            } else {
                base(t * 60)
            };
            e.evaluate(&cfg, ctx(), &r);
        }
        assert!(e.active().is_empty());
    }

    #[test]
    fn immediate_and_sticky_conditions() {
        let cfg = DiagnosticsConfig::default();
        let mut e = Engine::new();
        let r = Readings {
            under_voltage: Some(true),
            storage_errors: StorageErrors {
                count: 2,
                last: Some("mmcblk0: error -110".into()),
            },
            data: Some(DiskReading {
                total_bytes: 1000,
                free_bytes: 30,
            }),
            ..base(0)
        };
        e.evaluate(&cfg, ctx(), &r);
        let active = e.active();
        assert_eq!(active.len(), 3);
        assert!(active.iter().all(|d| d.severity == Severity::Error));
        // Voltage recovers and space is freed; storage errors stay until reboot.
        let ok = Readings {
            storage_errors: StorageErrors {
                count: 2,
                last: None,
            },
            data: Some(DiskReading {
                total_bytes: 1000,
                free_bytes: 900,
            }),
            ..base(4000)
        };
        e.evaluate(&cfg, ctx(), &ok);
        e.evaluate(&cfg, ctx(), &Readings { at: 8000, ..ok });
        assert_eq!(ids(&e), vec![DiagId::StorageErrors]);
    }

    #[test]
    fn clock_grace_period() {
        let cfg = DiagnosticsConfig::default();
        let mut e = Engine::new();
        let unsynced = Readings {
            clock_synced: Some(false),
            ..base(0)
        };
        e.evaluate(
            &cfg,
            Context {
                uptime_secs: 60,
                ..ctx()
            },
            &unsynced,
        );
        assert!(e.active().is_empty());
        e.evaluate(
            &cfg,
            Context {
                uptime_secs: 901,
                ..ctx()
            },
            &unsynced,
        );
        assert_eq!(ids(&e), vec![DiagId::ClockNotSynced]);
        e.evaluate(&cfg, ctx(), &base(1000));
        assert!(e.active().is_empty());
    }

    #[test]
    fn swap_and_config_fallback() {
        let cfg = DiagnosticsConfig {
            hold_secs: 0,
            ..DiagnosticsConfig::default()
        };
        let mut e = Engine::new();
        let gib = 1 << 30;
        let r = Readings {
            memory: Some(MemoryReading {
                total_bytes: gib,
                available_bytes: gib / 4,
                swap_total_bytes: gib / 2,
                swap_free_bytes: gib / 8,
            }),
            ..base(0)
        };
        e.evaluate(
            &cfg,
            Context {
                config_source: Source::Defaults,
                ..ctx()
            },
            &r,
        );
        let a = e.active();
        assert_eq!(a[0].id, DiagId::ConfigFallback);
        assert_eq!(a[0].severity, Severity::Error);
        assert_eq!(a[1].id, DiagId::SwapHigh);
    }
}
