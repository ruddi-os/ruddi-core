//! The `[update]` section of `config.toml`: when and from where the device
//! takes new RuDDI OS releases (plan section 4.3).

use serde::{Deserialize, Serialize};

/// `[update]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct UpdateConfig {
    pub mode: UpdateMode,
    pub channel: Channel,
    /// Local time of the nightly check, `HH:MM`. The device adds up to half
    /// an hour, so that not every device asks at the same moment.
    pub time: String,
    /// Update server (`https://...`). Empty means the one built into the
    /// image.
    pub url: String,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            mode: UpdateMode::Install,
            channel: Channel::Stable,
            time: "04:30".into(),
            url: String::new(),
        }
    }
}

/// What the nightly run does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UpdateMode {
    /// Install new releases, restart into them and keep them if they work.
    #[default]
    Install,
    /// Only look for new releases and show them.
    Check,
    /// Never contact the update server on its own.
    Off,
}

/// Which releases the device follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// Every finished release.
    #[default]
    Stable,
    /// Only releases that fix security problems.
    Security,
    /// Test releases, before they are finished.
    Beta,
}

impl Channel {
    /// The channel's directory on the update server.
    pub fn as_str(self) -> &'static str {
        match self {
            Channel::Stable => "stable",
            Channel::Security => "security",
            Channel::Beta => "beta",
        }
    }
}

impl UpdateConfig {
    /// `time` as (hour, minute), if it is valid.
    pub fn time_of_day(&self) -> Option<(u8, u8)> {
        let (h, m) = self.time.split_once(':')?;
        let two = |s: &str| s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit());
        if !two(h) || !two(m) {
            return None;
        }
        let (h, m) = (h.parse().ok()?, m.parse().ok()?);
        (h < 24 && m < 60).then_some((h, m))
    }
}

/// An update server address: `https://`, and only characters that are safe
/// in every place it is copied to (a curl config file, a RAUC argument).
pub fn is_update_url(s: &str) -> bool {
    s.len() <= 512
        && s.strip_prefix("https://")
            .and_then(|rest| rest.split(['/', '?', '#']).next())
            .is_some_and(|host| !host.is_empty() && !host.starts_with(':'))
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/[]@!$&()*+,;=%".contains(&b))
}

pub(crate) fn validate(c: &UpdateConfig, bad: &mut impl FnMut(&str, String)) {
    if c.time_of_day().is_none() {
        bad("update.time", "must be a time such as \"04:30\"".into());
    }
    if !c.url.is_empty() && !is_update_url(&c.url) {
        bad(
            "update.url",
            "must be empty or an https:// address without spaces, '?' or '#'".into(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problems(c: &UpdateConfig) -> Vec<String> {
        let mut v = Vec::new();
        validate(c, &mut |path, _| v.push(path.to_owned()));
        v
    }

    #[test]
    fn times() {
        let at = |t: &str| {
            UpdateConfig {
                time: t.into(),
                ..UpdateConfig::default()
            }
            .time_of_day()
        };
        assert_eq!(at("04:30"), Some((4, 30)));
        assert_eq!(at("00:00"), Some((0, 0)));
        assert_eq!(at("23:59"), Some((23, 59)));
        for bad in ["24:00", "4:30", "04:60", "0430", "+4:30", "04:3", ""] {
            assert_eq!(at(bad), None, "{bad}");
        }
    }

    #[test]
    fn urls() {
        for ok in [
            "https://updates.example.org",
            "https://updates.example.org:8443/ruddi/",
            "https://[2001:db8::1]/x",
        ] {
            assert!(is_update_url(ok), "{ok}");
        }
        for bad in [
            "http://updates.example.org",
            "https://",
            "https:///x",
            "https://a b",
            "https://a/\"x",
            "https://a/x\\y",
            "https://a/x\ny",
            "https://a/x?y",
            "https://a/x#y",
            "file:///etc/passwd",
        ] {
            assert!(!is_update_url(bad), "{bad}");
        }
    }

    #[test]
    fn validation() {
        assert!(problems(&UpdateConfig::default()).is_empty());
        let c = UpdateConfig {
            time: "noon".into(),
            url: "http://x".into(),
            ..UpdateConfig::default()
        };
        assert_eq!(problems(&c), ["update.time", "update.url"]);
    }
}
