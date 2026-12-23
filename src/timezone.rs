//! Default time zone for offset-free local times.
//!
//! `CALDAV_MCP_DEFAULT_TZ` names an IANA zone (default `UTC`). It applies to
//! date-times a caller sends without an offset or `timezone`, and to
//! floating iCalendar times without a `TZID`. Set once at startup; tests that
//! never install it see `UTC`.

use std::sync::OnceLock;

use anyhow::{Result, bail};
use chrono_tz::Tz;

/// IANA time zone used for offset-free local times.
pub const ENV_DEFAULT_TZ: &str = "CALDAV_MCP_DEFAULT_TZ";
/// Default when `CALDAV_MCP_DEFAULT_TZ` is unset.
pub const FALLBACK_DEFAULT_TZ: &str = "UTC";

static DEFAULT_TZ: OnceLock<&'static str> = OnceLock::new();

/// The configured default time zone, or `UTC`.
pub fn default_timezone() -> &'static str {
    DEFAULT_TZ.get().copied().unwrap_or(FALLBACK_DEFAULT_TZ)
}

/// Install the process-wide default. The first call wins.
pub fn install_default_timezone(zone: &str) {
    let _ = DEFAULT_TZ.set(Box::leak(zone.to_owned().into_boxed_str()));
}

/// Validate `raw` (trimmed) as an IANA zone; `None` or empty means `UTC`.
pub fn parse_default_timezone(raw: Option<&str>) -> Result<String> {
    let zone = raw.map(str::trim).filter(|z| !z.is_empty());
    let Some(zone) = zone else {
        return Ok(FALLBACK_DEFAULT_TZ.to_owned());
    };
    if zone.parse::<Tz>().is_err() {
        bail!("{ENV_DEFAULT_TZ} must be an IANA time zone such as Europe/Berlin, got {zone:?}");
    }
    Ok(zone.to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn unset_or_empty_is_utc() {
        assert_eq!(parse_default_timezone(None).unwrap(), "UTC");
        assert_eq!(parse_default_timezone(Some("  ")).unwrap(), "UTC");
    }

    #[test]
    fn accepts_iana_zones_and_rejects_others() {
        assert_eq!(
            parse_default_timezone(Some(" Europe/Berlin ")).unwrap(),
            "Europe/Berlin"
        );
        assert!(parse_default_timezone(Some("Mars/Olympus")).is_err());
        assert!(parse_default_timezone(Some("+08:00")).is_err());
    }

    #[test]
    fn uninstalled_default_is_utc() {
        // Nothing in the test binary installs a default.
        assert_eq!(default_timezone(), "UTC");
    }
}
