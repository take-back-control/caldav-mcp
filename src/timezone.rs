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

#[cfg(test)]
thread_local! {
    /// Default zone of the current test only.
    pub static TEST_TZ: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

tokio::task_local! {
    /// The zone that the running call named, instead of the default.
    static CALL_TZ: &'static str;
}

/// Runs `call` with `zone` as its default time zone.
pub async fn in_zone<T>(zone: Tz, call: impl Future<Output = T>) -> T {
    CALL_TZ.scope(zone.name(), call).await
}

/// Runs `work` on a thread for long work, in the time zone of the running call.
pub async fn on_another_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    let zone = default_timezone();
    tokio::task::spawn_blocking(move || CALL_TZ.sync_scope(zone, work)).await
}

/// Runs `work` with days, and times without a zone, read as UTC, as the calendar server
/// reads them.
pub fn as_utc<T>(work: impl FnOnce() -> T) -> T {
    CALL_TZ.sync_scope("UTC", work)
}

/// The time zone the running call named, else the configured default, or `UTC`.
pub fn default_timezone() -> &'static str {
    if let Ok(zone) = CALL_TZ.try_with(|zone| *zone) {
        return zone;
    }
    #[cfg(test)]
    if let Some(zone) = TEST_TZ.get() {
        return zone;
    }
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

/// The zone an event names: IANA, or one of the Windows names that Outlook and
/// Exchange write.
pub fn named_zone(name: &str) -> Option<Tz> {
    let windows = || {
        let (_, zone) = WINDOWS_ZONES.iter().find(|(windows, _)| *windows == name)?;
        zone.parse().ok()
    };
    name.parse().ok().or_else(windows)
}

/// Whether a zone is UTC under any of its names. `Europe/London` is not.
pub fn is_utc(zone: Tz) -> bool {
    let name = zone.name();
    matches!(
        name.strip_prefix("Etc/").unwrap_or(name),
        "UTC" | "UCT" | "GMT" | "GMT0" | "GMT+0" | "GMT-0" | "Greenwich" | "Universal" | "Zulu"
    )
}

/// Windows zone names with the IANA zone that Unicode CLDR gives for each
/// (`windowsZones.xml`, territory 001).
const WINDOWS_ZONES: &[(&str, &str)] = &[
    ("Afghanistan Standard Time", "Asia/Kabul"),
    ("Alaskan Standard Time", "America/Anchorage"),
    ("Alberta Standard Time", "America/Edmonton"),
    ("Aleutian Standard Time", "America/Adak"),
    ("Altai Standard Time", "Asia/Barnaul"),
    ("Arab Standard Time", "Asia/Riyadh"),
    ("Arabian Standard Time", "Asia/Dubai"),
    ("Arabic Standard Time", "Asia/Baghdad"),
    ("Argentina Standard Time", "America/Buenos_Aires"),
    ("Astrakhan Standard Time", "Europe/Astrakhan"),
    ("Atlantic Standard Time", "America/Halifax"),
    ("AUS Central Standard Time", "Australia/Darwin"),
    ("Aus Central W. Standard Time", "Australia/Eucla"),
    ("AUS Eastern Standard Time", "Australia/Sydney"),
    ("Azerbaijan Standard Time", "Asia/Baku"),
    ("Azores Standard Time", "Atlantic/Azores"),
    ("Bahia Standard Time", "America/Bahia"),
    ("Bangladesh Standard Time", "Asia/Dhaka"),
    ("Belarus Standard Time", "Europe/Minsk"),
    ("Bougainville Standard Time", "Pacific/Bougainville"),
    ("British Columbia Standard Time", "America/Vancouver"),
    ("Canada Central Standard Time", "America/Regina"),
    ("Cape Verde Standard Time", "Atlantic/Cape_Verde"),
    ("Caucasus Standard Time", "Asia/Yerevan"),
    ("Cen. Australia Standard Time", "Australia/Adelaide"),
    ("Central America Standard Time", "America/Guatemala"),
    ("Central Asia Standard Time", "Asia/Bishkek"),
    ("Central Brazilian Standard Time", "America/Cuiaba"),
    ("Central Europe Standard Time", "Europe/Budapest"),
    ("Central European Standard Time", "Europe/Warsaw"),
    ("Central Pacific Standard Time", "Pacific/Guadalcanal"),
    ("Central Standard Time", "America/Chicago"),
    ("Central Standard Time (Mexico)", "America/Mexico_City"),
    ("Chatham Islands Standard Time", "Pacific/Chatham"),
    ("China Standard Time", "Asia/Shanghai"),
    ("Cuba Standard Time", "America/Havana"),
    ("Dateline Standard Time", "Etc/GMT+12"),
    ("E. Africa Standard Time", "Africa/Nairobi"),
    ("E. Australia Standard Time", "Australia/Brisbane"),
    ("E. Europe Standard Time", "Europe/Chisinau"),
    ("E. South America Standard Time", "America/Sao_Paulo"),
    ("Easter Island Standard Time", "Pacific/Easter"),
    ("Eastern Standard Time", "America/New_York"),
    ("Eastern Standard Time (Mexico)", "America/Cancun"),
    ("Egypt Standard Time", "Africa/Cairo"),
    ("Ekaterinburg Standard Time", "Asia/Yekaterinburg"),
    ("Fiji Standard Time", "Pacific/Fiji"),
    ("FLE Standard Time", "Europe/Kiev"),
    ("Georgian Standard Time", "Asia/Tbilisi"),
    ("GMT Standard Time", "Europe/London"),
    ("Greenland Standard Time", "America/Godthab"),
    ("Greenwich Standard Time", "Atlantic/Reykjavik"),
    ("GTB Standard Time", "Europe/Bucharest"),
    ("Haiti Standard Time", "America/Port-au-Prince"),
    ("Hawaiian Standard Time", "Pacific/Honolulu"),
    ("India Standard Time", "Asia/Calcutta"),
    ("Iran Standard Time", "Asia/Tehran"),
    ("Israel Standard Time", "Asia/Jerusalem"),
    ("Jordan Standard Time", "Asia/Amman"),
    ("Kaliningrad Standard Time", "Europe/Kaliningrad"),
    ("Korea Standard Time", "Asia/Seoul"),
    ("Libya Standard Time", "Africa/Tripoli"),
    ("Line Islands Standard Time", "Pacific/Kiritimati"),
    ("Lord Howe Standard Time", "Australia/Lord_Howe"),
    ("Magadan Standard Time", "Asia/Magadan"),
    ("Magallanes Standard Time", "America/Punta_Arenas"),
    ("Manitoba Standard Time", "America/Winnipeg"),
    ("Marquesas Standard Time", "Pacific/Marquesas"),
    ("Mauritius Standard Time", "Indian/Mauritius"),
    ("Middle East Standard Time", "Asia/Beirut"),
    ("Montevideo Standard Time", "America/Montevideo"),
    ("Morocco Standard Time", "Africa/Casablanca"),
    ("Mountain Standard Time", "America/Denver"),
    ("Mountain Standard Time (Mexico)", "America/Mazatlan"),
    ("Myanmar Standard Time", "Asia/Rangoon"),
    ("N. Central Asia Standard Time", "Asia/Novosibirsk"),
    ("Namibia Standard Time", "Africa/Windhoek"),
    ("Nepal Standard Time", "Asia/Katmandu"),
    ("New Zealand Standard Time", "Pacific/Auckland"),
    ("Newfoundland Standard Time", "America/St_Johns"),
    ("Norfolk Standard Time", "Pacific/Norfolk"),
    ("North Asia East Standard Time", "Asia/Irkutsk"),
    ("North Asia Standard Time", "Asia/Krasnoyarsk"),
    ("North Korea Standard Time", "Asia/Pyongyang"),
    ("Omsk Standard Time", "Asia/Omsk"),
    ("Pacific SA Standard Time", "America/Santiago"),
    ("Pacific Standard Time", "America/Los_Angeles"),
    ("Pacific Standard Time (Mexico)", "America/Tijuana"),
    ("Pakistan Standard Time", "Asia/Karachi"),
    ("Paraguay Standard Time", "America/Asuncion"),
    ("Qyzylorda Standard Time", "Asia/Qyzylorda"),
    ("Romance Standard Time", "Europe/Paris"),
    ("Russia Time Zone 10", "Asia/Srednekolymsk"),
    ("Russia Time Zone 11", "Asia/Kamchatka"),
    ("Russia Time Zone 3", "Europe/Samara"),
    ("Russian Standard Time", "Europe/Moscow"),
    ("SA Eastern Standard Time", "America/Cayenne"),
    ("SA Pacific Standard Time", "America/Bogota"),
    ("SA Western Standard Time", "America/La_Paz"),
    ("Saint Pierre Standard Time", "America/Miquelon"),
    ("Sakhalin Standard Time", "Asia/Sakhalin"),
    ("Samoa Standard Time", "Pacific/Apia"),
    ("Sao Tome Standard Time", "Africa/Sao_Tome"),
    ("Saratov Standard Time", "Europe/Saratov"),
    ("SE Asia Standard Time", "Asia/Bangkok"),
    ("Singapore Standard Time", "Asia/Singapore"),
    ("South Africa Standard Time", "Africa/Johannesburg"),
    ("South Sudan Standard Time", "Africa/Juba"),
    ("Sri Lanka Standard Time", "Asia/Colombo"),
    ("Sudan Standard Time", "Africa/Khartoum"),
    ("Syria Standard Time", "Asia/Damascus"),
    ("Taipei Standard Time", "Asia/Taipei"),
    ("Tasmania Standard Time", "Australia/Hobart"),
    ("Tocantins Standard Time", "America/Araguaina"),
    ("Tokyo Standard Time", "Asia/Tokyo"),
    ("Tomsk Standard Time", "Asia/Tomsk"),
    ("Tonga Standard Time", "Pacific/Tongatapu"),
    ("Transbaikal Standard Time", "Asia/Chita"),
    ("Turkey Standard Time", "Europe/Istanbul"),
    ("Turks And Caicos Standard Time", "America/Grand_Turk"),
    ("Ulaanbaatar Standard Time", "Asia/Ulaanbaatar"),
    ("US Eastern Standard Time", "America/Indianapolis"),
    ("US Mountain Standard Time", "America/Phoenix"),
    ("UTC", "Etc/UTC"),
    ("UTC+12", "Etc/GMT-12"),
    ("UTC+13", "Etc/GMT-13"),
    ("UTC-02", "Etc/GMT+2"),
    ("UTC-08", "Etc/GMT+8"),
    ("UTC-09", "Etc/GMT+9"),
    ("UTC-11", "Etc/GMT+11"),
    ("Venezuela Standard Time", "America/Caracas"),
    ("Vladivostok Standard Time", "Asia/Vladivostok"),
    ("Volgograd Standard Time", "Europe/Volgograd"),
    ("W. Australia Standard Time", "Australia/Perth"),
    ("W. Central Africa Standard Time", "Africa/Lagos"),
    ("W. Europe Standard Time", "Europe/Berlin"),
    ("W. Mongolia Standard Time", "Asia/Hovd"),
    ("West Asia Standard Time", "Asia/Tashkent"),
    ("West Bank Standard Time", "Asia/Hebron"),
    ("West Pacific Standard Time", "Pacific/Port_Moresby"),
    ("Yakutsk Standard Time", "Asia/Yakutsk"),
    ("Yukon Standard Time", "America/Whitehorse"),
];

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

    #[test]
    fn every_windows_zone_leads_to_an_iana_zone() {
        for (windows, _) in WINDOWS_ZONES {
            assert!(named_zone(windows).is_some(), "{windows}");
        }
        assert_eq!(
            named_zone("W. Europe Standard Time"),
            Some(Tz::Europe__Berlin)
        );
        assert_eq!(named_zone("Asia/Singapore"), Some(Tz::Asia__Singapore));
        assert_eq!(named_zone("Customized Time Zone"), None);
    }
}
