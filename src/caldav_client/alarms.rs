//! Reminders, the `VALARM` components of an event, as minutes before its start.

use chrono::TimeDelta;

use super::{
    CaldavError, Temporal, component_lines, master_event_start, parameter_value,
    parse_ical_duration, parse_ical_temporal, property_name, split_property,
};

const MOST: usize = 10;
const DAY: i32 = 1440;
const FARTHEST: i32 = 366 * DAY;

pub fn validate(reminders: &[i32]) -> Result<(), CaldavError> {
    if reminders.len() > MOST {
        return Err(CaldavError::InvalidInput(format!(
            "reminders exceeds {MOST} entries"
        )));
    }
    if reminders
        .iter()
        .any(|minutes| !(-FARTHEST..=FARTHEST).contains(minutes))
    {
        return Err(CaldavError::InvalidInput(
            "a reminder must be within 366 days of the start".to_owned(),
        ));
    }
    Ok(())
}

/// The `TRIGGER` of every reminder in `lines`.
fn triggers(lines: &[String]) -> Vec<(&str, &str)> {
    let mut triggers = Vec::new();
    let mut alarm: Option<Vec<&str>> = None;
    for line in lines {
        if line.eq_ignore_ascii_case("BEGIN:VALARM") {
            alarm = Some(Vec::new());
        } else if line.eq_ignore_ascii_case("END:VALARM") {
            let Some(alarm) = alarm.take() else { continue };
            let property = |name: &str| {
                alarm
                    .iter()
                    .filter_map(|line| split_property(line))
                    .find(|(head, _)| property_name(head).eq_ignore_ascii_case(name))
            };
            // Apple's mark for "no reminder" is one from 1976 that does nothing.
            if !property("ACTION").is_some_and(|(_, value)| value.eq_ignore_ascii_case("NONE")) {
                triggers.extend(property("TRIGGER"));
            }
        } else if let Some(alarm) = &mut alarm {
            alarm.push(line);
        }
    }
    triggers
}

/// The reminders of the event in `lines`, the earliest first. One at a fixed
/// moment is left out where the event repeats: it belongs to no single date.
pub fn read(
    lines: &[String],
    start: Option<&Temporal>,
    end: Option<&Temporal>,
    repeats: bool,
) -> Vec<i64> {
    let length = match (start, end) {
        (Some(Temporal::Instant(start)), Some(Temporal::Instant(end))) => Some(*end - *start),
        (Some(Temporal::Date(start)), Some(Temporal::Date(end))) => Some(*end - *start),
        _ => None,
    };
    let before = |(head, value): (&str, &str)| {
        if let Some(offset) = offset(value) {
            return if is_from_end(head) {
                length?.checked_add(&offset).map(|after| -after)
            } else {
                Some(-offset)
            };
        }
        match (parse_ical_temporal(head, value)?, start?) {
            (Temporal::Instant(at), Temporal::Instant(start)) if !repeats => Some(*start - at),
            _ => None,
        }
    };
    let mut reminders: Vec<_> = triggers(lines)
        .into_iter()
        .filter_map(before)
        .map(|before| before.num_minutes())
        .collect();
    reminders.sort_unstable_by(|one, other| other.cmp(one));
    reminders.dedup();
    reminders
}

fn is_from_end(head: &str) -> bool {
    parameter_value(head, "RELATED").is_some_and(|related| related.eq_ignore_ascii_case("END"))
}

/// How long after the start `trigger` rings, below zero before it.
fn offset(trigger: &str) -> Option<TimeDelta> {
    let trigger = trigger.trim();
    trigger.strip_prefix('-').map_or_else(
        || parse_ical_duration(trigger),
        |before| parse_ical_duration(before).map(|before| -before),
    )
}

/// Takes the reminders out of an event.
fn remove(event: &mut Vec<String>) -> Result<(), CaldavError> {
    let mut inside = false;
    event.retain(|line| {
        inside |= line.eq_ignore_ascii_case("BEGIN:VALARM");
        let keep = !inside;
        inside &= !line.eq_ignore_ascii_case("END:VALARM");
        keep
    });
    if inside {
        return Err(CaldavError::InvalidInput(
            "this calendar object is damaged: a reminder in it has no end".to_owned(),
        ));
    }
    Ok(())
}

/// Gives the edited date at `start` the reminders of the series.
pub fn like_series(lines: &mut Vec<String>, start: usize) -> Result<(), CaldavError> {
    let Some(master) = master_event_start(lines) else {
        return Ok(());
    };
    let mut inside = false;
    let mut alarms = component_lines(lines, master);
    alarms.retain(|line| {
        inside |= line.eq_ignore_ascii_case("BEGIN:VALARM");
        let keep = inside;
        inside &= !line.eq_ignore_ascii_case("END:VALARM");
        keep
    });
    let mut event = component_lines(lines, start);
    let length = event.len();
    remove(&mut event)?;
    event.append(&mut alarms);
    lines.splice(start + 1..=start + length, event);
    Ok(())
}

/// Gives the series and every edited occurrence that has the same reminders as
/// the series the new ones.
pub fn replace(lines: &mut Vec<String>, reminders: &[i32]) -> Result<(), CaldavError> {
    let Some(master) = master_event_start(lines) else {
        return Ok(());
    };
    // One from the end or at a fixed moment is like no other.
    let kinds = |event: &[String]| {
        let mut kinds: Vec<_> = triggers(event)
            .into_iter()
            .map(|(head, value)| {
                offset(value)
                    .filter(|_| !is_from_end(head))
                    .map_or_else(|| Err(format!("{head}:{value}")), Ok)
            })
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        kinds
    };
    let old = kinds(&component_lines(lines, master));
    // Backwards, so that an edit does not move the components still to come.
    for start in (0..lines.len()).rev() {
        if !lines[start].eq_ignore_ascii_case("BEGIN:VEVENT") {
            continue;
        }
        let mut event = component_lines(lines, start);
        if start != master && kinds(&event) != old {
            continue;
        }
        let length = event.len();
        remove(&mut event)?;
        event.extend(written(reminders));
        lines.splice(start + 1..=start + length, event);
    }
    Ok(())
}

pub fn written(reminders: &[i32]) -> Vec<String> {
    let mut reminders = reminders.to_vec();
    reminders.sort_unstable_by(|one, other| other.cmp(one));
    reminders.dedup();
    reminders
        .iter()
        .flat_map(|minutes| {
            let sign = if *minutes > 0 { "-" } else { "" };
            let size = minutes.abs();
            // A day is a day also when the clocks change.
            let trigger = if size > 0 && size % DAY == 0 {
                format!("TRIGGER:{sign}P{}D", size / DAY)
            } else {
                format!("TRIGGER:{sign}PT{size}M")
            };
            [
                "BEGIN:VALARM".to_owned(),
                "ACTION:DISPLAY".to_owned(),
                "DESCRIPTION:Reminder".to_owned(),
                trigger,
                "END:VALARM".to_owned(),
            ]
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::{EventPatch, parse_ical_event, parse_ical_events, patch_ics};
    use super::*;

    fn event(alarms: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:one\r\nSUMMARY:Old\r\nSEQUENCE:2\r\n\
             DTSTART:20270118T020000Z\r\nDTEND:20270118T030000Z\r\n{alarms}END:VEVENT\r\n\
             END:VCALENDAR\r\n"
        )
    }

    fn alarm(lines: &str) -> String {
        format!("BEGIN:VALARM\r\n{lines}\r\nEND:VALARM\r\n")
    }

    #[test]
    fn every_kind_of_reminder_is_read_as_minutes() {
        for (lines, minutes) in [
            ("TRIGGER:-PT15M", &[15][..]),
            ("ACTION:AUDIO\r\nTRIGGER;RELATED=START:-P1DT2H", &[1560]),
            ("TRIGGER:PT0S", &[0]),
            ("TRIGGER:PT30M", &[-30]),
            ("TRIGGER;RELATED=END:-PT10M", &[-50]),
            ("TRIGGER;VALUE=DATE-TIME:20270118T013000Z", &[30]),
            (
                "ACTION:NONE\r\nTRIGGER;VALUE=DATE-TIME:19760401T005545Z",
                &[],
            ),
            ("TRIGGER:soon", &[]),
            ("ACTION:DISPLAY", &[]),
        ] {
            let read = parse_ical_event(&event(&alarm(lines)), "").unwrap();
            assert_eq!(read.reminders, minutes, "{lines}");
            assert_eq!(read.summary.as_deref(), Some("Old"));
        }
        let series = event(&alarm("TRIGGER;VALUE=DATE-TIME:20270118T013000Z"))
            .replace("SEQUENCE:2", "RRULE:FREQ=DAILY");
        assert!(parse_ical_event(&series, "").unwrap().reminders.is_empty());
    }

    #[test]
    fn new_reminders_replace_the_old_ones_and_nothing_else() {
        let old = event(&alarm("DESCRIPTION:Old alarm\r\nTRIGGER:-PT15M"));
        for (reminders, triggers) in [
            (vec![10, 1440, 10], "-P1D -PT10M"),
            (vec![-540, 0], "PT0M PT540M"),
            (vec![], ""),
        ] {
            let patch = EventPatch {
                reminders: Some(reminders),
                ..EventPatch::default()
            };
            let new = patch_ics(&old, &patch).unwrap();
            let written: Vec<_> = new
                .lines()
                .filter_map(|line| line.strip_prefix("TRIGGER:"))
                .collect();
            assert_eq!(written.join(" "), triggers);
            assert!(!new.contains("Old alarm"));
            // The guests of a meeting get no new version of it.
            assert!(new.contains("SEQUENCE:2") && !new.contains("DTSTAMP"));
        }
        for reminders in [vec![1; 11], vec![i32::MIN], vec![600_000]] {
            assert!(validate(&reminders).is_err());
        }
    }

    #[test]
    fn an_edited_date_keeps_reminders_of_its_own() {
        let own = |day: u8, minutes: u8| {
            event(&alarm(&format!("TRIGGER:-PT{minutes}M")))
                .replace(
                    "UID:one",
                    &format!("UID:one\r\nRECURRENCE-ID:202701{day}T020000Z"),
                )
                .replace("BEGIN:VCALENDAR\r\n", "")
                .replace("END:VCALENDAR\r\n", "")
        };
        let series = event(&alarm("TRIGGER:-PT15M"))
            .replace("SEQUENCE:2", "RRULE:FREQ=DAILY")
            .replace("END:VCALENDAR\r\n", &(own(19, 15) + &own(20, 5)))
            + "END:VCALENDAR\r\n";
        let patch = EventPatch {
            reminders: Some(vec![60]),
            ..EventPatch::default()
        };
        let new = parse_ical_events(&patch_ics(&series, &patch).unwrap(), "");
        let reminders: Vec<_> = new.iter().map(|event| event.reminders.clone()).collect();
        assert_eq!(reminders, [vec![60], vec![60], vec![5]]);

        // Neither can be compared with the series, so both stay.
        for trigger in [
            "TRIGGER;RELATED=END:-PT5M",
            "TRIGGER;VALUE=DATE-TIME:20270118T080000Z",
        ] {
            let bare = series.replace("-PT15M", "-PT5M").replacen(
                "BEGIN:VALARM\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n",
                "",
                1,
            );
            let bare = bare.replacen("TRIGGER:-PT5M", trigger, 1);
            let new = patch_ics(&bare, &patch).unwrap();
            assert!(new.contains(trigger), "{new}");
        }
    }

    #[test]
    fn a_reminder_without_an_end_is_not_replaced() {
        let damaged = event("BEGIN:VALARM\r\nTRIGGER:-PT5M\r\n");
        let patch = EventPatch {
            reminders: Some(vec![10]),
            ..EventPatch::default()
        };
        assert!(patch_ics(&damaged, &patch).is_err());
    }
}
