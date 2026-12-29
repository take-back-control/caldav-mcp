//! A change from one date of a series on. The series becomes two: one ends
//! before that date, a new one begins with it.

use std::collections::HashSet;

use chrono::{DateTime, Datelike as _, NaiveDate, NaiveDateTime, TimeDelta, Utc, Weekday};
use reqwest::Method;

use super::{
    CaldavClient, CaldavError, Event, EventPatch, MAX_WINDOW_DAYS, MOVED_START, Occurrence,
    RecurrenceDate, Temporal, ask_guests_again, date_like, direct_event_properties, end_of_day,
    escape_ical, event_components, event_from_lines, event_lines, find_occurrence, format_dav_utc,
    generate_uid, is_until, last_day, local_time, master_at, master_event_start, moved_end,
    normalize_etag, occurrence_property, other_organizer, parameter_value, parse_ical_events,
    parse_ical_temporal, parse_input_temporal, parse_timezone, patch_ics, properties,
    recurrence_dates, refuse_nested_events, refuse_scheduling, remove_overrides, render_temporal,
    replace_event_property, replace_property_at, series_occurrence, show_in_own_zone,
    split_property, stored_start, temporal_to_utc, touch_component, unfold_ical_lines,
    varies_in_a_day,
};

/// A series can hardly begin longer ago, and each year is one question to the
/// server.
const MOST_YEARS: usize = 20;

impl CaldavClient {
    /// Changes the occurrence that starts at `recurrence_id` and all later ones.
    pub async fn update_from_occurrence(
        &self,
        token: &str,
        event_href: &str,
        recurrence_id: &str,
        etag: Option<&str>,
        allow_scheduling: bool,
        patch: &EventPatch,
    ) -> Result<Event, CaldavError> {
        if patch.recurrence_rule.as_deref() == Some("") {
            return Err(CaldavError::InvalidInput(
                "an empty recurrence_rule does not go with and_later. To end the series, use \
                 update_event with UNTIL in its recurrence_rule"
                    .to_owned(),
            ));
        }
        let (ics, current_etag, _) = self.get_event_raw(token, event_href).await?;
        // Now, and not after the new half has invited the guests.
        if let (Some(given), Some(current)) = (etag, &current_etag)
            && normalize_etag(given) != normalize_etag(current)
        {
            return Err(CaldavError::Conflict);
        }
        let lines = unfold_ical_lines(&ics);
        refuse_nested_events(&lines)?;
        let occurrence = find_occurrence(&lines, recurrence_id)?;
        let series = Series::read(&lines, patch)?;
        if !allow_scheduling {
            refuse_scheduling(&lines)?;
        }
        self.require_occurrence(token, event_href, &ics, &lines, &occurrence)
            .await?;
        let etag = etag.or(current_etag.as_deref());
        if moment(&occurrence.start) <= series.first {
            // From the first date on is the whole series.
            return self.update_event(token, event_href, etag, patch).await;
        }
        let rest = match series.count {
            Some(count) if patch.recurrence_rule.is_none() => {
                let before = self
                    .count_before(token, event_href, &lines, &series, &occurrence)
                    .await?;
                Some(count.saturating_sub(before).max(1))
            }
            _ => None,
        };
        let cut = Cut {
            date: series_occurrence(&lines, recurrence_id)?,
            start: occurrence.start.clone(),
        };
        cut.refuse_unclear(&lines)?;
        let uid = generate_uid();
        let later = series.later(&lines, &cut, &occurrence, rest, &uid, patch)?;
        let earlier = series.earlier(lines.clone(), &cut);

        // The new part first: if the second step fails, no date is lost.
        let calendar = event_href
            .trim_end_matches('/')
            .rsplit_once('/')
            .map_or("", |(calendar, _)| calendar);
        let mut event = self.create_object(token, calendar, &uid, &later).await?;
        let ended = self
            .conditional_write(token, Method::PUT, event_href, Some(&earlier), etag)
            .await
            .map(drop);
        if let Err(error) = ended {
            if !matches!(error, CaldavError::ChangeUnconfirmed)
                && self.delete_event(token, &event.href, None).await.is_ok()
            {
                return Err(error);
            }
            return Err(CaldavError::SplitUnfinished {
                earlier: event_href.to_owned(),
                later: event.href,
            });
        }
        event.edited_occurrences = parse_ical_events(&later, "")
            .into_iter()
            .filter_map(|event| event.recurrence_id_value)
            .collect();
        show_in_own_zone(&mut event);
        let mut note = format!(
            "The series is now two: this one from {} on, and {event_href} with the dates before.",
            event.start.as_deref().unwrap_or_default()
        );
        if event.organizer.is_some() && !event.attendees.is_empty() {
            note.push_str(" The guests are invited to the new one and have to answer again.");
        }
        event.note = Some(note);
        Ok(event)
    }

    /// How many dates `COUNT` has used up before `occurrence`. The removed ones
    /// count as well, and the server does not list them.
    async fn count_before(
        &self,
        token: &str,
        event_href: &str,
        lines: &[String],
        series: &Series,
        occurrence: &Occurrence,
    ) -> Result<u32, CaldavError> {
        let until = moment(&occurrence.start);
        let local = |at: DateTime<Utc>| at.with_timezone(&series.zone).naive_local();
        // A start in the hour that the clocks skip has only a local time.
        let named = |line: &str| {
            let own = local_time(line).filter(|(zone, _)| Some(*zone) == series.tzid.as_deref());
            own.map(|(_, time)| time)
                .or_else(|| stored_start(line).map(|start| local(moment(&start))))
        };
        let removed: Vec<_> = recurrence_dates(&event_lines(lines), "EXDATE")
            .iter()
            .filter_map(|date| named(&occurrence_property("EXDATE", date)))
            .collect();
        let edited: Vec<_> = recurrence_ids(lines)
            .iter()
            .filter_map(|line| named(line))
            .collect();
        let first = local(series.first);
        // An earlier rule may have left some that this one does not make.
        let fits = |start: &&NaiveDateTime| fits(&series.rule, first, **start);
        let mut starts: HashSet<NaiveDateTime> = removed
            .iter()
            .chain(&edited)
            .filter(fits)
            .copied()
            .collect();
        let calendar = event_href
            .trim_end_matches('/')
            .rsplit_once('/')
            .map_or("", |(calendar, _)| calendar);
        let mut from = series.first;
        for _ in 0..MOST_YEARS {
            if from >= until {
                break;
            }
            let to = until.min(from + TimeDelta::days(MAX_WINDOW_DAYS));
            let text = |at| render_temporal(&Temporal::Instant(at));
            let events = self
                .query_events(token, &format!("{calendar}/"), &text(from), &text(to))
                .await?;
            starts.extend(
                events
                    .iter()
                    .filter(|event| event.uid == occurrence.uid)
                    .filter_map(|event| event.recurrence_id.as_ref().or(event.start.as_ref()))
                    .filter_map(|start| parse_input_temporal(start, "UTC").ok())
                    .map(|start| local(moment(&start)))
                    .filter(|start| !edited.contains(start) || fits(&start)),
            );
            from = to;
        }
        if from < until {
            return Err(CaldavError::InvalidInput(format!(
                "this series began more than {MOST_YEARS} years before that date, so its \
                 remaining dates cannot be counted; send recurrence_rule for the new part"
            )));
        }
        let before = starts
            .iter()
            .filter(|start| (first..local(until)).contains(*start))
            .count();
        Ok(u32::try_from(before).unwrap_or(u32::MAX))
    }
}

/// What a split needs to know about the series.
struct Series {
    first: DateTime<Utc>,
    rule: String,
    count: Option<u32>,
    zone: chrono_tz::Tz,
    tzid: Option<String>,
    /// Its times have no zone at all.
    floating: bool,
}

/// Where a series is divided.
struct Cut {
    /// The first date of the new half, written like the series.
    date: RecurrenceDate,
    start: Temporal,
}

impl Cut {
    /// Whether `line`, an `EXDATE` or `RECURRENCE-ID`, belongs to the new half.
    fn is_later(&self, line: &str) -> Option<bool> {
        if let Some(other) = stored_start(line) {
            return Some(moment(&other) >= moment(&self.start));
        }
        let own = occurrence_property("EXDATE", &self.date);
        let ((zone, time), (own_zone, own)) = (local_time(line)?, local_time(&own)?);
        (zone == own_zone).then_some(time >= own)
    }

    fn refuse_unclear(&self, lines: &[String]) -> Result<(), CaldavError> {
        let removed = recurrence_dates(&event_lines(lines), "EXDATE");
        let unclear = removed
            .iter()
            .map(|date| occurrence_property("EXDATE", date))
            .chain(recurrence_ids(lines))
            .find(|line| self.is_later(line).is_none());
        unclear.map_or(Ok(()), |line| {
            Err(CaldavError::InvalidInput(format!(
                "nothing was changed: it is unclear on which side of that date {line} belongs. \
                 Change the series in a calendar app"
            )))
        })
    }
}

impl Series {
    fn read(lines: &[String], patch: &EventPatch) -> Result<Self, CaldavError> {
        let master = direct_event_properties(&event_lines(lines));
        if let Some(organizer) = other_organizer(&master, patch) {
            return Err(CaldavError::InvalidInput(format!(
                "{organizer} organizes this meeting, and only the organizer can change it from \
                 one date on. Nothing was changed; ask the organizer"
            )));
        }
        let rules = properties(&master, "RRULE");
        let simple = rules.len() == 1
            && ["RDATE", "EXRULE"]
                .iter()
                .all(|name| properties(&master, name).is_empty())
            && !lines.iter().any(|line| {
                is_recurrence_id(line)
                    && split_property(line)
                        .is_some_and(|(head, _)| parameter_value(head, "RANGE").is_some())
            });
        let start = properties(&master, "DTSTART");
        let start = start.first().and_then(|line| split_property(line));
        let tzid = start.and_then(|(head, _)| parameter_value(head, "TZID"));
        let floating = tzid.is_none()
            && start.is_some_and(|(_, value)| value.contains('T') && !value.trim().ends_with('Z'));
        let first = start.and_then(|(head, value)| stored_start(&format!("{head}:{value}")));
        let rule = rules.first().and_then(|line| split_property(line));
        let (true, Some(first), Some((_, rule))) = (simple, first, rule) else {
            return Err(CaldavError::InvalidInput(
                "this series has added dates or several rules and cannot be divided here. Change \
                 its dates one by one"
                    .to_owned(),
            ));
        };
        Ok(Self {
            first: moment(&first),
            rule: rule.trim().to_owned(),
            count: rule.split(';').find_map(count),
            zone: tzid
                .and_then(crate::timezone::named_zone)
                .unwrap_or(chrono_tz::UTC),
            tzid: tzid.map(ToOwned::to_owned),
            floating,
        })
    }

    /// The series up to the date before `cut`.
    fn earlier(&self, mut lines: Vec<String>, cut: &Cut) -> String {
        let mut end = match &cut.start {
            Temporal::Date(day) => (*day - TimeDelta::days(1)).format("%Y%m%d").to_string(),
            Temporal::Instant(at) => format_dav_utc(*at - TimeDelta::seconds(1)),
        };
        if self.floating {
            end.truncate(15);
        }
        let mut rule: Vec<&str> = self
            .rule
            .split(';')
            .filter(|part| !part.is_empty() && !is_until(part) && count(part).is_none())
            .collect();
        let end = format!("UNTIL={end}");
        rule.push(&end);
        let rule = format!("RRULE:{}", rule.join(";"));
        replace_event_property(&mut lines, "RRULE", vec![rule]);
        let is_later = |line: &str| cut.is_later(line) == Some(true);
        keep_removed_dates(&mut lines, |line| !is_later(line));
        remove_overrides(&mut lines, is_later);
        if let Some(start) = master_event_start(&lines) {
            touch_component(&mut lines, start);
        }
        format!("{}\r\n", lines.join("\r\n"))
    }

    /// A new series from `cut` on, with the changes of `patch`.
    fn later(
        &self,
        lines: &[String],
        cut: &Cut,
        occurrence: &Occurrence,
        rest: Option<u32>,
        uid: &str,
        patch: &EventPatch,
    ) -> Result<String, CaldavError> {
        let mut lines = lines.to_vec();
        if patch.start.is_some() || patch.end.is_some() {
            put_back(&mut lines, cut, occurrence, patch)?;
        }
        let is_later = |line: &str| cut.is_later(line) == Some(true);
        keep_removed_dates(&mut lines, is_later);
        remove_overrides(&mut lines, |line| !is_later(line));
        master_at(&mut lines, &cut.date, &cut.start)?;
        if self.floating {
            // As the series writes it: other programs do not read it as UTC.
            let master = direct_event_properties(&event_lines(&lines));
            for name in ["DTSTART", "DTEND"] {
                let line = properties(&master, name)
                    .iter()
                    .map(|line| line.trim_end_matches('Z').to_owned())
                    .collect();
                replace_event_property(&mut lines, name, line);
            }
        }
        let mut rule: Vec<String> = self
            .rule
            .split(';')
            .filter(|part| !part.is_empty() && count(part).is_none())
            .map(ToOwned::to_owned)
            .collect();
        rule.extend(rest.map(|rest| format!("COUNT={rest}")));
        let rule = format!("RRULE:{}", rule.join(";"));
        replace_event_property(&mut lines, "RRULE", vec![rule]);
        // Backwards, so that an edit does not move the components still to come.
        for at in (0..lines.len()).rev() {
            if lines[at].eq_ignore_ascii_case("BEGIN:VEVENT") {
                let uid = format!("UID:{}", escape_ical(uid));
                replace_property_at(&mut lines, at, "UID", vec![uid]);
                replace_property_at(&mut lines, at, "SEQUENCE", Vec::new());
                ask_guests_again(&mut lines, at, patch);
            }
        }
        let new = format!("{}\r\n", lines.join("\r\n"));
        let changed = patch_ics(&new, patch).map_err(|error| match error {
            CaldavError::InvalidInput(text) if text == MOVED_START => CaldavError::InvalidInput(
                "nothing was changed: later dates of this series were removed or edited, so \
                     the later part can get a new time of day but not another day or time zone. \
                     For that, end the series before this date with UNTIL in update_event and \
                     create a new series from it on"
                    .to_owned(),
            ),
            error => error,
        })?;
        self.refuse_other_day(&new, &changed, patch)?;
        self.with_last_date(&new, changed, patch)
    }

    /// Moves `UNTIL` along when the series moves to another day. Otherwise the
    /// last date would be missing.
    fn with_last_date(
        &self,
        before: &str,
        changed: String,
        patch: &EventPatch,
    ) -> Result<String, CaldavError> {
        let until = self.rule.split(';').find(|part| is_until(part));
        let (None, Some(until)) = (&patch.recurrence_rule, until) else {
            return Ok(changed);
        };
        let (old, new) = (start_line(before), start_line(&changed));
        let (Some(old), Some(new)) = (old, new) else {
            return Ok(changed);
        };
        let read = |line: &str| {
            let (head, value) = split_property(line)?;
            parse_ical_temporal(head, value)
        };
        let end = match (read(&old), read(&new)) {
            (Some(old), Some(new)) if old == new => return Ok(changed),
            (Some(Temporal::Date(old)), Some(Temporal::Date(new))) => {
                NaiveDate::parse_from_str(until.get(6..14).unwrap_or_default(), "%Y%m%d")
                    .ok()
                    .and_then(|day| day.checked_add_signed(new - old))
                    .map(|day| day.format("%Y%m%d").to_string())
            }
            (Some(Temporal::Instant(old)), Some(Temporal::Instant(new_start))) => {
                let zone = split_property(&new)
                    .and_then(|(head, _)| parameter_value(head, "TZID"))
                    .unwrap_or("UTC");
                let tz = parse_timezone(zone)?;
                let day = |at: DateTime<Utc>| at.with_timezone(&tz).date_naive();
                last_day(&until[6..], &Temporal::Instant(old), zone)
                    .and_then(|last| last.checked_add_signed(day(new_start) - day(old)))
                    .map(|last| end_of_day(last, zone))
                    .transpose()?
            }
            _ => return Ok(changed),
        };
        let Some(end) = end else { return Ok(changed) };
        let rule = self.rule.replacen(until, &format!("UNTIL={end}"), 1);
        let mut lines = unfold_ical_lines(&changed);
        replace_event_property(&mut lines, "RRULE", vec![format!("RRULE:{rule}")]);
        Ok(format!("{}\r\n", lines.join("\r\n")))
    }

    /// `FREQ=WEEKLY;BYDAY=TU` that begins on a Wednesday would go on on Tuesdays.
    fn refuse_other_day(
        &self,
        before: &str,
        after: &str,
        patch: &EventPatch,
    ) -> Result<(), CaldavError> {
        let (Some(before), Some(after)) = (start_line(before), start_line(after)) else {
            return Ok(());
        };
        let day = |line: &str| {
            split_property(line).map(|(_, value)| value.get(..8).unwrap_or("").to_owned())
        };
        let names_days =
            self.rule.to_ascii_uppercase().contains(";BY") && day(&before) != day(&after);
        let names_times = varies_in_a_day(&self.rule) && before != after;
        if patch.recurrence_rule.is_none() && (names_days || names_times) {
            return Err(CaldavError::InvalidInput(format!(
                "the series repeats by {}, which names its days or times, so another start needs \
                 recurrence_rule as well",
                self.rule
            )));
        }
        Ok(())
    }
}

fn count(part: &str) -> Option<u32> {
    let (name, value) = part.split_once('=')?;
    name.eq_ignore_ascii_case("COUNT")
        .then(|| value.trim().parse().ok())?
}

/// A day as its midnight UTC, so that every start can be compared.
fn moment(start: &Temporal) -> DateTime<Utc> {
    temporal_to_utc(start, "UTC").unwrap_or(DateTime::<Utc>::MIN_UTC)
}

fn is_recurrence_id(line: &str) -> bool {
    line.get(..13)
        .is_some_and(|name| name.eq_ignore_ascii_case("RECURRENCE-ID"))
}

/// The `RECURRENCE-ID` of every edited date.
fn recurrence_ids(lines: &[String]) -> Vec<String> {
    event_components(lines)
        .iter()
        .flat_map(|component| properties(component, "RECURRENCE-ID"))
        .collect()
}

fn start_line(ics: &str) -> Option<String> {
    let master = direct_event_properties(&event_lines(&unfold_ical_lines(ics)));
    properties(&master, "DTSTART").into_iter().next()
}

/// A date that was moved earlier gets the times of the series again: the new
/// times in `patch` are meant for it first of all.
fn put_back(
    lines: &mut Vec<String>,
    cut: &Cut,
    occurrence: &Occurrence,
    patch: &EventPatch,
) -> Result<(), CaldavError> {
    let Some(at) = occurrence.position else {
        return Ok(());
    };
    let mut own = event_from_lines(&occurrence.component, String::new());
    if patch.start.is_none() && own.start.as_ref() != Some(&render_temporal(&cut.start)) {
        show_in_own_zone(&mut own);
        return Err(CaldavError::InvalidInput(format!(
            "this date was moved to {}, unlike the series. Send start as well, so that it is \
             clear when the later dates begin",
            own.start.unwrap_or_default()
        )));
    }
    let master = event_lines(lines);
    let direct = direct_event_properties(&master);
    let end = if properties(&direct, "DTEND").is_empty() {
        Vec::new()
    } else {
        let end = moved_end(&master, &cut.start);
        let end = end.map(|end| date_like(&cut.date, &end)).transpose()?;
        end.iter()
            .map(|end| occurrence_property("DTEND", end))
            .collect()
    };
    let start = occurrence_property("DTSTART", &cut.date);
    replace_property_at(lines, at, "DTSTART", vec![start]);
    replace_property_at(lines, at, "DTEND", end);
    let duration = properties(&direct, "DURATION");
    replace_property_at(lines, at, "DURATION", duration);
    Ok(())
}

/// Whether `rule` can make the date `other` in a series that begins at `first`.
/// Yes for the rules that are not read here.
fn fits(rule: &str, first: NaiveDateTime, other: NaiveDateTime) -> bool {
    if varies_in_a_day(rule) {
        return true;
    }
    if first.time() != other.time() || other < first {
        return false;
    }
    let rule = rule.to_ascii_uppercase();
    let part = |name: &str| {
        rule.split(';')
            .find_map(|part| part.split_once('=').filter(|(one, _)| *one == name))
            .map(|(_, value)| value)
    };
    let known = ["FREQ", "INTERVAL", "COUNT", "UNTIL", "WKST", "BYDAY"];
    if rule
        .split(';')
        .any(|part| !part.is_empty() && !known.iter().any(|name| part.starts_with(name)))
    {
        return true;
    }
    let every = part("INTERVAL")
        .and_then(|number| number.parse::<i64>().ok())
        .unwrap_or(1)
        .max(1);
    let (first, other) = (first.date(), other.date());
    let days = (other - first).num_days();
    let on_day = part("BYDAY").map(|days| {
        days.split(',')
            .any(|day| weekday(day) == Some(other.weekday()))
    });
    let months = i64::from(other.year() - first.year()) * 12 + i64::from(other.month())
        - i64::from(first.month());
    match part("FREQ") {
        Some("DAILY") => days % every == 0 && on_day.unwrap_or(true),
        Some("WEEKLY") => {
            let begin = part("WKST").and_then(weekday).unwrap_or(Weekday::Mon);
            let week =
                |day: NaiveDate| day - TimeDelta::days(i64::from(day.weekday().days_since(begin)));
            (week(other) - week(first)).num_days() / 7 % every == 0
                && on_day.unwrap_or_else(|| other.weekday() == first.weekday())
        }
        Some("MONTHLY") if on_day.is_none() => months % every == 0 && other.day() == first.day(),
        Some("YEARLY") if on_day.is_none() => {
            months % (12 * every) == 0 && other.day() == first.day()
        }
        _ => true,
    }
}

fn weekday(day: &str) -> Option<Weekday> {
    Some(match day {
        "MO" => Weekday::Mon,
        "TU" => Weekday::Tue,
        "WE" => Weekday::Wed,
        "TH" => Weekday::Thu,
        "FR" => Weekday::Fri,
        "SA" => Weekday::Sat,
        "SU" => Weekday::Sun,
        _ => return None,
    })
}

fn keep_removed_dates(lines: &mut Vec<String>, keep: impl Fn(&str) -> bool) {
    let kept = recurrence_dates(&event_lines(lines), "EXDATE")
        .iter()
        .map(|date| occurrence_property("EXDATE", date))
        .filter(|line| keep(line))
        .collect();
    replace_event_property(lines, "EXDATE", kept);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::parse_ical_event;
    use super::*;
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Tuesdays at 9:30, ten times; 19 January was removed, 2 and 23 February
    /// were moved.
    const SERIES: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
        BEGIN:VEVENT\r\nUID:series\r\nRECURRENCE-ID;TZID=Asia/Singapore:20270202T093000\r\n\
        DTSTART;TZID=Asia/Singapore:20270202T110000\r\n\
        DTEND;TZID=Asia/Singapore:20270202T111500\r\nSUMMARY:Stand-up\r\nEND:VEVENT\r\n\
        BEGIN:VEVENT\r\nUID:series\r\nSEQUENCE:3\r\nSUMMARY:Stand-up\r\n\
        DTSTART;TZID=Asia/Singapore:20270112T093000\r\n\
        DTEND;TZID=Asia/Singapore:20270112T094500\r\nRRULE:FREQ=WEEKLY;COUNT=10;BYDAY=TU\r\n\
        EXDATE;TZID=Asia/Singapore:20270119T093000\r\n\
        BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\nEND:VEVENT\r\n\
        BEGIN:VEVENT\r\nUID:series\r\nRECURRENCE-ID;TZID=Asia/Singapore:20270223T093000\r\n\
        DTSTART;TZID=Asia/Singapore:20270223T110000\r\n\
        DTEND;TZID=Asia/Singapore:20270223T111500\r\nSUMMARY:Stand-up\r\nEND:VEVENT\r\n\
        END:VCALENDAR\r\n";
    const ID: &str = "20270209T093000";

    fn halves(
        ics: &str,
        id: &str,
        rest: Option<u32>,
        patch: &EventPatch,
    ) -> Result<(String, String), CaldavError> {
        let lines = unfold_ical_lines(ics);
        let occurrence = find_occurrence(&lines, id)?;
        let series = Series::read(&lines, patch)?;
        let cut = Cut {
            date: series_occurrence(&lines, id)?,
            start: occurrence.start.clone(),
        };
        cut.refuse_unclear(&lines)?;
        let later = series.later(&lines, &cut, &occurrence, rest, "new", patch)?;
        Ok((series.earlier(lines, &cut), later))
    }

    fn longer() -> EventPatch {
        EventPatch {
            end: Some("2027-02-09T10:00".to_owned()),
            ..EventPatch::default()
        }
    }

    #[test]
    fn each_half_keeps_its_own_dates() {
        let (earlier, later) = halves(SERIES, ID, Some(6), &longer()).unwrap();
        assert!(earlier.contains("RRULE:FREQ=WEEKLY;BYDAY=TU;UNTIL=20270209T012959Z"));
        assert!(earlier.contains("EXDATE;TZID=Asia/Singapore:20270119T093000"));
        assert!(earlier.contains("20270202T110000") && !earlier.contains("20270223"));
        assert!(earlier.contains("SEQUENCE:4") && earlier.contains("TRIGGER:-PT10M"));

        let new = parse_ical_event(&later, "").unwrap();
        assert_eq!(new.uid.as_deref(), Some("new"));
        assert_eq!(new.start.as_deref(), Some("2027-02-09T01:30:00Z"));
        assert_eq!(new.end.as_deref(), Some("2027-02-09T02:00:00Z"));
        assert_eq!(new.timezone.as_deref(), Some("Asia/Singapore"));
        assert_eq!(
            new.recurrence_rule.as_deref(),
            Some("FREQ=WEEKLY;BYDAY=TU;COUNT=6")
        );
        assert_eq!(new.reminders, [10]);
        assert!(!later.contains("EXDATE") && !later.contains("UID:series"));
        assert!(later.contains("20270223T110000") && !later.contains("20270202"));
    }

    #[test]
    fn a_moved_time_moves_the_edited_dates_of_the_new_half_only() {
        let patch = EventPatch {
            start: Some("2027-02-09T10:00".to_owned()),
            ..EventPatch::default()
        };
        let (earlier, later) = halves(SERIES, ID, Some(6), &patch).unwrap();
        assert!(earlier.contains("RECURRENCE-ID;TZID=Asia/Singapore:20270202T093000"));
        assert!(later.contains("RECURRENCE-ID;TZID=Asia/Singapore:20270223T100000"));
        assert!(later.contains("DTSTART;TZID=Asia/Singapore:20270223T110000"));
    }

    #[test]
    fn another_day_needs_a_rule_that_fits() {
        let plain = SERIES.replace(";COUNT=10", ";UNTIL=20270316T013000Z");
        let begin = plain.find("BEGIN:VEVENT").unwrap();
        let end = plain.find("END:VEVENT\r\n").unwrap() + 12;
        let mut plain = plain.replacen(&plain[begin..end], "", 1);
        let at = plain.rfind("BEGIN:VEVENT").unwrap();
        plain.truncate(at);
        plain.push_str("END:VCALENDAR\r\n");
        let mut patch = EventPatch {
            start: Some("2027-02-10T09:30".to_owned()),
            ..EventPatch::default()
        };
        let error = halves(&plain, ID, None, &patch).unwrap_err();
        assert!(error.to_string().contains("recurrence_rule"), "{error}");
        patch.recurrence_rule = Some("FREQ=WEEKLY;BYDAY=WE;COUNT=3".to_owned());
        let (_, later) = halves(&plain, ID, None, &patch).unwrap();
        assert!(later.contains("RRULE:FREQ=WEEKLY;BYDAY=WE;COUNT=3"));
        let (_, later) = halves(&plain, ID, None, &longer()).unwrap();
        assert!(later.contains("UNTIL=20270316T013000Z"), "{later}");
    }

    #[test]
    fn a_series_of_days_ends_the_day_before() {
        let days = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:days\r\n\
            DTSTART;VALUE=DATE:20270101\r\nDTEND;VALUE=DATE:20270102\r\nSUMMARY:Rent\r\n\
            RRULE:FREQ=MONTHLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let patch = EventPatch {
            summary: Some("New rent".to_owned()),
            ..EventPatch::default()
        };
        let (earlier, later) = halves(days, "20270401", None, &patch).unwrap();
        assert!(earlier.contains("RRULE:FREQ=MONTHLY;UNTIL=20270331"));
        assert!(later.contains("DTSTART;VALUE=DATE:20270401"));
        assert!(later.contains("DTEND;VALUE=DATE:20270402"));
        assert!(later.contains("RRULE:FREQ=MONTHLY\r\n"));
    }

    #[test]
    fn guests_answer_the_new_half_and_cannot_split_it_themselves() {
        let guests = "ORGANIZER:mailto:alice@kanjo.sg\r\n\
            ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@kanjo.sg\r\nRRULE:";
        let meeting = SERIES.replace("RRULE:", guests);
        let by = |user: &str| EventPatch {
            user: Some(user.to_owned()),
            ..longer()
        };
        let (earlier, later) = halves(&meeting, ID, Some(6), &by("alice@kanjo.sg")).unwrap();
        assert!(earlier.contains("PARTSTAT=ACCEPTED"));
        assert!(later.contains("PARTSTAT=NEEDS-ACTION") && !later.contains("ACCEPTED"));
        let error = halves(&meeting, ID, Some(6), &by("bob@kanjo.sg")).unwrap_err();
        assert!(error.to_string().contains("only the organizer"), "{error}");
    }

    #[test]
    fn a_series_with_added_dates_is_not_split() {
        let added = SERIES.replace("RRULE:", "RDATE:20270301T013000Z\r\nRRULE:");
        assert!(halves(&added, ID, None, &longer()).is_err());
        let range = SERIES.replacen("RECURRENCE-ID;", "RECURRENCE-ID;RANGE=THISANDFUTURE;", 1);
        assert!(halves(&range, ID, None, &longer()).is_err());
    }

    fn at(start: &str, end: Option<&str>) -> EventPatch {
        EventPatch {
            start: Some(start.to_owned()),
            end: end.map(ToOwned::to_owned),
            ..EventPatch::default()
        }
    }

    fn simple(start: &str, rest: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTART{start}\r\nDURATION:PT15M\r\n\
             SUMMARY:A\r\n{rest}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    #[test]
    fn a_date_that_was_moved_before_gets_the_new_times_too() {
        let id = "20270223T093000";
        let (_, later) = halves(SERIES, id, Some(4), &at("2027-02-23T14:00", None)).unwrap();
        assert!(later.contains("RECURRENCE-ID;TZID=Asia/Singapore:20270223T140000"));
        assert!(!later.contains("T110000"), "{later}");
        let end_only = EventPatch {
            end: Some("2027-02-23T12:00".to_owned()),
            ..EventPatch::default()
        };
        let error = halves(SERIES, id, Some(4), &end_only).unwrap_err();
        assert!(error.to_string().contains("Send start as well"), "{error}");
        let title = EventPatch {
            summary: Some("Short".to_owned()),
            ..EventPatch::default()
        };
        let (_, later) = halves(SERIES, id, Some(4), &title).unwrap();
        assert!(later.contains("20270223T110000"));
    }

    #[test]
    fn the_last_date_moves_along_with_the_day() {
        let weekly = simple(
            ";TZID=Asia/Singapore:20270112T093000",
            "RRULE:FREQ=WEEKLY;UNTIL=20270316T013000Z",
        );
        let (_, later) = halves(&weekly, ID, None, &at("2027-02-10T09:30", None)).unwrap();
        // The end of Wednesday 17 March in the default zone of the tests.
        assert!(later.contains("UNTIL=20270317T"), "{later}");
        let days = simple(";VALUE=DATE:20270112", "RRULE:FREQ=WEEKLY;UNTIL=20270316")
            .replace("DURATION:PT15M\r\n", "");
        let patch = at("2027-02-11", Some("2027-02-12"));
        let (_, later) = halves(&days, "20270209", None, &patch).unwrap();
        assert!(later.contains("UNTIL=20270318"), "{later}");
    }

    #[test]
    fn a_date_in_the_skipped_hour_stays_on_its_side() {
        let daily = simple(
            ";TZID=Europe/Berlin:20270320T023000",
            "RRULE:FREQ=DAILY\r\nEXDATE;TZID=Europe/Berlin:20270328T023000",
        );
        let patch = EventPatch {
            summary: Some("B".to_owned()),
            ..EventPatch::default()
        };
        let (earlier, later) = halves(&daily, "20270325T023000", None, &patch).unwrap();
        assert!(!earlier.contains("EXDATE") && later.contains("20270328T023000"));
    }

    #[test]
    fn times_without_a_zone_stay_without_one() {
        let floating = simple(":20270112T093000", "RRULE:FREQ=WEEKLY");
        let patch = EventPatch {
            summary: Some("B".to_owned()),
            ..EventPatch::default()
        };
        let (earlier, later) = halves(&floating, ID, None, &patch).unwrap();
        assert!(later.contains("DTSTART:20270209T093000\r\n"), "{later}");
        assert!(earlier.contains("UNTIL=20270209T092959\r\n"), "{earlier}");
    }

    #[test]
    fn a_new_time_needs_a_rule_that_names_it() {
        let rule = "RRULE:FREQ=DAILY;BYHOUR=9;BYMINUTE=30";
        let daily = simple(";TZID=Asia/Singapore:20270112T093000", rule);
        let error = halves(&daily, ID, None, &at("2027-02-09T14:00", None)).unwrap_err();
        assert!(error.to_string().contains("recurrence_rule"), "{error}");
    }

    #[test]
    fn another_day_is_refused_with_advice_that_keeps_the_earlier_dates() {
        let patch = EventPatch {
            recurrence_rule: Some("FREQ=WEEKLY;BYDAY=WE;COUNT=6".to_owned()),
            ..at("2027-02-10T09:30", None)
        };
        let error = halves(SERIES, ID, None, &patch).unwrap_err().to_string();
        assert!(error.contains("end the series before"), "{error}");
    }

    #[test]
    fn only_dates_that_the_rule_makes_are_counted() {
        let day = |text: &str| {
            NaiveDateTime::parse_from_str(&format!("2027-{text}"), "%Y-%m-%d %H:%M").unwrap()
        };
        let first = day("01-12 09:30");
        for (rule, date, expected) in [
            ("FREQ=WEEKLY;BYDAY=TU", "01-19 09:30", true),
            ("FREQ=WEEKLY;BYDAY=TU", "01-20 09:30", false),
            ("FREQ=WEEKLY", "01-19 10:30", false),
            ("FREQ=WEEKLY;INTERVAL=2", "01-19 09:30", false),
            ("FREQ=WEEKLY;INTERVAL=2;BYDAY=SU,TU", "01-17 09:30", true),
            (
                "FREQ=WEEKLY;INTERVAL=2;WKST=SU;BYDAY=SU,TU",
                "01-17 09:30",
                false,
            ),
            ("FREQ=DAILY;INTERVAL=3", "01-15 09:30", true),
            ("FREQ=DAILY;INTERVAL=3", "01-16 09:30", false),
            ("FREQ=MONTHLY", "02-12 09:30", true),
            ("FREQ=MONTHLY", "02-13 09:30", false),
            ("FREQ=MONTHLY;BYDAY=2TU", "02-09 09:30", true),
            ("FREQ=YEARLY", "02-12 09:30", false),
            ("FREQ=DAILY;BYHOUR=9,10", "01-13 10:30", true),
            ("FREQ=WEEKLY", "01-05 09:30", false),
        ] {
            assert_eq!(fits(rule, first, day(date)), expected, "{rule} {date}");
        }
    }

    #[tokio::test]
    async fn an_old_etag_writes_nothing() {
        let server = MockServer::start().await;
        let get = ResponseTemplate::new(200)
            .insert_header("etag", "\"v1\"")
            .set_body_string(SERIES);
        Mock::given(method("GET"))
            .respond_with(get)
            .mount(&server)
            .await;
        let client = CaldavClient::new(&server.uri(), None).unwrap();
        let href = "/dav/cal/u/default/series.ics";
        let result = client
            .update_from_occurrence("t", href, ID, Some("v0"), true, &longer())
            .await;
        assert!(matches!(result, Err(CaldavError::Conflict)), "{result:?}");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// The server's answer: every date but the removed one.
    fn expanded() -> String {
        let events = ["0112", "0126", "0202", "0209"]
            .iter()
            .map(|day| {
                format!(
                    "BEGIN:VEVENT\r\nUID:series\r\nRECURRENCE-ID:2027{day}T013000Z\r\n\
                     DTSTART:2027{day}T013000Z\r\nDTEND:2027{day}T014500Z\r\nEND:VEVENT\r\n"
                )
            })
            .collect::<Vec<_>>()
            .concat();
        format!(
            "<d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\
             <d:response><d:href>/dav/cal/u/default/series.ics</d:href><d:propstat><d:prop>\
             <c:calendar-data>BEGIN:VCALENDAR\r\n{events}END:VCALENDAR\r\n</c:calendar-data>\
             </d:prop></d:propstat></d:response></d:multistatus>"
        )
    }

    async fn server(old_answer: u16) -> MockServer {
        let server = MockServer::start().await;
        let get = ResponseTemplate::new(200)
            .insert_header("etag", "\"v1\"")
            .set_body_string(SERIES);
        Mock::given(method("GET"))
            .respond_with(get)
            .mount(&server)
            .await;
        Mock::given(method("REPORT"))
            .respond_with(ResponseTemplate::new(207).set_body_string(expanded()))
            .mount(&server)
            .await;
        // 12, 19 (removed), 26 January and 2 February are used up.
        Mock::given(method("PUT"))
            .and(wiremock::matchers::header("if-none-match", "*"))
            .and(body_string_contains("COUNT=6"))
            .respond_with(ResponseTemplate::new(201).insert_header("etag", "\"n1\""))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wiremock::matchers::header("if-match", "\"v1\""))
            .and(body_string_contains("UNTIL=20270209T012959Z"))
            .respond_with(ResponseTemplate::new(old_answer))
            .expect(1)
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn the_rest_of_a_counted_series_is_counted() {
        let href = "/dav/cal/u/default/series.ics";
        for (answer, deletions) in [(204, 0), (412, 1), (504, 0)] {
            let server = server(answer).await;
            Mock::given(method("DELETE"))
                .respond_with(ResponseTemplate::new(204))
                .expect(deletions)
                .mount(&server)
                .await;
            let client = CaldavClient::new(&server.uri(), None).unwrap();
            let result = client
                .update_from_occurrence("t", href, ID, None, false, &longer())
                .await;
            match answer {
                204 => {
                    let event = result.unwrap();
                    assert_ne!(event.href, href);
                    assert_eq!(event.etag.as_deref(), Some("\"n1\""));
                    assert_eq!(event.edited_occurrences, ["20270223T093000"]);
                    assert!(event.note.unwrap().contains(href));
                }
                412 => assert!(matches!(result, Err(CaldavError::Conflict))),
                _ => assert!(matches!(result, Err(CaldavError::SplitUnfinished { .. }))),
            }
            server.verify().await;
        }
    }
}
