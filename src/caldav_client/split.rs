//! A change from one date of a series on. The series becomes two: one ends
//! before that date, a new one begins with it.

use std::collections::HashSet;

use chrono::{
    DateTime, Datelike as _, NaiveDate, NaiveDateTime, TimeDelta, TimeZone as _, Utc, Weekday,
};
use reqwest::Method;

use super::{
    CaldavClient, CaldavError, Event, EventPatch, MAX_WINDOW_DAYS, MOVED_START, Occurrence,
    RecurrenceDate, Temporal, alarms, alone, ask_guests_again, component_lines, date_like,
    direct_event_properties, end_of_day, escape_ical, event_components, event_from_lines,
    event_lines, find_occurrence, format_dav_utc, generate_uid, is_same_rule, is_until, last_day,
    local_time, master_at, master_event_start, moved_end, normalize_etag, occurrence_property,
    other_organizer, parameter_value, parse_ical_events, parse_input_temporal, patch_ics,
    properties, recurrence_dates, refuse_nested_events, refuse_scheduling, remove_overrides,
    render_temporal, replace_event_property, replace_property_at, series_occurrence,
    show_in_own_zone, split_property, stored_start, temporal_to_utc, touch_component,
    unfold_ical_lines, varies_in_a_day, with_parameters,
};

/// A series can hardly begin longer ago, and each year is one question to the
/// server.
const MOST_YEARS: usize = 20;

/// What the guests hear of the new series `later`, as the end of a note.
fn guests_told(before: &[String], later: &str, user: Option<&str>) -> String {
    let lines = unfold_ical_lines(later);
    let new = event_components(&lines);
    let answers = super::invitation::answers_before(&event_components(before), &new);
    if super::invitation::may_mail(&lines, user).is_empty() {
        format!(
            " The guests were not told, and what they had answered does not count for the new \
             one.{answers}"
        )
    } else {
        let left_out = super::invitation::left_out(&new, &[]);
        format!(
            " The guests are invited to the new one and have to answer again{left_out}.{answers}"
        )
    }
}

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
            refuse_scheduling(&lines, patch.user.as_deref())?;
        }
        self.require_occurrence(token, event_href, &ics, &lines, &occurrence)
            .await?;
        let etag = etag.or(current_etag.as_deref());
        let cut = Cut {
            date: series_occurrence(&lines, recurrence_id)?,
            start: occurrence.start.clone(),
        };
        if moment(&occurrence.start) <= series.first {
            // From the first date on is the whole series.
            let changed = series.whole(&lines, &cut, &occurrence, patch)?;
            return self
                .write_change(token, event_href, etag, &ics, &changed, patch)
                .await;
        }
        cut.refuse_unclear(&lines, &series)?;
        let rest = match series.count {
            Some(count) if patch.recurrence_rule.is_none() => {
                let before = self
                    .count_before(token, event_href, &lines, &series, &occurrence)
                    .await?;
                Some(count.saturating_sub(before).max(1))
            }
            _ => None,
        };
        if !self
            .has_earlier(token, event_href, &lines, &series, &cut)
            .await?
        {
            // Every date before was removed, so there is nothing to divide.
            let changed = series.later(&lines, &cut, &occurrence, rest, None, patch)?;
            return self
                .write_change(token, event_href, etag, &ics, &changed, patch)
                .await;
        }
        let uid = generate_uid();
        let later = series.later(&lines, &cut, &occurrence, rest, Some(&uid), patch)?;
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
            note.push_str(&guests_told(&lines, &later, patch.user.as_deref()));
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
        let listed = self
            .listed_before(
                token,
                event_href,
                series,
                until,
                occurrence.uid.as_deref(),
                false,
            )
            .await?
            .ok_or_else(|| {
                CaldavError::InvalidInput(format!(
                    "this series began more than {MOST_YEARS} years before that date, so its \
                     remaining dates cannot be counted; send recurrence_rule for the new part"
                ))
            })?;
        Ok(series.used(lines, &listed, until))
    }

    /// Whether any date before `cut` is left.
    async fn has_earlier(
        &self,
        token: &str,
        event_href: &str,
        lines: &[String],
        series: &Series,
        cut: &Cut,
    ) -> Result<bool, CaldavError> {
        let is_earlier = |line: &String| cut.is_later(line) == Some(false);
        let removed = recurrence_dates(&event_lines(lines), "EXDATE");
        if !removed
            .iter()
            .any(|date| is_earlier(&occurrence_property("EXDATE", date)))
            || recurrence_ids(lines).iter().any(is_earlier)
        {
            return Ok(true);
        }
        let uid = event_from_lines(&event_lines(lines), String::new()).uid;
        let listed = self
            .listed_before(
                token,
                event_href,
                series,
                moment(&cut.start),
                uid.as_deref(),
                true,
            )
            .await;
        match listed {
            Ok(listed) => Ok(listed.is_none_or(|listed| !listed.is_empty())),
            // Too much to read, so there may be one.
            Err(CaldavError::ResultCapExceeded(_) | CaldavError::ResponseTooLarge) => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// The dates before `until` that the server lists, or with `any` at least
    /// one of them. None if the series began too long ago.
    async fn listed_before(
        &self,
        token: &str,
        event_href: &str,
        series: &Series,
        until: DateTime<Utc>,
        uid: Option<&str>,
        any: bool,
    ) -> Result<Option<Vec<DateTime<Utc>>>, CaldavError> {
        let calendar = event_href
            .trim_end_matches('/')
            .rsplit_once('/')
            .map_or("", |(calendar, _)| calendar);
        let mut listed = Vec::new();
        let mut from = series.first;
        for _ in 0..MOST_YEARS {
            if from >= until || (any && !listed.is_empty()) {
                break;
            }
            let to = until.min(from + TimeDelta::days(MAX_WINDOW_DAYS));
            let text = |at| render_temporal(&Temporal::Instant(at));
            let events = self
                .query_events(token, &format!("{calendar}/"), &text(from), &text(to))
                .await?;
            listed.extend(
                events
                    .iter()
                    .filter(|event| event.uid.as_deref() == uid)
                    .filter_map(|event| event.recurrence_id.as_ref().or(event.start.as_ref()))
                    .filter_map(|start| parse_input_temporal(start, "UTC").ok())
                    .map(|start| moment(&start))
                    .filter(|start| *start < until),
            );
            from = to;
        }
        let whole = from >= until || (any && !listed.is_empty());
        Ok(whole.then_some(listed))
    }
}

/// What a split needs to know about the series.
struct Series {
    first: DateTime<Utc>,
    rule: String,
    count: Option<u32>,
    zone: chrono_tz::Tz,
    tzid: Option<String>,
    /// The time of day as stored, none for days.
    clock: Option<String>,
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

    fn refuse_unclear(&self, lines: &[String], series: &Series) -> Result<(), CaldavError> {
        let clock = |value: &str| Some(value.trim_end_matches('Z').split_once('T')?.1.to_owned());
        if clock(&self.date.value) != series.clock && !varies_in_a_day(&series.rule) {
            return Err(CaldavError::InvalidInput(
                "nothing was changed: on that day the clocks skip the hour of this series, so its \
                 later dates would get another time. Choose the date before or after it"
                    .to_owned(),
            ));
        }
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
            clock: start
                .and_then(|(_, value)| value.trim().split_once('T'))
                .map(|(_, clock)| clock.trim_end_matches('Z').to_owned()),
            floating,
        })
    }

    /// How many dates before `until` count for `COUNT`: those that the server
    /// lists, and the removed ones.
    fn used(&self, lines: &[String], listed: &[DateTime<Utc>], until: DateTime<Utc>) -> u32 {
        let local = |at: DateTime<Utc>| at.with_timezone(&self.zone).naive_local();
        let first = local(self.first);
        let named = |line: &str| {
            let own = local_time(line).filter(|(zone, _)| Some(*zone) == self.tzid.as_deref());
            if let Some((_, time)) = own {
                return Some((instant(self.zone, time)?, time));
            }
            let at = moment(&stored_start(line)?);
            Some((at, local(at)))
        };
        // An earlier rule may have left some that this one does not make.
        let (made, left): (Vec<_>, Vec<_>) = recurrence_dates(&event_lines(lines), "EXDATE")
            .iter()
            .map(|date| occurrence_property("EXDATE", date))
            .chain(recurrence_ids(lines))
            .filter_map(|line| named(&line))
            .partition(|(_, time)| fits(&self.rule, first, *time));
        let mut starts: HashSet<_> = listed.iter().copied().collect();
        starts.retain(|start| !left.iter().any(|(other, _)| other == start));
        starts.extend(made.iter().map(|(at, _)| *at));
        let before = starts
            .iter()
            .filter(|start| (self.first..until).contains(*start))
            .count();
        u32::try_from(before).unwrap_or(u32::MAX)
    }

    /// The change for all dates, when it begins with the first one.
    fn whole(
        &self,
        lines: &[String],
        cut: &Cut,
        occurrence: &Occurrence,
        patch: &EventPatch,
    ) -> Result<String, CaldavError> {
        let mut lines = lines.to_vec();
        self.like_series(&mut lines, cut, occurrence, patch, false)?;
        let before = format!("{}\r\n", lines.join("\r\n"));
        let changed = patch_ics(&before, patch)?;
        self.refuse_other_day(&before, &changed, patch)?;
        self.with_last_date(&before, changed, patch)
    }

    /// The date that the change begins with loses what was its own, as far as the
    /// change is about it. A later one keeps it. `new` is for a new series, whose
    /// guests are all asked.
    fn like_series(
        &self,
        lines: &mut Vec<String>,
        cut: &Cut,
        occurrence: &Occurrence,
        patch: &EventPatch,
        new: bool,
    ) -> Result<(), CaldavError> {
        let Some(at) = occurrence.position else {
            return Ok(());
        };
        let has_new_time = patch.start.is_some() || patch.end.is_some();
        if has_new_time {
            put_back(lines, at, cut, occurrence, patch)?;
        }
        let master = direct_event_properties(&event_lines(lines));
        for (name, patched) in [
            ("SUMMARY", patch.summary.is_some()),
            ("DESCRIPTION", patch.description.is_some()),
            ("LOCATION", patch.location.is_some()),
            ("STATUS", patch.status.is_some()),
            ("TRANSP", patch.show_as.is_some()),
        ] {
            if patched {
                replace_property_at(lines, at, name, properties(&master, name));
            }
        }
        if patch.reminders.is_some() {
            alarms::like_series(lines, at)?;
        }
        // It would keep the series from another day.
        // An `EXDATE` for the same date would remove it altogether.
        let removed = recurrence_dates(&event_lines(lines), "EXDATE");
        let is_removed = removed.iter().any(|date| {
            let line = occurrence_property("EXDATE", date);
            stored_start(&line).as_ref() == Some(&cut.start)
        });
        if has_new_time && !is_removed && self.is_like_series(lines, at, patch, new) {
            let length = component_lines(lines, at).len();
            lines.splice(at..=at + length + 1, []);
        }
        Ok(())
    }

    /// Whether the edited date at `at`, whose times are those of the series again,
    /// has nothing of its own. An answer counts if the change does not ask again.
    fn is_like_series(&self, lines: &[String], at: usize, patch: &EventPatch, new: bool) -> bool {
        let Some(master) = master_event_start(lines) else {
            return false;
        };
        let asks = new || self.asks_again(&component_lines(lines, at), patch);
        let of = |start: usize| {
            let mut event = vec!["BEGIN:VEVENT".to_owned()];
            event.extend(component_lines(lines, start));
            event.push("END:VEVENT".to_owned());
            if asks {
                ask_guests_again(&mut event, 0, patch);
            }
            content(&event)
        };
        of(at) == of(master)
    }

    /// Whether `patch` gives the series, which `date` is like, another time or rule.
    fn asks_again(&self, date: &[String], patch: &EventPatch) -> bool {
        let rule = patch.recurrence_rule.as_deref();
        if rule.is_some_and(|rule| !is_same_rule(rule, &self.rule)) {
            return true;
        }
        let times = |ics: &str| {
            let event = event_from_lines(&event_lines(&unfold_ical_lines(ics)), String::new());
            (event.start, event.end)
        };
        let before = alone(date);
        let patch = EventPatch {
            recurrence_rule: None,
            ..patch.clone()
        };
        patch_ics(&before, &patch).is_ok_and(|after| times(&before) != times(&after))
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

    /// The series from `cut` on, with the changes of `patch`: a new one, or
    /// without `uid` still the same.
    fn later(
        &self,
        lines: &[String],
        cut: &Cut,
        occurrence: &Occurrence,
        rest: Option<u32>,
        uid: Option<&str>,
        patch: &EventPatch,
    ) -> Result<String, CaldavError> {
        let mut lines = lines.to_vec();
        self.like_series(&mut lines, cut, occurrence, patch, uid.is_some())?;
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
            if let Some(uid) = uid
                && lines[at].eq_ignore_ascii_case("BEGIN:VEVENT")
            {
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
        // Each half in its own zone: there the series has one time of day.
        let read = |line: &str| {
            let (head, value) = split_property(line)?;
            let start = stored_start(line)?;
            let zone = parameter_value(head, "TZID").unwrap_or("UTC").to_owned();
            let day = NaiveDate::parse_from_str(value.get(..8)?, "%Y%m%d").ok()?;
            Some((start, zone, day))
        };
        let (Some((old, old_zone, from)), Some((new, zone, to))) = (read(&old), read(&new)) else {
            return Ok(changed);
        };
        if from == to {
            return Ok(changed);
        }
        let last = last_day(&until[6..], &old, &old_zone)
            .and_then(|last| last.checked_add_signed(to - from));
        let Some(last) = last else {
            return Ok(changed);
        };
        let end = match new {
            Temporal::Date(_) => last.format("%Y%m%d").to_string(),
            Temporal::Instant(_) => end_of_day(last, &zone)?,
        };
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

/// The moment of a local time. One that the clocks skip counts from before the
/// change, as RFC 5545 has it.
fn instant(zone: chrono_tz::Tz, time: NaiveDateTime) -> Option<DateTime<Utc>> {
    let before = TimeDelta::hours(3);
    let at = |time| zone.from_local_datetime(&time).earliest();
    at(time)
        .or_else(|| Some(at(time - before)? + before))
        .map(|at| at.to_utc())
}

/// What a component says besides its times and its history. Every alarm is one
/// text.
fn content(component: &[String]) -> Vec<String> {
    let mut content = Vec::new();
    let mut alarm: Option<Vec<String>> = None;
    for line in component {
        let name = line.split([':', ';']).next().unwrap_or_default();
        let is = |names: &[&str]| names.iter().any(|other| name.eq_ignore_ascii_case(other));
        if let Some(lines) = &mut alarm {
            if line.eq_ignore_ascii_case("END:VALARM") {
                lines.sort_unstable();
                content.push(lines.join("\r\n"));
                alarm = None;
            } else if !is(&["UID", "X-WR-ALARMUID", "ACKNOWLEDGED"]) {
                lines.push(line.clone());
            }
        } else if line.eq_ignore_ascii_case("BEGIN:VALARM") {
            alarm = Some(vec!["VALARM".to_owned()]);
        } else if is(&["ATTENDEE"]) {
            let answer =
                split_property(line).and_then(|(head, _)| parameter_value(head, "PARTSTAT"));
            let answer = format!("PARTSTAT={}", answer.unwrap_or("NEEDS-ACTION"));
            content.push(with_parameters(line, &answer.to_ascii_uppercase()));
        } else if !is(&[
            "RECURRENCE-ID",
            "DTSTART",
            "DTEND",
            "RRULE",
            "EXDATE",
            "DTSTAMP",
        ]) && !is(&["SEQUENCE", "CREATED", "LAST-MODIFIED"])
            && !line.eq_ignore_ascii_case("BEGIN:VEVENT")
            && !line.eq_ignore_ascii_case("END:VEVENT")
        {
            content.push(line.clone());
        }
    }
    content.sort_unstable();
    content
}

/// A date that was moved earlier gets the times of the series again: the new
/// times in `patch` are meant for it first of all.
fn put_back(
    lines: &mut Vec<String>,
    at: usize,
    cut: &Cut,
    occurrence: &Occurrence,
    patch: &EventPatch,
) -> Result<(), CaldavError> {
    let start = properties(&direct_event_properties(&occurrence.component), "DTSTART");
    let start = start.first().and_then(|line| stored_start(line));
    if patch.start.is_none() && start.as_ref() != Some(&cut.start) {
        let mut own = event_from_lines(&occurrence.component, String::new());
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
        cut.refuse_unclear(&lines, &series)?;
        let later = series.later(&lines, &cut, &occurrence, rest, Some("new"), patch)?;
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

    fn whole(ics: &str, id: &str, patch: &EventPatch) -> Result<String, CaldavError> {
        let lines = unfold_ical_lines(ics);
        let occurrence = find_occurrence(&lines, id)?;
        let cut = Cut {
            date: series_occurrence(&lines, id)?,
            start: occurrence.start.clone(),
        };
        Series::read(&lines, patch)?.whole(&lines, &cut, &occurrence, patch)
    }

    #[test]
    fn the_last_date_stays_in_another_zone() {
        // Both end after the clocks changed.
        let mut patch = at("2027-06-08T11:00", None);
        patch.timezone = Some("Europe/Berlin".to_owned());
        let rule = "RRULE:FREQ=WEEKLY;UNTIL=20271214T083000Z";
        let (_, later) = halves(
            &simple(":20270601T083000Z", rule),
            "20270608T083000Z",
            None,
            &patch,
        )
        .unwrap();
        assert!(later.contains("UNTIL=20271214T225959Z"), "{later}");
        let mut patch = at("2027-02-10T10:00", None);
        patch.timezone = Some("Asia/Singapore".to_owned());
        let evening = simple(
            ";TZID=America/New_York:20270105T200000",
            "RRULE:FREQ=WEEKLY;UNTIL=20270616T000000Z",
        );
        let (_, later) = halves(&evening, "20270209T200000", None, &patch).unwrap();
        assert!(later.contains("UNTIL=20270616T155959Z"), "{later}");
        // A day becomes a time on the next day.
        let days = simple(";VALUE=DATE:20270112", "RRULE:FREQ=WEEKLY;UNTIL=20270316")
            .replace("DURATION:PT15M\r\n", "");
        let mut patch = at("2027-02-10T10:00", Some("2027-02-10T11:00"));
        patch.timezone = Some("Asia/Singapore".to_owned());
        let (_, later) = halves(&days, "20270209", None, &patch).unwrap();
        assert!(later.contains("UNTIL=20270317T155959Z"), "{later}");
    }

    #[test]
    fn a_change_from_the_first_date_on_is_as_careful() {
        let zone = ";TZID=Asia/Singapore:20270112T093000";
        let id = "20270112T093000";
        let next_day = at("2027-01-13T09:30", None);
        let named = simple(zone, "RRULE:FREQ=WEEKLY;BYDAY=TU;UNTIL=20270316T013000Z");
        assert!(whole(&named, id, &next_day).is_err());
        let weekly = simple(zone, "RRULE:FREQ=WEEKLY;UNTIL=20270316T013000Z");
        let changed = whole(&weekly, id, &next_day).unwrap();
        assert!(changed.contains("UNTIL=20270317T155959Z"), "{changed}");
        let edited = weekly.replace(
            "END:VCALENDAR",
            "BEGIN:VEVENT\r\nUID:a\r\nRECURRENCE-ID;TZID=Asia/Singapore:20270112T093000\r\n\
             DTSTART;TZID=Asia/Singapore:20270112T110000\r\nDURATION:PT15M\r\nEND:VEVENT\r\n\
             END:VCALENDAR",
        );
        let changed = whole(&edited, id, &at("2027-01-12T14:00", None)).unwrap();
        assert!(
            !changed.contains("T110000") && changed.contains("T140000"),
            "{changed}"
        );
    }

    #[test]
    fn a_series_moves_to_another_day_from_a_date_that_was_moved_before() {
        // 23 February was moved to 11:00 and has the reminder of the series.
        let alarm = "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nEND:VALARM\r\n";
        let moved = "20270223T111500\r\nSUMMARY:Stand-up\r\n";
        let series = SERIES.replace(moved, &format!("{moved}{alarm}"));
        let patch = EventPatch {
            recurrence_rule: Some("FREQ=WEEKLY;BYDAY=WE;COUNT=4".to_owned()),
            ..at("2027-02-24T10:00", None)
        };
        let id = "20270223T093000";
        let (_, later) = halves(&series, id, None, &patch).unwrap();
        assert!(later.contains("20270224T100000"), "{later}");
        assert!(!later.contains("RECURRENCE-ID"), "{later}");
        // What is its own is never dropped.
        for own in [
            "LOCATION:Room 4",
            "ATTENDEE;PARTSTAT=DECLINED:mailto:b@kanjo.sg",
        ] {
            let own = series.replace(moved, &format!("{moved}{own}\r\n"));
            assert!(halves(&own, id, None, &patch).is_err());
        }
        assert!(halves(SERIES, id, None, &patch).is_err());
    }

    #[test]
    fn marks_of_guests_and_alarms_are_nothing_of_its_own() {
        let alarm = |uid: u8, action: &str, minutes: u8| {
            format!(
                "BEGIN:VALARM\r\nUID:{uid}\r\nACTION:{action}\r\nTRIGGER:-PT{minutes}M\r\nEND:VALARM\r\n"
            )
        };
        let event = |answer: &str, alarms: &str| {
            unfold_ical_lines(&format!(
                "BEGIN:VEVENT\r\nSUMMARY:A\r\nATTENDEE;PARTSTAT={answer}:mailto:b@x.test\r\n{alarms}END:VEVENT"
            ))
        };
        let series = event(
            "ACCEPTED",
            &(alarm(1, "AUDIO", 10) + &alarm(2, "DISPLAY", 60)),
        );
        let same = alarm(4, "DISPLAY", 60) + &alarm(3, "AUDIO", 10);
        let same = event("accepted;RSVP=TRUE;SCHEDULE-STATUS=1.2", &same);
        assert_eq!(content(&series), content(&same));
        let other = event(
            "ACCEPTED",
            &(alarm(1, "AUDIO", 60) + &alarm(2, "DISPLAY", 10)),
        );
        assert_ne!(content(&series), content(&other));
    }

    /// The guest declined 12 January only, which has the time of the series.
    #[test]
    fn an_answer_counts_unless_the_guests_are_asked_again() {
        let guests = |answer: &str| {
            format!(
                "SUMMARY:A\r\nORGANIZER:mailto:a@x.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:a@x.test\r\n\
                 ATTENDEE;PARTSTAT={answer}:mailto:b@x.test\r\n"
            )
        };
        let time = "DTSTART:20270112T013000Z\r\nDTEND:20270112T014500Z\r\n";
        let series = |rest: &str, own: &str| {
            format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\n{time}RRULE:FREQ=WEEKLY\r\n{rest}END:VEVENT\r\n\
                 BEGIN:VEVENT\r\nUID:a\r\nRECURRENCE-ID:20270112T013000Z\r\n{time}{own}END:VEVENT\r\n\
                 END:VCALENDAR\r\n"
            )
        };
        let ics = series(&guests("ACCEPTED"), &guests("DECLINED"));
        let id = "20270112T013000Z";
        let mut patch = at("2027-01-12T01:30:00Z", Some("2027-01-12T01:45:00Z"));
        patch.summary = Some("New".to_owned());
        patch.user = Some("a@x.test".to_owned());
        let changed = whole(&ics, id, &patch).unwrap();
        assert!(changed.contains("PARTSTAT=DECLINED"), "{changed}");
        // Another day: everybody is asked again.
        let mut patch = at("2027-01-13T01:30:00Z", Some("2027-01-13T01:45:00Z"));
        patch.user = Some("a@x.test".to_owned());
        let changed = whole(&ics, id, &patch).unwrap();
        assert!(!changed.contains("RECURRENCE-ID"), "{changed}");
        assert!(!changed.contains("PARTSTAT=DECLINED"), "{changed}");
        // The date is also marked as removed, by another program.
        let both = ics.replace(
            "RRULE:FREQ=WEEKLY",
            "EXDATE:20270112T013000Z\r\nRRULE:FREQ=WEEKLY",
        );
        let mut same_day = at("2027-01-12T02:30:00Z", Some("2027-01-12T02:45:00Z"));
        same_day.user = Some("a@x.test".to_owned());
        let changed = whole(&both, id, &same_day).unwrap();
        assert!(changed.contains("RECURRENCE-ID"), "{changed}");
        // Nobody asks the organizer, or guests without one.
        let organizer = guests("ACCEPTED").replacen("PARTSTAT=ACCEPTED", "PARTSTAT=DECLINED", 1);
        let ics = series(&guests("ACCEPTED"), &organizer);
        assert!(whole(&ics, id, &patch).is_err());
        let nobody = |text: String| text.replace("ORGANIZER:mailto:a@x.test\r\n", "");
        let ics = series(&nobody(guests("ACCEPTED")), &nobody(guests("DECLINED")));
        assert!(whole(&ics, id, &patch).is_err());
    }

    #[test]
    fn a_split_in_the_night_the_clocks_go_back_keeps_the_length() {
        let night = |start: &str, end: &str| {
            format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:n\r\nSUMMARY:Night\r\n\
                 DTSTART;TZID=Europe/Berlin:{start}\r\nDTEND;TZID=Europe/Berlin:{end}\r\n\
                 RRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            )
        };
        let patch = EventPatch {
            summary: Some("New".to_owned()),
            ..EventPatch::default()
        };
        for (series, id, start, end) in [
            (
                night("20271009T220000", "20271010T030000"),
                "20271030T220000",
                "2027-10-30T20:00:00Z",
                "2027-10-31T01:00:00Z",
            ),
            (
                night("20271010T023000", "20271010T031500"),
                "20271031T023000",
                "2027-10-31T00:30:00Z",
                "2027-10-31T01:15:00Z",
            ),
        ] {
            let (_, later) = halves(&series, id, None, &patch).unwrap();
            let new = parse_ical_event(&later, "").unwrap();
            assert_eq!(new.start.as_deref(), Some(start), "{later}");
            assert_eq!(new.end.as_deref(), Some(end), "{later}");
        }
    }

    /// 12 January was removed too, and the change begins with 26 January.
    #[tokio::test]
    async fn without_a_date_before_the_series_stays_one() {
        let edited = SERIES
            .find("BEGIN:VEVENT\r\nUID:series\r\nRECURRENCE-ID")
            .unwrap();
        let end = SERIES.find("END:VEVENT\r\n").unwrap() + 12;
        let series = SERIES
            .replacen(&SERIES[edited..end], "", 1)
            .replace("20270119T093000\r\n", "20270119T093000,20270112T093000\r\n");
        let server = MockServer::start().await;
        let get = ResponseTemplate::new(200)
            .insert_header("etag", "\"v1\"")
            .set_body_string(series);
        Mock::given(method("GET"))
            .respond_with(get)
            .mount(&server)
            .await;
        let listed = expanded().replace("20270112T", "20270126T");
        Mock::given(method("REPORT"))
            .respond_with(ResponseTemplate::new(207).set_body_string(listed))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(wiremock::matchers::header("if-match", "\"v1\""))
            .and(body_string_contains("COUNT=8"))
            .and(body_string_contains("UID:series"))
            .and(body_string_contains("SUMMARY:New"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let patch = EventPatch {
            summary: Some("New".to_owned()),
            ..EventPatch::default()
        };
        let href = "/dav/cal/u/default/series.ics";
        let event = CaldavClient::new(&server.uri(), None)
            .unwrap()
            .update_from_occurrence("t", href, "20270126T093000", None, true, &patch)
            .await
            .unwrap();
        assert_eq!(event.href, href);
        assert_eq!(event.start.as_deref(), Some("2027-01-26T01:30:00Z"));
        assert!(event.note.is_none());
    }

    #[test]
    fn the_date_that_was_named_gets_the_new_values() {
        let own = SERIES.replace(
            "20270223T111500\r\nSUMMARY:Stand-up",
            "20270223T111500\r\nSUMMARY:Own\r\nBEGIN:VALARM\r\nTRIGGER:-PT1H\r\nEND:VALARM",
        );
        let patch = EventPatch {
            summary: Some("New".to_owned()),
            reminders: Some(vec![20]),
            ..EventPatch::default()
        };
        let (_, later) = halves(&own, "20270223T093000", Some(4), &patch).unwrap();
        assert!(
            !later.contains("Own") && !later.contains("-PT1H"),
            "{later}"
        );
        assert_eq!(later.matches("SUMMARY:New").count(), 2);
        assert_eq!(later.matches("TRIGGER:-PT20M").count(), 2);
        // Named by an earlier date, this one keeps its own.
        let (_, later) = halves(&own, ID, Some(6), &patch).unwrap();
        assert!(
            later.contains("SUMMARY:Own") && later.contains("-PT1H"),
            "{later}"
        );
    }

    #[test]
    fn a_series_is_not_divided_in_the_skipped_hour() {
        let daily = simple(";TZID=Europe/Berlin:20270320T023000", "RRULE:FREQ=DAILY");
        let patch = EventPatch {
            summary: Some("B".to_owned()),
            ..EventPatch::default()
        };
        let error = halves(&daily, "20270328T013000Z", None, &patch).unwrap_err();
        assert!(error.to_string().contains("clocks skip"), "{error}");
    }

    #[test]
    fn each_moment_counts_once_when_the_clocks_change() {
        let used = |ics: &str, listed: &[&str], until: &str| {
            let at = |text: &&str| {
                let time = NaiveDateTime::parse_from_str(text, "%Y%m%dT%H%M%SZ");
                time.unwrap().and_utc()
            };
            let lines = unfold_ical_lines(ics);
            let listed: Vec<_> = listed.iter().map(at).collect();
            let series = Series::read(&lines, &EventPatch::default()).unwrap();
            series.used(&lines, &listed, at(&until))
        };
        let daily = simple(
            ";TZID=Europe/Berlin:20270327T023000",
            "RRULE:FREQ=DAILY;COUNT=10\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\n\
             RECURRENCE-ID;TZID=Europe/Berlin:20270328T023000\r\nSUMMARY:B",
        );
        let listed = ["20270327T013000Z", "20270328T013000Z", "20270329T003000Z"];
        assert_eq!(used(&daily, &listed, "20270330T003000Z"), 3);
        let hourly = simple(
            ";TZID=Europe/Berlin:20271031T000000",
            "RRULE:FREQ=HOURLY;COUNT=10",
        );
        let listed = [
            "20271030T220000Z",
            "20271030T230000Z",
            "20271031T000000Z",
            "20271031T010000Z",
        ];
        assert_eq!(used(&hourly, &listed, "20271031T020000Z"), 4);
    }

    #[test]
    fn an_edited_date_without_a_zone_was_not_moved() {
        crate::timezone::TEST_TZ.set(Some("Europe/Berlin"));
        let floating = simple(
            ":20270112T093000",
            "RRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:a\r\n\
             RECURRENCE-ID:20270209T093000\r\nDTSTART:20270209T093000\r\nDURATION:PT15M",
        );
        let patch = EventPatch {
            end: Some("2027-02-09T11:30".to_owned()),
            ..EventPatch::default()
        };
        let result = halves(&floating, ID, None, &patch);
        assert!(result.is_ok(), "{result:?}");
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
