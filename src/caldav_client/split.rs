//! A change from one date of a series on. The series becomes two: one ends
//! before that date, a new one begins with it.

use std::collections::HashSet;

use chrono::{DateTime, TimeDelta, Utc};
use reqwest::Method;

use super::{
    CaldavClient, CaldavError, Event, EventPatch, MAX_WINDOW_DAYS, Occurrence, RecurrenceDate,
    Temporal, all_attendees, ask_guests_again, direct_event_properties, escape_ical, event_lines,
    find_occurrence, format_dav_utc, generate_uid, is_until, local_time, master_at,
    master_event_start, occurrence_property, other_organizer, parameter_value, parse_ical_events,
    parse_input_temporal, patch_ics, properties, recurrence_dates, refuse_nested_events,
    refuse_scheduling, remove_overrides, render_temporal, replace_event_property,
    replace_property_at, series_occurrence, split_property, stored_start, temporal_to_utc,
    touch_component, unfold_ical_lines,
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
        let (ics, current_etag, _) = self.get_event_raw(token, event_href).await?;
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
        let date = series_occurrence(&lines, recurrence_id)?;
        let uid = generate_uid();
        let later = series.later(&lines, &date, &occurrence.start, rest, &uid, patch)?;
        let earlier = series.earlier(lines.clone(), &occurrence.start);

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
        let mut note = format!(
            "The series is now two: this one from {} on, and {event_href} with the dates before.",
            render_temporal(&occurrence.start)
        );
        if !all_attendees(&lines).is_empty() {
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
        let mut starts: HashSet<DateTime<Utc>> = recurrence_dates(&event_lines(lines), "EXDATE")
            .iter()
            .filter_map(|date| stored_start(&occurrence_property("EXDATE", date)))
            .chain(lines.iter().filter_map(|line| recurrence_start(line)))
            .map(|start| moment(&start))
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
                    .map(|start| moment(&start)),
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
            .filter(|start| (series.first..until).contains(*start))
            .count();
        Ok(u32::try_from(before).unwrap_or(u32::MAX))
    }
}

/// What a split needs to know about the series.
struct Series {
    first: DateTime<Utc>,
    rule: String,
    count: Option<u32>,
}

impl Series {
    fn read(lines: &[String], patch: &EventPatch) -> Result<Self, CaldavError> {
        let master = direct_event_properties(&event_lines(lines));
        if let Some(organizer) = other_organizer(&master, patch) {
            return Err(CaldavError::InvalidInput(format!(
                "{organizer} organizes this meeting, and only the organizer can change it from \
                 one date on. Nothing was changed"
            )));
        }
        let rules = properties(&master, "RRULE");
        let simple = rules.len() == 1
            && ["RDATE", "EXRULE"]
                .iter()
                .all(|name| properties(&master, name).is_empty())
            && !lines.iter().any(|line| {
                recurrence_start(line).is_some()
                    && split_property(line)
                        .is_some_and(|(head, _)| parameter_value(head, "RANGE").is_some())
            });
        let first = properties(&master, "DTSTART")
            .first()
            .and_then(|line| stored_start(line));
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
        })
    }

    /// The series up to the date before `start`.
    fn earlier(&self, mut lines: Vec<String>, start: &Temporal) -> String {
        let end = match start {
            Temporal::Date(day) => (*day - TimeDelta::days(1)).format("%Y%m%d").to_string(),
            Temporal::Instant(at) => format_dav_utc(*at - TimeDelta::seconds(1)),
        };
        let mut rule: Vec<&str> = self
            .rule
            .split(';')
            .filter(|part| !part.is_empty() && !is_until(part) && count(part).is_none())
            .collect();
        let end = format!("UNTIL={end}");
        rule.push(&end);
        replace_event_property(
            &mut lines,
            "RRULE",
            vec![format!("RRULE:{}", rule.join(";"))],
        );
        let is_later =
            |line: &str| stored_start(line).is_some_and(|other| moment(&other) >= moment(start));
        keep_removed_dates(&mut lines, |line| !is_later(line));
        remove_overrides(&mut lines, is_later);
        if let Some(start) = master_event_start(&lines) {
            touch_component(&mut lines, start);
        }
        format!("{}\r\n", lines.join("\r\n"))
    }

    /// A new series from `start` on, with the changes of `patch`.
    fn later(
        &self,
        lines: &[String],
        date: &RecurrenceDate,
        start: &Temporal,
        rest: Option<u32>,
        uid: &str,
        patch: &EventPatch,
    ) -> Result<String, CaldavError> {
        let mut lines = lines.to_vec();
        let is_later =
            |line: &str| stored_start(line).is_some_and(|other| moment(&other) >= moment(start));
        keep_removed_dates(&mut lines, is_later);
        remove_overrides(&mut lines, |line| !is_later(line));
        master_at(&mut lines, date, start)?;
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
        let changed = patch_ics(&new, patch)?;
        self.refuse_other_day(&new, &changed, patch)?;
        Ok(changed)
    }

    /// `FREQ=WEEKLY;BYDAY=TU` that begins on a Wednesday would go on on Tuesdays.
    fn refuse_other_day(
        &self,
        before: &str,
        after: &str,
        patch: &EventPatch,
    ) -> Result<(), CaldavError> {
        let day = |ics: &str| {
            let master = direct_event_properties(&event_lines(&unfold_ical_lines(ics)));
            let line = properties(&master, "DTSTART").into_iter().next()?;
            local_time(&line).map_or_else(
                || split_property(&line).map(|(_, value)| value.get(..8).unwrap_or("").to_owned()),
                |(_, time)| Some(time.format("%Y%m%d").to_string()),
            )
        };
        let names_days = self.rule.to_ascii_uppercase().contains(";BY");
        if names_days && patch.recurrence_rule.is_none() && day(before) != day(after) {
            return Err(CaldavError::InvalidInput(format!(
                "the series repeats by {}, which names its days, so another day needs \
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

/// The original start that a `RECURRENCE-ID` line names.
fn recurrence_start(line: &str) -> Option<Temporal> {
    let name = line.get(..13)?;
    name.eq_ignore_ascii_case("RECURRENCE-ID")
        .then(|| stored_start(line))?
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
        let date = series_occurrence(&lines, id)?;
        let later = series.later(&lines, &date, &occurrence.start, rest, "new", patch)?;
        Ok((series.earlier(lines, &occurrence.start), later))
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
