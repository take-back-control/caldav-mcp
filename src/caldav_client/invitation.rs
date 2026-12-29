//! Answers to invitations. The user changes only the own `PARTSTAT`, and the
//! calendar server sends the answer to the organizer (RFC 6638, 3.2.2.3).

use std::collections::BTreeSet;

use chrono::Utc;
use reqwest::Method;
use reqwest::header::ETAG;
use rmcp::schemars;
use roxmltree::Document;
use serde::Deserialize;

use super::{
    CaldavClient, CaldavError, Event, alone, calendar_addresses, component_lines,
    direct_event_properties, event_components, event_lines, find_occurrence, format_dav_utc,
    ical_start, is_start, master_event_start, parameter_value, parse_ical_event,
    parse_ical_temporal, properties, propfind_method, refuse_nested_events, replace_property_at,
    split_property, strip_mailto, unfold_ical_lines, with_parameters, write_occurrence,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Response {
    Accept,
    Tentative,
    Decline,
}

impl Response {
    const fn partstat(self) -> &'static str {
        match self {
            Self::Accept => "ACCEPTED",
            Self::Tentative => "TENTATIVE",
            Self::Decline => "DECLINED",
        }
    }
}

/// What to answer, and for which dates.
#[derive(Debug)]
pub struct Answer<'a> {
    pub response: Response,
    /// The original start of one occurrence.
    pub recurrence_id: Option<&'a str>,
    pub apply_to_series: bool,
    /// The address in the access token.
    pub email: Option<&'a str>,
}

/// The object with the answer in it.
#[derive(Debug)]
struct Answered {
    /// `None` when the answer was already there.
    ics: Option<String>,
    /// The event or occurrence, as an object of its own.
    event: String,
    note: String,
}

fn invalid<T>(message: impl Into<String>) -> Result<T, CaldavError> {
    Err(CaldavError::InvalidInput(message.into()))
}

fn is_own(line: &str, own: &BTreeSet<String>) -> bool {
    calendar_addresses(line)
        .iter()
        .any(|address| own.contains(&address.trim().to_lowercase()))
}

/// What the user answered in the `VEVENT` that has these properties; `None`
/// when the user is not invited to it.
fn own_answer(event: &[String], own: &BTreeSet<String>) -> Option<String> {
    let guests = properties(event, "ATTENDEE");
    let line = guests.iter().find(|line| is_own(line, own))?;
    let answer = split_property(line).and_then(|(head, _)| parameter_value(head, "PARTSTAT"));
    Some(answer.unwrap_or("NEEDS-ACTION").to_ascii_uppercase())
}

/// Writes the answer into the `VEVENT` that begins at `start`. Everything else
/// is the organizer's, `SEQUENCE` too.
fn write_answer(lines: &mut Vec<String>, start: usize, own: &BTreeSet<String>, response: Response) {
    let event = direct_event_properties(&component_lines(lines, start));
    let guests = properties(&event, "ATTENDEE")
        .iter()
        .map(|line| {
            if is_own(line, own) {
                with_parameters(line, &format!("PARTSTAT={}", response.partstat()))
            } else {
                line.clone()
            }
        })
        .collect();
    replace_property_at(lines, start, "ATTENDEE", guests);
    let now = format!("DTSTAMP:{}", format_dav_utc(Utc::now()));
    replace_property_at(lines, start, "DTSTAMP", vec![now]);
}

fn is_cancelled(event: &[String]) -> bool {
    properties(event, "STATUS").iter().any(|line| {
        split_property(line)
            .is_some_and(|(_, value)| value.trim().eq_ignore_ascii_case("CANCELLED"))
    })
}

/// Where every `VEVENT` begins.
fn starts(lines: &[String]) -> Vec<usize> {
    (0..lines.len())
        .filter(|index| lines[*index].eq_ignore_ascii_case("BEGIN:VEVENT"))
        .collect()
}

/// Who gets the answer. Refuses an event that nobody waits for an answer to.
fn organizer(event: &[String], own: &BTreeSet<String>) -> Result<(String, bool), CaldavError> {
    let Some(line) = properties(event, "ORGANIZER").into_iter().next() else {
        return invalid("this event has no organizer, so there is nobody to answer");
    };
    if is_own(&line, own) {
        return invalid(
            "the user organizes this meeting, so there is nothing to answer. update_event changes \
             it and delete_event cancels it",
        );
    }
    if own_answer(event, own).is_none() {
        let known = if own.is_empty() {
            "the sign-in names no address of the user".to_owned()
        } else {
            let own: Vec<&str> = own.iter().map(String::as_str).collect();
            format!("the known addresses of the user are {}", own.join(", "))
        };
        return invalid(format!(
            "the user is not among the guests of this event; {known}. An invitation to another \
             address has to be answered in the calendar app"
        ));
    }
    if is_cancelled(event) {
        return invalid("the organizer cancelled this meeting, so there is nothing to answer");
    }
    let address = calendar_addresses(&line)
        .into_iter()
        .next()
        .unwrap_or_default();
    // RFC 6638, 7.1: with any other agent the server sends nothing.
    let server_sends = split_property(&line)
        .and_then(|(head, _)| parameter_value(head, "SCHEDULE-AGENT"))
        .is_none_or(|agent| agent.eq_ignore_ascii_case("SERVER"));
    Ok((address, server_sends))
}

fn note((organizer, server_sends): &(String, bool)) -> String {
    if *server_sends {
        format!("the calendar server sends this answer to {organizer}")
    } else {
        format!(
            "saved in the user's calendar only: this event tells the calendar server not to send \
             answers, so {organizer} does not hear about it"
        )
    }
}

fn unchanged(event: String) -> Answered {
    Answered {
        ics: None,
        event,
        note: "the user had already answered so; nothing was changed or sent".to_owned(),
    }
}

fn is_series(event: &[String]) -> bool {
    ["RRULE", "RDATE"]
        .iter()
        .any(|name| !properties(event, name).is_empty())
}

/// Answers the event or the whole series.
fn answer_all(
    mut lines: Vec<String>,
    answer: &Answer<'_>,
    own: &BTreeSet<String>,
) -> Result<Answered, CaldavError> {
    let components = event_components(&lines);
    let Some(main) = master_event_start(&lines) else {
        return invalid("calendar object has no VEVENT");
    };
    let master = direct_event_properties(&component_lines(&lines, main));
    if !answer.apply_to_series && (components.len() > 1 || is_series(&master)) {
        return invalid(
            "this is a recurring meeting. Give `recurrence_id` to answer for one occurrence, or \
             apply_to_series=true to answer for all of them",
        );
    }
    let organizer = organizer(&master, own)?;
    let before = own_answer(&master, own);
    let wanted = answer.response.partstat();
    let (mut changed, mut kept) = (false, Vec::new());
    // From the back, because an answer can add a line.
    for start in starts(&lines).into_iter().rev() {
        let event = direct_event_properties(&component_lines(&lines, start));
        let Some(answered) = own_answer(&event, own) else {
            continue;
        };
        if answered == wanted || is_cancelled(&event) {
            continue;
        }
        // Somebody who comes every week but not on the 8th still does not come
        // on the 8th. Who declines all of them comes to none.
        if start != main
            && answer.response != Response::Decline
            && answered != "NEEDS-ACTION"
            && Some(&answered) != before.as_ref()
        {
            let date = properties(&event, "RECURRENCE-ID");
            let date = date.first().and_then(|line| split_property(line));
            kept.push(format!(
                "{} ({})",
                date.map_or("?", |(_, value)| value),
                answered.to_ascii_lowercase()
            ));
            continue;
        }
        write_answer(&mut lines, start, own, answer.response);
        changed = true;
    }
    let event = alone(&event_lines(&lines));
    if !changed {
        return Ok(unchanged(event));
    }
    let mut note = note(&organizer);
    if !kept.is_empty() {
        kept.reverse();
        note.push_str(". These occurrences keep the answer the user gave them before: ");
        note.push_str(&kept.join(", "));
    }
    Ok(Answered {
        ics: Some(format!("{}\r\n", lines.join("\r\n"))),
        event,
        note,
    })
}

/// Where the occurrence begins in an object that holds only single occurrences,
/// because the user is not invited to the others.
fn lone_occurrence(lines: &[String], recurrence_id: &str) -> Option<usize> {
    let value = ical_start(recurrence_id.trim());
    starts(lines).into_iter().find(|start| {
        let event = direct_event_properties(&component_lines(lines, *start));
        properties(&event, "RECURRENCE-ID").iter().any(|line| {
            let head = split_property(line).map_or("", |(head, _)| head);
            let head = if value.ends_with('Z') {
                "DTSTART"
            } else {
                head
            };
            parse_ical_temporal(head, &value).is_some_and(|start| is_start(line, &start))
        })
    })
}

/// Answers for one occurrence that stands in the object already.
fn answer_component(
    mut lines: Vec<String>,
    start: usize,
    response: Response,
    own: &BTreeSet<String>,
) -> Result<Answered, CaldavError> {
    let event = direct_event_properties(&component_lines(&lines, start));
    let organizer = organizer(&event, own)?;
    if own_answer(&event, own).as_deref() == Some(response.partstat()) {
        return Ok(unchanged(alone(&component_lines(&lines, start))));
    }
    write_answer(&mut lines, start, own, response);
    Ok(Answered {
        event: alone(&component_lines(&lines, start)),
        ics: Some(format!("{}\r\n", lines.join("\r\n"))),
        note: note(&organizer),
    })
}

impl CaldavClient {
    /// Answers an invitation for the user.
    pub async fn respond_to_event(
        &self,
        token: &str,
        event_href: &str,
        etag: Option<&str>,
        answer: &Answer<'_>,
    ) -> Result<Event, CaldavError> {
        let (ics, current_etag, _) = self.get_event_raw(token, event_href).await?;
        let lines = unfold_ical_lines(&ics);
        refuse_nested_events(&lines)?;
        let mut own = self.own_addresses(token).await;
        own.extend(answer.email.map(|email| email.trim().to_lowercase()));
        own.remove("");
        let has_master = event_components(&lines)
            .iter()
            .any(|event| properties(event, "RECURRENCE-ID").is_empty());
        let answered = match answer.recurrence_id {
            None => answer_all(lines, answer, &own)?,
            Some(_) if answer.apply_to_series => {
                return invalid("give either `recurrence_id` or apply_to_series=true, not both");
            }
            Some(id) if !has_master => {
                let Some(start) = lone_occurrence(&lines, id) else {
                    return invalid(
                        "the user is not invited to an occurrence with this start; take \
                         `recurrence_id_value` from list_events",
                    );
                };
                answer_component(lines, start, answer.response, &own)?
            }
            Some(id) => {
                let occurrence = find_occurrence(&lines, id)?;
                self.require_occurrence(token, event_href, &ics, &lines, &occurrence)
                    .await?;
                if let Some(start) = occurrence.position {
                    answer_component(lines, start, answer.response, &own)?
                } else {
                    // Built from the series, so it has the same guests and answer.
                    let alone: Vec<String> = unfold_ical_lines(&alone(&occurrence.component));
                    let mut answered = answer_component(alone, 1, answer.response, &own)?;
                    if answered.ics.is_some() {
                        let component = event_lines(&unfold_ical_lines(&answered.event));
                        answered.ics = Some(write_occurrence(lines, &occurrence, component));
                    }
                    answered
                }
            }
        };
        // Before the PUT, so that nothing can fail once the write is done.
        let mut event = parse_ical_event(&answered.event, event_href)?;
        event.note = Some(answered.note);
        event.etag.clone_from(&current_etag);
        let Some(updated) = answered.ics else {
            return Ok(event);
        };
        let response = self
            .conditional_write(
                token,
                Method::PUT,
                event_href,
                Some(&updated),
                etag.or(current_etag.as_deref()),
            )
            .await?;
        event.etag = response
            .headers
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned);
        drop(response);
        Ok(event)
    }

    /// Every address the calendar server knows the user by (RFC 6638, 2.4.1).
    /// Empty when it does not say; then the one in the access token counts.
    async fn own_addresses(&self, token: &str) -> BTreeSet<String> {
        let body = r#"<?xml version="1.0" encoding="UTF-8"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
  <d:prop><c:calendar-user-address-set/></d:prop>
</d:propfind>"#;
        let Ok(discovery) = self.discover(token).await else {
            return BTreeSet::new();
        };
        let Ok(url) = self.resolve_href(&discovery.principal_href) else {
            return BTreeSet::new();
        };
        let response = self
            .dav_request(
                token,
                propfind_method(),
                url,
                Some(body),
                "application/xml",
                &[("Depth", "0")],
            )
            .await;
        response
            .ok()
            .filter(|response| response.status.is_success())
            .map_or_else(BTreeSet::new, |response| addresses(&response.body))
    }
}

fn addresses(xml: &str) -> BTreeSet<String> {
    let Ok(document) = Document::parse(xml) else {
        return BTreeSet::new();
    };
    document
        .descendants()
        .filter(|node| node.tag_name().name() == "calendar-user-address-set")
        .flat_map(|set| set.descendants())
        .filter(|node| node.tag_name().name() == "href")
        .filter_map(|node| node.text())
        .map(|text| strip_mailto(text.trim()).to_lowercase())
        .filter(|address| address.contains('@'))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const HREF: &str = "/dav/cal/u/default/m.ics";
    const GUESTS: &str = "ORGANIZER;CN=Alice:mailto:alice@kanjo.sg\r\n\
        ATTENDEE;CN=\"Bob; B\";PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:Bob@kanjo.sg\r\n\
        ATTENDEE;PARTSTAT=ACCEPTED:mailto:carol@kanjo.sg\r\n";

    fn event(more: &str) -> String {
        format!(
            "BEGIN:VEVENT\r\nUID:m\r\nSEQUENCE:3\r\nSUMMARY:Plan\r\n{more}\
             BEGIN:VALARM\r\nACTION:EMAIL\r\nATTENDEE:mailto:bob@kanjo.sg\r\nEND:VALARM\r\n\
             END:VEVENT\r\n"
        )
    }

    fn meeting(guests: &str) -> String {
        object(&event(&format!("DTSTART:20270210T090000Z\r\n{guests}")))
    }

    fn object(events: &str) -> String {
        format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{events}END:VCALENDAR\r\n")
    }

    /// Weekly from 1 August 2026; the 8th was moved and got `answer`.
    fn series(answer: &str) -> String {
        let moved = GUESTS.replace("NEEDS-ACTION", answer);
        object(
            &(event(&format!(
                "DTSTART;TZID=Asia/Shanghai:20260801T090000\r\nRRULE:FREQ=WEEKLY\r\n{GUESTS}"
            )) + &event(&format!(
                "RECURRENCE-ID;TZID=Asia/Shanghai:20260808T090000\r\n\
                 DTSTART;TZID=Asia/Shanghai:20260808T140000\r\n{moved}"
            ))),
        )
    }

    fn own() -> BTreeSet<String> {
        BTreeSet::from(["bob@kanjo.sg".to_owned()])
    }

    const fn answer(response: Response, apply_to_series: bool) -> Answer<'static> {
        Answer {
            response,
            recurrence_id: None,
            apply_to_series,
            email: Some("bob@kanjo.sg"),
        }
    }

    fn all(ics: &str, response: Response, series: bool) -> Result<Answered, CaldavError> {
        answer_all(unfold_ical_lines(ics), &answer(response, series), &own())
    }

    #[test]
    fn only_the_own_answer_changes() {
        let ics = meeting(GUESTS);
        for (response, partstat) in [
            (Response::Accept, "ACCEPTED"),
            (Response::Tentative, "TENTATIVE"),
            (Response::Decline, "DECLINED"),
        ] {
            let answered = all(&ics, response, false).unwrap();
            let written = answered.ics.unwrap();
            assert!(
                written.contains(&format!(
                    "ATTENDEE;CN=\"Bob; B\";PARTSTAT={partstat}:mailto:Bob@kanjo.sg\r\n"
                )),
                "{written}"
            );
            let rest = |ics: &str| -> BTreeSet<String> {
                ics.lines()
                    .filter(|line| !line.contains("Bob@") && !line.starts_with("DTSTAMP"))
                    .map(ToOwned::to_owned)
                    .collect()
            };
            assert_eq!(rest(&written), rest(&ics));
            assert_eq!(written.lines().count(), ics.lines().count() + 1);
            assert!(answered.note.contains("alice@kanjo.sg"));
        }
    }

    #[test]
    fn the_same_answer_again_writes_nothing() {
        let ics = meeting(&GUESTS.replace("NEEDS-ACTION", "accepted"));
        let answered = all(&ics, Response::Accept, false).unwrap();
        assert!(answered.ics.is_none());
        assert!(all(&ics, Response::Decline, false).unwrap().ics.is_some());
    }

    #[test]
    fn says_why_there_is_nothing_to_answer() {
        for (guests, reason) in [
            (GUESTS.replace("alice@", "bob@"), "user organizes"),
            (GUESTS.replace("ORGANIZER", "X-ORG"), "no organizer"),
            (GUESTS.replace("Bob@", "rob@"), "not among the guests"),
            (format!("{GUESTS}STATUS:CANCELLED\r\n"), "cancelled"),
        ] {
            let error = all(&meeting(&guests), Response::Accept, false).unwrap_err();
            assert!(error.to_string().contains(reason), "{error}");
        }
    }

    #[test]
    fn says_when_the_organizer_hears_nothing() {
        let guests = GUESTS.replace("ORGANIZER;", "ORGANIZER;SCHEDULE-AGENT=CLIENT;");
        let answered = all(&meeting(&guests), Response::Accept, false).unwrap();
        assert!(answered.note.contains("does not hear"), "{answered:?}");
    }

    #[test]
    fn a_series_is_answered_only_when_asked() {
        let error = all(&series("NEEDS-ACTION"), Response::Accept, false).unwrap_err();
        assert!(error.to_string().contains("apply_to_series"), "{error}");
        let answered = all(&series("NEEDS-ACTION"), Response::Accept, true).unwrap();
        let written = answered.ics.unwrap();
        assert_eq!(written.matches("PARTSTAT=ACCEPTED:mailto:Bob").count(), 2);
        assert!(!answered.note.contains("keep"), "{}", answered.note);
    }

    #[test]
    fn a_single_answer_survives_one_for_the_series_but_not_a_refusal() {
        let answered = all(&series("DECLINED"), Response::Accept, true).unwrap();
        let written = answered.ics.unwrap();
        assert_eq!(written.matches("PARTSTAT=ACCEPTED:mailto:Bob").count(), 1);
        assert_eq!(written.matches("PARTSTAT=DECLINED;").count(), 1);
        assert!(answered.note.contains("20260808T090000 (declined)"));
        let written = all(&series("ACCEPTED"), Response::Decline, true)
            .unwrap()
            .ics;
        assert_eq!(written.unwrap().matches("PARTSTAT=DECLINED:").count(), 2);
    }

    #[test]
    fn a_guest_of_one_occurrence_finds_it_in_every_form() {
        let ics = object(&event(&format!(
            "RECURRENCE-ID;TZID=Asia/Shanghai:20260808T090000\r\n\
             DTSTART;TZID=Asia/Shanghai:20260808T140000\r\n{GUESTS}"
        )));
        let lines = unfold_ical_lines(&ics);
        for id in [
            "20260808T090000",
            "2026-08-08T09:00",
            "2026-08-08T01:00:00Z",
        ] {
            assert_eq!(lone_occurrence(&lines, id), Some(2), "{id}");
        }
        assert_eq!(lone_occurrence(&lines, "20260808T140000"), None);
        assert!(all(&ics, Response::Accept, false).unwrap().ics.is_some());
    }

    #[test]
    fn reads_every_address_of_the_user() {
        let xml = "<d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\
            <d:response><d:href>/x@y/</d:href><c:calendar-user-address-set>\
            <d:href>mailto:Bob@kanjo.sg</d:href><d:href>/dav/pal/bob/</d:href>\
            <d:href>mailto:b%40kanjo.sg</d:href></c:calendar-user-address-set></d:response>\
            </d:multistatus>";
        let found: Vec<String> = addresses(xml).into_iter().collect();
        assert_eq!(found, ["b@kanjo.sg", "bob@kanjo.sg"]);
        assert!(addresses("<html>").is_empty());
    }

    /// Bob is invited as an alias that only the calendar server knows.
    #[tokio::test]
    async fn answers_one_occurrence_under_an_alias() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(HREF))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"v1\"")
                    .set_body_string(series("NEEDS-ACTION")),
            )
            .mount(&server)
            .await;
        Mock::given(method("PROPFIND"))
            .respond_with(ResponseTemplate::new(207).set_body_string(
                "<d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\
                 <d:response><d:current-user-principal><d:href>/p/</d:href>\
                 </d:current-user-principal><c:calendar-home-set><d:href>/dav/cal/u/</d:href>\
                 </c:calendar-home-set><c:calendar-user-address-set>\
                 <d:href>mailto:bob@kanjo.sg</d:href></c:calendar-user-address-set>\
                 </d:response></d:multistatus>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("REPORT"))
            .respond_with(ResponseTemplate::new(207).set_body_string(
                "<d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">\
                 <d:response><d:href>/dav/cal/u/default/m.ics</d:href><d:propstat><d:prop>\
                 <c:calendar-data>BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:m\r\n\
                 RECURRENCE-ID:20260815T010000Z\r\nDTSTART:20260815T010000Z\r\nEND:VEVENT\r\n\
                 END:VCALENDAR\r\n</c:calendar-data></d:prop><d:status>HTTP/1.1 200 OK</d:status>\
                 </d:propstat></d:response></d:multistatus>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(header("if-match", "\"v1\""))
            .and(body_string_contains(
                "RECURRENCE-ID;TZID=Asia/Shanghai:20260815T090000",
            ))
            .and(body_string_contains("PARTSTAT=DECLINED:mailto:Bob"))
            .and(body_string_contains("PARTSTAT=NEEDS-ACTION"))
            .respond_with(ResponseTemplate::new(204).insert_header("etag", "\"v2\""))
            .expect(1)
            .mount(&server)
            .await;
        let client = CaldavClient::new(&server.uri(), None).unwrap();
        let mut wanted = answer(Response::Decline, false);
        wanted.email = Some("robert@kanjo.sg");
        wanted.recurrence_id = Some("2026-08-15T09:00");
        let event = client
            .respond_to_event("token", HREF, None, &wanted)
            .await
            .unwrap();
        assert_eq!(event.etag.as_deref(), Some("\"v2\""));
        assert_eq!(event.start.as_deref(), Some("2026-08-15T01:00:00Z"));
        server.verify().await;
    }
}
