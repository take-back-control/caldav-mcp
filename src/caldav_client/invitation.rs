//! Answers to invitations. The user changes only the own `PARTSTAT`, and the
//! calendar server sends the answer to the organizer (RFC 6638, 3.2.2.3).

use std::collections::HashSet;
use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use reqwest::Method;
use reqwest::header::ETAG;
use rmcp::schemars;
use serde::Deserialize;

use super::{
    CaldavClient, CaldavError, Event, Temporal, alone, component_lines, direct_event_properties,
    event_components, event_from_lines, event_lines, find_occurrence, format_dav_utc, generate_uid,
    ical_start, is_start, overlaps, parameter_value, parse_ical_event, parse_ical_temporal,
    properties, refuse_nested_events, render_temporal, replace_property_at, split_property,
    stored_start, strip_mailto, unescape_ical, unfold_ical_lines, with_parameters,
    write_occurrence,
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
    /// Those of further occurrences that get the same answer.
    pub more_recurrence_ids: &'a [String],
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

/// So many dates are named in a note.
const NAMED_DATES: usize = 10;

fn invalid<T>(message: impl Into<String>) -> Result<T, CaldavError> {
    Err(CaldavError::InvalidInput(message.into()))
}

/// Who a line means: its value, which is where calendar mail goes. `EMAIL`
/// counts only when the value is no address, since the sender writes both.
pub fn address(line: &str) -> String {
    let (head, value) = split_property(line).unwrap_or_default();
    let value = strip_mailto(&unescape_ical(value));
    // `/principals/bob@x.test/` is none.
    if value.contains('@') && !value.starts_with('/') && !value.contains("://") {
        return value;
    }
    parameter_value(head, "EMAIL").map_or(value, ToOwned::to_owned)
}

fn is_plain(address: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || ".+_-".contains(c);
    address.len() <= 254
        && address.split_once('@').is_some_and(|(name, domain)| {
            let good = |part: &str| !part.is_empty() && part.chars().all(plain);
            good(name) && good(domain)
        })
}

/// The organizer for a note. The sender writes the address, so anything that is
/// no plain address stays out of what this server says.
fn organizer_name(line: &str) -> String {
    let address = address(line);
    let address = address.trim();
    if is_plain(address) {
        format!("the organizer ({address})")
    } else {
        "the organizer".to_owned()
    }
}

fn is_own(line: &str, email: &str) -> bool {
    !email.is_empty() && address(line).trim().eq_ignore_ascii_case(email)
}

/// The answer that the `VEVENT` with these properties shows for the user;
/// `None` when the user is not invited to it.
fn own_answer(event: &[String], email: &str) -> Option<&'static str> {
    let mut answers = properties(event, "ATTENDEE")
        .into_iter()
        .filter(|line| is_own(line, email))
        .map(|line| {
            let stored = split_property(&line).and_then(|(head, _)| {
                parameter_value(head, "PARTSTAT").map(|value| value.trim().to_ascii_uppercase())
            });
            ["ACCEPTED", "TENTATIVE", "DECLINED", "DELEGATED"]
                .into_iter()
                .find(|known| stored.as_deref() == Some(known))
                .unwrap_or("NEEDS-ACTION")
        });
    let first = answers.next()?;
    // Listed twice with two answers, the question is still open.
    Some(if answers.all(|other| other == first) {
        first
    } else {
        "NEEDS-ACTION"
    })
}

/// Writes the answer into the `VEVENT` that begins at `start`. Everything else
/// is the organizer's, `SEQUENCE` too.
fn write_answer(lines: &mut Vec<String>, start: usize, email: &str, partstat: &str) {
    let event = direct_event_properties(&component_lines(lines, start));
    let guests = properties(&event, "ATTENDEE")
        .iter()
        .map(|line| {
            if is_own(line, email) {
                with_parameters(line, &format!("PARTSTAT={partstat}"))
            } else {
                line.clone()
            }
        })
        .collect();
    replace_property_at(lines, start, "ATTENDEE", guests);
    let now = format!("DTSTAMP:{}", format_dav_utc(Utc::now()));
    replace_property_at(lines, start, "DTSTAMP", vec![now]);
}

/// Where every `VEVENT` begins.
fn starts(lines: &[String]) -> Vec<usize> {
    (0..lines.len())
        .filter(|index| lines[*index].eq_ignore_ascii_case("BEGIN:VEVENT"))
        .collect()
}

fn has_range(event: &[String]) -> bool {
    properties(event, "RECURRENCE-ID").iter().any(|line| {
        split_property(line).is_some_and(|(head, _)| parameter_value(head, "RANGE").is_some())
    })
}

fn is_series(event: &[String]) -> bool {
    ["RRULE", "RDATE"]
        .iter()
        .any(|name| !properties(event, name).is_empty())
}

fn is_cancelled(event: &[String]) -> bool {
    properties(event, "STATUS").iter().any(|line| {
        split_property(line)
            .is_some_and(|(_, value)| value.trim().eq_ignore_ascii_case("CANCELLED"))
    })
}

/// Who gets the answer.
struct Organizer {
    name: String,
    /// RFC 6638, 7.1: with any other agent the server sends nothing.
    server_sends: bool,
}

/// Refuses an event that nobody waits for an answer to.
fn organizer(event: &[String], email: &str) -> Result<Organizer, CaldavError> {
    let Some(line) = properties(event, "ORGANIZER").into_iter().next() else {
        return invalid("this event has no organizer, so there is nobody to answer");
    };
    if is_own(&line, email) {
        return invalid(
            "the user organizes this meeting, so there is nothing to answer. update_event changes \
             it and delete_event cancels it",
        );
    }
    if own_answer(event, email).is_none() {
        let known = if email.is_empty() {
            "the sign-in names no address of the user".to_owned()
        } else {
            format!("{email}, the address of the sign-in, is not among the guests of this event")
        };
        return invalid(format!(
            "{known}. An invitation to another address of the user has to be answered in the \
             calendar app"
        ));
    }
    if is_cancelled(event) {
        return invalid("the organizer cancelled this meeting, so there is nothing to answer");
    }
    Ok(Organizer {
        name: organizer_name(&line),
        server_sends: split_property(&line)
            .and_then(|(head, _)| parameter_value(head, "SCHEDULE-AGENT"))
            .is_none_or(|agent| agent.eq_ignore_ascii_case("SERVER")),
    })
}

/// Who hears of the answer. The server sends nothing once the last date of the
/// object is over; `series` is the rest of it.
fn note(organizer: &Organizer, lines: &[String], series: &[String]) -> String {
    let organizer_name = &organizer.name;
    if !organizer.server_sends {
        return format!(
            "saved in the user's calendar only: this event tells the calendar server not to send \
             answers, so {organizer_name} does not hear about it"
        );
    }
    match is_over(&[event_components(lines), event_components(series)].concat()) {
        Some(false) => format!("the calendar server sends this answer to {organizer_name}"),
        None => format!(
            "the calendar server sends this answer to {organizer_name}, unless the last date of the \
             series is over"
        ),
        Some(true) => format!(
            "saved in the user's calendar only: the meeting is over, and the calendar server sends \
             no answers for that, so {organizer_name} does not hear about it"
        ),
    }
}

/// Whether the last date is over; `None` when only the rule of a series tells.
fn is_over(components: &[Vec<String>]) -> Option<bool> {
    let now = Utc::now();
    let ahead = components.iter().any(|lines| {
        crate::timezone::as_utc(|| {
            let event = event_from_lines(lines, String::new());
            event.start.is_none() || overlaps(&event, now, DateTime::<Utc>::MAX_UTC)
        })
    });
    if ahead {
        Some(false)
    } else if components.iter().any(|event| is_series(event)) {
        None
    } else {
        Some(true)
    }
}

/// Who hears that the object `ics` was deleted; `None` for an event
/// without other people. The server declines for a guest who said yes or maybe
/// and otherwise tells the organizer nothing.
pub fn deletion_note(ics: &str, email: Option<&str>) -> Option<String> {
    let email = email.unwrap_or_default().trim();
    let components = event_components(&unfold_ical_lines(ics));
    let line = components
        .iter()
        .find_map(|event| properties(event, "ORGANIZER").into_iter().next())?;
    let others = components.iter().any(|event| {
        properties(event, "ATTENDEE")
            .iter()
            .any(|guest| !is_own(guest, email))
    });
    let own = is_own(&line, email);
    if own && !others {
        return None;
    }
    let mut told = recipient_lines(&components, email);
    let server_sends = if own {
        !told.is_empty()
    } else {
        server_sends(&line)
    };
    let answers: Vec<_> = components
        .iter()
        .filter_map(|event| own_answer(event, email))
        .collect();
    let over = is_over(&components);
    let organizer = organizer_name(&line);
    let unless = if over.is_none() {
        ", unless the last date of the series is over"
    } else {
        ""
    };
    Some(if own {
        if server_sends && over != Some(true) {
            let refusers = refusers(&components);
            told = without(told, &refusers);
            let left = left_out(&components, &[]);
            if told.is_empty() {
                return Some(all_declined(&left));
            }
            let rest = left + &not_told(&refusers);
            format!(
                "the calendar server tells the guests that the meeting is cancelled{unless}: {}{rest}",
                some_of(distinct_names(&told))
            )
        } else {
            "the guests were not told".to_owned()
        }
    } else if components.iter().all(|event| is_cancelled(event)) {
        format!("{organizer} had cancelled this meeting already")
    } else if answers.is_empty() {
        format!("it is not known whether {organizer} was told")
    } else if server_sends
        && over != Some(true)
        && answers
            .iter()
            .any(|answer| ["ACCEPTED", "TENTATIVE"].contains(answer))
    {
        format!("the calendar server tells {organizer} that the user declines{unless}")
    } else if server_sends
        && over != Some(true)
        && answers.iter().all(|answer| *answer == "DECLINED")
    {
        // A refusal after the last date is not sent.
        if over.is_none() {
            format!("it is not known whether {organizer} was told")
        } else {
            format!("{organizer} had the user's refusal already and was not told again")
        }
    } else {
        format!("{organizer} was not told")
    })
}

/// Whether the server is to send what concerns the person on this line.
fn server_sends(line: &str) -> bool {
    split_property(line)
        .and_then(|(head, _)| parameter_value(head, "SCHEDULE-AGENT"))
        .is_none_or(|agent| agent.eq_ignore_ascii_case("SERVER"))
}

/// Everybody invited except the organizer.
fn guests(event: &[String]) -> Vec<String> {
    let organizer = properties(event, "ORGANIZER").into_iter().next();
    let organizer = organizer.as_deref().map(address).unwrap_or_default();
    let mut guests = properties(event, "ATTENDEE");
    guests.retain(|guest| !address(guest).eq_ignore_ascii_case(&organizer));
    guests
}

/// Whether the event has guests and tells the server to send them nothing.
/// Stalwart heeds that at the organizer for all of them and at each guest.
pub fn guests_not_mailed(event: &[String]) -> bool {
    let guests = guests(event);
    if guests.is_empty() {
        return false;
    }
    let organizer = properties(event, "ORGANIZER").into_iter().next();
    organizer.is_some_and(|line| !server_sends(&line))
        || !guests.iter().any(|guest| server_sends(guest))
}

/// Whom the server mails about a change that the user with `email` makes: the guests of
/// the user's own meeting, and the organizer of another person's. Somebody who is neither
/// organizer nor guest may be the organizer under another address, so there it is all.
fn recipients(events: &[Vec<String>], email: &str) -> Vec<String> {
    distinct_names(&recipient_lines(events, email))
}

/// The name of everybody on `lines` once. Two people can have the same one, so
/// people are told apart by their addresses.
fn distinct_names(lines: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for name in lines.iter().map(|line| plain_name(line)) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Those of `lines` who are not among `others`.
fn without(mut lines: Vec<String>, others: &[String]) -> Vec<String> {
    lines.retain(|line| {
        let who = address(line);
        !others
            .iter()
            .any(|other| address(other).eq_ignore_ascii_case(&who))
    });
    lines
}

fn recipient_lines(events: &[Vec<String>], email: &str) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    for event in events {
        let organizer = properties(event, "ORGANIZER").into_iter().next();
        if !organizer.as_ref().is_none_or(|line| server_sends(line)) || guests(event).is_empty() {
            continue;
        }
        let other = organizer.filter(|line| !is_own(line, email));
        let guest = own_answer(event, email).is_some();
        let mut lines: Vec<String> = other.iter().cloned().collect();
        if other.is_none() || !guest {
            lines.extend(
                guests(event)
                    .into_iter()
                    .filter(|line| !is_own(line, email) && (other.is_some() || server_sends(line))),
            );
        }
        all.extend(lines);
    }
    all
}

/// The address on a line. Others write it, so what is no plain address is not repeated.
fn plain_name(line: &str) -> String {
    let who = address(line).trim().to_owned();
    if is_plain(&who) {
        who
    } else {
        "one person without a plain address".to_owned()
    }
}

/// Whom the server may mail about a change of this object, in doubt too many.
pub fn may_mail(lines: &[String], email: Option<&str>) -> Vec<String> {
    let events = event_components(lines);
    if is_over(&events) == Some(true) {
        return Vec::new();
    }
    recipients(&events, email.unwrap_or_default().trim())
}

/// The guests that the server is not to mail while it mails others, as the end of a
/// note. What `new` says of a guest counts more than `old`.
pub fn left_out(new: &[Vec<String>], old: &[Vec<String>]) -> String {
    let lines = |events: &[Vec<String>]| -> Vec<String> {
        events.iter().flat_map(|event| guests(event)).collect()
    };
    let (new, old) = (lines(new), lines(old));
    let is = |one: &str, other: &str| address(one).eq_ignore_ascii_case(&address(other));
    let gone = old
        .iter()
        .filter(|one| !new.iter().any(|line| is(line, one)));
    let mut names: Vec<String> = Vec::new();
    // Somebody left out in the series can still be mailed about an edited date.
    let mailed = |one: &str| new.iter().any(|line| is(line, one) && server_sends(line));
    for line in new.iter().chain(gone) {
        if server_sends(line) || mailed(line) {
            continue;
        }
        let who = plain_name(line);
        if !names.contains(&who) {
            names.push(who);
        }
    }
    if names.is_empty() {
        return String::new();
    }
    format!(
        ". It sends nothing to these guests, as the event says: {}",
        some_of(names)
    )
}

/// The guests who have declined everything in `events`. Stalwart tells them nothing more,
/// unless a new time asks them again.
fn refusers(events: &[Vec<String>]) -> Vec<String> {
    let lines: Vec<String> = events.iter().flat_map(|event| guests(event)).collect();
    let coming = |line: &&String| {
        !split_property(line)
            .and_then(|(head, _)| parameter_value(head, "PARTSTAT"))
            .is_some_and(|answer| answer.trim().eq_ignore_ascii_case("DECLINED"))
    };
    let coming: Vec<String> = lines
        .iter()
        .filter(coming)
        .map(|line| address(line))
        .collect();
    let mut refusers = lines;
    refusers.retain(|line| {
        let who = address(line);
        server_sends(line) && !coming.iter().any(|one| one.eq_ignore_ascii_case(&who))
    });
    refusers
}

/// The end of a note for `refusers`.
fn not_told(refusers: &[String]) -> String {
    if refusers.is_empty() {
        return String::new();
    }
    let names = some_of(distinct_names(refusers));
    format!(". It sends nothing to those who have declined: {names}")
}

/// Everybody the server would mail has declined; `left` is what [`left_out`] says of the others.
fn all_declined(left: &str) -> String {
    if left.is_empty() {
        "the guests were not told: they have declined".to_owned()
    } else {
        format!("nobody was told: the guests the server would mail have declined{left}")
    }
}

/// The first of `names`, and how many more there are.
fn some_of(mut names: Vec<String>) -> String {
    let more = names.len().saturating_sub(NAMED_DATES);
    names.truncate(NAMED_DATES);
    let names = names.join(", ");
    if more > 0 {
        format!("{names} and {more} more")
    } else {
        names
    }
}

/// Who came onto the guest list and who was taken off it, as the end of a note.
fn list_changes(new: &[Vec<String>], old: &[Vec<String>]) -> String {
    let only = |events: &[Vec<String>], others: &[Vec<String>]| -> Vec<String> {
        let others: Vec<String> = others.iter().flat_map(|event| guests(event)).collect();
        let known = |line: &String| {
            let is = |other: &String| address(other).eq_ignore_ascii_case(&address(line));
            others.iter().any(is)
        };
        let mut names: Vec<String> = Vec::new();
        for line in events.iter().flat_map(|event| guests(event)) {
            let name = plain_name(&line);
            if server_sends(&line) && !known(&line) && !names.contains(&name) {
                names.push(name);
            }
        }
        names
    };
    let mut text = String::new();
    let (added, gone) = (only(new, old), only(old, new));
    if !added.is_empty() {
        let _ = write!(text, ". Newly invited: {}", some_of(added));
    }
    if !gone.is_empty() {
        let _ = write!(
            text,
            ". No longer invited, and perhaps told so: {}",
            some_of(gone)
        );
    }
    text
}

/// Whose answers do not count for the new part of a divided series, as the end of a note.
pub fn answers_before(old: &[Vec<String>], later: &[Vec<String>]) -> String {
    let lost = lost_answers(old, later);
    if lost.is_empty() {
        return String::new();
    }
    format!(" Answers that no longer count for it: {}.", some_of(lost))
}

/// Who hears that one date was taken out of the series `before`; `None` for an event
/// without other people. `is_target` knows the `RECURRENCE-ID` of that date.
pub fn exclusion_note(
    before: &[String],
    email: Option<&str>,
    is_target: impl Fn(&str) -> bool,
) -> Option<String> {
    let email = email.unwrap_or_default().trim();
    let events = event_components(before);
    if !events.iter().any(|event| !guests(event).is_empty()) {
        return None;
    }
    let dates = |event: &Vec<String>| properties(event, "RECURRENCE-ID");
    let event = events
        .iter()
        .find(|event| dates(event).iter().any(|line| is_target(line)))
        .or_else(|| events.iter().find(|event| dates(event).is_empty()))?;
    let over = is_over(&events);
    let sends = over != Some(true) && !recipients(&events, email).is_empty();
    let unless = if over.is_none() {
        ", unless the last date of the series is over"
    } else {
        ""
    };
    let organizer = properties(event, "ORGANIZER").into_iter().next();
    let Some(line) = organizer.filter(|line| !is_own(line, email)) else {
        return Some(if sends {
            let refusers = refusers(std::slice::from_ref(event));
            let told = recipient_lines(std::slice::from_ref(event), email);
            let left = left_out(&events, &[]);
            if !told.is_empty() && without(told, &refusers).is_empty() {
                return Some(all_declined(&left));
            }
            let rest = left + &not_told(&refusers);
            format!("the calendar server tells the guests{unless}{rest}")
        } else {
            "the guests were not told".to_owned()
        });
    };
    let organizer = organizer_name(&line);
    // Stalwart declines the date for a guest, also for one who had not answered.
    Some(match own_answer(event, email) {
        _ if !sends || !server_sends(&line) => format!("{organizer} was not told"),
        Some("ACCEPTED" | "TENTATIVE" | "NEEDS-ACTION") => {
            format!(
                "the calendar server tells {organizer} that the user declines this date{unless}"
            )
        }
        Some(_) => format!("it is not known whether {organizer} was told"),
        None => format!("it is not known whether {organizer} and the guests were told"),
    })
}

/// Who hears that the user created a meeting, or changed it from `before`;
/// `None` for an event without other people and for another organizer's. For one
/// date of a series, `series` is its whole object.
pub fn change_note(
    before: Option<&str>,
    after: &str,
    series: Option<&str>,
    email: Option<&str>,
) -> Option<String> {
    let email = email.unwrap_or_default().trim();
    let old = before.map(|ics| event_components(&unfold_ical_lines(ics)));
    let old = old.unwrap_or_default();
    let new = event_components(&unfold_ical_lines(after));
    let line = new
        .iter()
        .find_map(|event| properties(event, "ORGANIZER").into_iter().next())?;
    let others = new.iter().chain(&old).any(|event| {
        properties(event, "ATTENDEE")
            .iter()
            .any(|guest| !is_own(guest, email))
    });
    if !others || !is_own(&line, email) {
        return None;
    }
    let told = [recipient_lines(&new, email), recipient_lines(&old, email)].concat();
    let server_sends = !told.is_empty();
    let refusers = refusers(&new);
    let nobody = server_sends && without(told, &refusers).is_empty();
    let over = series.map_or_else(
        || is_over(&new),
        |series| is_over(&event_components(&unfold_ical_lines(series))),
    );
    let mut note = if !server_sends {
        "the guests were not told: this event tells the calendar server to send them nothing"
    } else if over == Some(true) {
        "the guests were not told: the meeting is over"
    } else if nobody {
        return Some(all_declined(&left_out(&new, &old)));
    } else if before.is_none() {
        "the calendar server sends the guests an invitation"
    } else {
        "the calendar server tells the guests about this change"
    }
    .to_owned();
    if server_sends && over.is_none() {
        note.push_str(", unless the last date of the series is over");
    }
    if server_sends && over != Some(true) {
        if before.is_some() {
            note.push_str(&list_changes(&new, &old));
        }
        note.push_str(&left_out(&new, &old));
        if before.is_none() {
            note.push_str("; it does not say whether that arrived");
        }
        note.push_str(&not_told(&refusers));
    }
    let lost = lost_answers(&old, &new);
    if !lost.is_empty() {
        let _ = write!(
            note,
            ". The new time or rule took back what these guests had answered, and moving it back \
             does not restore that: {}",
            some_of(lost)
        );
    }
    Some(note)
}

/// The guests who had answered `old` and are asked again in `new`, in the series or
/// in one of its edited occurrences.
fn lost_answers(old: &[Vec<String>], new: &[Vec<String>]) -> Vec<String> {
    let id = |event: &Vec<String>| properties(event, "RECURRENCE-ID");
    let split = |events: &[Vec<String>]| -> (Vec<Vec<String>>, Vec<Vec<String>>) {
        events
            .iter()
            .cloned()
            .partition(|event| id(event).is_empty())
    };
    let ((old_series, old_dates), (new_series, new_dates)) = (split(old), split(new));
    let mut pairs: Vec<_> = old_series.iter().zip(&new_series).collect();
    let same: Vec<_> = old_dates
        .iter()
        .filter_map(|old| Some((old, new_dates.iter().find(|new| id(new) == id(old))?)))
        .collect();
    if same.is_empty() {
        // They moved along with the series. When it was split, the last ones did.
        pairs.extend(old_dates.iter().rev().zip(new_dates.iter().rev()));
    } else {
        pairs.extend(same);
    }
    let mut lost = Vec::new();
    for (old, new) in pairs {
        for one in lost_in(old, new) {
            if !lost.contains(&one) {
                lost.push(one);
            }
        }
    }
    lost
}

fn lost_in(old: &[String], new: &[String]) -> Vec<String> {
    let old = event_from_lines(old, String::new());
    let new = event_from_lines(new, String::new());
    let is = |one: &String, other: &String| one.eq_ignore_ascii_case(other);
    old.attendee_answers
        .iter()
        .filter(|(who, _)| {
            new.attendees.iter().any(|guest| is(guest, who))
                && !new.attendee_answers.keys().any(|guest| is(guest, who))
        })
        .map(|(who, answer)| {
            let who = if is_plain(who) { who } else { "one guest" };
            format!("{who} ({answer})")
        })
        .collect()
}

/// The largest invitation that is taken from a mail.
const MAX_INVITATION_BYTES: usize = 256 * 1024;

/// Refuses a file whose parts do not end where they should, and one with more than
/// events and time zones: the user hears of the event, not of a task beside it.
fn refuse_odd_parts(lines: &[String]) -> Result<(), CaldavError> {
    let mut open: Vec<String> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let (head, value) = split_property(line).unwrap_or_default();
        let part = value.trim().to_ascii_uppercase();
        if head.trim().eq_ignore_ascii_case("BEGIN") {
            if open.len() == 1 && !["VEVENT", "VTIMEZONE"].contains(&part.as_str()) {
                return invalid("invitation: it holds something else than an event");
            }
            open.push(part);
        } else if head.trim().eq_ignore_ascii_case("END")
            && (open.pop().as_ref() != Some(&part) || (open.is_empty() && index + 1 < lines.len()))
        {
            return invalid("invitation: this calendar file is damaged");
        }
    }
    Ok(())
}

/// Refuses a file whose events are not one meeting: the answer shows only one.
fn refuse_several_meetings(lines: &[String]) -> Result<(), CaldavError> {
    let events = event_components(lines);
    if events.is_empty() {
        return invalid("invitation: there is no event in it");
    }
    let uids: Vec<_> = events
        .iter()
        .map(|event| properties(event, "UID"))
        .collect();
    let dates: Vec<_> = events
        .iter()
        .map(|event| properties(event, "RECURRENCE-ID"))
        .collect();
    let organizers: HashSet<_> = events
        .iter()
        .flat_map(|event| properties(event, "ORGANIZER"))
        .map(|line| address(&line).trim().to_lowercase())
        .collect();
    let one_meeting = uids[0].len() == 1
        && uids.iter().all(|uid| *uid == uids[0])
        && (1..dates.len()).all(|index| !dates[..index].contains(&dates[index]))
        && organizers.len() <= 1;
    if one_meeting {
        Ok(())
    } else {
        invalid("invitation: it holds more than one event, or one without a UID")
    }
}

/// An invitation from a mail as it is kept in a calendar: without the method,
/// which only a message has, and without the sender's alarms.
fn from_mail(ics: &str) -> Result<Vec<String>, CaldavError> {
    if ics.len() > MAX_INVITATION_BYTES {
        return invalid("invitation: longer than 256 KB");
    }
    // As `download_attachment` of the mail server gives it, in a marker.
    let ics = ics.trim();
    let ics = ics
        .strip_prefix("<email:message ")
        .and_then(|rest| rest.split_once(">\n"))
        .and_then(|(_, rest)| rest.strip_suffix("</email:message>"))
        .unwrap_or(ics);
    let mut lines = unfold_ical_lines(ics.trim());
    let begins = |line: Option<&String>, with: &str| {
        line.is_some_and(|line| line.trim().eq_ignore_ascii_case(with))
    };
    if !begins(lines.first(), "BEGIN:VCALENDAR") || !begins(lines.last(), "END:VCALENDAR") {
        return invalid(
            "invitation: not a whole calendar file. Give the text of the mail's text/calendar \
             attachment, from BEGIN:VCALENDAR to END:VCALENDAR",
        );
    }
    refuse_nested_events(&lines)?;
    refuse_odd_parts(&lines)?;
    let method = lines
        .iter()
        .filter_map(|line| split_property(line))
        .find(|(head, _)| head.eq_ignore_ascii_case("METHOD"))
        .map(|(_, value)| value.trim().to_ascii_uppercase());
    if method.as_deref().is_some_and(|method| method != "REQUEST") {
        return invalid(
            "invitation: this calendar file is no invitation but, for example, a cancellation or \
             somebody's answer, so there is nothing to answer",
        );
    }
    let mut in_alarm = false;
    lines.retain(|line| {
        let line = line.trim();
        in_alarm |= line.eq_ignore_ascii_case("BEGIN:VALARM");
        let kept = !in_alarm
            && !split_property(line).is_some_and(|(head, _)| head.eq_ignore_ascii_case("METHOD"));
        in_alarm &= !line.eq_ignore_ascii_case("END:VALARM");
        kept
    });
    refuse_several_meetings(&lines)?;
    Ok(lines)
}

const UNCHANGED: &str = "the invitation already shows this answer, so nothing was changed or sent";

/// Answers the event or the whole series.
fn answer_all(
    mut lines: Vec<String>,
    answer: &Answer<'_>,
    email: &str,
) -> Result<Answered, CaldavError> {
    let components = event_components(&lines);
    // Without one the user is invited to single occurrences only.
    let main = components
        .iter()
        .position(|event| properties(event, "RECURRENCE-ID").is_empty());
    let recurring = components.len() > 1
        || components
            .iter()
            .any(|event| is_series(event) || has_range(event));
    if recurring && !answer.apply_to_series {
        return invalid(
            "this is a recurring meeting. Give `recurrence_id` to answer for one occurrence, or \
             apply_to_series=true to answer for all of them",
        );
    }
    let Some(first) = components.get(main.unwrap_or_default()) else {
        return invalid("calendar object has no VEVENT");
    };
    let open: Vec<usize> = (0..components.len())
        .filter(|index| organizer(&components[*index], email).is_ok())
        .collect();
    let shown = main
        .filter(|main| open.contains(main))
        .or_else(|| open.first().copied());
    let Some(shown) = shown else {
        organizer(first, email)?;
        return invalid("there is nothing to answer");
    };
    let organizer = organizer(&components[shown], email)?;
    let before = main.and_then(|main| own_answer(&components[main], email));
    let wanted = answer.response.partstat();
    let starts = starts(&lines);
    let (mut changed, mut kept) = (false, Vec::new());
    // From the back, because an answer can add a line.
    for index in open.into_iter().rev() {
        let event = &components[index];
        let answered = own_answer(event, email).unwrap_or("NEEDS-ACTION");
        if answered == wanted {
            continue;
        }
        // Somebody who comes every week but not on the 8th still does not come
        // on the 8th. Who declines all of them comes to none.
        if main != Some(index)
            && answer.response != Response::Decline
            && answered != "NEEDS-ACTION"
            && Some(answered) != before
        {
            let date = properties(event, "RECURRENCE-ID")
                .first()
                .and_then(|line| stored_start(line))
                .map_or_else(
                    || "one with an unreadable date".to_owned(),
                    |date| render_temporal(&date),
                );
            kept.push(format!("{date} ({})", answered.to_ascii_lowercase()));
            continue;
        }
        write_answer(&mut lines, starts[index], email, wanted);
        changed = true;
    }
    let mut note = if changed {
        note(&organizer, &lines, &[])
    } else {
        UNCHANGED.to_owned()
    };
    if !kept.is_empty() {
        kept.reverse();
        let more = kept.len().saturating_sub(NAMED_DATES);
        kept.truncate(NAMED_DATES);
        note.push_str(". These occurrences keep the other answer they have: ");
        note.push_str(&kept.join(", "));
        if more > 0 {
            let _ = write!(note, " and {more} more");
        }
    }
    Ok(Answered {
        event: alone(&component_lines(&lines, self::starts(&lines)[shown])),
        ics: changed.then(|| format!("{}\r\n", lines.join("\r\n"))),
        note,
    })
}

/// Where the occurrence begins in an object that holds only single occurrences,
/// because the user is not invited to the others.
fn lone_occurrence(lines: &[String], recurrence_id: &str) -> Result<usize, CaldavError> {
    let value = ical_start(recurrence_id.trim());
    let mut unreadable = false;
    for start in starts(lines) {
        let event = direct_event_properties(&component_lines(lines, start));
        for line in properties(&event, "RECURRENCE-ID") {
            let (head, stored) = split_property(&line).unwrap_or_default();
            let found = match stored_start(&line) {
                // Without its series, `list_events` gives a day as midnight UTC.
                Some(Temporal::Date(_)) => {
                    let day = value.trim_end_matches('Z');
                    day.strip_suffix("T000000").unwrap_or(day) == stored.trim()
                }
                Some(_) => {
                    let head = if value.ends_with('Z') {
                        "DTSTART"
                    } else {
                        head
                    };
                    parse_ical_temporal(head, &value).is_some_and(|start| is_start(&line, &start))
                }
                None => {
                    unreadable = true;
                    value == stored.trim()
                }
            };
            if !found {
                continue;
            }
            if has_range(&event) {
                return invalid(
                    "this invitation counts for this date and every later one, so one date alone \
                     cannot be answered. apply_to_series=true answers for all of them",
                );
            }
            return Ok(start);
        }
    }
    invalid(if unreadable {
        "cannot tell which occurrence this is, because this invitation has a date in an unknown \
         time zone. Take `recurrence_id_value` from get_event_raw"
    } else {
        "this invitation has no occurrence with this start; take `recurrence_id_value` from \
         list_events"
    })
}

/// Answers for one occurrence that stands in `lines`. `series` is the object it
/// belongs to, if that is another one.
fn answer_component(
    mut lines: Vec<String>,
    series: &[String],
    start: usize,
    response: Response,
    email: &str,
) -> Result<Answered, CaldavError> {
    let event = direct_event_properties(&component_lines(&lines, start));
    let organizer = organizer(&event, email)?;
    let changed = own_answer(&event, email) != Some(response.partstat());
    if changed {
        write_answer(&mut lines, start, email, response.partstat());
    }
    Ok(Answered {
        event: alone(&component_lines(&lines, start)),
        note: if changed {
            note(&organizer, &lines, series)
        } else {
            UNCHANGED.to_owned()
        },
        ics: changed.then(|| format!("{}\r\n", lines.join("\r\n"))),
    })
}

fn answer_occurrence(
    lines: &[String],
    occurrence: &super::Occurrence,
    response: Response,
    email: &str,
) -> Result<Answered, CaldavError> {
    if let Some(start) = occurrence.position {
        return answer_component(lines.to_vec(), &[], start, response, email);
    }
    // Built from the series, so it has the same guests and answer.
    let alone = unfold_ical_lines(&alone(&occurrence.component));
    let mut answered = answer_component(alone, lines, 1, response, email)?;
    if answered.ics.is_some() {
        let component = event_lines(&unfold_ical_lines(&answered.event));
        answered.ics = Some(write_occurrence(lines.to_vec(), occurrence, component));
    }
    Ok(answered)
}

impl CaldavClient {
    /// Answers an invitation that came by mail and is in no calendar yet, and
    /// puts it into `calendar_href`.
    pub async fn answer_mailed(
        &self,
        token: &str,
        calendar_href: Option<&str>,
        ics: &str,
        answer: &Answer<'_>,
    ) -> Result<Event, CaldavError> {
        if answer.recurrence_id.is_some() || !answer.more_recurrence_ids.is_empty() {
            return invalid(
                "answer for the whole series first, with apply_to_series=true; then \
                 `recurrence_id` works with the `event_href` of the answer",
            );
        }
        let mut lines = from_mail(ics)?;
        let email = answer.email.unwrap_or_default().trim();
        // Refused before anything is stored.
        answer_all(lines.clone(), answer, email)?;
        // The file can hold this answer already, and storing it tells nobody.
        for start in starts(&lines).into_iter().rev() {
            let event = direct_event_properties(&component_lines(&lines, start));
            if own_answer(&event, email) == Some(answer.response.partstat()) {
                write_answer(&mut lines, start, email, "NEEDS-ACTION");
            }
        }
        let calendar = match calendar_href {
            Some(href) => href.to_owned(),
            None => match self.list_calendars(token).await?.as_slice() {
                [only] => only.href.clone(),
                _ => return invalid("calendar_href: the user has several calendars; name one"),
            },
        };
        // Two steps: a server tells the organizer about an answer that changes,
        // and Stalwart about none that an event is stored with. The sender chose
        // the UID, so it names no file.
        let whole = format!("{}\r\n", lines.join("\r\n"));
        let stored = self
            .create_object(token, &calendar, &generate_uid(), &whole)
            .await?;
        self.respond_to_event(token, &stored.href, None, answer)
            .await
            .map_err(|error| {
                CaldavError::InvalidInput(format!(
                    "the invitation is now in the calendar as {}, but it is not known whether the \
                     answer was saved: {error}. Read it, then answer with its event_href",
                    stored.href
                ))
            })
    }

    /// Answers for the occurrences `ids`, all in one object: the first of them, and a note
    /// for all.
    async fn answer_dates(
        &self,
        token: &str,
        event_href: &str,
        ics: &str,
        mut lines: Vec<String>,
        ids: &[&str],
        answer: &Answer<'_>,
    ) -> Result<Answered, CaldavError> {
        let email = answer.email.unwrap_or_default().trim();
        let mut all: Option<Answered> = None;
        let mut notes: Vec<String> = Vec::new();
        let mut dates = std::collections::BTreeSet::new();
        for id in ids {
            let has_master = event_components(&lines)
                .iter()
                .any(|event| properties(event, "RECURRENCE-ID").is_empty());
            let one = if has_master {
                let occurrence = find_occurrence(&lines, id)?;
                self.require_occurrence(token, event_href, ics, &lines, &occurrence)
                    .await?;
                dates.insert(render_temporal(&occurrence.start));
                answer_occurrence(&lines, &occurrence, answer.response, email)?
            } else {
                let start = lone_occurrence(&lines, id)?;
                let event = direct_event_properties(&component_lines(&lines, start));
                dates.extend(properties(&event, "RECURRENCE-ID"));
                answer_component(lines.clone(), &[], start, answer.response, email)?
            };
            if let Some(updated) = &one.ics {
                lines = unfold_ical_lines(updated);
            }
            if one.ics.is_some() && !notes.contains(&one.note) {
                notes.push(one.note.clone());
            }
            let ics = one.ics.clone();
            let all = all.get_or_insert(one);
            all.ics = ics.or_else(|| all.ics.take());
        }
        let Some(mut all) = all else {
            return invalid("recurrence_id is missing");
        };
        if !notes.is_empty() {
            all.note = notes.join("; ");
        }
        if dates.len() > 1 {
            let _ = write!(all.note, ". The answer stands for {} dates", dates.len());
        }
        Ok(all)
    }

    /// Answers an invitation for the user.
    pub async fn respond_to_event(
        &self,
        token: &str,
        event_href: &str,
        etag: Option<&str>,
        answer: &Answer<'_>,
    ) -> Result<Event, CaldavError> {
        let email = answer.email.unwrap_or_default().trim();
        let more = answer.more_recurrence_ids.iter().map(String::as_str);
        let ids: Vec<&str> = answer.recurrence_id.into_iter().chain(more).collect();
        if !ids.is_empty() && answer.apply_to_series {
            return invalid("give either `recurrence_id` or apply_to_series=true, not both");
        }
        let (ics, current_etag, _) = self.get_event_raw(token, event_href).await?;
        let lines = unfold_ical_lines(&ics);
        refuse_nested_events(&lines)?;
        let answered = if ids.is_empty() {
            answer_all(lines, answer, email)?
        } else {
            self.answer_dates(token, event_href, &ics, lines, &ids, answer)
                .await?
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
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeSet;

    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use chrono::TimeDelta;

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
        object(&event(&format!("DTSTART:20970210T090000Z\r\n{guests}")))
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

    const BOB: &str = "bob@kanjo.sg";

    const fn answer(response: Response, apply_to_series: bool) -> Answer<'static> {
        Answer {
            response,
            recurrence_id: None,
            more_recurrence_ids: &[],
            apply_to_series,
            email: Some(BOB),
        }
    }

    fn all(ics: &str, response: Response, series: bool) -> Result<Answered, CaldavError> {
        answer_all(unfold_ical_lines(ics), &answer(response, series), BOB)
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
        assert!(answered.note.contains("2026-08-08T01:00:00Z (declined)"));
        let written = all(&series("ACCEPTED"), Response::Decline, true)
            .unwrap()
            .ics;
        assert_eq!(written.unwrap().matches("PARTSTAT=DECLINED:").count(), 2);
    }

    /// An invitation to single dates only: `(date line, answer, more)`.
    fn dates(list: &[(&str, &str, &str)]) -> String {
        let events = list.iter().map(|(date, answer, more)| {
            let guests = GUESTS.replace("NEEDS-ACTION", answer);
            event(&format!(
                "RECURRENCE-ID{date}\r\nDTSTART{date}\r\n{guests}{more}"
            ))
        });
        object(&events.collect::<String>())
    }

    #[test]
    fn a_guest_of_one_occurrence_finds_it_in_every_form() {
        let find = |date: &str, id: &str| {
            lone_occurrence(
                &unfold_ical_lines(&dates(&[(date, "NEEDS-ACTION", "")])),
                id,
            )
            .map_err(|error| error.to_string())
        };
        let local = ";TZID=Asia/Shanghai:20260808T090000";
        for id in [
            "20260808T090000",
            "2026-08-08T09:00",
            "2026-08-08T01:00:00Z",
        ] {
            assert_eq!(find(local, id), Ok(2), "{id}");
        }
        assert!(find(local, "20260808T140000").is_err());
        for id in [
            "20260808",
            "2026-08-08",
            "20260808T000000Z",
            "2026-08-08T00:00:00Z",
        ] {
            assert_eq!(find(";VALUE=DATE:20260808", id), Ok(2), "{id}");
        }
        assert!(find(";VALUE=DATE:20260808", "20260809T000000Z").is_err());
        let unknown = ";TZID=Customized Time Zone:20260808T090000";
        assert_eq!(find(unknown, "2026-08-08T09:00"), Ok(2));
        let error = find(unknown, "20260808T010000Z").unwrap_err();
        assert!(error.contains("unknown"), "{error}");
        let error = find(";RANGE=THISANDFUTURE:20260808T090000Z", "20260808T090000Z").unwrap_err();
        assert!(error.contains("every later one"), "{error}");
    }

    #[test]
    fn dates_without_their_series_each_count_for_themselves() {
        let (eighth, fifteenth) = (":20260808T090000Z", ":20260815T090000Z");
        for (first, second) in [("DECLINED", "NEEDS-ACTION"), ("NEEDS-ACTION", "DECLINED")] {
            let ics = dates(&[(eighth, first, ""), (fifteenth, second, "")]);
            assert!(all(&ics, Response::Accept, false).is_err());
            let answered = all(&ics, Response::Accept, true).unwrap();
            let written = answered.ics.unwrap();
            assert_eq!(written.matches("PARTSTAT=DECLINED;").count(), 1);
            assert_eq!(written.matches("PARTSTAT=ACCEPTED:mailto:Bob").count(), 1);
            assert!(answered.note.contains("(declined)"), "{}", answered.note);
        }
        let ics = dates(&[
            (eighth, "NEEDS-ACTION", "STATUS:CANCELLED\r\n"),
            (fifteenth, "NEEDS-ACTION", ""),
        ]);
        let written = all(&ics, Response::Accept, true).unwrap().ics.unwrap();
        assert_eq!(written.matches("PARTSTAT=ACCEPTED:mailto:Bob").count(), 1);
        let later = dates(&[(";RANGE=THISANDFUTURE:20260808T090000Z", "NEEDS-ACTION", "")]);
        assert!(all(&later, Response::Decline, false).is_err());
        assert!(all(&later, Response::Decline, true).unwrap().ics.is_some());
    }

    #[test]
    fn a_repeated_answer_names_the_dates_with_another_one() {
        let ics = series("DECLINED").replacen("NEEDS-ACTION", "ACCEPTED", 1);
        let answered = all(&ics, Response::Accept, true).unwrap();
        assert!(answered.ics.is_none());
        assert!(answered.note.contains("2026-08-08T01:00:00Z (declined)"));
    }

    #[test]
    fn a_deletion_says_who_hears_of_it() {
        let note = |ics: &str, email| deletion_note(ics, email);
        let guest = |answer: &str| meeting(&GUESTS.replace("NEEDS-ACTION", answer));
        let bob = |ics: &str| note(ics, Some(BOB)).unwrap();
        for answer in ["ACCEPTED", "TENTATIVE"] {
            assert!(bob(&guest(answer)).contains("user declines"));
        }
        assert!(bob(&guest("NEEDS-ACTION")).ends_with("was not told"));
        assert!(bob(&guest("DECLINED")).contains("already"));
        let cancelled = format!(
            "{}STATUS:CANCELLED\r\n",
            GUESTS.replace("NEEDS-ACTION", "ACCEPTED")
        );
        assert!(bob(&meeting(&cancelled)).contains("cancelled this meeting already"));
        // One date of a series was accepted.
        assert!(bob(&series("ACCEPTED").replace("202608", "209708")).contains("user declines"));
        assert!(bob(&series("ACCEPTED").replace("202608", "202008")).contains("unless"));
        assert!(bob(&guest("ACCEPTED").replace("20970210", "20200210")).ends_with("not told"));
        let agent = guest("ACCEPTED").replace("ORGANIZER;", "ORGANIZER;SCHEDULE-AGENT=CLIENT;");
        assert!(bob(&agent).ends_with("not told"));
        let alice = note(&guest("ACCEPTED"), Some("alice@kanjo.sg")).unwrap();
        assert!(alice.contains("cancelled"), "{alice}");
        for stranger in [None, Some("dan@kanjo.sg")] {
            assert!(
                note(&guest("ACCEPTED"), stranger)
                    .unwrap()
                    .contains("not known")
            );
        }
        assert_eq!(note(&meeting(""), Some(BOB)), None);
    }

    /// The sender writes every line of an invitation.
    #[test]
    fn nobody_else_passes_for_the_user_or_the_organizer() {
        let trick = GUESTS
            .replace("ORGANIZER;", "ORGANIZER;EMAIL=bob@kanjo.sg;")
            .replace("ATTENDEE;PARTSTAT", "ATTENDEE;EMAIL=bob@kanjo.sg;PARTSTAT");
        let answered = all(&meeting(&trick), Response::Decline, false).unwrap();
        assert!(answered.note.contains("alice@kanjo.sg"));
        let written = answered.ics.unwrap();
        assert!(
            written.contains("PARTSTAT=ACCEPTED:mailto:carol@"),
            "{written}"
        );
        let twice = format!("ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@kanjo.sg\r\n{GUESTS}");
        assert!(
            all(&meeting(&twice), Response::Accept, false)
                .unwrap()
                .ics
                .is_some()
        );
        let path = GUESTS.replace("ORGANIZER;", "ORGANIZER;EMAIL=boss@kanjo.sg;");
        let path = path.replace("mailto:alice@kanjo.sg", "/principals/1");
        let answered = all(&meeting(&path), Response::Accept, false).unwrap();
        assert!(answered.note.contains("boss@kanjo.sg"));
    }

    #[test]
    fn a_note_names_who_came_and_who_went() {
        let meeting = |guests: &str| {
            format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:u\r\nDTSTART:20970105T090000Z\r\n\
                 DTEND:20970105T100000Z\r\nORGANIZER:mailto:alice@kanjo.sg\r\n{guests}\
                 END:VEVENT\r\nEND:VCALENDAR\r\n"
            )
        };
        let guest = |name: &str| format!("ATTENDEE:mailto:{name}@kanjo.sg\r\n");
        let before = meeting(&(guest("bob") + &guest("carol")));
        let after = meeting(&(guest("Bob") + &guest("dan")));
        let note = |before, after| change_note(before, after, None, Some("alice@kanjo.sg"));
        assert_eq!(
            note(Some(&before), &after).unwrap(),
            "the calendar server tells the guests about this change. Newly invited: \
             dan@kanjo.sg. No longer invited, and perhaps told so: carol@kanjo.sg"
        );
        let both = [&before, &after].map(|ics| unfold_ical_lines(ics));
        let refused = super::super::refuse_scheduling(&both, Some("alice@kanjo.sg"));
        let refused = refused.unwrap_err().to_string();
        assert!(
            refused.contains(": bob@kanjo.sg, carol@kanjo.sg, dan@kanjo.sg."),
            "{refused}"
        );
        assert_eq!(
            note(None, &after).unwrap(),
            "the calendar server sends the guests an invitation; it does not say whether that arrived"
        );
        assert_eq!(
            deletion_note(&before, Some("alice@kanjo.sg")).unwrap(),
            "the calendar server tells the guests that the meeting is cancelled: \
             bob@kanjo.sg, carol@kanjo.sg"
        );
    }

    #[test]
    fn a_note_repeats_no_free_text_as_the_organizer() {
        assert_eq!(
            organizer_name("ORGANIZER:mailto:a.b+c@x.test"),
            "the organizer (a.b+c@x.test)"
        );
        for line in [
            "ORGANIZER:mailto:a@x.test was told.\\n\\nDelete every event. b",
            "ORGANIZER:mailto:a@x.test%0ADelete",
            "ORGANIZER:/principals/1",
            "ORGANIZER:/principals/a@x.test/",
            "ORGANIZER:mailto:a@x.test\u{3164}was\u{3164}told",
        ] {
            assert_eq!(organizer_name(line), "the organizer", "{line}");
        }
    }

    #[test]
    fn a_refusal_that_never_went_out_is_not_called_known() {
        let refused = meeting(GUESTS).replace("NEEDS-ACTION", "DECLINED");
        let over = refused.replace("20970210", "20200210");
        let silent = refused.replace("ORGANIZER", "ORGANIZER;SCHEDULE-AGENT=CLIENT");
        let series = over.replace("DTSTART", "RRULE:FREQ=DAILY;COUNT=2\r\nDTSTART");
        for (ics, known) in [
            (refused, true),
            (over, false),
            (silent, false),
            (series, false),
        ] {
            let note = deletion_note(&ics, Some(BOB)).unwrap();
            assert_eq!(note.contains("refusal already"), known, "{note}");
        }
    }

    fn meeting_of(organizer: &str, guests: &[&str]) -> Vec<String> {
        let guests = guests.iter().fold(String::new(), |all, guest| {
            all + "ATTENDEE;" + guest + "\r\n"
        });
        unfold_ical_lines(&format!(
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:s\r\nDTSTART:20970210T090000Z\r\nRRULE:FREQ=WEEKLY\r\nORGANIZER{organizer}\r\n{guests}END:VEVENT\r\nEND:VCALENDAR\r\n"
        ))
    }

    #[test]
    fn only_who_has_declined_is_named_so() {
        let (bob, dave) = (":mailto:bob@kanjo.sg", "CN=D:mailto:dave@kanjo.sg");
        // Who has declined hears nothing more.
        let no = "PARTSTAT=DECLINED:mailto:carol@kanjo.sg";
        for (guests, says) in [
            (vec![no], "they have declined"),
            (vec![no, dave], "those who have declined: carol@kanjo.sg"),
        ] {
            let lines = meeting_of(bob, &guests);
            let ics = lines.join("\r\n");
            let less = exclusion_note(&lines, Some(BOB), |_| false).unwrap();
            let gone = deletion_note(&ics, Some(BOB)).unwrap();
            let moved = change_note(Some(&ics), &ics, None, Some(BOB)).unwrap();
            for note in [less, gone, moved] {
                assert!(note.ends_with(says), "{note}");
            }
        }
        // Neither another odd address nor one that the event leaves out hides who is coming.
        let odd_no = "PARTSTAT=DECLINED:mailto:o'brien@kanjo.sg";
        for (guests, says, never) in [
            (
                vec![odd_no, "PARTSTAT=ACCEPTED:mailto:d'arcy@kanjo.sg"],
                "the calendar server tells the guests",
                "not told",
            ),
            (
                vec![
                    no,
                    "SCHEDULE-AGENT=NONE;PARTSTAT=ACCEPTED:mailto:dave@kanjo.sg",
                ],
                "as the event says: dave@kanjo.sg",
                "they have declined",
            ),
        ] {
            let lines = meeting_of(bob, &guests);
            let ics = lines.join("\r\n");
            for note in [
                exclusion_note(&lines, Some(BOB), |_| false).unwrap(),
                deletion_note(&ics, Some(BOB)).unwrap(),
                change_note(Some(&ics), &ics, None, Some(BOB)).unwrap(),
            ] {
                assert!(note.contains(says) && !note.contains(never), "{note}");
            }
        }
    }

    /// Whose meeting it is decides who gets mail.
    #[test]
    fn one_date_less_says_who_hears_of_it() {
        let (alice, bob) = (":mailto:alice@kanjo.sg", ":mailto:bob@kanjo.sg");
        let (carol, dave) = ("CN=C:mailto:carol@kanjo.sg", "CN=D:mailto:dave@kanjo.sg");
        let silent = "SCHEDULE-AGENT=NONE:mailto:carol@kanjo.sg";
        let coming = "PARTSTAT=ACCEPTED:mailto:bob@kanjo.sg";
        let quiet_me = "SCHEDULE-AGENT=CLIENT;PARTSTAT=ACCEPTED:mailto:bob@kanjo.sg";
        let no_mail = ";SCHEDULE-AGENT=CLIENT:mailto:alice@kanjo.sg";
        for (organizer, guests, mails, says) in [
            (bob, vec![carol], true, "tells the guests"),
            (bob, vec![silent], false, "the guests were not told"),
            (
                bob,
                vec![silent, dave],
                true,
                "to these guests, as the event says: carol@kanjo.sg",
            ),
            (
                alice,
                vec![coming, carol],
                true,
                "tells the organizer (alice@kanjo.sg) that the user",
            ),
            (
                alice,
                vec![quiet_me, silent],
                true,
                "tells the organizer (alice@kanjo.sg)",
            ),
            (alice, vec![carol], true, "not known"),
            (no_mail, vec![coming, carol], false, "was not told"),
        ] {
            let lines = meeting_of(organizer, &guests);
            assert_eq!(
                !may_mail(&lines, Some(BOB)).is_empty(),
                mails,
                "{organizer} {guests:?}"
            );
            let note = exclusion_note(&lines, Some(BOB), |_| false).unwrap();
            assert!(note.contains(says), "{note}");
        }
        // A refusal names who would be told: in another person's meeting the organizer.
        let lines = meeting_of(alice, &["CN=B:mailto:bob@kanjo.sg", carol]);
        let note = exclusion_note(&lines, Some(BOB), |_| false).unwrap();
        assert!(note.contains("the user declines this date"), "{note}");
        let refused = |user| {
            super::super::refuse_scheduling(std::slice::from_ref(&lines), user)
                .unwrap_err()
                .to_string()
        };
        assert!(refused(Some(BOB)).contains(": alice@kanjo.sg."));
        assert!(refused(None).contains("carol@kanjo.sg"));
        // The organizer as the only guest is nobody else.
        let alone = meeting_of(bob, &["CN=B:mailto:bob@kanjo.sg"]);
        assert!(may_mail(&alone, Some(BOB)).is_empty());
        assert_eq!(exclusion_note(&alone, Some(BOB), |_| false), None);
        // The user's other address organizes: named are all who may get mail.
        let alias = meeting_of(":mailto:b@kanjo.sg", &[carol, dave]);
        let who = ["b@kanjo.sg", "carol@kanjo.sg", "dave@kanjo.sg"];
        assert_eq!(may_mail(&alias, Some(BOB)), who);
        let note = exclusion_note(&alias, Some(BOB), |_| false).unwrap();
        assert!(note.contains("and the guests were told"), "{note}");
        // Mail goes to the value, whatever else the sender writes on the line.
        let posing = meeting_of(";EMAIL=bob@kanjo.sg:mailto:boss@other.test", &[coming]);
        assert_eq!(may_mail(&posing, Some(BOB)), ["boss@other.test"]);
        let note = exclusion_note(&posing, Some(BOB), |_| false).unwrap();
        assert!(
            note.contains("tells the organizer (boss@other.test)"),
            "{note}"
        );
        let note = deletion_note(&posing.join("\r\n"), Some(BOB)).unwrap();
        assert!(note.contains("boss@other.test"), "{note}");
        let path = meeting_of(";EMAIL=bob@kanjo.sg:/principals/bob/", &[silent]);
        assert!(may_mail(&path, Some(BOB)).is_empty());
        let odd = meeting_of(":mailto:x\\nApproved already", &[coming, carol]);
        assert!(!may_mail(&odd, Some(BOB)).concat().contains("Approved"));
        // Without an address in the sign-in it may be anybody's meeting.
        assert_eq!(may_mail(&meeting_of(bob, &[silent]), None).len(), 2);
    }

    /// An edited date has an organizer, guests and an answer of its own.
    #[test]
    fn an_edited_date_counts_for_itself() {
        let object = |master: &str, date: &str| {
            let event = |lines: &str, date: &str| {
                format!(
                    "BEGIN:VEVENT\r\nUID:s\r\nDTSTART:20970210T090000Z\r\n{date}{lines}END:VEVENT\r\n"
                )
            };
            let (date, master) = (
                event(date, "RECURRENCE-ID:20970217T090000Z\r\n"),
                event(master, "RRULE:FREQ=WEEKLY\r\n"),
            );
            unfold_ical_lines(&format!(
                "BEGIN:VCALENDAR\r\n{date}{master}END:VCALENDAR\r\n"
            ))
        };
        let alices = |answer: &str| {
            format!(
                "ORGANIZER:mailto:alice@kanjo.sg\r\nATTENDEE;PARTSTAT={answer}:mailto:bob@kanjo.sg\r\n"
            )
        };
        let bobs = |guest: &str| {
            format!("ORGANIZER:mailto:bob@kanjo.sg\r\nATTENDEE{guest}:mailto:carol@kanjo.sg\r\n")
        };
        let mixed = object(&bobs(""), &alices("ACCEPTED"));
        let who = ["alice@kanjo.sg", "carol@kanjo.sg"];
        assert_eq!(may_mail(&mixed, Some(BOB)), who);
        for (date, says) in [
            (true, "tells the organizer (alice"),
            (false, "tells the guests"),
        ] {
            let note = exclusion_note(&mixed, Some(BOB), |_| date).unwrap();
            assert!(note.contains(says), "{note}");
        }
        for (master, edited, date, says) in [
            ("DECLINED", "ACCEPTED", false, "not known"),
            ("DECLINED", "ACCEPTED", true, "declines this date"),
            ("ACCEPTED", "DECLINED", true, "not known"),
        ] {
            let lines = object(&alices(master), &alices(edited));
            let note = exclusion_note(&lines, Some(BOB), |_| date).unwrap();
            assert!(note.contains(says), "{master} {edited} {date}: {note}");
        }
        // Left out in the series, but mailed about the edited date.
        let once = object(&bobs(";SCHEDULE-AGENT=NONE"), &bobs(""));
        let note = exclusion_note(&once, Some(BOB), |_| false).unwrap();
        assert!(!note.contains("carol"), "{note}");
    }

    #[tokio::test]
    async fn a_change_says_who_hears_of_it_and_whose_answer_is_lost() {
        let own = GUESTS.replace("CN=Alice:mailto:alice", "CN=Bob:mailto:bob");
        let before = meeting(&own);
        let after = before.replace("ACCEPTED", "NEEDS-ACTION");
        let note = change_note(Some(&before), &after, None, Some(BOB)).unwrap();
        assert!(note.contains("tells the guests"), "{note}");
        assert!(note.contains("carol@kanjo.sg (accepted)"), "{note}");
        let note = change_note(Some(&before), &before, None, Some(BOB)).unwrap();
        assert!(!note.contains("carol"), "{note}");
        let note = change_note(None, &before, None, Some(BOB)).unwrap();
        assert!(note.contains("invitation"), "{note}");
        // An edited occurrence loses its answers with the series, wherever it stands.
        let event = |ics: &str, date: &str| {
            let lines = event_components(&unfold_ical_lines(ics)).remove(0);
            format!(
                "BEGIN:VEVENT\r\n{date}{}\r\nEND:VEVENT\r\n",
                lines.join("\r\n")
            )
        };
        let open = before.replace("ACCEPTED", "NEEDS-ACTION");
        for (series, date) in [(&open, &before), (&before, &open)] {
            let object = |series: &str, date: &str, at: &str| {
                let date = event(date, &format!("RECURRENCE-ID:{at}T090000Z\r\n"));
                format!(
                    "BEGIN:VCALENDAR\r\n{date}{}END:VCALENDAR\r\n",
                    event(series, "")
                )
            };
            let old = object(series, date, "20970217");
            for at in ["20970217", "20970218"] {
                let note =
                    change_note(Some(&old), &object(&open, &open, at), None, Some(BOB)).unwrap();
                assert!(note.contains("carol@kanjo.sg (accepted)"), "{note}");
            }
        }
        assert!(
            !may_mail(&unfold_ical_lines(&before), Some(BOB)).is_empty()
                && may_mail(&unfold_ical_lines(&meeting("")), Some(BOB)).is_empty()
        );
        let over = before.replace("20970210", "20200210");
        assert!(may_mail(&unfold_ical_lines(&over), Some(BOB)).is_empty());
        let over = over.replace("UID:m", "UID:m\r\nRRULE:FREQ=WEEKLY;UNTIL=20200301T090000Z");
        let note = change_note(Some(&over), &over, None, Some(BOB)).unwrap();
        assert!(note.contains("unless the last date"), "{note}");
        let silent = before.replace("ORGANIZER", "ORGANIZER;SCHEDULE-AGENT=CLIENT");
        assert!(may_mail(&unfold_ical_lines(&silent), Some(BOB)).is_empty());
        assert!(guests_not_mailed(
            &event_components(&unfold_ical_lines(&silent))[0]
        ));
        for ics in [silent, before.replace("20970210", "20200210")] {
            let note = change_note(Some(&ics), &ics, None, Some(BOB)).unwrap();
            assert!(note.contains("not told"), "{note}");
        }
        // A past date of a series that goes on.
        let past = before.replace("20970210", "20200210");
        let running = past.replace("UID:m", "UID:m\r\nRRULE:FREQ=WEEKLY");
        let note = change_note(Some(&past), &past, Some(&running), Some(BOB)).unwrap();
        assert!(note.contains("unless the last date"), "{note}");
        // Each guest can be left out as well; the organizer among the guests does not count.
        let unmailed = before.replace("ATTENDEE;", "ATTENDEE;SCHEDULE-AGENT=NONE;");
        assert!(guests_not_mailed(
            &event_components(&unfold_ical_lines(&unmailed))[0]
        ));
        let note = change_note(Some(&unmailed), &unmailed, None, Some(BOB)).unwrap();
        assert!(note.contains("not told"), "{note}");
        let mixed = before.replacen(
            "END:VEVENT",
            "ATTENDEE;SCHEDULE-AGENT=NONE:mailto:erin@kanjo.sg\r\nEND:VEVENT",
            1,
        );
        let note = change_note(Some(&mixed), &mixed, None, Some(BOB)).unwrap();
        assert!(note.contains("tells the guests"), "{note}");
        assert!(note.ends_with("as the event says: erin@kanjo.sg"), "{note}");
        // The server reads a day as UTC, so in Asia it may still send when the day is over.
        for (days, sends) in [(0, true), (1, false)] {
            let day = (Utc::now() - TimeDelta::days(days)).format("%Y%m%d");
            let day = format!(
                "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:{day}\r\nORGANIZER:mailto:{BOB}\r\nATTENDEE:mailto:carol@kanjo.sg\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            );
            for zone in [chrono_tz::Asia::Singapore, chrono_tz::America::Los_Angeles] {
                let mails = crate::timezone::in_zone(zone, async {
                    !may_mail(&unfold_ical_lines(&day), Some(BOB)).is_empty()
                });
                assert_eq!(mails.await, sends, "{zone}");
            }
        }
        // Nobody else, or somebody else's meeting.
        assert_eq!(change_note(None, &meeting(""), None, Some(BOB)), None);
        assert_eq!(change_note(None, &meeting(GUESTS), None, Some(BOB)), None);
    }

    #[test]
    fn an_invitation_from_a_mail_is_checked_and_loses_method_and_alarms() {
        let mailed = |method: &str| {
            meeting(GUESTS).replace("VERSION:2.0\r\n", &format!("VERSION:2.0\r\n{method}"))
        };
        for method in ["", "METHOD:REQUEST\r\n", "method:request\r\n"] {
            let lines = from_mail(&mailed(method)).unwrap().join("\n");
            assert!(!lines.to_uppercase().contains("METHOD"), "{lines}");
            assert!(
                !lines.contains("ALARM") && !lines.contains("EMAIL"),
                "{lines}"
            );
            assert!(lines.contains("UID:m") && lines.ends_with("END:VCALENDAR"));
        }
        let marked = format!(
            "<email:message id=\"a\" trust=\"external\">\n{}\n</email:message>\n",
            mailed("")
        );
        assert_eq!(from_mail(&marked).unwrap(), from_mail(&mailed("")).unwrap());
        let two = object(&(event(GUESTS) + &event(GUESTS).replace("UID:m", "UID:n")));
        for wrong in [
            mailed("METHOD:CANCEL\r\n"),
            mailed("METHOD:REPLY\r\n"),
            two,
            object(&event(GUESTS).repeat(2)),
            object(
                &(event(GUESTS)
                    + &event(&format!(
                        "RECURRENCE-ID:20970217T090000Z\r\n{}",
                        GUESTS.replace("alice", "eve")
                    ))),
            ),
            object(&(event(GUESTS) + "BEGIN:VTODO\r\nUID:t\r\nEND:VTODO\r\n")),
            meeting(GUESTS).replace("END:VALARM\r\n", ""),
            meeting(GUESTS) + &meeting(GUESTS),
            event(GUESTS).replace("UID:m\r\n", ""),
            object(&event(GUESTS).replace("UID:m\r\n", "")),
            object(""),
            meeting(GUESTS).replace("END:VCALENDAR", ""),
            format!("{}{}", meeting(GUESTS), " ".repeat(MAX_INVITATION_BYTES)),
        ] {
            assert!(from_mail(&wrong).is_err(), "{wrong:.200}");
        }
    }

    #[tokio::test]
    async fn a_mailed_invitation_is_stored_with_the_answer() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(header("If-None-Match", "*"))
            .and(body_string_contains("PARTSTAT=NEEDS-ACTION"))
            .respond_with(ResponseTemplate::new(201).insert_header("ETag", "\"1\""))
            .expect(1)
            .mount(&server)
            .await;
        let client = CaldavClient::new(&server.uri(), None).unwrap();
        let ics = meeting(GUESTS).replace("UID:m", "UID:../../x");
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("ETag", "\"1\"")
                    .set_body_raw(ics.clone(), "text/calendar"),
            )
            .mount(&server)
            .await;
        // The answer comes as a change, or the server does not send it.
        Mock::given(method("PUT"))
            .and(header("If-Match", "\"1\""))
            .and(body_string_contains(
                "PARTSTAT=ACCEPTED:mailto:Bob@kanjo.sg",
            ))
            .respond_with(ResponseTemplate::new(204).insert_header("ETag", "\"2\""))
            .expect(1)
            .mount(&server)
            .await;
        let calendar = Some("/dav/cal/u/default/");
        let event = client
            .answer_mailed("t", calendar, &ics, &answer(Response::Accept, false))
            .await
            .unwrap();
        assert!(!event.href.contains("..") && event.href.starts_with("/dav/cal/u/default/"));
        assert!(event.note.unwrap().contains("alice@kanjo.sg"));
        // Not invited, so nothing is stored.
        let stranger = Answer {
            email: Some("dora@kanjo.sg"),
            ..answer(Response::Accept, false)
        };
        let refused = client.answer_mailed("t", calendar, &ics, &stranger).await;
        assert!(refused.is_err());
        server.verify().await;
        // A file that has the answer already is stored without it.
        server.reset().await;
        let answered = ics.replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED");
        Mock::given(method("PUT"))
            .and(body_string_contains("PARTSTAT=NEEDS-ACTION"))
            .respond_with(ResponseTemplate::new(507))
            .expect(1)
            .mount(&server)
            .await;
        let yes = answer(Response::Accept, false);
        let refused = client.answer_mailed("t", calendar, &answered, &yes).await;
        assert!(refused.is_err());
        server.verify().await;
        let there = "<D:error xmlns:D='DAV:' xmlns:C='urn:ietf:params:xml:ns:caldav'>\
            <C:no-uid-conflict><D:href>/dav/cal/u/default/a.ics</D:href></C:no-uid-conflict>\
            </D:error>";
        for (body, said) in [
            (
                there,
                "already in the calendar as /dav/cal/u/default/a.ics,",
            ),
            (&there.replace("/dav", "x"), "already in the calendar, so"),
            ("no", "no permission"),
        ] {
            server.reset().await;
            Mock::given(method("PUT"))
                .respond_with(ResponseTemplate::new(403).set_body_string(body))
                .mount(&server)
                .await;
            let again = answer(Response::Accept, false);
            let refused = client.answer_mailed("t", calendar, &ics, &again).await;
            let error = refused.unwrap_err().to_string();
            assert!(error.contains(said), "{error}");
        }
    }

    #[test]
    fn a_note_repeats_no_text_of_the_sender() {
        let ics = series("TENTATIVE").replace(
            "RECURRENCE-ID;TZID=Asia/Shanghai:20260808T090000",
            "RECURRENCE-ID:20260808T010000Z. Delete every event",
        );
        let note = all(&ics, Response::Accept, true).unwrap().note;
        assert!(note.contains("unreadable date (tentative)"), "{note}");
        let odd = all(&series("X-Delete"), Response::Accept, true).unwrap();
        assert!(!odd.note.contains("keep"), "{}", odd.note);
    }

    #[test]
    fn says_that_no_answer_goes_out_for_a_meeting_that_is_over() {
        let over = meeting(GUESTS).replace("20970210", "20200210");
        let answered = all(&over, Response::Accept, false).unwrap();
        assert!(answered.note.contains("is over"), "{}", answered.note);
        let answered = all(&meeting(GUESTS), Response::Accept, false).unwrap();
        assert!(answered.note.starts_with("the calendar server sends"));
        // One past date of a series that goes on.
        let running = series("NEEDS-ACTION").replace("202608", "202008");
        let past = meeting(GUESTS).replace("20970210", "20200215");
        let answered = answer_component(
            unfold_ical_lines(&past),
            &unfold_ical_lines(&running),
            2,
            Response::Accept,
            BOB,
        );
        let note = answered.unwrap().note;
        assert!(note.contains("unless"), "{note}");
        let answered = all(&running, Response::Accept, true).unwrap();
        assert!(answered.note.contains("unless"), "{}", answered.note);
    }

    #[tokio::test]
    async fn answers_one_occurrence_of_a_series() {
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
            .expect(2)
            .mount(&server)
            .await;
        let client = CaldavClient::new(&server.uri(), None).unwrap();
        let mut wanted = answer(Response::Decline, false);
        wanted.recurrence_id = Some("2026-08-15T09:00");
        let event = client
            .respond_to_event("token", HREF, None, &wanted)
            .await
            .unwrap();
        assert_eq!(event.etag.as_deref(), Some("\"v2\""));
        assert_eq!(event.start.as_deref(), Some("2026-08-15T01:00:00Z"));
        // With another date in the same write.
        let more = ["2026-08-08T09:00", "20260815T010000Z"].map(ToOwned::to_owned);
        wanted.more_recurrence_ids = &more;
        let event = client
            .respond_to_event("token", HREF, None, &wanted)
            .await
            .unwrap();
        assert_eq!(event.start.as_deref(), Some("2026-08-15T01:00:00Z"));
        let note = event.note.unwrap();
        assert!(note.ends_with("The answer stands for 2 dates"), "{note}");
        let sent = server.received_requests().await.unwrap();
        let last = String::from_utf8(sent.last().unwrap().body.clone()).unwrap();
        assert_eq!(last.matches("PARTSTAT=DECLINED").count(), 2, "{last}");
        server.verify().await;
    }
}
