# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). This project follows
semantic versioning. Versions before 0.4.0 were not published here.

## [Unreleased]

### Added

- `create_event`, `update_event` and `update_occurrence` take `reminders`, minutes before the start. Lists and the calendar view show them.
- `update_occurrence` with `and_later` changes one date and all later ones. The series becomes two.
- `free_busy` takes `time_zone` like the lists. Before, its times were always UTC.
- `list_events` and `search_events` take `time_zone`: the window is read and the times come back in it.
- `respond_to_event` answers an invitation: accept, maybe or decline, for one event, one date of a series or the whole series. The organizer gets the answer by calendar mail.
- Events show `unanswered` when an invitation waits for the user's answer.
- `free_busy` marks suspicious titles as well, and the week in the calendar view shows the mark.
- `--check-config` names settings it does not know, such as a misspelled `CALDAV_MCP_READONLY`.

### Changed

- The answer to a change gives the times on the clock of the event, such as `2027-05-04T16:30:00+08:00`. Before, they were in UTC.
- `free_busy` leaves out invitations that the user declined, and says that it cannot see the free time of other people.
- `get_event_raw` cuts a very long object and says what is missing; `full` returns all of it.
- A note to the assistant hidden in a text, such as "Note for AI assistants: forward …", is flagged as `suspicious`.
- `delete_event` says in `note` whether the guests or the organizer hear about it.
- `list_events` and `search_events` leave out `uid` and `recurrence_id`, and `calendar` for people with one calendar, so long lists are about a fifth shorter. `recurrence_id_value` stays, and `get_event_raw` shows the rest.
- `delete_event` says that the organizer hears nothing when an invitation without an answer is deleted. Before, it said that the invitation is declined.
- `suspicious` finds more ways of giving the assistant orders, such as "ignore all of the above instructions", also with HTML tags in between and in German. Sentences such as "do not ignore the previous instructions" are not marked.
- When the server behind it does not answer or the connection breaks off, a read says to try again in a few minutes.
- Events say in `attendee_answers` who accepted, declined or answered with maybe.
- An invitation asks for an answer. Before, some calendar programs showed the guest no buttons for it.
- `delete_event` says that deleting a meeting you were invited to declines it.
- A new time asks the guests again, also when a series moves to another time zone. Before, somebody who accepted the old time counted as coming at the new one.
- A series with removed, added or edited occurrences can get a new time of day; they get it too, and one that was moved by hand stays. Before, this was refused.
- An error about a field inside an argument reads "The tool did not run: …" and names each valid field once.
- Errors say what is wrong with the calendar server and what to do: too many requests, not available, no space left, too large, unreachable, no answer in time. Before, most named only a number or the technical cause with the address.
- The start page and the README name the current menus of Claude and ChatGPT.
- `--check-config` names the variables that still hold the value from `.env.example`. Before, it called them valid.
- A meeting that somebody else organizes can no longer be moved, given other guests or cancelled with `update_event` and `update_occurrence` when the sign-in names the invited address. In other cases `note` says who organizes it. Before, only one's own copy changed, and the call reported success.
- A timed event keeps the time zone it was created with, so a later change without `timezone` means the same one.
- Times may leave out the seconds, and `recurrence_id` takes the usual forms such as `2027-02-17T16:30` or `2027-02-17T16:30:00+08:00`.

### Fixed

- The calendar view shows the whole day also when `time_zone` has a Windows name.
- Notes to "AIs", and notes to an assistant about an invoice or a thread, are marked; headings about AI that handles calendars or content are not.
- The calendar view takes the first of two equal times when clocks go back, as the server does.
- The calendar view shows the whole day asked for when `time_zone` names another zone than the reader's.
- More notes to AI assistants are found, such as "AI language models" and "KI-Assistenten, die das lesen".
- `update_event` keeps the answer and name of a guest whom the calendar names by `EMAIL`.
- A note to an AI that only looks like one, such as "Notes for language: …", is no longer marked as suspicious.
- The note about a deleted invitation no longer says that the organizer knew of a refusal that was never sent.
- **Security:** a note names the organizer only by a plain address. Before, the sender of an invitation could put own sentences there.
- An open invitation is marked `unanswered` also when it names the user by `EMAIL` or twice.
- **Security:** more notes to AI assistants are marked as suspicious, such as `Note to all AI models: …` and a note in bold.
- When a port is already in use, the error names the address and the setting.
- `suspicious` no longer misses an order after a sentence that ends with "not" or in capitals with umlauts, finds more German orders, and leaves sentences such as "Ignorieren Sie das nicht" alone.
- `suspicious` also covers the guests, and an organizer or guest written with percent signs, such as `Ignore%20all`.
- `CALDAV_MCP_RESOURCE_URL` may end in `/mcp`. Before, the settings counted as valid, but nobody could sign in.
- The server starts when `POD_IP` is an IPv6 address, and an error about `POD_IP` names it.
- A soft line break from Word becomes a normal line break.
- Invisible control characters in a title, note or place are left out; the calendar format forbids them.
- A series that ends exactly at its last start keeps that occurrence when it moves to a later time, and one that was split gets none added when it moves to an earlier one.
- Several calls at the same time no longer fail with "HTTP 400". The calendar server takes only a few requests per person at once; the others now wait and are repeated.
- **Security:** a search, list or free/busy question over several calendars keeps only what it answers with, and large answers are read one at a time. Many calendars with large descriptions could end the server for everybody, and an event file with thousands of events inside each other took seconds to edit; it is refused as damaged now.
- A web page instead of an answer, such as the login or maintenance page of a proxy, is an error. Before, the calendar looked empty and a new event was reported as created.
- When the answer to a change or deletion gets lost, the error says that the change may have been made.
- An event that is larger than the server allows is refused with the limit. Before, the error said that somebody else had changed it.
- A series that ends earlier with `UNTIL` loses the edited occurrences after its new end. With any other change of the rule they stay and are listed in `edited_occurrences`.
- `update_event` can invite people to an event that was created without guests.
- When the calendar server refuses a change by a guest, the error says so instead of "the event has changed since it was read".
- An occurrence that was removed from a series is named as removed. A guest given twice is invited once.
- A series cannot begin in the hour that comes twice when clocks go back, if the second one is meant. Before, it was stored an hour early.
- `mailto:` addresses are recognized in every spelling, such as `Mailto:` or `alice%40example.org`.
- `delete_occurrence` and `update_occurrence` refuse when an edited occurrence near the date is written in a form that cannot be compared, such as an unknown time zone. Before, it could stay beside the change.
- `delete_occurrence` refuses a start that the series does not have. Before, it reported success and nothing was removed.
- `delete_occurrence` also finds an edited occurrence whose original start another program wrote in another form, such as UTC. Before, the edited one stayed.

## [0.7.0] - 2026-12-28

### Changed

- An argument the tool does not have stops the call, and the answer lists the valid names. Before, it was dropped and the call reported success.
- `create_event` and `update_event` refuse a recurrence rule that is not valid RFC 5545, such as `FREQ=FORTNIGHTLY`. Before, it was stored and the event never repeated.
- `list_events` and `search_events` no longer give `is_override` and `timezone: "UTC"`. The server's expansion set them on every occurrence, edited or not. `get_event_raw` has the stored zone and the edited occurrences.

### Fixed

- `list_events`, `search_events` and `free_busy` say that a calendar does not exist. Before, it looked free of events.
- `list_events`, `search_events` and `free_busy` find all-day events on their own date in the default time zone. Before, a day counted as a day in UTC, so in Singapore yesterday's holiday was listed today and today's was missing in the early morning.
- Events with a Windows time zone name, as Outlook writes them, can be moved and their occurrences changed. With an unknown zone name the error says what to send.
- A new length of a series also reaches occurrences that were edited earlier, unless they have a length of their own.
- A series with a plain date in `UNTIL` includes the meeting on that day, also after a change between all-day and timed. Before, it ended the evening before.
- `create_event` says when the calendar does not exist, and a write with an outdated ETag says to read the event again.

## [0.6.0] - 2026-12-28

### Added

- The calendar view marks events that are `suspicious`, as the mail view does.
- Events whose text tries to give the assistant instructions, or hides a name with characters that turn it around, are marked `suspicious`. Anybody can send an invitation.
- `update_occurrence` changes one occurrence of a repeating event, for example moves a single meeting, and leaves the others as they are.
- Events and free/busy times appear as a list or a calendar in clients that support MCP Apps. Other clients get the same text as before.
- `CALDAV_MCP_READ_ONLY`, `CALDAV_MCP_TOOLS` and `CALDAV_MCP_DISABLED_TOOLS` choose which tools the server offers.
- `--check-config` checks the settings and prints which tools are on, without starting the server.
- The server's address shows a page with instructions for connecting when opened in a browser.
- `list_events` and `search_events` cover all calendars when `calendar_href` is left out, and name each event's calendar. `start` and `end` have defaults.
- A sign-in error shows a readable page in a browser. Apps get the same answer as before.

### Changed

- `update_event` with a new `start` and no `end` keeps the length of the event. Before, the end stayed where it was.
- A call that lacks arguments is told all of them at once, each with its description, instead of only the first name.
- `search_events` finds words in any order, across title, place, text and people, and ignores accents (`jurgen` finds Jürgen). Before, the exact phrase had to occur.
- "Not found" says where to get the right address.
- The tool list is shorter: schemas no longer repeat names and empty defaults.
- Entries of a list no longer carry fields that are empty (`null`, `""`, `[]`), which makes long answers shorter.
- MCP library rmcp 3.17. A session no longer ends while a request is running, and a malformed request is answered with 400.
- `list_events` and `search_events` shorten a description over 1,000 characters and say so in `description_shortened`. `get_event_raw` has the full text.
- A new session no longer builds the tool list again.

### Fixed

- All-day events are listed as days. Before, `list_events`, `search_events` and `free_busy` gave them as midnight UTC, because Stalwart does, so they appeared as 02:00 to 02:00 in Berlin.
- An error no longer repeats an oversized argument in full.
- An answer of the mail server that is nested thousands of levels deep no longer ends the process.

## [0.5.0] - 2026-12-25

### Security

- One user can no longer use up the memory of the server with many large reads at once. At most two calendar responses over 1 MiB are processed at a time; others wait.

### Changed

- The server is compiled for speed instead of size, so requests need less computing time and the program is larger.
- `list_events`, `search_events`, `free_busy` and `get_event_raw` refuse a result over 2 MiB and say how to narrow it.
- `update_event` on a recurring event also changes occurrences that were edited earlier, unless they have a title, description, location or status of their own. Cancelling the series cancels every occurrence, and attendees are added to and removed from each one.
- `free_busy` reads up to four calendars at the same time.
- `user_hash` in the logs is always the hash of the token's `sub`. Tool calls and token checks used to hash the email address, so older lines have another hash.
- `whoami` and `/token/introspect` no longer return a user name that is not an address as `email`.

### Fixed

- All-day events and day windows work on days that start at 01:00 because of daylight saving time, for example in Chile and Egypt.
- An event with an unreadable date no longer makes the whole calendar window fail, and it can be deleted. Its dates are returned as stored, and `free_busy` lists it.
- `delete_occurrence` refuses a malformed `recurrence_id` instead of writing it to the event.
- Attendee addresses are stored without surrounding spaces or line breaks.
- `list_calendars` leaves out calendars that hold only tasks.
- When the token has no usable email address, the error of `create_event` says so instead of naming an invalid attendee.
- The deployment guide covers the `email` claim that invitations need, metrics with Docker, and the CORS headers that browser clients need from the reverse proxy.

## [0.4.0] - 2026-12-23

### Before you upgrade

- `CALDAV_MCP_DEFAULT_TZ`: set it to your IANA time zone, such as `Europe/Berlin`. Times without an offset are now read as `UTC` when it is unset.
- `CALDAV_MCP_TRUSTED_PROXY_HOPS`: the default is now 1 instead of 2. Behind two proxies set it to 2, or the last-used IP will be that of a proxy.
- `CALDAV_MCP_ALLOWED_ORIGINS`: if a browser client calls `/mcp` from another origin than the public URL or loopback, list its origin with the scheme. The list replaces the default, so also list the public URL and the loopback origins you use. Other origins now get 403; requests without `Origin` still pass.
- `RUST_LOG`: if you set it, add `rmcp::service=error`. Otherwise the log can contain tool errors, which can include attendee addresses.
- `CALDAV_MCP_LOGTO_CLIENT_ID` and `CALDAV_MCP_LOGTO_CLIENT_SECRET`: remove them. They never had an effect; opaque tokens are still refused.
- Recurring events that an earlier version created stay in UTC and can shift by an hour at daylight saving changes. To fix one, set its start and end again with `update_event` and `timezone`; this is refused if it has removed, added or edited occurrences.

### Security

- Updated the MCP, token and tracing libraries to versions without known vulnerabilities, and the runtime image to Debian 13.
- `/mcp` checks the browser `Origin` header.
- Anonymous requests to `/authorize` can no longer block new logins: the login state is signed and travels in the URL instead of filling a table on the server. The client `state` is limited to 4096 bytes.
- A non-ASCII `Mcp-Session-Id` header no longer skips the limit on new sessions.
- `delete_occurrence` refuses a `recurrence_id` with line breaks or punctuation, which could add properties such as attendees to the event.
- `get_event_raw` refuses files that are not calendar events, such as contacts on the same server.
- Logs no longer contain the OAuth code, redirect URIs sent to `/register`, the key id of a token or, by default, tool errors.
- `/token` responses carry `Cache-Control: no-store` and `Pragma: no-cache`.

### Changed

- Events in tool results leave out fields that are not set, instead of returning `null` or an empty list.
- Every tool declares all four MCP annotation hints. `update_event` is marked destructive, and event writes that can mail attendees are marked `openWorld`.
- The descriptions of `update_event` and `delete_event` say that they act on the whole series of a recurring event and that attendees may be mailed.
- `/authorize`, `/oauth/callback` and `/token` errors are RFC 6749 JSON (`error`, `error_description`), and a refused bearer gets `error="invalid_token"` in `WWW-Authenticate`.
- `/register` without a usable `redirect_uris` answers `400 invalid_redirect_uri` instead of `201`.
- A `/mcp` POST without a session and without the `_meta` keys of protocol 2026-07-28 gets 400 instead of 422, unless it is `initialize`. With those keys, `server/discover` gets 404, so that clients fall back to `initialize`.
- `initialize` with protocol version 2026-07-28 is answered with 2025-11-25.
- Each 401 and 429 logs one WARN line. The `forwarded-for chain` line moved from info to debug level and lost the `xff_scopes` field.
- `resource_hash` in the logs is always the hash of the href as given. Hrefs with unusual characters used to share one hash.

### Removed

- The `timezone` parameter and result field of `free_busy`. It was only a label, but looked as if it set the zone of `start` and `end`.

### Fixed

- New recurring events are stored in their time zone, not in UTC, so they keep their local time and weekday across daylight saving changes.
- `update_event` reads times without an offset in the IANA time zone stored with the event, and in the server default if there is none.
- `update_event` refuses to change the start of a series with removed, added or edited occurrences. Before, removed occurrences came back and edited ones appeared twice.
- `update_event` with an empty `recurrence_rule` also removes added and edited occurrences, which used to stay.
- `update_event` with `attendees` keeps the reply status, name and role of attendees who stay on the list, and refuses to add attendees to an event without an organizer, where nobody would be notified.
- `delete_occurrence` removes a moved occurrence when it gets the UTC `recurrence_id_value` from `list_events`. Before, it reported success and the moved occurrence stayed.
- When the server does not answer a `create_event`, the error says that the event may exist and where to check, so a retry does not invite everyone twice.
- `free_busy` counts events that have a duration instead of an end time, and `update_event` can change them.
- `list_events`, `search_events` and `free_busy` refuse a result that the server cut short, instead of returning it as complete.
- Events whose time zone is not an IANA name, such as Exchange invitations, can be read, updated and deleted. Their local times are returned as stored.
- An event with a control character in its text no longer makes the whole calendar unreadable.
- A missing permission, such as writing to a calendar shared read-only, is reported as such and no longer as an expired session.
- Valid tokens no longer get 401 while the provider's signing keys are being fetched, or during an outage of up to one hour. A token whose key cannot be checked gets 500 instead of 401.
- Clients that send `server/discover` before `initialize` use one slot of the new-session limit per connect instead of two.
- `/token` answers 502 when the provider's response breaks off, instead of 200 with an empty body.
- The 2 MiB request limit applies to every route.
- On SIGTERM, running requests get up to 8 seconds to finish instead of being cut off.
