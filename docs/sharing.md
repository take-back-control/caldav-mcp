# Delegate access: sharing, shared calendars and on-behalf invitations

This implements section 1 of the delegate spec for Stalwart (`caldav-mcp`; the
address-book half is in `carddav-mcp`): Julian owns the collections, Lucy is
his delegate, and her own login reads and writes them.

| Spec item | Tool | State |
|---|---|---|
| 1a. owner grants access | `share_collection` | implemented, with one deliberate deviation (below) |
| 1b. sharee sees shared collections | `list_calendars` | `owner`, `rights`, `shared` on each calendar; every home-set href is read |
| 1c. invitations on Julian's behalf | `create_event` `on_behalf_of` | implemented; the attendee-side rendering is **unverified** |
| 1d. Lucy's Logto login and mounts | none | operations; not in this repository |

Stalwart behaviour cited here was read from its source at `v0.16.19`, the
deployed tag on 2026-10-05. **Nothing here has been run against the live
server.**

## `share_collection` (1a)

Input: `collection_href` (a calendar the caller owns), `principal` (e-mail
address or `/dav/pal/<name>/`), optional `principal_href`, `rights`
(`read` | `read-write`), `remove`. Output: the collection's resulting ACL in
plain form, and `changed`.

`read` sends `DAV:read`. `read-write` sends `DAV:read`, `DAV:write`,
`DAV:write-content`, `DAV:bind`, `DAV:unbind`, as the spec asks. In Stalwart
`DAV:write` stores `Delete` as well as `RemoveItems`, so **a read-write grantee
can delete the calendar itself**, not only its events. Deleting events needs
`RemoveItems`, which only `DAV:write` grants, so the spec's done-criterion
(Lucy deletes her test event) needs it.

The tool is annotated non-read-only and destructive, so Hermes asks.

### Deviation: other ACEs are not kept, the change is refused instead

The spec says "keep every other ACE". Under Stalwart's semantics that is not
demonstrable, so the tool fails closed:

- `ACL` replaces the collection's whole list with the request body
  (`crates/dav/src/common/acl.rs`, `handle_acl_request`).
- Keeping another grantee therefore means restating their ACE as read back.
  The read-back names them `/dav/pal/<login name>/`, but the handler resolves
  a principal only as `/dav/pal/<e-mail>/` or `/dav/pal/_<id>/`
  (`validate_uri` -> `account_id_from_email`, which needs an `@`). On this
  server login names carry no `@`, so Stalwart would reject the whole request.
- Where a login name does resolve, the privileges read back are rendered by
  `current_user_privilege_set`, which has no spelling for several stored
  rights (`SchedulingInvite`, `ModifyItemsOwn`, ...). Re-sending them could
  silently change that grant, and a second read-back could not show it.

So if the collection carries **any** ACE other than the grantee's own
(another person, a broad principal, a deny, inverted, protected or inherited
entry), `share_collection` writes nothing and returns the entries it is
protecting. The only bodies it ever sends are one ACE for the grantee, or an
empty ACL when removing the grantee's sole entry.

After a write it reads the ACL back and requires exactly the grantee with
exactly the asked rights and nothing else. **On any mismatch it reports the
observed ACL and undoes nothing**: a cleanup would be a second whole-list
replacement and could remove an entry that appeared concurrently.

`ACL` takes no precondition header, so a change made between the tool's read
and its write cannot be detected. The window is narrow in practice: the gate
already required that nobody else holds an ACE, and only a holder of
`write-acl` (an ACE) or the owner can change the ACL, so the only party who
can race is the owner from another client.

### Who the grantee is

Stalwart resolves the ACE principal by e-mail address and reports it back by
login name, so the tool needs both:

1. With `principal` an address, it asks Stalwart for that address's principal
   and requires an `INDIVIDUAL`. Stalwart answers only if the owner has
   `sysAccountQuery`, or `allowDirectoryQueries` is on (default off).
2. Otherwise pass `principal_href` (Lucy's `whoami` reports it); the read-back
   is then checked against it.
3. With neither, it refuses before writing.

Removing works with the principal href alone.

## Shared calendars for the sharee (1b)

`list_calendars` now requests `DAV:owner` and `DAV:current-user-privilege-set`
for each calendar and returns:

- `owner`: principal href, for example `/dav/pal/julian/`
- `rights`: `owner`, `read`, `read-write`, `custom` or `none`
- `shared`: true when the owner is not the caller

It reads every href in `calendar-home-set`, not only the first, and lists each
calendar once. With Stalwart's assisted discovery on (its default), shared
calendars already appear inside Lucy's own home; with it off, Stalwart lists
one home per account and the first-href-only reading would have missed them.
Event tools accept these hrefs unchanged; none restricts an href beyond the
DAV origin.

## On-behalf invitations (1c)

On a calendar shared with the caller, an event **with attendees** needs one of:

- `on_behalf_of: "<owner's address>"`: written as
  `ORGANIZER;SENT-BY="mailto:<caller>":mailto:<owner>`;
- `organizer_as_self: true`: organized by the caller, as before.

Neither is guessed: the owner's address is not discoverable over DAV here
(`calendar-user-address-set` is `mailto:<login name>`; see `AGENTS.md`). Without
one, the tool refuses rather than inviting as the wrong person.

The result carries `scheduling.invitations_queued`, from the `Schedule-Tag`
header that Stalwart returns on a create exactly when it queued iTIP messages.
`false` comes with a warning. That is the case when the organizer address is
not one Stalwart counts as the owner's or the caller's: it then stores the
event and invites nobody, without an error.

If Stalwart refuses the organizer outright (`valid-organizer`), the tool
retries once with the caller as organizer and reports it in
`scheduling.organizer_fallback`. Nothing else triggers a retry.

Why the owner's address works at all, read from source: when Lucy writes into
Julian's calendar, Stalwart merges Julian's addresses into her scheduling
identity (`scheduling_account_info`), so the owner as organizer counts as
local and iTIP is generated.

**Unverified: what Nat receives.** Read from the source only: the iMIP mail is
`From: <Julian's display name> <julian@…>`, `Reply-To: julian@…`, no `Sender:`
header, and the attached iCalendar keeps `SENT-BY` on `ORGANIZER`
(`crates/services/src/task_manager/imip.rs`,
`crates/groupware/src/scheduling/itip.rs`). Whether Nat's client shows "Lucy
on behalf of Julian" depends on that client's `SENT-BY` support. Pinning this
needs one live test invite, which this task was not allowed to send.

Also unverified: an event whose only attendee is Julian himself. His address
is local to the acting identity, so Stalwart would not mail him.

## iCalendar parsing fix that came with it

`SENT-BY` is a quoted parameter containing a colon. The parser split content
lines at the first colon, so every on-behalf event would have been read with a
corrupted organizer, and `update_event`'s organizer carry-through with it.
Content lines are now split at the first colon outside double quotes
(RFC 5545 §3.1), and a `SENT-BY` value containing a quote is refused.

## Owner procedure

1. Julian, in his own session: `list_calendars`, pick the href.
2. Lucy, in hers: `whoami`, note `principal_href`.
3. Julian: `share_collection` with `collection_href`, `principal` = Lucy's
   address, `principal_href` = hers, `rights` = `read` or `read-write`. Read
   the returned ACL.
4. Lucy: `list_calendars` shows it with `shared: true` and her rights.
5. Rollback: Julian calls `share_collection` with `principal` = Lucy's
   principal href and `remove: true`. It succeeds only if Lucy's is the sole
   entry, and verifies the ACL is empty afterwards.

If a calendar is refused for carrying other entries, the tool does not offer a
way round that; manage it in a client that edits the full ACL, or remove the
other entries first.

## Prerequisites outside this repository

- Lucy's Logto account mapped to her Stalwart principal, and the
  `caldav-lucy` / `carddav-lucy` mounts (spec 1d).
- Either Julian holds `sysAccountQuery`, or `principal_href` is passed on
  every grant.
- Stalwart's assisted discovery may stay at its default; both modes are
  handled.
