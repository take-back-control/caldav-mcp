# Sharing a calendar or address book with a delegate

This is the owner-run procedure for giving one named person (the delegate)
access to **chosen** calendars and address books, and for taking it away again.
The worked example is the one it was written for: Julian owns the collections
and Lucy is the delegate. The same procedure covers CardDAV address books; the
`carddav-mcp` repository points here.

Sharing is done with `dav-share`, a small command in this repository
(`src/bin/dav-share.rs`). The MCP servers do not expose a share-management
tool, on purpose: they act as whoever presented the bearer, so a sharing tool
there would let any agent holding the owner's MCP session widen access to the
owner's data. Here the owner runs one command per collection, reads the exact
request, and writes it with `--apply` themselves.

> **Status.** Everything below about Stalwart's behaviour was read from the
> Stalwart source at `v0.16.19`, which is the deployed tag (read from the
> `stalwart-mail-0` pod spec on 2026-10-05), and was checked unchanged at
> `v0.16.25` for every file cited. **None of it has been run against the live
> server yet.** The first owner run is the measurement. A version cited here is
> a claim that expires when the deployment moves; re-check at the running tag
> before relying on it.

## Grant, discovery and configuration are three different things

| | What it is | Who does it | Where it lives |
|---|---|---|---|
| **Grant** | An access-control entry (ACE) on one of Julian's collections naming Lucy | Julian, with `dav-share` | Stalwart, on the collection |
| **Discovery** ("mount") | Whether Lucy's clients *list* the shared collection | Nobody; it follows from the grant | Stalwart's PROPFIND answers |
| **Configuration** | The MCP server and Lucy's MCP client | Already done; nothing per delegate | The deployment and Lucy's client |

**The grant is the only thing that changes.** Without it Stalwart answers 403
to Lucy for Julian's collections whatever any client does. With it, Stalwart
enforces exactly the rights in the ACE.

**Discovery needs no action, under one server setting.** Stalwart's WebDAV
`enableAssistedDiscovery` defaults to `true` (`crates/registry/src/schema/structs_impl.rs`).
With it on, a Depth 1 PROPFIND on Lucy's own home also returns every collection
shared *with* her, under the owner's path
(`crates/dav/src/common/propfind.rs`, the block commented "Assisted
discovery"). Both MCP servers list collections exactly that way and neither
filters by owner, so after the grant Lucy's `list_calendars` or
`list_address_books` includes Julian's collection with an href such as
`/dav/cal/julian/<id>/`, and every other tool accepts that href.

If assisted discovery is **off**, Stalwart instead puts several hrefs in
`calendar-home-set` / `addressbook-home-set`
(`crates/dav/src/principal/propfind.rs`, `build_home_set`). `caldav-mcp` reads
only the first of them, so shared calendars would not be listed; `carddav-mcp`
appends every href in that property into one string, so its discovery would
break outright. Both are read from the code, not measured. **Keep assisted
discovery on**; it is a prerequisite below.

**Configuration needs no change.** Lucy connects her own MCP client to the same
`caldav-mcp` / `carddav-mcp` URL and signs in as herself through Logto. Nothing
about Julian, Lucy or the shared collections is configured in either server.

## How Lucy's bearer reaches Stalwart

1. Lucy's MCP client completes OAuth with Logto and calls the MCP server with
   her access token.
2. The MCP server validates the JWT (issuer, audience, expiry, JWKS signature)
   and binds the MCP session to her `sub`.
3. Every tool call forwards **that same bearer, verbatim**, to Stalwart DAV.
   There is no service credential and no Basic fallback.
4. Stalwart maps the bearer to Lucy's account and checks the collection's ACL.
   Julian's collections are reachable only through the ACE `dav-share` wrote.

So Lucy's rights are her rights at Stalwart, and the MCP server adds nothing
to them. A grant change takes effect on her next request: Stalwart invalidates
the grantee's cached access token whenever an ACL changes
(`crates/common/src/sharing/acl.rs`, `refresh_archived_acls`). The MCP server
caches only the discovered home href per token, never collection contents or
rights.

## Least privilege: what each access level stores

`dav-share` offers two levels and nothing else. The mapping from WebDAV
privilege to stored right is Stalwart's (`crates/dav/src/common/acl.rs`,
`validate_and_map_aces`).

| `--access` | Sent | Stored | Lucy can | Lucy cannot |
|---|---|---|---|---|
| `read` | `DAV:read` | `Read`, `ReadItems` | list and read entries | create, change or delete anything |
| `read-write` | `DAV:read`, `DAV:write-content` | + `AddItems`, `Modify`, `ModifyItems` | create and edit entries; edit the collection's own properties (name, colour) | delete entries; delete the collection; change the ACL |

Deliberately **not offered**:

- `DAV:write`: the only way to grant deleting entries (`RemoveItems`), and it
  also grants `Delete` on the collection itself, so Lucy could remove the whole
  calendar. Deleting an event needs `RemoveItems`
  (`crates/dav/src/calendar/delete.rs`), so with `read-write` the
  `delete_event` and `delete_contact` tools answer 403 for Lucy.
  `delete_occurrence` is a `PUT` and does work.
- `DAV:write-acl`: stored as `Share`, which would let Lucy re-share Julian's
  collection with anyone.
- `DAV:all`: Stalwart refuses it as abstract anyway.
- Any principal other than one named person: `all`, `authenticated`,
  `unauthenticated`, `self`, `property`, groups and mailing lists.

Start with `read`. Move to `read-write` only for collections Lucy is meant to
maintain. With `read-write`, an event Lucy creates with attendees is a
scheduling object and Stalwart mails them; the iTIP pitfalls in `AGENTS.md`
apply to her as they do to Julian.

## Prerequisites (operations: Clark)

These are outside both repositories and must be done before Julian's first
run. Each is a blocker for a live run until it is done.

1. **Lucy has a Stalwart account** that her Logto identity maps to, and she can
   use `caldav-mcp` as herself. Her `whoami` reports her `principal_href`
   (for example `/dav/pal/lucy/`); `dav-share` needs it, plus her e-mail
   address.
2. **Julian has a way to obtain a bearer for his own account** that Stalwart's
   DAV listener accepts, meaning a token whose audience is the one
   `CALDAV_MCP_STALWART_AUDIENCE` names. **Nothing in these repositories
   provides that for a command-line tool today**: the MCP servers never hand a
   bearer out, and must not. Provide it through the IdP, for example a Logto
   native application for owner tooling with that audience, using the device or
   PKCE flow. Do **not** create an app password or a Basic credential for this;
   `dav-share` refuses both.
3. **Julian can read Lucy's principal.** Before writing, `dav-share` asks
   Stalwart who Lucy's e-mail address belongs to and refuses unless the answer
   is Lucy's principal and an `INDIVIDUAL`. Stalwart answers that for another
   account only if the caller has `sysAccountQuery`, or if `allowDirectoryQueries`
   is on and the caller has `davPrincipalList`
   (`crates/dav/src/common/propfind.rs`, the `Collection::Principal` arm).
   `allowDirectoryQueries` defaults to `false`. If Julian's account is the
   administrator it already has `sysAccountQuery`; otherwise choose
   deliberately, because enabling directory queries lets **every** user list
   principals.
4. **Assisted discovery stays on** (`enableAssistedDiscovery`, default `true`).
   Confirm it in Stalwart's WebDAV settings; see above for what breaks if not.
5. **Build `dav-share` from a reviewed commit.** It is not in the container
   image: `cargo build --release --locked --bin dav-share`.

The Stalwart management API is not used and need not be reachable; it answers
404 on every listener here. Sharing goes through the DAV listener the MCP
servers already use, with Julian's own bearer.

## Owner procedure

One invocation handles **one collection for one grantee**. Repeat it for each
collection; there is no "share everything" form.

### 1. Collect the inputs

- **Collection hrefs.** Julian runs `list_calendars` (and `list_address_books`
  in `carddav-mcp`) as himself and picks the hrefs, for example
  `/dav/cal/julian/work/` and `/dav/card/julian/family/`.
- **Lucy's principal href**, from Lucy's `whoami`: `/dav/pal/lucy/`.
- **Lucy's e-mail address**: `lucy@example.org`. Stalwart resolves an ACE
  principal only by e-mail address (`validate_uri` → `account_id_from_email`,
  which finds nothing without an `@`), but reports it back under the login
  name. That is why both are needed: the address goes in the request, the
  principal href is what the read-back is checked against.

### 2. Load the bearer without echoing or storing it

```sh
IFS= read -rs DAV_BEARER   # paste the token, press Enter; nothing is shown
```

Pass it on stdin with `--bearer-stdin`. `printf` is a shell builtin, so the
token never appears in a process argument list or in shell history:

```sh
printf '%s' "$DAV_BEARER" | ./target/release/dav-share grant ... --bearer-stdin
```

`DAV_SHARE_BEARER` in the environment also works, for a token inherited from a
wrapper. Giving both is refused. `dav-share` never prints the bearer, does not
follow redirects with it, and refuses input containing whitespace or `:`,
which is what a Basic credential or an app password typed by mistake looks
like.

### 3. Dry run (the default)

```sh
printf '%s' "$DAV_BEARER" | ./target/release/dav-share grant \
  --base-url https://dav.example.org \
  --kind calendar \
  --collection /dav/cal/julian/work/ \
  --grantee-principal /dav/pal/lucy/ \
  --grantee-email lucy@example.org \
  --access read \
  --bearer-stdin
```

It reads only, and prints the owner, the collection's current grant for Lucy,
the identity check, and the **complete** request body it would send:

```xml
<?xml version="1.0" encoding="utf-8"?>
<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>/dav/pal/lucy@example.org/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>
```

That body is the whole ACL the collection will hold. `ACL` replaces the entire
list (`handle_acl_request`), so nothing else on the collection survives it,
which is why the refusal rules below exist.

### 4. Apply

Run the same command with `--apply`. It writes, reads the ACL back, and
succeeds only if the collection then carries exactly one ACE, for
`/dav/pal/lucy/`, with exactly the rights asked for. If the read-back differs,
it **removes the grant again**, reports what it saw, and exits 1.

### 5. Verify, from both sides

```sh
printf '%s' "$DAV_BEARER" | ./target/release/dav-share verify \
  --base-url https://dav.example.org --kind calendar \
  --collection /dav/cal/julian/work/ --grantee-principal /dav/pal/lucy/ \
  --access read --bearer-stdin
```

Then Lucy, in her own MCP session: `list_calendars` shows Julian's collection,
`list_events` on its href returns events, and, for `read`, `create_event` on it
is refused with 403. A shared collection Lucy does **not** see while `verify`
passes points at discovery (prerequisite 4), not at the grant.

### 6. Address books

Identical, with `--kind addressbook` and a `/dav/card/julian/<id>/` href.
Lucy checks with `list_address_books` and `search_contacts` in `carddav-mcp`.

Finally `unset DAV_BEARER`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Dry run printed, change applied and verified, nothing to change, or `verify` matched |
| 1 | A request failed, or a read-back or `verify` did not match |
| 2 | Usage error; nothing was sent |
| 3 | Refused by a precondition; nothing was written |

## Rollback

```sh
printf '%s' "$DAV_BEARER" | ./target/release/dav-share revoke \
  --base-url https://dav.example.org --kind calendar \
  --collection /dav/cal/julian/work/ --grantee-principal /dav/pal/lucy/ \
  --bearer-stdin            # dry run; add --apply to write
```

`revoke` writes an empty ACL and verifies that Lucy then has no access. Lucy's
next request to that collection is refused. Entries she created stay in
Julian's collection; revoking access does not undo content.

If the command is unavailable, the same write by hand, keeping the token out of
the argument list by reading the header from stdin:

```sh
printf 'Authorization: Bearer %s\n' "$DAV_BEARER" | curl --fail-with-body \
  -H @- -H 'Content-Type: application/xml; charset=utf-8' \
  -X ACL --data-binary '<?xml version="1.0" encoding="utf-8"?><D:acl xmlns:D="DAV:"></D:acl>' \
  https://dav.example.org/dav/cal/julian/work/
```

This removes **every** ACE on that collection, not only Lucy's. `dav-share`
only ever manages collections whose sole grantee is the named one, so for
those the two are the same.

## What `dav-share` refuses

Each of these stops before anything is written, and each has a test that fails
if the check is removed:

- A bearer that is not the collection owner's: the path's owner segment and
  the collection's `DAV:owner` must both be the bearer's principal.
- A collection that is not of the named kind, or a path that is not exactly
  `/dav/cal|card/<owner>/<collection>/`: no homes, no `..`, no percent-encoding,
  no queries, no numeric `_<id>` owners.
- A grantee given as a numeric `_<id>` principal, or the owner themselves.
- A grantee whose e-mail address does not resolve to the named principal, is
  not an `INDIVIDUAL`, or cannot be looked up at all.
- A collection already carrying **any other ACE**: another grantee, a broad
  principal, a deny, an inverted, protected or inherited entry, or two entries
  for the grantee. Stalwart's read-back is lossy (rights set over JMAP, such as
  `ModifyItemsOwn`, have no WebDAV spelling), so re-sending what was read could
  silently change someone else's access. Manage such a collection by hand.
- `--access` other than `read` or `read-write`.
- `--apply` on `verify`; a credential that is not a single bearer token; both
  credential sources at once; a non-`https` base URL other than loopback.

## Known limits

- **No concurrency control.** `ACL` takes no precondition, so a change made
  between `dav-share`'s read and its write is overwritten. Run it as the only
  writer of a collection's ACL, which the owner is.
- **WebDAV only.** Stalwart also exposes sharing over JMAP (`shareWith`), which
  could change one grantee without restating the others. It is not used here
  and its semantics were not verified for this procedure; collections refused
  for carrying other grantees need a separate, reviewed path.
- **Owner bearer acquisition is an operations dependency** (prerequisite 2),
  not something this repository solves.
