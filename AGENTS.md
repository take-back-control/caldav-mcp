# caldav-mcp

Rust (`axum` + `rmcp`) streamable-HTTP MCP server for Stalwart CalDAV. It
validates the caller's OIDC token and forwards the same token to Stalwart.
Do not add another backend language, a second way to sign in or a wrapper around
a third-party CalDAV MCP server.

## Public auth contract

- The public URL is `{origin}/mcp`. `CALDAV_MCP_RESOURCE_URL` is the origin
  **without** `/mcp`.
- The RFC 9728 `resource` is `{origin}/mcp`, with metadata at
  `/.well-known/oauth-protected-resource/mcp`.
- The provider and Stalwart get `CALDAV_MCP_STALWART_AUDIENCE` as the resource
  (default: the origin), because Stalwart may accept only one audience.
- Never accept or store Basic credentials or app passwords. Never log tokens.

## Verification

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo deny check
```

## OAuth rules

- ChatGPT uses its stable callback only when the metadata advertises
  `authorization_response_iss_parameter_supported` and `/oauth/callback` returns
  our `iss` on success and error. Never forward the provider's `iss`.
- `/register` refuses a redirect URI with the RFC 7591 JSON error
  `invalid_redirect_uri` and a log line; clients show little else.
- Redirect URIs match exactly. Only `http` loopback entries ignore the port
  (RFC 8252 §7.3); an `https` or private-use entry must not. A missing or empty
  allowlist stops startup.
- The `kid` of a token is chosen by the caller. Check the signing algorithm
  first, and keep JWKS refreshes single-flight and at most one per minute,
  failed ones included.

## Limits and logs

- Every in-memory map needs a hard cap. Removing expired entries is not a bound.
  Fail closed for security state; evict only what is a cache.
- `rmcp` buffers whole request bodies, so the body limit sits outside it.
- Parsing a DAV response needs several times its size. A response over 1 MiB
  holds one of two slots until it is dropped, so never keep one while waiting
  for the next.
- A session id works only for the token subject that opened it.
- A refusal by a limiter logs which bucket refused, is counted, and returns the
  wait taken from that bucket. Slots refill one at a time.
- `CALDAV_MCP_INITIALIZE_BURST` and `session::MAX_SESSIONS` belong together: a
  larger burst lets fewer identities fill the pool for everyone.
- Logs and traces carry hashes of identities and hrefs, never addresses, paths,
  event content or tokens. `identity_hash` can be reversed by guessing
  addresses: it is a pseudonym, not anonymous. Never use a hash as a metric label.

## Calendar rules

- A same-origin href is not proof of an event. Before a destructive request,
  refuse collection paths and check that the target holds a `VEVENT`.
- A series holds its master and its overrides in any order. The master is the
  `VEVENT` without `RECURRENCE-ID`; `master_event_start` decides.
- An override holds its own copy of every property. A change of the series must
  also reach the overrides, or a cancelled series stays busy.
- One unreadable event must not fail the whole window. Return its stored text.
- Midnight does not exist on every day in every zone.
- Stalwart expands an all-day event to midnight UTC and drops `VALUE=DATE`. Only
  the stored object tells a day from a time; `restore_all_day` asks for it.
- Return `RECURRENCE-ID`, its `TZID` and its `RANGE` as stored:
  `update_occurrence` and `delete_occurrence` need the exact value, and
  `THISANDFUTURE` changes its meaning.
- An override for a start the series does not have appears as an extra event.
  Ask the server's expansion before writing one.
- Stalwart reads a time without a zone as UTC, not in the default zone. Write the
  occurrence of a UTC series with `Z`.
- An override can have another zone than its series. Read a new local time in the
  zone of the series.
- `ATTENDEE` without `ORGANIZER` notifies nobody while every response looks
  right. Create refuses it, and update refuses to add attendees to an event
  without an organizer. Test the stored object, not the response. Do not write
  `ORGANIZER` on an event without attendees.
- Stalwart ignores `Schedule-Reply: F` on `PUT`, so no write can be made quiet.
  Assume every `ATTENDEE` is mailed, also one on the same server.
- Stalwart matches an `EXDATE` by instant. It accepts one that matches nothing
  and does nothing, and there is no `RRULE` expander here to notice. Compare an
  `EXDATE` by value and zone, take its `TZID` from `DTSTART`, and remove every
  matching override in the same `PUT`.
- Stalwart's `calendar-user-address-set` holds the login name, not a mail
  address. Do not read addresses from it.

## CI and releases

- Pin every action by full commit SHA, with the same pin in every workflow, and
  pass `toolchain:` to `dtolnay/rust-toolchain`.
- For a Clippy lint newer than `rust-version`, put `#[allow(unknown_lints)]`
  before the specific `#[allow]`.
- When the image scan fails on OS packages, move the base image to a newer
  digest. Do not add ignores.
- Release: set the version in `Cargo.toml` and `CHANGELOG.md`, then push a signed
  `vX.Y.Z` tag on `main`. The tag must equal the `Cargo.toml` version. The Release
  workflow scans and publishes the image and creates the GitHub release.
