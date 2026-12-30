# caldav-mcp

Connects an AI assistant to [Stalwart](https://stalw.art) calendars over CalDAV,
acting on behalf of the signed-in calendar owner.

Part of [Take Back Control](https://github.com/take-back-control): self-hosted MCP servers
for services you run or own.

## What it can do

| Tool | Access | What it does |
|---|---|---|
| `create_event` | write · additive · reaches others | Create an event in a calendar. With attendees it writes `ORGANIZER`, so they are invited by mail. `reminders` are minutes before the start; `show_as: "free"` keeps the time free, `private: true` marks the event as private. |
| `delete_event` | write · destructive · reaches others | Delete an event by href, optionally guarded by its ETag. For a recurring event this deletes the entire series. |
| `delete_occurrence` | write · destructive · reaches others | Remove one occurrence from a recurring series in one conditional `PUT`. Refuses a start the series does not have, and by default an event whose guests might get mail; `send_scheduling_messages: true` proceeds. |
| `free_busy` | read | Return busy event intervals across selected calendars for a time window. |
| `get_event_raw` | read | Fetch a calendar object as stored, with its ETag and every VEVENT it contains. A very long one is cut unless `full` is set. |
| `list_calendars` | read | List every VEVENT-capable calendar belonging to the authenticated user. |
| `list_events` | read | List events in a time window (default: the next seven days), in one calendar or in all, with the times in a zone you name. `series_once` shows each series once. |
| `respond_to_event` | write · destructive · reaches others | Accept, tentatively accept or decline an invitation, for one event, one occurrence or a whole series, also one that is only in a mail (`invitation`). The calendar server sends the answer to the organizer. |
| `search_events` | read | Search event text in one calendar or in all. |
| `update_event` | write · destructive · reaches others | Patch an existing event while preserving unmodified iCalendar properties and alarms. For a recurring event this changes the entire series; occurrences edited earlier keep a title, text, place, length or status of their own, but cancelling cancels them too. |
| `update_occurrence` | write · destructive · reaches others | Change one occurrence of a recurring series and leave the others as they are. With `and_later` it changes that one and all later ones: the series becomes two, and a counted one keeps its number of dates. Refuses a start the series does not have, and by default an event whose guests might get mail; `send_scheduling_messages: true` proceeds. |
| `whoami` | read | Verify the authenticated Logto identity against Stalwart CalDAV and return the principal and calendar-home hrefs. |

*Access* comes from each tool's MCP annotations (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`), which are set on every tool.
Clients use them to decide what to confirm with you first.

`list_events`, `search_events` and `free_busy` refuse a result of more than
5000 event instances or 2 MiB, or one the server cut short, and windows are
limited to 366 days. `get_event_raw` has the same 2 MiB limit. Offset-free date-times use `CALDAV_MCP_DEFAULT_TZ` (`UTC` by default);
an update uses the zone stored with the event, if there is one (an IANA name or a Windows name from Outlook). One-off
events in the default zone are stored in UTC. All-day end dates are exclusive. Updates use ETags for optimistic concurrency.

Clients that support [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview)
show `list_events`, `search_events` and `free_busy` as a list or a calendar. The view is a
static page without network access; other clients get the same result as text.

More detail:

- [Deployment guide](docs/deployment.md)
- [Security model](SECURITY.md)

## Quick start

```sh
docker run --rm --platform linux/amd64 -p 3000:3000 --env-file .env ghcr.io/take-back-control/caldav-mcp:latest
```

First register the server with your OIDC provider and Stalwart, as described in the
[deployment guide](docs/deployment.md#oidc-provider), then copy [`.env.example`](.env.example) to `.env` and
fill it in. The image is `linux/amd64` only. On an ARM machine, such as an Apple silicon Mac, Docker has to emulate it.
[examples/docker-compose.yml](examples/docker-compose.yml) and
[examples/kubernetes.yaml](examples/kubernetes.yaml) are starting points.

Then add `https://<your-host>/mcp` as a remote MCP server in your client.

## Connecting a client

| Client | How |
|---|---|
| Claude (web, desktop, mobile) | Customize → Connectors → Add → Add custom connector → `https://<your-host>/mcp` |
| ChatGPT | Plugins → + → Add custom MCP server → `https://<your-host>/mcp` (OAuth) |
| Claude Code | `claude mcp add --transport http caldav https://<your-host>/mcp` |
| Other | Any client that speaks MCP Streamable HTTP |

Every client's OAuth callback must be listed in `CALDAV_MCP_OAUTH_REDIRECT_URIS`.
Entries match exactly, except that a loopback `http` entry matches any port
(RFC 8252 §7.3).

## Authentication

OAuth 2.1 with an OIDC provider; [Logto](https://logto.io) is the reference.

```text
MCP client
  -> OAuth/PKCE through caldav-mcp
  -> your OIDC provider
  -> JWT access token scoped to https://<your-host>
  -> caldav-mcp validates issuer, audience, expiry and JWKS signature
  -> the same bearer is forwarded to Stalwart CalDAV
  -> Stalwart maps the token identity to that user's calendars
```

caldav-mcp is the RFC 9728 protected resource and proxies `/authorize`,
`/token` and `/oauth/callback` to the provider. `/register` is an RFC 7591
shim: it checks the requested redirect URIs against the allowlist and returns
the one pre-provisioned public client (`CALDAV_MCP_DCR_CLIENT_ID`). A
registration with an unlisted or missing redirect URI gets
`400 invalid_redirect_uri`. Requested scopes: `openid profile email offline_access`.

There are no stored passwords, shared service credentials or Basic-auth
fallback. Sessions and rate-limit buckets are bounded and in memory; a restart
drops them and any login in progress.

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `CALDAV_MCP_RESOURCE_URL` | yes | — | Public HTTPS origin; `/mcp` at the end is left out |
| `CALDAV_MCP_AUTHORIZATION_SERVER` | yes | — | Exact OIDC issuer URL |
| `CALDAV_MCP_STALWART_DAV_BASE_URL` | yes | — | Public Stalwart DAV origin |
| `CALDAV_MCP_OAUTH_REDIRECT_URIS` | yes | — | Comma-separated client callback allowlist; missing or empty stops startup |
| `CALDAV_MCP_DCR_CLIENT_ID` | no | unset (`/register` off) | Public PKCE client returned by `/register` |
| `CALDAV_MCP_ALLOWED_ORIGINS` | no | public origin + `http://localhost`, `http://127.0.0.1`, `http://[::1]` | Comma-separated browser `Origin` allowlist for `/mcp` (scheme required, `null` allowed, no port = any port). It only refuses other origins; see [browser clients](docs/deployment.md#browser-clients) |
| `CALDAV_MCP_DEFAULT_TZ` | no | `UTC` | IANA zone for offset-free times and floating iCalendar times; an unknown zone stops startup |
| `CALDAV_MCP_READ_ONLY` | no | `false` | `true` offers only the tools that change nothing |
| `CALDAV_MCP_TOOLS` | no | all | Comma-separated tools to offer; `*` stands for any text, as in `list_*` |
| `CALDAV_MCP_DISABLED_TOOLS` | no | none | Comma-separated tools to switch off, also with `*`. Wins over the two settings above. A name that matches no tool stops startup |
| `CALDAV_MCP_STALWART_AUDIENCE` | no | the resource origin | Absolute resource indicator sent during OAuth and required by Stalwart |
| `CALDAV_MCP_BIND_ADDR` | no | `0.0.0.0:3000` | Public HTTP listener |
| `CALDAV_MCP_METRICS_BIND_ADDR` | no | `127.0.0.1:9090`, or `<POD_IP>:9090` | Prometheus listener; keep it internal |
| `POD_IP` | no | — | Kubernetes pod IP (IPv4 or IPv6); used for the metrics listener when the variable above is unset |
| `CALDAV_MCP_RATE_LIMIT_READS_PER_MIN` | no | `60` | Per-identity read quota |
| `CALDAV_MCP_RATE_LIMIT_WRITES_PER_MIN` | no | `30` | Per-identity write quota |
| `CALDAV_MCP_INITIALIZE_BURST` | no | `24` | New MCP sessions one identity may open back to back |
| `CALDAV_MCP_INITIALIZE_REFILL_SECONDS` | no | `60` | Seconds between refilled session slots once the burst is spent |
| `CALDAV_MCP_TRUSTED_PROXY_HOPS` | no | `1` | Number of trusted proxies that write to `X-Forwarded-For`; `0` without a proxy. Too high a value can record an address the caller made up |
| `CALDAV_MCP_STALWART_CONNECT_IP` | no | DNS | Fixed IP to dial for the DAV host, keeping its name for TLS and `Host` |
| `CALDAV_MCP_LOG_FORMAT` | no | compact | `json` for structured logs |
| `RUST_LOG` | no | `caldav_mcp=info,tower_http=info,axum=info,rmcp=warn,rmcp::service=error` | Tracing filter |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | no | unset (off) | Enables OTLP trace export |
| `CALDAV_MCP_BUILD_REVISION` | build time | `unknown` | Revision reported by `/health`; set as a build argument, not at run time |

A tool that is switched off is missing from the list and refused when called.

To check your settings without starting the server:

```sh
docker run --rm --platform linux/amd64 --env-file .env ghcr.io/take-back-control/caldav-mcp:latest --check-config
```

Production URLs must use HTTPS; cleartext HTTP is accepted only for loopback
development URLs.

## Security

- **Transport:** Streamable HTTP. `Host` is checked against the public host plus
  loopback, and `Origin` against `CALDAV_MCP_ALLOWED_ORIGINS`. A foreign `Origin`
  gets `403`; requests without `Origin` (non-browser clients) are accepted.
- **Logging:** method, path, status and fixed reason codes only. Never tokens, query
  strings, request bodies, calendar contents or personal data. Identities and
  resources appear as pseudonymous hashes. Do not run with `RUST_LOG=debug` in
  production: the MCP SDK logs full tool results at debug level.
- **DAV hrefs** stay on the configured Stalwart origin; hrefs with another
  origin or embedded credentials are refused.
- **Image:** distroless, non-root, digest-pinned base; every release image is scanned with
  Trivy before it is published.
- Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Operations

Health: `GET /health` (status, version, revision). Metrics: `127.0.0.1:9090/metrics`
(Prometheus; see `CALDAV_MCP_METRICS_BIND_ADDR`, and the
[deployment guide](docs/deployment.md#container) for Docker). `GET /token/introspect` is
bearer-protected and returns only the caller's own identity, expiry and
last-used time.

Deployment: run the image behind an HTTPS reverse proxy, pin it by digest and
keep the metrics port internal. The service is stateless and has no database.
See the [deployment guide](docs/deployment.md).

## Compatibility

| | |
|---|---|
| MCP protocol | up to 2025-11-25, negotiated via `initialize`; 2026-07-28 and `server/discover`: no |
| SDK | rmcp 3 |
| Rust | 1.93 |
| Tested with | Logto (identity), Stalwart (CalDAV) |

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## License

MIT — © 2026 Julian Lindner, as in [LICENSE](LICENSE).
