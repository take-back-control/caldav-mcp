//! MCP tool catalogue for Stalwart `CalDAV`.
//!
//! Axum validates the Logto access token before rmcp sees a request. Each tool
//! retrieves the raw validated bearer from request extensions and forwards it
//! verbatim to Stalwart.

use std::sync::Arc;
use std::time::Instant;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{ServerCapabilities, ServerInfo};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData, ServerHandler, schemars, tool, tool_handler, tool_router};
use serde::{Deserialize, Serialize};
use tracing::{Instrument as _, Span};

use crate::audit::{self, outcome};
use crate::auth::AccessToken;
use crate::caldav_client::{
    BusyInterval, CaldavClient, CaldavError, Calendar, Event, EventPatch, NewEvent, RecurrenceDate,
    ShareOutcome,
};
use crate::logto_oidc::{AuthenticatedIdentity, LogtoValidationClient};
use crate::rate_limit::{Category, Limiter};
use crate::sharing::Rights;

const DEFAULT_TIMEZONE: &str = "Asia/Singapore";

#[derive(Clone)]
pub struct CaldavMcpService {
    caldav: CaldavClient,
    logto: LogtoValidationClient,
    rate_limiter: Arc<Limiter>,
    tool_router: ToolRouter<Self>,
}

impl std::fmt::Debug for CaldavMcpService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaldavMcpService").finish()
    }
}

impl CaldavMcpService {
    pub fn new(
        caldav: CaldavClient,
        logto: LogtoValidationClient,
        rate_limiter: Arc<Limiter>,
    ) -> Self {
        Self {
            caldav,
            logto,
            rate_limiter,
            tool_router: Self::caldav_router(),
        }
    }

    /// Who organizes an event with attendees. On the caller's own calendar it
    /// is the caller. On a calendar shared with them it is the owner, marked
    /// SENT-BY the caller, unless they ask to organize as themselves; the
    /// owner's address cannot be discovered over DAV on this server, so it is
    /// an explicit input rather than a guess.
    async fn choose_organizer(
        &self,
        token: &str,
        calendar_href: &str,
        has_attendees: bool,
        caller_email: Option<String>,
        on_behalf_of: Option<String>,
        organizer_as_self: bool,
    ) -> Result<(Option<String>, Option<String>), ErrorData> {
        if !has_attendees {
            if on_behalf_of.is_some() || organizer_as_self {
                return Err(ErrorData::invalid_params(
                    "on_behalf_of and organizer_as_self apply only to an event with attendees",
                    None,
                ));
            }
            return Ok((caller_email, None));
        }
        let own = self
            .caldav
            .is_own_calendar(token, calendar_href)
            .await
            .map_err(map_caldav_err)?;
        pick_organizer(own, caller_email, on_behalf_of, organizer_as_self)
            .map_err(|message| ErrorData::invalid_params(message, None))
    }

    fn rate_limit_check(
        &self,
        ctx: &RequestContext<RoleServer>,
        category: Category,
    ) -> Result<(), ErrorData> {
        let token = token_from_ctx(ctx).ok_or_else(missing_token_err)?;
        let identity = identity_from_ctx(ctx).ok_or_else(missing_identity_err)?;
        let bearer_hash = audit::token_hash(&token.0);
        self.rate_limiter
            .check(&bearer_hash, Some(identity.user_id.as_str()), category)
            .map_err(|_| {
                ErrorData::new(
                    rmcp::model::ErrorCode(audit::RATE_LIMITED_CODE),
                    "rate limit exceeded; try again in a minute".to_owned(),
                    None,
                )
            })
    }

    #[allow(clippy::unused_async)]
    async fn react_to_auth_expiry(
        &self,
        ctx: &RequestContext<RoleServer>,
        result: &mut Result<rmcp::model::CallToolResult, ErrorData>,
    ) {
        let Err(error) = result else { return };
        if error.code.0 != audit::AUTH_EXPIRED_CODE {
            return;
        }
        if let Some(AccessToken(token)) = token_from_ctx(ctx) {
            self.caldav.evict(&token);
            self.logto.drop_token(&token);
        }
        *error = ErrorData::new(
            rmcp::model::ErrorCode(audit::AUTH_EXPIRED_CODE),
            "Your caldav-mcp session has expired or Stalwart rejected the Logto bearer. \
             Disconnect and reconnect caldav-mcp to obtain a fresh session. No Basic \
             credential fallback is available."
                .to_owned(),
            None,
        );
    }
}

pub fn identity_from_ctx(ctx: &RequestContext<RoleServer>) -> Option<AuthenticatedIdentity> {
    let parts = ctx.extensions.get::<http::request::Parts>()?;
    parts.extensions.get::<AuthenticatedIdentity>().cloned()
}

pub fn token_from_ctx(ctx: &RequestContext<RoleServer>) -> Option<AccessToken> {
    let parts = ctx.extensions.get::<http::request::Parts>()?;
    parts.extensions.get::<AccessToken>().cloned()
}

fn structured_result<T: Serialize>(value: &T) -> Result<rmcp::model::CallToolResult, ErrorData> {
    let value = serde_json::to_value(value).map_err(|error| {
        ErrorData::internal_error(format!("serialize tool result: {error}"), None)
    })?;
    Ok(rmcp::model::CallToolResult::structured(value))
}

fn missing_identity_err() -> ErrorData {
    ErrorData::internal_error("no authenticated identity in request context", None)
}

fn missing_token_err() -> ErrorData {
    ErrorData::internal_error("no access token in request context", None)
}

fn map_caldav_err(error: CaldavError) -> ErrorData {
    match error {
        CaldavError::Unauthorized => ErrorData::new(
            rmcp::model::ErrorCode(audit::AUTH_EXPIRED_CODE),
            "Stalwart rejected the Logto bearer".to_owned(),
            None,
        ),
        // `SchedulingRefused` names attendee addresses. That is safe to return
        // to the caller — it is their own calendar — and it stays out of
        // telemetry because `audit::error_class` records a static class rather
        // than the message.
        CaldavError::InvalidHref
        | CaldavError::InvalidInput(_)
        | CaldavError::NotFound
        | CaldavError::Conflict
        | CaldavError::SchedulingRefused(_)
        | CaldavError::ShareRefused(_)
        | CaldavError::ShareMismatch(_) => ErrorData::invalid_params(error.to_string(), None),
        other => ErrorData::internal_error(other.to_string(), None),
    }
}

/// `(organizer, sent_by)` for an event with attendees. `own` is whether the
/// calendar lies under the caller's principal.
fn pick_organizer(
    own: bool,
    caller_email: Option<String>,
    on_behalf_of: Option<String>,
    organizer_as_self: bool,
) -> Result<(Option<String>, Option<String>), String> {
    match (own, on_behalf_of, organizer_as_self) {
        (_, Some(_), true) => Err("give on_behalf_of or organizer_as_self, not both".to_owned()),
        (true, Some(_), _) | (true, None, true) => Err(
            "on_behalf_of and organizer_as_self apply only to a calendar shared with you"
                .to_owned(),
        ),
        (true, None, false) | (false, None, true) => Ok((caller_email, None)),
        (false, Some(owner), false) => {
            let caller = caller_email.ok_or_else(|| {
                "inviting on the owner's behalf needs your own address as SENT-BY, and the token \
                 carries no email claim"
                    .to_owned()
            })?;
            Ok((Some(owner.trim().to_owned()), Some(caller)))
        }
        (false, None, false) => Err(
            "this calendar belongs to someone else. Pass on_behalf_of=<the owner's address> to \
             invite on their behalf (organizer = owner, SENT-BY = you), or organizer_as_self=true \
             to invite as yourself"
                .to_owned(),
        ),
    }
}

/// `SENT-BY` as written, read back from the created event's organizer line
/// rather than assumed from the request.
fn sent_by_of(created: &crate::caldav_client::CreatedEvent) -> Option<String> {
    created.event.organizer_sent_by.clone()
}

fn make_tool_span(tool: &'static str, user: &str, resource: Option<&str>) -> Span {
    let user_hash = (!user.is_empty()).then(|| audit::identity_hash(user));
    let resource_hash = resource
        .map(audit::sanitize_resource_id)
        .map(audit::resource_hash);
    tracing::info_span!(
        "mcp.tool",
        tool,
        user_hash,
        resource_hash,
        outcome = tracing::field::Empty,
        latency_ms = tracing::field::Empty,
    )
}

fn emit_tool_audit(
    tool: &'static str,
    user: &str,
    resource: Option<&str>,
    started: Instant,
    result_count: Option<usize>,
    span: &Span,
    result: &Result<rmcp::model::CallToolResult, ErrorData>,
) {
    let (outcome_value, error_class) = match result {
        Ok(_) => (outcome::OK, None),
        Err(error) => {
            let outcome_value = if error.code.0 == audit::RATE_LIMITED_CODE {
                outcome::RATE_LIMITED
            } else {
                outcome::ERROR
            };
            (outcome_value, Some(audit::error_class(error)))
        }
    };
    span.record("outcome", outcome_value);
    span.record(
        "latency_ms",
        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    );
    audit::tool_call(
        tool,
        user,
        resource,
        outcome_value,
        started,
        result_count,
        error_class,
    );
}

fn user_label(identity: Option<&AuthenticatedIdentity>) -> String {
    identity
        .and_then(|value| value.email.clone())
        .or_else(|| identity.map(|value| value.user_id.clone()))
        .unwrap_or_default()
}

fn default_timezone() -> String {
    DEFAULT_TIMEZONE.to_owned()
}

#[derive(Debug, Serialize)]
struct WhoamiResult {
    user_id: String,
    email: Option<String>,
    name: Option<String>,
    principal_href: String,
    calendar_home_href: String,
    default_timezone: &'static str,
}

#[derive(Debug, Serialize)]
struct CalendarsResult {
    calendars: Vec<Calendar>,
}

#[derive(Debug, Serialize)]
struct EventsResult {
    events: Vec<Event>,
}

#[derive(Debug, Serialize)]
struct EventResult {
    event: Event,
}

#[derive(Debug, Serialize)]
struct CreateEventResult {
    event: Event,
    /// Present when the event has attendees.
    #[serde(skip_serializing_if = "Option::is_none")]
    scheduling: Option<SchedulingReport>,
}

#[derive(Debug, Serialize)]
struct SchedulingReport {
    organizer: Option<String>,
    sent_by: Option<String>,
    /// Whether Stalwart queued invitations (it returned `Schedule-Tag`).
    invitations_queued: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    organizer_fallback: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<String>,
}

#[derive(Debug, Serialize)]
struct DeleteResult {
    deleted: bool,
    event_href: String,
}

#[derive(Debug, Serialize)]
struct FreeBusyResult {
    intervals: Vec<BusyInterval>,
    timezone: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ListEventsParams {
    /// Calendar href returned by `list_calendars`.
    calendar_href: String,
    /// Inclusive window start: RFC 3339, local YYYY-MM-DDTHH:MM:SS, or YYYY-MM-DD.
    start: String,
    /// Exclusive window end: RFC 3339, local YYYY-MM-DDTHH:MM:SS, or YYYY-MM-DD.
    end: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SearchEventsParams {
    /// Calendar href returned by `list_calendars`.
    calendar_href: String,
    /// Inclusive window start.
    start: String,
    /// Exclusive window end.
    end: String,
    /// Case-insensitive text matched against summary, description, location, organizer, and attendees.
    query: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct CreateEventParams {
    /// Calendar href returned by `list_calendars`.
    calendar_href: String,
    summary: String,
    /// RFC 3339, local YYYY-MM-DDTHH:MM:SS, or YYYY-MM-DD for an all-day event.
    start: String,
    /// Exclusive end. Use the following date for a one-day all-day event.
    end: String,
    /// IANA timezone for offset-free local timestamps.
    #[serde(default = "default_timezone")]
    timezone: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    attendees: Vec<String>,
    /// Optional RFC 5545 RRULE beginning with FREQ=.
    #[serde(default)]
    recurrence_rule: Option<String>,
    /// For a calendar shared with you that you add attendees to: the calendar
    /// owner's e-mail address. The event is organized by the owner and marked
    /// SENT-BY you, so the invitation goes out on the owner's behalf.
    #[serde(default)]
    on_behalf_of: Option<String>,
    /// For a calendar shared with you that you add attendees to: organize the
    /// invitation as yourself instead of on the owner's behalf.
    #[serde(default)]
    organizer_as_self: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ShareCollectionParams {
    /// Href of a calendar you own, as `list_calendars` returns it.
    collection_href: String,
    /// The grantee's e-mail address (required to grant) or principal href
    /// (`/dav/pal/<name>/`, as their `whoami` reports it).
    principal: String,
    /// The grantee's principal href when `principal` is an e-mail address and
    /// Stalwart does not let you look the address up.
    #[serde(default)]
    principal_href: Option<String>,
    /// `read` or `read-write`. Required unless `remove` is true.
    #[serde(default)]
    rights: Option<Rights>,
    /// Remove the grantee's access instead of granting it.
    #[serde(default)]
    remove: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct UpdateEventParams {
    /// Event href returned by `list_events` or `search_events`.
    event_href: String,
    /// `ETag` returned by `list_events`. If omitted, caldav-mcp fetches the current `ETag` first.
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    end: Option<String>,
    /// IANA timezone for offset-free replacement timestamps.
    #[serde(default)]
    timezone: Option<String>,
    /// Empty string clears the field; omission preserves it.
    #[serde(default)]
    description: Option<String>,
    /// Empty string clears the field; omission preserves it.
    #[serde(default)]
    location: Option<String>,
    /// Empty array clears attendees; omission preserves them.
    #[serde(default)]
    attendees: Option<Vec<String>>,
    /// TENTATIVE, CONFIRMED, or CANCELLED.
    #[serde(default)]
    status: Option<String>,
    /// Empty string removes recurrence; omission preserves it.
    #[serde(default)]
    recurrence_rule: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct GetEventRawParams {
    /// Href of the calendar object, as returned in `href` by `list_events`.
    /// Every component of a recurring series lives in this one resource.
    event_href: String,
}

#[derive(Debug, Serialize)]
struct RawEventResult {
    /// The calendar object exactly as stored.
    ics: String,
    etag: Option<String>,
    /// Every `VEVENT` in the object: the master, then any overrides. Unlike
    /// `list_events`, this is unexpanded, so the master carries its
    /// `recurrence_rule`, `exdates` and `rdates`.
    components: Vec<Event>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DeleteOccurrenceParams {
    /// Href of the calendar object holding the whole series, as returned in
    /// `href` by `list_events` or `get_event_raw`.
    event_href: String,
    /// The occurrence's **original** start, verbatim — `recurrence_id_value`
    /// from `list_events`, or the value the `RRULE` generates. Never a moved
    /// start and never a rendered UTC instant: an `EXDATE` that does not match
    /// the generated occurrence exactly is accepted by the server and excludes
    /// nothing.
    recurrence_id: String,
    /// `ETag` to guard the write with. Defaults to the one read immediately
    /// before writing.
    #[serde(default)]
    etag: Option<String>,
    /// Proceed even though the event has attendees, accepting that the server
    /// will send them calendar mail that cannot be recalled. Defaults to
    /// false, which refuses and names them.
    #[serde(default)]
    send_scheduling_messages: bool,
}

#[derive(Debug, Serialize)]
struct DeleteOccurrenceResult {
    event_href: String,
    /// The `EXDATE` as written, with the value type and `TZID` taken from the
    /// series' `DTSTART`.
    exdate: RecurrenceDate,
    /// True when the occurrence was already excluded, in which case nothing
    /// was written.
    already_excluded: bool,
    /// True when an override for this occurrence was removed in the same
    /// write.
    removed_override: bool,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DeleteEventParams {
    /// Event href returned by `list_events` or `search_events`.
    event_href: String,
    /// Optional `ETag` for optimistic concurrency.
    #[serde(default)]
    etag: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FreeBusyParams {
    /// Calendar hrefs to include. Empty means every calendar returned by `list_calendars`.
    #[serde(default)]
    calendar_hrefs: Vec<String>,
    /// Inclusive window start.
    start: String,
    /// Exclusive window end.
    end: String,
    /// Display timezone label for the result; event instants remain RFC 3339 UTC.
    #[serde(default = "default_timezone")]
    timezone: String,
}

#[tool_router(router = caldav_router)]
impl CaldavMcpService {
    #[tool(
        description = "Verify the authenticated Logto identity against Stalwart CalDAV and return the principal and calendar-home hrefs.",
        annotations(title = "Who am I", read_only_hint = true, idempotent_hint = true)
    )]
    async fn whoami(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let span = make_tool_span("whoami", &user, None);
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Read)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let discovery = self
                .caldav
                .discover(&token.0)
                .await
                .map_err(map_caldav_err)?;
            let identity = identity.ok_or_else(missing_identity_err)?;
            structured_result(&WhoamiResult {
                user_id: identity.user_id,
                email: identity.email,
                name: identity.name.or(discovery.display_name),
                principal_href: discovery.principal_href,
                calendar_home_href: discovery.calendar_home_href,
                default_timezone: DEFAULT_TIMEZONE,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit("whoami", &user, None, started, None, &span, &result);
        result
    }

    #[tool(
        description = "List the authenticated user's VEVENT-capable calendars and those shared with them. Each carries owner (principal href), rights (owner, read, read-write, custom) and shared. Event tools accept every href returned here unchanged.",
        annotations(
            title = "List calendars",
            read_only_hint = true,
            idempotent_hint = true
        )
    )]
    async fn list_calendars(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let span = make_tool_span("list_calendars", &user, None);
        let (mut result, count) = async {
            self.rate_limit_check(&ctx, Category::Read)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let calendars = self
                .caldav
                .list_calendars(&token.0)
                .await
                .map_err(map_caldav_err)?;
            let count = calendars.len();
            Ok::<_, ErrorData>((structured_result(&CalendarsResult { calendars }), count))
        }
        .instrument(span.clone())
        .await
        .unwrap_or_else(|error| (Err(error), 0));
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "list_calendars",
            &user,
            None,
            started,
            Some(count),
            &span,
            &result,
        );
        result
    }

    #[tool(
        description = "List events in one calendar whose instances overlap a time window. Recurrences are expanded by the CalDAV server.",
        annotations(title = "List events", read_only_hint = true, idempotent_hint = true)
    )]
    async fn list_events(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<ListEventsParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let resource = params.calendar_href.clone();
        let span = make_tool_span("list_events", &user, Some(&resource));
        let (mut result, count) = async {
            self.rate_limit_check(&ctx, Category::Read)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let events = self
                .caldav
                .list_events(&token.0, &params.calendar_href, &params.start, &params.end)
                .await
                .map_err(map_caldav_err)?;
            let count = events.len();
            Ok::<_, ErrorData>((structured_result(&EventsResult { events }), count))
        }
        .instrument(span.clone())
        .await
        .unwrap_or_else(|error| (Err(error), 0));
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "list_events",
            &user,
            Some(&resource),
            started,
            Some(count),
            &span,
            &result,
        );
        result
    }

    #[tool(
        description = "Search event text within one calendar and a required time window.",
        annotations(title = "Search events", read_only_hint = true, idempotent_hint = true)
    )]
    async fn search_events(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<SearchEventsParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let resource = params.calendar_href.clone();
        let span = make_tool_span("search_events", &user, Some(&resource));
        let (mut result, count) = async {
            self.rate_limit_check(&ctx, Category::Read)?;
            if params.query.trim().is_empty() {
                return Err(ErrorData::invalid_params("query must not be empty", None));
            }
            if params.query.len() > 1024 {
                return Err(ErrorData::invalid_params(
                    "query must not exceed 1024 bytes",
                    None,
                ));
            }
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let events = self
                .caldav
                .search_events(
                    &token.0,
                    &params.calendar_href,
                    &params.start,
                    &params.end,
                    &params.query,
                )
                .await
                .map_err(map_caldav_err)?;
            let count = events.len();
            Ok::<_, ErrorData>((structured_result(&EventsResult { events }), count))
        }
        .instrument(span.clone())
        .await
        .unwrap_or_else(|error| (Err(error), 0));
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "search_events",
            &user,
            Some(&resource),
            started,
            Some(count),
            &span,
            &result,
        );
        result
    }

    #[tool(
        description = "Create an event in a calendar. Offset-free date-times default to Asia/Singapore; all-day event ends are exclusive.",
        annotations(
            title = "Create event",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false
        )
    )]
    async fn create_event(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<CreateEventParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let resource = params.calendar_href.clone();
        let span = make_tool_span("create_event", &user, Some(&resource));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            if params.summary.trim().is_empty() {
                return Err(ErrorData::invalid_params("summary must not be empty", None));
            }
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let caller_email = identity.as_ref().and_then(|value| value.email.clone());
            let has_attendees = !params.attendees.is_empty();
            let (organizer, sent_by) = self
                .choose_organizer(
                    &token.0,
                    &params.calendar_href,
                    has_attendees,
                    caller_email,
                    params.on_behalf_of,
                    params.organizer_as_self,
                )
                .await?;
            let created = self
                .caldav
                .create_event(
                    &token.0,
                    &params.calendar_href,
                    &NewEvent {
                        // Without an organizer an event carrying ATTENDEE is
                        // not a scheduling object and invites nobody, while
                        // every signal says it worked.
                        organizer,
                        sent_by,
                        summary: params.summary,
                        start: params.start,
                        end: params.end,
                        timezone: params.timezone,
                        description: params.description,
                        location: params.location,
                        attendees: params.attendees,
                        recurrence_rule: params.recurrence_rule,
                    },
                )
                .await
                .map_err(map_caldav_err)?;
            let scheduling = has_attendees.then(|| SchedulingReport {
                organizer: created.event.organizer.clone(),
                sent_by: sent_by_of(&created),
                invitations_queued: created.invitations_queued,
                warning: (!created.invitations_queued).then(|| {
                    "Stalwart queued no invitations: the event is stored but nobody was invited. \
                     An organizer address Stalwart does not recognise as the calendar owner's or \
                     the caller's, a past event, or disabled scheduling all look like this"
                        .to_owned()
                }),
                organizer_fallback: created.organizer_fallback.clone(),
            });
            structured_result(&CreateEventResult {
                event: created.event,
                scheduling,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "create_event",
            &user,
            Some(&resource),
            started,
            result.is_ok().then_some(1),
            &span,
            &result,
        );
        result
    }

    #[tool(
        description = "Patch an existing event while preserving unmodified iCalendar properties and alarms. Uses ETag concurrency control.",
        annotations(
            title = "Update event",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false
        )
    )]
    async fn update_event(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<UpdateEventParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let resource = params.event_href.clone();
        let span = make_tool_span("update_event", &user, Some(&resource));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let event = self
                .caldav
                .update_event(
                    &token.0,
                    &params.event_href,
                    params.etag.as_deref(),
                    &EventPatch {
                        summary: params.summary,
                        start: params.start,
                        end: params.end,
                        timezone: params.timezone,
                        description: params.description,
                        location: params.location,
                        attendees: params.attendees,
                        status: params.status,
                        recurrence_rule: params.recurrence_rule,
                    },
                )
                .await
                .map_err(map_caldav_err)?;
            structured_result(&EventResult { event })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "update_event",
            &user,
            Some(&resource),
            started,
            result.is_ok().then_some(1),
            &span,
            &result,
        );
        result
    }

    #[tool(
        description = "Fetch a calendar object exactly as stored, with its ETag and every VEVENT it contains. Use this to read a recurring series: list_events returns server-expanded instances, which RFC 4791 requires to have RRULE, EXDATE and RDATE stripped, so the master's recurrence properties are only visible here.",
        annotations(title = "Get event raw", read_only_hint = true, idempotent_hint = true)
    )]
    async fn get_event_raw(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<GetEventRawParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let resource = params.event_href.clone();
        let span = make_tool_span("get_event_raw", &user, Some(&resource));
        let (mut result, count) = async {
            self.rate_limit_check(&ctx, Category::Read)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let (ics, etag, components) = self
                .caldav
                .get_event_raw(&token.0, &params.event_href)
                .await
                .map_err(map_caldav_err)?;
            let count = components.len();
            Ok::<_, ErrorData>((
                structured_result(&RawEventResult {
                    ics,
                    etag,
                    components,
                }),
                count,
            ))
        }
        .instrument(span.clone())
        .await
        .unwrap_or_else(|error| (Err(error), 0));
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "get_event_raw",
            &user,
            Some(&resource),
            started,
            result.is_ok().then_some(count),
            &span,
            &result,
        );
        result
    }

    #[tool(
        description = "Remove one occurrence from a recurring series: adds its EXDATE to the master component and deletes any override for it, in a single conditional PUT. The EXDATE's value type and TZID are taken from the series' DTSTART, so the exclusion matches what the RRULE generates. recurrence_id is trusted as given: this does not expand the RRULE to confirm the occurrence exists, so an unmatched value writes an EXDATE that excludes nothing. Refuses when the event has attendees, because the resulting calendar mail cannot be recalled and CalDAV offers no way to suppress it for this kind of write.",
        annotations(
            title = "Delete occurrence",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true
        )
    )]
    async fn delete_occurrence(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<DeleteOccurrenceParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let resource = params.event_href.clone();
        let span = make_tool_span("delete_occurrence", &user, Some(&resource));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let exclusion = self
                .caldav
                .delete_occurrence(
                    &token.0,
                    &params.event_href,
                    &params.recurrence_id,
                    params.etag.as_deref(),
                    params.send_scheduling_messages,
                )
                .await
                .map_err(map_caldav_err)?;
            structured_result(&DeleteOccurrenceResult {
                event_href: params.event_href,
                exdate: exclusion.exdate,
                already_excluded: exclusion.already_excluded,
                removed_override: exclusion.removed_override,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "delete_occurrence",
            &user,
            Some(&resource),
            started,
            result.is_ok().then_some(1),
            &span,
            &result,
        );
        result
    }

    #[tool(
        description = "Owner only: grant one person read or read-write access to one calendar you own, or remove it (remove=true). Returns the resulting ACL. Refuses, writing nothing, if the calendar already carries an access entry for anyone else: Stalwart's ACL method replaces the whole list and cannot take another grantee's entry back as it reads it. read-write sends DAV:read, write, write-content, bind and unbind; in Stalwart DAV:write also lets the grantee delete the calendar itself.",
        annotations(
            title = "Share calendar",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true
        )
    )]
    async fn share_collection(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<ShareCollectionParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let resource = params.collection_href.clone();
        let span = make_tool_span("share_collection", &user, Some(&resource));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let rights = match (params.remove, params.rights) {
                (true, None) => None,
                (false, Some(rights)) => Some(rights),
                (true, Some(_)) => {
                    return Err(ErrorData::invalid_params(
                        "remove=true takes no rights",
                        None,
                    ));
                }
                (false, None) => {
                    return Err(ErrorData::invalid_params(
                        "rights is required unless remove=true",
                        None,
                    ));
                }
            };
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let outcome: ShareOutcome = self
                .caldav
                .share_collection(
                    &token.0,
                    &params.collection_href,
                    &params.principal,
                    params.principal_href.as_deref(),
                    rights,
                )
                .await
                .map_err(map_caldav_err)?;
            structured_result(&outcome)
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "share_collection",
            &user,
            Some(&resource),
            started,
            result.is_ok().then_some(1),
            &span,
            &result,
        );
        result
    }

    #[tool(
        description = "Delete an event by href, optionally guarded by its ETag.",
        annotations(
            title = "Delete event",
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true
        )
    )]
    async fn delete_event(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<DeleteEventParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let resource = params.event_href.clone();
        let span = make_tool_span("delete_event", &user, Some(&resource));
        let mut result = async {
            self.rate_limit_check(&ctx, Category::Write)?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            self.caldav
                .delete_event(&token.0, &params.event_href, params.etag.as_deref())
                .await
                .map_err(map_caldav_err)?;
            structured_result(&DeleteResult {
                deleted: true,
                event_href: params.event_href,
            })
        }
        .instrument(span.clone())
        .await;
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "delete_event",
            &user,
            Some(&resource),
            started,
            result.is_ok().then_some(1),
            &span,
            &result,
        );
        result
    }

    #[tool(
        description = "Return busy event intervals across selected calendars for a time window. Cancelled and transparent events are excluded.",
        annotations(title = "Free busy", read_only_hint = true, idempotent_hint = true)
    )]
    async fn free_busy(
        &self,
        ctx: RequestContext<RoleServer>,
        Parameters(params): Parameters<FreeBusyParams>,
    ) -> Result<rmcp::model::CallToolResult, ErrorData> {
        let started = Instant::now();
        let identity = identity_from_ctx(&ctx);
        let user = user_label(identity.as_ref());
        let span = make_tool_span("free_busy", &user, None);
        let (mut result, count) = async {
            self.rate_limit_check(&ctx, Category::Read)?;
            params.timezone.parse::<chrono_tz::Tz>().map_err(|_| {
                ErrorData::invalid_params(format!("unknown timezone {:?}", params.timezone), None)
            })?;
            let token = token_from_ctx(&ctx).ok_or_else(missing_token_err)?;
            let calendar_hrefs = if params.calendar_hrefs.is_empty() {
                self.caldav
                    .list_calendars(&token.0)
                    .await
                    .map_err(map_caldav_err)?
                    .into_iter()
                    .map(|calendar| calendar.href)
                    .collect()
            } else {
                params.calendar_hrefs
            };
            let intervals = self
                .caldav
                .free_busy(&token.0, &calendar_hrefs, &params.start, &params.end)
                .await
                .map_err(map_caldav_err)?;
            let count = intervals.len();
            Ok::<_, ErrorData>((
                structured_result(&FreeBusyResult {
                    intervals,
                    timezone: params.timezone,
                }),
                count,
            ))
        }
        .instrument(span.clone())
        .await
        .unwrap_or_else(|error| (Err(error), 0));
        self.react_to_auth_expiry(&ctx, &mut result).await;
        emit_tool_audit(
            "free_busy",
            &user,
            None,
            started,
            Some(count),
            &span,
            &result,
        );
        result
    }
}

// rmcp's macro emits an async trait method even though `get_info` itself has
// no asynchronous work. Rust 1.98's `unused_async_trait_impl` lint sees the
// generated method. Older supported compilers do not know that lint, so allow
// an unknown lint only at this macro boundary before naming the narrow Clippy
// allowance.
#[allow(unknown_lints)]
#[allow(clippy::unused_async_trait_impl)]
#[tool_handler(router = self.tool_router)]
impl ServerHandler for CaldavMcpService {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "caldav-mcp manages the authenticated user's Stalwart calendars through CalDAV. \
             Call list_calendars before event tools and use the returned same-origin hrefs. \
             Times without an explicit offset default to Asia/Singapore. The Logto bearer is \
             forwarded to Stalwart; no Basic or shared credential path exists.",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::unwrap_used)]
    fn organizer_choice_for_own_and_shared_calendars() {
        let me = || Some("lucy@example.org".to_owned());
        let julian = || Some("julian@example.org".to_owned());
        assert_eq!(
            pick_organizer(true, me(), None, false).unwrap(),
            (me(), None)
        );
        assert_eq!(
            pick_organizer(false, me(), julian(), false).unwrap(),
            (julian(), me())
        );
        assert_eq!(
            pick_organizer(false, me(), None, true).unwrap(),
            (me(), None)
        );
        for (own, caller, on_behalf, as_self) in [
            (false, me(), None, false),
            (false, me(), julian(), true),
            (true, me(), julian(), false),
            (true, me(), None, true),
            (false, None, julian(), false),
        ] {
            assert!(pick_organizer(own, caller, on_behalf, as_self).is_err());
        }
    }

    #[test]
    fn default_timezone_is_singapore() {
        assert_eq!(default_timezone(), "Asia/Singapore");
    }
}
