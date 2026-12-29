//! Process-level configuration.
//!
//! Config construction is split into a pure constructor (`Config::new`)
//! and an env-var wrapper (`Config::from_env`). Tests build Config directly
//! and never touch process-global env state — Rust 2024 makes `set_var`
//! unsafe (correctly: it's racy under multi-threaded test harnesses), and
//! we forbid `unsafe_code` at the crate root, so this split is the clean
//! way to keep both invariants.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result};
use url::Url;

use crate::oauth_redirect;
use crate::tool_access::ToolAccess;

/// Public URL of this MCP server, used as the OAuth `resource` identifier
/// (RFC 8707) and as the `resource` field in the protected-resource metadata
/// document (RFC 9728). Also the audience caldav-mcp requires on inbound
/// Logto access tokens.
const ENV_RESOURCE_URL: &str = "CALDAV_MCP_RESOURCE_URL";
/// Issuer URL of the authorization server (Logto) that mints tokens for this
/// resource, e.g. `https://login.example.org/oidc`.
const ENV_AUTH_SERVER_URL: &str = "CALDAV_MCP_AUTHORIZATION_SERVER";
/// Base URL of Stalwart's `CalDAV` service, e.g. `https://dav.example.org`.
const ENV_STALWART_DAV_BASE_URL: &str = "CALDAV_MCP_STALWART_DAV_BASE_URL";
/// Bind address, defaults to `0.0.0.0:3000` for container deployment.
const ENV_BIND_ADDR: &str = "CALDAV_MCP_BIND_ADDR";
/// Separate bind for the cluster-internal `/metrics` endpoint. Never binds
/// `0.0.0.0` unless an operator explicitly sets this var. See
/// [`resolve_metrics_bind_addr`].
const ENV_METRICS_BIND_ADDR: &str = "CALDAV_MCP_METRICS_BIND_ADDR";
/// Kubernetes downward-API pod IP. Injected via `fieldRef: status.podIP`.
/// Used to derive the metrics bind address.
const ENV_POD_IP: &str = "POD_IP";
/// Pre-provisioned Logto `client_id` handed back by the RFC 7591 dynamic client
/// registration shim. Logto has no DCR endpoint, so claude.ai (which only
/// onboards via DCR) gets this static public-SPA client. When unset, the
/// `/register` endpoint and `registration_endpoint` advertisement are disabled.
const ENV_DCR_CLIENT_ID: &str = "CALDAV_MCP_DCR_CLIENT_ID";
/// Per-identity read quota (per minute).
const ENV_RATE_LIMIT_READS: &str = "CALDAV_MCP_RATE_LIMIT_READS_PER_MIN";
/// Per-identity write quota (per minute).
const ENV_RATE_LIMIT_WRITES: &str = "CALDAV_MCP_RATE_LIMIT_WRITES_PER_MIN";
/// Fresh MCP sessions one identity may open back to back.
const ENV_INITIALIZE_BURST: &str = "CALDAV_MCP_INITIALIZE_BURST";
/// Seconds between refilled `initialize` slots once the burst is spent.
const ENV_INITIALIZE_REFILL_SECONDS: &str = "CALDAV_MCP_INITIALIZE_REFILL_SECONDS";
const ENV_TRUSTED_PROXY_HOPS: &str = "CALDAV_MCP_TRUSTED_PROXY_HOPS";
/// Optional IP to connect to when reaching the Stalwart host, overriding DNS.
/// Used in-cluster to avoid hairpin NAT on the public `LoadBalancer`: we keep
/// `Host` = the public hostname (so TLS + `CalDAV` service URLs stay valid) but
/// dial the in-cluster Service `ClusterIP` on port 443.
const ENV_STALWART_CONNECT_IP: &str = "CALDAV_MCP_STALWART_CONNECT_IP";
/// JWT `aud` Stalwart's OIDC directory requires (`requireAudience`).
/// Must match the Logto API resource indicator accepted by Stalwart.
const ENV_STALWART_AUDIENCE: &str = "CALDAV_MCP_STALWART_AUDIENCE";

/// Every setting with our prefix; `--check-config` names all others.
const KNOWN_SETTINGS: &[&str] = &[
    ENV_RESOURCE_URL,
    ENV_AUTH_SERVER_URL,
    ENV_STALWART_DAV_BASE_URL,
    ENV_BIND_ADDR,
    ENV_METRICS_BIND_ADDR,
    ENV_DCR_CLIENT_ID,
    ENV_RATE_LIMIT_READS,
    ENV_RATE_LIMIT_WRITES,
    ENV_INITIALIZE_BURST,
    ENV_INITIALIZE_REFILL_SECONDS,
    ENV_TRUSTED_PROXY_HOPS,
    ENV_STALWART_CONNECT_IP,
    ENV_STALWART_AUDIENCE,
    oauth_redirect::ENV_OAUTH_REDIRECT_URIS,
    crate::origin_allowlist::ENV_ALLOWED_ORIGINS,
    crate::timezone::ENV_DEFAULT_TZ,
    crate::tool_access::ENV_READ_ONLY,
    crate::tool_access::ENV_TOOLS,
    crate::tool_access::ENV_DISABLED_TOOLS,
    "CALDAV_MCP_LOG_FORMAT",
    "CALDAV_MCP_BUILD_REVISION",
];

const DEFAULT_RATE_LIMIT_READS: u32 = 60;
const DEFAULT_RATE_LIMIT_WRITES: u32 = 30;
/// Trusted proxies that write to `X-Forwarded-For`. Too high a value can select
/// an entry the caller supplied; 0 ignores the header.
const DEFAULT_TRUSTED_PROXY_HOPS: usize = 1;
#[derive(Debug, Clone)]
pub struct Config {
    /// Our own public URL (e.g. `https://caldav-mcp.example.org`). Never
    /// trailing-slashed — RFC 8707 resource indicators are compared as
    /// strings.
    pub resource_url: String,
    /// Authorization server (Logto OIDC issuer). No trailing slash.
    pub authorization_server: String,
    /// Stalwart base URL for `CalDAV` service discovery. No trailing slash.
    pub stalwart_dav_base_url: String,
    /// TCP bind address for the public API (rmcp + health + .well-known).
    pub bind_addr: SocketAddr,
    /// TCP bind for the cluster-internal metrics endpoint.
    pub metrics_bind_addr: SocketAddr,
    /// Per-minute read quota. 0 is rejected at parse time.
    pub rate_limit_reads_per_min: u32,
    /// Per-minute write quota. 0 is rejected at parse time.
    pub rate_limit_writes_per_min: u32,
    /// Number of trusted proxies in front of caldav-mcp (X-Forwarded-For).
    pub trusted_proxy_hops: usize,
    /// Optional IP to dial for the Stalwart host (DNS override). `None` = use
    /// normal DNS resolution.
    pub stalwart_connect_ip: Option<String>,
    /// Optional static Logto `client_id` returned by the DCR shim (`/register`).
    /// `None` disables dynamic client registration advertisement.
    pub dcr_client_id: Option<String>,
    /// Exact OAuth redirect URIs accepted by the proxy and DCR shim.
    pub oauth_redirect_uris: Vec<String>,
    /// Fresh MCP sessions one identity may open back to back.
    pub initialize_burst: u32,
    /// Interval at which one `initialize` slot refills once the burst is
    /// spent. One slot at a time, never the whole burst at once — the
    /// `Retry-After` we return is derived from the bucket rather than from
    /// this value, because the two agree only until the quota changes.
    pub initialize_refill: Duration,
    /// Absolute-URI JWT audience Stalwart's OIDC directory requires.
    /// The OAuth proxy sends this as the RFC 8707 `resource` to Logto
    /// (Logto rejects non-URI indicators with `invalid_target`). Default
    /// is `resource_url` (the origin). Never `stalwart`.
    pub stalwart_audience: String,
    /// Browser origins allowed to call `/mcp`. See
    /// [`crate::origin_allowlist`]; never empty.
    pub allowed_origins: Vec<String>,
    /// IANA zone for offset-free local times. See [`crate::timezone`].
    pub default_timezone: String,
    /// Which tools are offered. See [`crate::tool_access`].
    pub tool_access: ToolAccess,
}

impl Config {
    /// Pure constructor. Validates URLs are absolute http(s) and strips
    /// trailing slashes. Used directly by tests; `from_env` wraps it.
    pub fn new(
        resource_url: impl Into<String>,
        authorization_server: impl Into<String>,
        stalwart_dav_base_url: impl Into<String>,
        bind_addr: SocketAddr,
    ) -> Result<Self> {
        let resource_url = resource_origin(resource_url.into());
        let authorization_server = strip_trailing_slash(authorization_server.into());
        let stalwart_dav_base_url = strip_trailing_slash(stalwart_dav_base_url.into());
        validate_url(&resource_url, ENV_RESOURCE_URL)?;
        validate_url(&authorization_server, ENV_AUTH_SERVER_URL)?;
        validate_url(&stalwart_dav_base_url, ENV_STALWART_DAV_BASE_URL)?;
        let allowed_origins = crate::origin_allowlist::default_allowed_origins(&resource_url);
        Ok(Self {
            resource_url: resource_url.clone(),
            authorization_server,
            stalwart_dav_base_url,
            bind_addr,
            metrics_bind_addr: SocketAddr::from(([127, 0, 0, 1], 9090)),
            rate_limit_reads_per_min: DEFAULT_RATE_LIMIT_READS,
            rate_limit_writes_per_min: DEFAULT_RATE_LIMIT_WRITES,
            trusted_proxy_hops: DEFAULT_TRUSTED_PROXY_HOPS,
            stalwart_connect_ip: None,
            dcr_client_id: None,
            oauth_redirect_uris: Vec::new(),
            initialize_burst: DEFAULT_INITIALIZE_BURST,
            initialize_refill: DEFAULT_INITIALIZE_REFILL,
            stalwart_audience: resource_url,
            allowed_origins,
            default_timezone: crate::timezone::FALLBACK_DEFAULT_TZ.to_owned(),
            tool_access: ToolAccess::default(),
        })
    }

    /// Audiences we accept on inbound Logto access tokens: the origin
    /// (`CALDAV_MCP_RESOURCE_URL`), `{origin}/mcp` (RFC 9728 resource some
    /// clients put in `aud`), and `stalwart_audience` (the absolute URI
    /// sent to Logto / required by Stalwart).
    pub fn accepted_token_audiences(&self) -> Vec<String> {
        let mut v = vec![
            self.resource_url.clone(),
            crate::oauth_metadata::mcp_resource(&self.resource_url),
            self.stalwart_audience.clone(),
        ];
        v.sort();
        v.dedup();
        v
    }

    /// Load from environment variables. Missing required vars are fatal at
    /// startup — we refuse to boot rather than silently fall back to a
    /// development default in production.
    pub fn from_env() -> Result<Self> {
        let resource_url = require_env(ENV_RESOURCE_URL)?;
        let authorization_server = require_env(ENV_AUTH_SERVER_URL)?;
        let stalwart_dav_base_url = require_env(ENV_STALWART_DAV_BASE_URL)?;
        let bind_addr_str = std::env::var(ENV_BIND_ADDR).unwrap_or_else(|_| "0.0.0.0:3000".into());
        let bind_addr = SocketAddr::from_str(&bind_addr_str)
            .with_context(|| format!("invalid {ENV_BIND_ADDR}: {bind_addr_str}"))?;
        let explicit_addr = std::env::var(ENV_METRICS_BIND_ADDR).ok();
        let pod_ip = std::env::var(ENV_POD_IP).ok();
        let metrics_bind_addr =
            resolve_metrics_bind_addr(explicit_addr.as_deref(), pod_ip.as_deref())?;

        let mut cfg = Self::new(
            resource_url,
            authorization_server,
            stalwart_dav_base_url,
            bind_addr,
        )?;
        cfg.metrics_bind_addr = metrics_bind_addr;
        cfg.rate_limit_reads_per_min =
            parse_rate_limit(ENV_RATE_LIMIT_READS, DEFAULT_RATE_LIMIT_READS)?;
        cfg.rate_limit_writes_per_min =
            parse_rate_limit(ENV_RATE_LIMIT_WRITES, DEFAULT_RATE_LIMIT_WRITES)?;
        cfg.trusted_proxy_hops = parse_trusted_proxy_hops()?;
        cfg.stalwart_connect_ip = std::env::var(ENV_STALWART_CONNECT_IP)
            .ok()
            .filter(|s| !s.trim().is_empty());
        cfg.dcr_client_id = std::env::var(ENV_DCR_CLIENT_ID)
            .ok()
            .filter(|s| !s.trim().is_empty());
        cfg.oauth_redirect_uris = parse_redirect_uris_env()?;
        cfg.initialize_burst = parse_initialize_burst()?;
        cfg.initialize_refill = parse_initialize_refill()?;
        cfg.allowed_origins = crate::origin_allowlist::allowed_origins_from_env(&cfg.resource_url)?;
        cfg.default_timezone = crate::timezone::parse_default_timezone(
            std::env::var(crate::timezone::ENV_DEFAULT_TZ)
                .ok()
                .as_deref(),
        )?;
        cfg.tool_access = ToolAccess::from_env()?;
        cfg.stalwart_audience = match std::env::var(ENV_STALWART_AUDIENCE)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                // RFC 8707: Logto rejects a non-URI resource with invalid_target.
                // The previous default `stalwart` is the Logto API *name*, not
                // an indicator — never send it.
                if raw == "stalwart" || !is_absolute_http_uri(&raw) {
                    anyhow::bail!(
                        "{ENV_STALWART_AUDIENCE} must be an absolute http(s) URI (RFC 8707 resource indicator); got {raw:?}. Do not use the bare string \"stalwart\"."
                    );
                }
                strip_trailing_slash(raw)
            }
            None => cfg.resource_url.clone(),
        };
        Ok(cfg)
    }
}

/// Names that start with our prefix but are no setting, such as a misspelled one.
pub fn unknown_settings(names: impl Iterator<Item = String>) -> Vec<String> {
    let mut unknown: Vec<String> = names
        .filter(|name| name.starts_with("CALDAV_MCP_") && !KNOWN_SETTINGS.contains(&name.as_str()))
        .collect();
    without_service_links("CALDAV_MCP_", &mut unknown);
    unknown.sort();
    unknown
}

/// Kubernetes sets `…SERVICE_HOST`, `…PORT` and more by itself where a Service
/// has the name of this server.
fn without_service_links(prefix: &str, names: &mut Vec<String>) {
    if names.contains(&format!("{prefix}SERVICE_HOST")) {
        names.retain(|name| {
            let rest = &name[prefix.len()..];
            !rest.starts_with("SERVICE_") && !rest.starts_with("PORT")
        });
    }
}

#[cfg(test)]
#[test]
fn what_kubernetes_adds_is_not_called_unknown() {
    let left = |names: &[&str]| {
        let mut names = names.iter().map(|name| format!("X_{name}")).collect();
        without_service_links("X_", &mut names);
        names
    };
    let added = ["SERVICE_HOST", "SERVICE_PORT_HTTP", "PORT", "PORT_80_TCP"];
    assert!(left(&added).is_empty());
    assert_eq!(left(&["SERVICE_HOST", "READONLY"]), ["X_READONLY"]);
    assert_eq!(left(&["PORT"]), ["X_PORT"]);
}

/// Resolve the metrics listener bind address. Priority: explicit env →
/// `{POD_IP}:9090` → `127.0.0.1:9090`. Never returns `0.0.0.0` by default.
fn resolve_metrics_bind_addr(
    explicit_addr: Option<&str>,
    pod_ip: Option<&str>,
) -> Result<SocketAddr> {
    if let Some(addr) = explicit_addr {
        return SocketAddr::from_str(addr)
            .with_context(|| format!("invalid {ENV_METRICS_BIND_ADDR}: {addr}"));
    }
    let ip = pod_ip.map_or(Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)), |ip| {
        IpAddr::from_str(ip.trim_matches(['[', ']']))
            .with_context(|| format!("invalid {ENV_POD_IP}: {ip}"))
    })?;
    Ok(SocketAddr::new(ip, 9090))
}

fn require_env(key: &str) -> Result<String> {
    std::env::var(key).with_context(|| format!("required env var {key} is not set"))
}

fn validate_url(url: &str, key: &str) -> Result<()> {
    parse_secure_http_url(url).with_context(|| {
        format!(
            "{key} must be an absolute HTTPS URL (HTTP is allowed only for loopback), got: {url}"
        )
    })?;
    Ok(())
}

/// RFC 8707 resource indicator: absolute http(s) URI. Rejects bare tokens
/// such as `stalwart` that Logto answers with `invalid_target`.
pub fn is_absolute_http_uri(url: &str) -> bool {
    parse_secure_http_url(url).is_ok()
}

fn parse_secure_http_url(value: &str) -> Result<Url> {
    let parsed = Url::parse(value).context("invalid URL")?;
    let host = parsed.host_str().context("URL has no host")?;
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && loopback) {
        anyhow::bail!("cleartext HTTP is only allowed for loopback hosts");
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        anyhow::bail!("URL must not contain user info, a query, or a fragment");
    }
    Ok(parsed)
}

fn parse_rate_limit(key: &str, default: u32) -> Result<u32> {
    match std::env::var(key) {
        Err(_) => Ok(default),
        Ok(raw) => {
            let v: u32 = raw
                .trim()
                .parse()
                .with_context(|| format!("{key} must be a positive integer, got: {raw}"))?;
            if v == 0 {
                anyhow::bail!("{key} must be > 0");
            }
            Ok(v)
        }
    }
}

fn parse_redirect_uris_env() -> Result<Vec<String>> {
    let raw = require_env(oauth_redirect::ENV_OAUTH_REDIRECT_URIS)?;
    oauth_redirect::parse_allowlist(&raw, oauth_redirect::ENV_OAUTH_REDIRECT_URIS)
}

/// Default `initialize` burst. Raising it lets fewer identities fill
/// `session::MAX_SESSIONS` for everyone, so weigh the two together.
pub const DEFAULT_INITIALIZE_BURST: u32 = 24;

/// Default refill: one slot per minute, so 24 minutes from empty to full.
pub const DEFAULT_INITIALIZE_REFILL: Duration = Duration::from_secs(60);

fn parse_initialize_burst() -> Result<u32> {
    std::env::var(ENV_INITIALIZE_BURST).map_or_else(
        |_| Ok(DEFAULT_INITIALIZE_BURST),
        |raw| {
            let value: u32 = raw.trim().parse().with_context(|| {
                format!("{ENV_INITIALIZE_BURST} must be a positive integer, got: {raw}")
            })?;
            if value == 0 {
                anyhow::bail!("{ENV_INITIALIZE_BURST} must be greater than zero");
            }
            Ok(value)
        },
    )
}

fn parse_initialize_refill() -> Result<Duration> {
    std::env::var(ENV_INITIALIZE_REFILL_SECONDS).map_or_else(
        |_| Ok(DEFAULT_INITIALIZE_REFILL),
        |raw| {
            let secs: u64 = raw.trim().parse().with_context(|| {
                format!("{ENV_INITIALIZE_REFILL_SECONDS} must be a positive integer number of seconds, got: {raw}")
            })?;
            if secs == 0 {
                anyhow::bail!("{ENV_INITIALIZE_REFILL_SECONDS} must be greater than zero");
            }
            Ok(Duration::from_secs(secs))
        },
    )
}

fn parse_trusted_proxy_hops() -> Result<usize> {
    std::env::var(ENV_TRUSTED_PROXY_HOPS).map_or_else(
        |_| Ok(DEFAULT_TRUSTED_PROXY_HOPS),
        |raw| {
            raw.trim().parse().with_context(|| {
                format!("{ENV_TRUSTED_PROXY_HOPS} must be a non-negative integer, got: {raw}")
            })
        },
    )
}

/// The origin, also when the address for clients, `{origin}/mcp`, was given.
fn resource_origin(raw: String) -> String {
    let url = strip_trailing_slash(raw);
    match url.strip_suffix("/mcp") {
        // `https://mcp` is a host, not a path.
        Some(origin) if origin.contains("://") => strip_trailing_slash(origin.to_owned()),
        _ => url,
    }
}

fn strip_trailing_slash(mut s: String) -> String {
    while s.ends_with('/') {
        s.pop();
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::new(
            "https://caldav-mcp.example.test/",
            "https://login.example.test/oidc",
            "https://mail.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
    }

    #[test]
    fn strips_trailing_slash_on_resource_url() {
        assert_eq!(cfg().resource_url, "https://caldav-mcp.example.test");
    }

    #[test]
    fn the_address_for_clients_is_accepted_as_resource_url() {
        for (given, origin) in [
            ("https://dav.example.test/mcp", "https://dav.example.test"),
            ("https://dav.example.test/mcp/", "https://dav.example.test"),
            ("https://mcp", "https://mcp"),
        ] {
            let config = Config::new(
                given,
                "https://login.example.test",
                "https://mail.example.test",
                SocketAddr::from(([0, 0, 0, 0], 3000)),
            )
            .unwrap();
            assert_eq!(config.resource_url, origin);
            assert_eq!(config.stalwart_audience, origin);
        }
    }

    #[test]
    fn rejects_non_http_url() {
        let err = Config::new(
            "caldav-mcp.example.test",
            "https://login.example.test",
            "https://mail.example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        );
        assert!(err.is_err());
    }

    #[test]
    fn accepted_audiences_include_origin_and_mcp_path() {
        let a = cfg().accepted_token_audiences();
        assert!(a.contains(&"https://caldav-mcp.example.test".to_owned()));
        assert!(a.contains(&"https://caldav-mcp.example.test/mcp".to_owned()));
        assert!(!a.iter().any(|x| x == "stalwart"));
        assert_eq!(cfg().stalwart_audience, "https://caldav-mcp.example.test");
    }

    #[test]
    fn rejects_bare_stalwart_as_rfc8707_resource() {
        assert!(!is_absolute_http_uri("stalwart"));
        assert!(!is_absolute_http_uri(""));
        assert!(!is_absolute_http_uri("caldav-mcp.example.org"));
        assert!(is_absolute_http_uri("https://caldav-mcp.example.org"));
        assert!(is_absolute_http_uri("https://dav.example.org"));
    }

    #[test]
    fn rejects_cleartext_remote_and_prefix_only_urls() {
        assert!(!is_absolute_http_uri("http://dav.example.test"));
        assert!(!is_absolute_http_uri("https://"));
        assert!(!is_absolute_http_uri("https://user@dav.example.test"));
        assert!(!is_absolute_http_uri("https://dav.example.test?secret=x"));
    }

    #[test]
    fn permits_cleartext_only_for_local_development() {
        assert!(is_absolute_http_uri("http://localhost:3000"));
        assert!(is_absolute_http_uri("http://127.0.0.1:3000"));
        assert!(is_absolute_http_uri("http://[::1]:3000"));
    }

    #[test]
    fn metrics_bind_prefers_explicit_then_pod_ip_then_localhost() {
        assert_eq!(
            resolve_metrics_bind_addr(Some("0.0.0.0:1234"), Some("10.0.0.5"))
                .unwrap()
                .to_string(),
            "0.0.0.0:1234"
        );
        assert_eq!(
            resolve_metrics_bind_addr(None, Some("10.0.0.5"))
                .unwrap()
                .to_string(),
            "10.0.0.5:9090"
        );
        assert_eq!(
            resolve_metrics_bind_addr(None, Some("fd00::5"))
                .unwrap()
                .to_string(),
            "[fd00::5]:9090"
        );
        assert_eq!(
            resolve_metrics_bind_addr(None, Some("pod"))
                .unwrap_err()
                .to_string(),
            "invalid POD_IP: pod"
        );
        assert_eq!(
            resolve_metrics_bind_addr(None, None).unwrap().to_string(),
            "127.0.0.1:9090"
        );
    }

    #[test]
    fn trusted_proxy_hops_defaults_to_one_proxy() {
        assert_eq!(cfg().trusted_proxy_hops, 1);
    }

    /// The burst and refill are the numbers a user meets, so pin them rather
    /// than trusting that nobody edits a constant.
    #[test]
    fn initialize_quota_defaults_are_the_shipped_ones() {
        let c = cfg();
        assert_eq!(c.initialize_burst, 24);
        assert_eq!(c.initialize_refill, Duration::from_secs(60));
    }

    #[test]
    fn only_unknown_settings_are_named() {
        let example = include_str!("../.env.example")
            .lines()
            .filter_map(|line| line.trim_start_matches("# ").split_once('='))
            .map(|(name, _)| name.to_owned())
            .filter(|name| name.starts_with("CALDAV_MCP_"));
        assert!(example.clone().count() > 10);
        assert_eq!(unknown_settings(example), Vec::<String>::new());
        let misspelled = format!("{ENV_BIND_ADDR}ESS");
        let names = [&misspelled, ENV_BIND_ADDR, "PATH"].map(str::to_owned);
        assert_eq!(unknown_settings(names.into_iter()), [misspelled]);
    }

    /// Every setting in the code is in the README table, and the other way round.
    #[test]
    fn the_readme_lists_every_setting() {
        let sources = [
            include_str!("config.rs"),
            include_str!("main.rs"),
            include_str!("oauth_redirect.rs"),
            include_str!("origin_allowlist.rs"),
            include_str!("telemetry.rs"),
            include_str!("timezone.rs"),
            include_str!("tool_access.rs"),
        ];
        let mut in_code: Vec<&str> = sources
            .iter()
            .flat_map(|source| source.split('"'))
            .filter(|text| {
                text.strip_prefix("CALDAV_MCP_").is_some_and(|rest| {
                    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                })
            })
            .collect();
        in_code.sort_unstable();
        in_code.dedup();
        let mut in_readme: Vec<&str> = include_str!("../README.md")
            .lines()
            .filter_map(|line| {
                line.strip_prefix("| `")?
                    .split_once('`')
                    .map(|(name, _)| name)
            })
            .filter(|name| name.starts_with("CALDAV_MCP_"))
            .collect();
        in_readme.sort_unstable();
        assert_eq!(in_code, in_readme);
        let mut known = KNOWN_SETTINGS.to_vec();
        known.sort_unstable();
        assert_eq!(known, in_code);
    }
}
