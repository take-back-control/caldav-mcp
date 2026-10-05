//! `dav-share`: the collection owner grants, verifies or revokes one named
//! delegate's access to exactly one Stalwart calendar or address book, over
//! `WebDAV` ACL (RFC 3744). The procedure, prerequisites and rollback are in
//! `docs/sharing.md`.
//!
//! This is an owner-run command and deliberately not an MCP tool. The MCP
//! servers act as whoever presented the bearer; a share-management tool there
//! would let any agent holding the owner's session widen access to the owner's
//! data. Here the owner runs one command, sees the exact request, and passes
//! `--apply` themselves.
//!
//! Server semantics this relies on, read from the Stalwart source at
//! `v0.16.19` (the deployed tag, checked 2026-10-05) and unchanged at
//! `v0.16.25` in every file cited:
//!
//! - `ACL` replaces the collection's whole ACE list
//!   (`crates/dav/src/common/acl.rs`, `handle_acl_request`), so a grant is a
//!   read-modify-write and a careless one drops every other grantee.
//! - Only `DAV:grant` with a `DAV:href` principal is accepted; `deny`,
//!   `invert`, `all`, `authenticated`, `unauthenticated`, `self` and
//!   `property` principals are refused with 403, and `DAV:all` as a privilege
//!   is refused as abstract.
//! - An ACE principal resolves only as `/dav/pal/<email address>/` or
//!   `/dav/pal/_<account id>/`: `validate_uri` looks the segment up with
//!   `account_id_from_email`, which returns nothing without an `@`. The
//!   read-back, however, names the grantee `/dav/pal/<login name>/`. So a grant
//!   takes the e-mail address and is verified against the principal href,
//!   which is what the delegate's own `whoami` reports.
//! - The read-back is lossy. Stored rights are rendered through
//!   `current_user_privilege_set`, which has no spelling for several rights
//!   JMAP can set. Re-sending a read-back ACE can therefore change it, so this
//!   command refuses any collection that already carries a grantee other than
//!   the one named.
//! - `DAV:read` stores `Read` + `ReadItems`. `DAV:write-content` stores
//!   `AddItems` + `Modify` + `ModifyItems`: create and edit entries, and edit
//!   the collection's own properties, but not delete entries. Deleting an
//!   entry needs `RemoveItems`, which only `DAV:write` grants, and `DAV:write`
//!   also grants `Delete` on the collection itself, so it is not offered.

use std::collections::BTreeSet;
use std::fmt;
use std::io::Read;
use std::process::ExitCode;
use std::time::Duration;

use reqwest::header::CONTENT_TYPE;
use reqwest::{Method, StatusCode};
use roxmltree::{Document, Node};
use url::Url;

const DAV: &str = "DAV:";
const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
const CARDDAV: &str = "urn:ietf:params:xml:ns:carddav";
const BEARER_ENV: &str = "DAV_SHARE_BEARER";
const MAX_BEARER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const PRINCIPAL_PREFIX: &str = "/dav/pal/";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const USAGE: &str = "\
usage:
  dav-share grant  --base-url URL --kind calendar|addressbook --collection HREF
                   --grantee-principal /dav/pal/NAME/ --grantee-email ADDRESS
                   --access read|read-write [--apply] [--bearer-stdin]
  dav-share revoke --base-url URL --kind calendar|addressbook --collection HREF
                   --grantee-principal /dav/pal/NAME/ [--apply] [--bearer-stdin]
  dav-share verify --base-url URL --kind calendar|addressbook --collection HREF
                   --grantee-principal /dav/pal/NAME/ --access none|read|read-write
                   [--bearer-stdin]

grant and revoke are dry runs unless --apply is given. The owner's bearer is
read from stdin with --bearer-stdin, otherwise from DAV_SHARE_BEARER. It is
never printed. See docs/sharing.md.";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let env_bearer = std::env::var(BEARER_ENV).ok();
    let outcome = run(&args, env_bearer, std::io::stdin().lock()).await;
    match outcome {
        Ok(report) => {
            for line in report {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            for line in &error.report {
                println!("{line}");
            }
            eprintln!("dav-share: {}", error.kind);
            ExitCode::from(error.kind.exit_code())
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum ErrorKind {
    /// The command line or credential input is unusable. Nothing was sent.
    Usage(String),
    /// A fail-closed precondition refused the change. Nothing was written.
    Refused(String),
    /// A request failed or the read-back did not match.
    Failed(String),
}

impl ErrorKind {
    const fn exit_code(&self) -> u8 {
        match self {
            Self::Failed(_) => 1,
            Self::Usage(_) => 2,
            Self::Refused(_) => 3,
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => write!(f, "usage error: {message}"),
            Self::Refused(message) => write!(f, "refused, nothing written: {message}"),
            Self::Failed(message) => write!(f, "failed: {message}"),
        }
    }
}

/// An error plus whatever the run had already reported, so a failure after a
/// write still shows what was written.
#[derive(Debug)]
struct RunError {
    kind: ErrorKind,
    report: Vec<String>,
}

impl From<ErrorKind> for RunError {
    fn from(kind: ErrorKind) -> Self {
        Self {
            kind,
            report: Vec::new(),
        }
    }
}

fn usage(message: impl Into<String>) -> ErrorKind {
    ErrorKind::Usage(message.into())
}

fn refused(message: impl Into<String>) -> ErrorKind {
    ErrorKind::Refused(message.into())
}

fn failed(message: impl Into<String>) -> ErrorKind {
    ErrorKind::Failed(message.into())
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Calendar,
    AddressBook,
}

impl Kind {
    fn parse(value: &str) -> Result<Self, ErrorKind> {
        match value {
            "calendar" => Ok(Self::Calendar),
            "addressbook" => Ok(Self::AddressBook),
            other => Err(usage(format!(
                "--kind must be calendar or addressbook, not {other:?}"
            ))),
        }
    }

    const fn segment(self) -> &'static str {
        match self {
            Self::Calendar => "cal",
            Self::AddressBook => "card",
        }
    }

    const fn resource_type(self) -> (&'static str, &'static str) {
        match self {
            Self::Calendar => (CALDAV, "calendar"),
            Self::AddressBook => (CARDDAV, "addressbook"),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Calendar => "calendar",
            Self::AddressBook => "address book",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    None,
    Read,
    ReadWrite,
}

impl Access {
    fn parse(value: &str, allow_none: bool) -> Result<Self, ErrorKind> {
        match value {
            "read" => Ok(Self::Read),
            "read-write" => Ok(Self::ReadWrite),
            "none" if allow_none => Ok(Self::None),
            other => Err(usage(format!(
                "--access must be {}, not {other:?}",
                if allow_none {
                    "none, read or read-write"
                } else {
                    "read or read-write"
                }
            ))),
        }
    }

    /// The `DAV:` privileges sent in the ACE.
    const fn request_privileges(self) -> &'static [&'static str] {
        match self {
            Self::None => &[],
            Self::Read => &["read"],
            Self::ReadWrite => &["read", "write-content"],
        }
    }

    /// What Stalwart reports back for the stored rights. `DAV:read` stores
    /// `Read` + `ReadItems`, rendered as `read` and
    /// `read-current-user-privilege-set`; `write-content` stores `AddItems`,
    /// `Modify` and `ModifyItems`, rendered as `write-properties` and
    /// `write-content` (`AddItems` has no rendering).
    fn expected_readback(self) -> BTreeSet<String> {
        let names: &[&str] = match self {
            Self::None => &[],
            Self::Read => &["read", "read-current-user-privilege-set"],
            Self::ReadWrite => &[
                "read",
                "read-current-user-privilege-set",
                "write-content",
                "write-properties",
            ],
        };
        names.iter().map(|name| qualified(DAV, name)).collect()
    }

    const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Read => "read",
            Self::ReadWrite => "read-write",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Grant,
    Revoke,
    Verify,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CollectionRef {
    /// Decoded path, always with a trailing slash.
    path: String,
    owner: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrincipalRef {
    /// Decoded path, always with a trailing slash.
    path: String,
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    command: Command,
    base_url: Url,
    kind: Kind,
    collection: CollectionRef,
    grantee: PrincipalRef,
    grantee_email: Option<String>,
    access: Access,
    apply: bool,
    bearer_stdin: bool,
}

fn parse_args(raw: &[String]) -> Result<Args, ErrorKind> {
    let mut iter = raw.iter();
    let command = match iter.next().map(String::as_str) {
        Some("grant") => Command::Grant,
        Some("revoke") => Command::Revoke,
        Some("verify") => Command::Verify,
        Some(other) => return Err(usage(format!("unknown command {other:?}\n{USAGE}"))),
        None => return Err(usage(USAGE)),
    };

    let mut base_url = None;
    let mut kind = None;
    let mut collection = None;
    let mut grantee = None;
    let mut grantee_email = None;
    let mut access = None;
    let mut apply = false;
    let mut bearer_stdin = false;

    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--apply" => set_once(&mut apply, flag)?,
            "--bearer-stdin" => set_once(&mut bearer_stdin, flag)?,
            "--base-url"
            | "--kind"
            | "--collection"
            | "--grantee-principal"
            | "--grantee-email"
            | "--access" => {
                let value = iter
                    .next()
                    .ok_or_else(|| usage(format!("{flag} needs a value")))?;
                let slot = match flag.as_str() {
                    "--base-url" => &mut base_url,
                    "--kind" => &mut kind,
                    "--collection" => &mut collection,
                    "--grantee-principal" => &mut grantee,
                    "--grantee-email" => &mut grantee_email,
                    _ => &mut access,
                };
                if slot.replace(value.as_str()).is_some() {
                    return Err(usage(format!("{flag} given twice")));
                }
            }
            other => return Err(usage(format!("unknown argument {other:?}"))),
        }
    }

    let base_url = parse_base_url(base_url.ok_or_else(|| usage("--base-url is required"))?)?;
    let kind = Kind::parse(kind.ok_or_else(|| usage("--kind is required"))?)?;
    let collection = parse_collection(
        collection.ok_or_else(|| usage("--collection is required"))?,
        kind,
    )?;
    let grantee =
        parse_principal(grantee.ok_or_else(|| usage("--grantee-principal is required"))?)?;
    if grantee.name == collection.owner {
        return Err(usage(
            "the grantee is the collection's owner; an owner needs no grant",
        ));
    }

    let access = match command {
        Command::Grant => {
            Access::parse(access.ok_or_else(|| usage("grant needs --access"))?, false)?
        }
        Command::Verify => {
            Access::parse(access.ok_or_else(|| usage("verify needs --access"))?, true)?
        }
        Command::Revoke => {
            if access.is_some() {
                return Err(usage("revoke takes no --access; it removes the grant"));
            }
            Access::None
        }
    };
    let grantee_email = match (command, grantee_email) {
        (Command::Grant, Some(email)) => Some(parse_email(email)?),
        (Command::Grant, None) => {
            return Err(usage(
                "grant needs --grantee-email: Stalwart resolves an ACE principal only by \
                 e-mail address",
            ));
        }
        (_, Some(_)) => return Err(usage("--grantee-email is only used by grant")),
        (_, None) => None,
    };
    if command == Command::Verify && apply {
        return Err(usage("verify is read-only and takes no --apply"));
    }

    Ok(Args {
        command,
        base_url,
        kind,
        collection,
        grantee,
        grantee_email,
        access,
        apply,
        bearer_stdin,
    })
}

fn set_once(slot: &mut bool, flag: &str) -> Result<(), ErrorKind> {
    if *slot {
        return Err(usage(format!("{flag} given twice")));
    }
    *slot = true;
    Ok(())
}

fn parse_base_url(value: &str) -> Result<Url, ErrorKind> {
    let url = Url::parse(value).map_err(|e| usage(format!("--base-url: {e}")))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => return Err(usage("--base-url must be https (http only for loopback)")),
    }
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(usage(
            "--base-url must be a bare origin such as https://dav.example.org",
        ));
    }
    Ok(url)
}

/// Characters a path segment may carry here. Narrower than Stalwart allows,
/// on purpose: anything outside this set is refused rather than encoded.
const fn is_segment_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '+')
}

fn checked_segment<'a>(segment: &'a str, what: &str) -> Result<&'a str, ErrorKind> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || !segment.chars().all(is_segment_char)
    {
        return Err(usage(format!("{what}: invalid path segment {segment:?}")));
    }
    Ok(segment)
}

/// `/dav/cal/<owner>/<collection>/` or `/dav/card/<owner>/<collection>/`,
/// exactly. A home (`/dav/cal/<owner>/`) is refused: it is not a collection a
/// grant can name, and a grant there would read as covering everything.
fn parse_collection(value: &str, kind: Kind) -> Result<CollectionRef, ErrorKind> {
    if !value.starts_with('/') || value.contains("//") {
        return Err(usage(
            "--collection must be a path such as /dav/cal/owner/name/, as list_calendars \
             or list_address_books returns it",
        ));
    }
    let parts: Vec<&str> = value.trim_end_matches('/').split('/').collect();
    let [first, dav, segment, owner, name] = parts.as_slice() else {
        return Err(usage(format!(
            "--collection must have the shape /dav/{}/<owner>/<collection>/",
            kind.segment()
        )));
    };
    if !first.is_empty() || *dav != "dav" || *segment != kind.segment() {
        return Err(usage(format!(
            "--collection must start with /dav/{}/ for --kind {}",
            kind.segment(),
            match kind {
                Kind::Calendar => "calendar",
                Kind::AddressBook => "addressbook",
            }
        )));
    }
    let owner = checked_segment(owner, "--collection")?;
    if owner.starts_with('_') {
        return Err(usage(
            "--collection: name the owner, not a numeric account id",
        ));
    }
    let name = checked_segment(name, "--collection")?;
    Ok(CollectionRef {
        path: format!("/dav/{}/{owner}/{name}/", kind.segment()),
        owner: owner.to_owned(),
    })
}

/// `/dav/pal/<login name>/`, exactly, as the delegate's `whoami` reports it.
/// The `_<id>` form is refused: an id names no one a reader can check.
fn parse_principal(value: &str) -> Result<PrincipalRef, ErrorKind> {
    let decoded = percent_decode(value)
        .ok_or_else(|| usage("--grantee-principal is not a valid percent-encoded path"))?;
    let name = decoded
        .strip_prefix(PRINCIPAL_PREFIX)
        .and_then(|rest| rest.strip_suffix('/'))
        .ok_or_else(|| usage("--grantee-principal must have the shape /dav/pal/<name>/"))?;
    let name = checked_segment(name, "--grantee-principal")?;
    if name.starts_with('_') {
        return Err(usage(
            "--grantee-principal: name the person, not a numeric account id",
        ));
    }
    Ok(PrincipalRef {
        path: format!("{PRINCIPAL_PREFIX}{name}/"),
        name: name.to_owned(),
    })
}

fn parse_email(value: &str) -> Result<String, ErrorKind> {
    let bad = || {
        usage(format!(
            "--grantee-email {value:?} is not a plain e-mail address"
        ))
    };
    let (local, domain) = value.split_once('@').ok_or_else(bad)?;
    let local_ok = !local.is_empty()
        && local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    let domain_ok = domain.contains('.')
        && !domain.starts_with(['.', '-'])
        && !domain.ends_with(['.', '-'])
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
    if !local_ok || !domain_ok || value.len() > 254 {
        return Err(bad());
    }
    Ok(value.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// Credential
// ---------------------------------------------------------------------------

/// The owner's bearer. It has no `Display` and its `Debug` is redacted, so no
/// format string in this file can print it.
struct Bearer(String);

impl fmt::Debug for Bearer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bearer(<redacted>)")
    }
}

fn read_bearer(
    from_stdin: bool,
    env_value: Option<String>,
    stdin: impl Read,
) -> Result<Bearer, ErrorKind> {
    let raw = match (from_stdin, env_value) {
        (true, Some(_)) => {
            return Err(usage(format!(
                "both --bearer-stdin and {BEARER_ENV} are set; give exactly one"
            )));
        }
        (false, None) => {
            return Err(usage(format!(
                "no credential: pass the owner's bearer on stdin with --bearer-stdin, or \
                 in {BEARER_ENV}"
            )));
        }
        (false, Some(value)) => value,
        (true, None) => {
            let mut buffer = String::new();
            stdin
                .take(MAX_BEARER_BYTES as u64 + 1)
                .read_to_string(&mut buffer)
                .map_err(|_| usage("stdin did not carry a UTF-8 bearer"))?;
            buffer
        }
    };
    let token = raw.trim();
    if token.is_empty() {
        return Err(usage("the bearer is empty"));
    }
    if token.len() > MAX_BEARER_BYTES {
        return Err(usage("the bearer is implausibly long"));
    }
    // A bearer is one token68 string (RFC 6750). Whitespace or a colon means
    // something else was supplied, most likely `user:password` or an app
    // password, and neither is accepted here.
    if token
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == ':')
    {
        return Err(usage(
            "the credential is not a bearer token; Basic credentials and app passwords \
             are not accepted",
        ));
    }
    Ok(Bearer(token.to_owned()))
}

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

fn propfind_body(props: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:propfind xmlns:D=\"DAV:\" \
         xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>{props}</D:prop></D:propfind>"
    )
}

fn whoami_body() -> String {
    propfind_body("<D:current-user-principal/>")
}

fn collection_body() -> String {
    propfind_body("<D:resourcetype/><D:displayname/><D:owner/><D:acl/>")
}

fn principal_body() -> String {
    propfind_body("<D:resourcetype/><D:principal-URL/><C:calendar-user-type/>")
}

/// The complete ACL the collection will hold: one ACE for the grantee, or
/// none. Never anything else, because `ACL` replaces the whole list.
fn acl_body(grant: Option<(&str, Access)>) -> String {
    let mut body =
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:acl xmlns:D=\"DAV:\">");
    if let Some((email, access)) = grant {
        body.push_str("<D:ace><D:principal><D:href>");
        body.push_str(PRINCIPAL_PREFIX);
        body.push_str(email);
        body.push_str("/</D:href></D:principal><D:grant>");
        for privilege in access.request_privileges() {
            body.push_str("<D:privilege><D:");
            body.push_str(privilege);
            body.push_str("/></D:privilege>");
        }
        body.push_str("</D:grant></D:ace>");
    }
    body.push_str("</D:acl>");
    body
}

// ---------------------------------------------------------------------------
// Response parsing
// ---------------------------------------------------------------------------

fn qualified(namespace: &str, local: &str) -> String {
    format!("{{{namespace}}}{local}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AcePrincipal {
    Href(String),
    /// `all`, `authenticated`, `unauthenticated`, `self`, `property`, or
    /// anything else that is not one named principal.
    Broad(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Ace {
    principal: AcePrincipal,
    grant: BTreeSet<String>,
    /// `deny`, `invert`, `protected` or `inherited`, if the ACE carries one.
    /// The gate refuses any of them, so only the first needs naming.
    oddity: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CollectionState {
    display_name: Option<String>,
    owner: Option<String>,
    is_kind: bool,
    aces: Vec<Ace>,
}

fn dav_child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|child| child.has_tag_name((DAV, name)))
}

fn text_of(node: Node<'_, '_>) -> Option<String> {
    node.text()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(ToOwned::to_owned)
}

fn status_is_ok(node: Node<'_, '_>) -> bool {
    dav_child(node, "status")
        .and_then(|status| status.text())
        .is_some_and(|text| text.split_whitespace().nth(1) == Some("200"))
}

/// The single `DAV:response` of a Depth 0 PROPFIND, or the reason there is
/// not one.
fn single_response<'a, 'input>(
    document: &'a Document<'input>,
) -> Result<Node<'a, 'input>, ErrorKind> {
    let root = document.root_element();
    if !root.has_tag_name((DAV, "multistatus")) {
        return Err(failed("response is not a DAV:multistatus"));
    }
    let mut responses = root
        .children()
        .filter(|n| n.has_tag_name((DAV, "response")));
    let first = responses
        .next()
        .ok_or_else(|| failed("multistatus carried no response"))?;
    if responses.next().is_some() {
        return Err(failed("a Depth 0 PROPFIND returned more than one response"));
    }
    Ok(first)
}

/// Properties from every `200` propstat of one response.
fn ok_props<'a, 'input>(response: Node<'a, 'input>) -> impl Iterator<Item = Node<'a, 'input>> {
    response
        .children()
        .filter(|n| n.has_tag_name((DAV, "propstat")) && status_is_ok(*n))
        .filter_map(|propstat| dav_child(propstat, "prop"))
        .flat_map(|prop| prop.children().filter(Node::is_element))
}

fn parse_current_user_principal(xml: &str) -> Result<String, ErrorKind> {
    let document = Document::parse(xml).map_err(|e| failed(format!("PROPFIND XML: {e}")))?;
    let response = single_response(&document)?;
    ok_props(response)
        .find(|prop| prop.has_tag_name((DAV, "current-user-principal")))
        .and_then(|prop| dav_child(prop, "href"))
        .and_then(text_of)
        .ok_or_else(|| failed("server did not report DAV:current-user-principal"))
}

fn parse_ace(node: Node<'_, '_>) -> Ace {
    let mut ace = Ace {
        principal: AcePrincipal::Broad("missing".to_owned()),
        grant: BTreeSet::new(),
        oddity: None,
    };
    let principal_of = |principal: Node<'_, '_>| {
        let inner = principal.children().find(Node::is_element);
        match inner {
            Some(href) if href.has_tag_name((DAV, "href")) => {
                AcePrincipal::Href(text_of(href).unwrap_or_default())
            }
            Some(other) => AcePrincipal::Broad(other.tag_name().name().to_owned()),
            None => AcePrincipal::Broad("empty".to_owned()),
        }
    };
    for child in node.children().filter(Node::is_element) {
        if child.has_tag_name((DAV, "principal")) {
            ace.principal = principal_of(child);
        } else if child.has_tag_name((DAV, "invert")) {
            ace.oddity.get_or_insert("invert");
            if let Some(principal) = dav_child(child, "principal") {
                ace.principal = principal_of(principal);
            }
        } else if child.has_tag_name((DAV, "grant")) {
            for privilege in child
                .children()
                .filter(|n| n.has_tag_name((DAV, "privilege")))
            {
                if let Some(inner) = privilege.children().find(Node::is_element) {
                    ace.grant.insert(qualified(
                        inner.tag_name().namespace().unwrap_or_default(),
                        inner.tag_name().name(),
                    ));
                }
            }
        } else if child.has_tag_name((DAV, "deny")) {
            ace.oddity.get_or_insert("deny");
        } else if child.has_tag_name((DAV, "protected")) {
            ace.oddity.get_or_insert("protected");
        } else if child.has_tag_name((DAV, "inherited")) {
            ace.oddity.get_or_insert("inherited");
        }
    }
    ace
}

fn parse_collection_state(xml: &str, kind: Kind) -> Result<CollectionState, ErrorKind> {
    let document = Document::parse(xml).map_err(|e| failed(format!("PROPFIND XML: {e}")))?;
    let response = single_response(&document)?;
    let mut state = CollectionState {
        display_name: None,
        owner: None,
        is_kind: false,
        aces: Vec::new(),
    };
    let mut saw_acl = false;
    for prop in ok_props(response) {
        if prop.has_tag_name((DAV, "resourcetype")) {
            state.is_kind = prop
                .children()
                .any(|n| n.has_tag_name(kind.resource_type()));
        } else if prop.has_tag_name((DAV, "displayname")) {
            state.display_name = text_of(prop);
        } else if prop.has_tag_name((DAV, "owner")) {
            state.owner = dav_child(prop, "href").and_then(text_of);
        } else if prop.has_tag_name((DAV, "acl")) {
            saw_acl = true;
            state.aces = prop
                .children()
                .filter(|n| n.has_tag_name((DAV, "ace")))
                .map(parse_ace)
                .collect();
        }
    }
    if !saw_acl {
        return Err(failed(
            "server did not return DAV:acl for the collection; the token may not be the \
             owner's",
        ));
    }
    Ok(state)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrincipalLookup {
    Found {
        principal_url: Option<String>,
        user_type: Option<String>,
    },
    /// The server answered with a non-200 status for the principal.
    Status(String),
}

fn parse_principal_lookup(xml: &str) -> Result<PrincipalLookup, ErrorKind> {
    let document = Document::parse(xml).map_err(|e| failed(format!("PROPFIND XML: {e}")))?;
    let response = single_response(&document)?;
    if let Some(status) = dav_child(response, "status").and_then(text_of) {
        return Ok(PrincipalLookup::Status(status));
    }
    let mut principal_url = None;
    let mut user_type = None;
    let mut is_principal = false;
    for prop in ok_props(response) {
        if prop.has_tag_name((DAV, "principal-URL")) {
            principal_url = dav_child(prop, "href").and_then(text_of);
        } else if prop.has_tag_name((CALDAV, "calendar-user-type")) {
            user_type = text_of(prop);
        } else if prop.has_tag_name((DAV, "resourcetype")) {
            is_principal = prop.children().any(|n| n.has_tag_name((DAV, "principal")));
        }
    }
    if !is_principal {
        return Ok(PrincipalLookup::Status(
            "resource is not a DAV:principal".to_owned(),
        ));
    }
    Ok(PrincipalLookup::Found {
        principal_url,
        user_type,
    })
}

fn condition_of(xml: &str) -> Option<String> {
    let document = Document::parse(xml).ok()?;
    let root = document.root_element();
    if !root.has_tag_name((DAV, "error")) {
        return None;
    }
    root.children()
        .find(Node::is_element)
        .map(|n| n.tag_name().name().to_owned())
}

// ---------------------------------------------------------------------------
// Href comparison
// ---------------------------------------------------------------------------

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = value.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A server href reduced to a decoded, slash-terminated path on `base`'s
/// origin. `None` for anything off-origin or undecodable, which never equals
/// a valid path and so fails every comparison.
fn normalize_href(href: &str, base: &Url) -> Option<String> {
    let path = if href.starts_with('/') && !href.starts_with("//") {
        href.split(['?', '#']).next()?.to_owned()
    } else {
        let url = Url::parse(href).ok()?;
        if url.scheme() != base.scheme()
            || url.host_str() != base.host_str()
            || url.port_or_known_default() != base.port_or_known_default()
        {
            return None;
        }
        url.path().to_owned()
    };
    let mut decoded = percent_decode(&path)?;
    if !decoded.ends_with('/') {
        decoded.push('/');
    }
    Some(decoded)
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

/// What the collection grants the named grantee today.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Current {
    Nothing,
    Exactly(Access),
    /// A grant this command does not produce, for example one set over JMAP.
    Other(BTreeSet<String>),
}

impl fmt::Display for Current {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nothing => f.write_str("no access"),
            Self::Exactly(access) => write!(f, "{}", access.label()),
            Self::Other(privileges) => {
                let list: Vec<&str> = privileges.iter().map(String::as_str).collect();
                write!(f, "unrecognised privilege set [{}]", list.join(", "))
            }
        }
    }
}

/// The fail-closed gate. Every ACE must name the grantee, grant only, and be
/// neither protected nor inherited. Anything else means the collection is
/// shared in a way this command cannot reproduce from the read-back, and
/// writing would silently rewrite or drop it.
fn grantee_access(
    state: &CollectionState,
    grantee: &PrincipalRef,
    base: &Url,
) -> Result<Current, ErrorKind> {
    let mut found = None;
    for ace in &state.aces {
        let href = match &ace.principal {
            AcePrincipal::Href(href) => href,
            AcePrincipal::Broad(kind) => {
                return Err(refused(format!(
                    "the collection already carries a broad ACE (principal {kind}); remove \
                     it by hand before using this command"
                )));
            }
        };
        if let Some(oddity) = ace.oddity {
            return Err(refused(format!(
                "the collection carries a {oddity} ACE for {href}; this command only \
                 manages plain grants"
            )));
        }
        if normalize_href(href, base).as_deref() != Some(grantee.path.as_str()) {
            return Err(refused(format!(
                "the collection is already shared with {href}. ACL replaces the whole \
                 list and Stalwart's read-back cannot reproduce every right, so a write \
                 would alter that grant. Manage this collection by hand (docs/sharing.md)"
            )));
        }
        if found.replace(&ace.grant).is_some() {
            return Err(refused(format!(
                "the collection carries more than one ACE for {}",
                grantee.path
            )));
        }
    }
    Ok(found.map_or(Current::Nothing, |grant| {
        [Access::Read, Access::ReadWrite]
            .into_iter()
            .find(|access| &access.expected_readback() == grant)
            .map_or_else(|| Current::Other(grant.clone()), Current::Exactly)
    }))
}

const fn wanted(command: Command, access: Access) -> Current {
    match (command, access) {
        (Command::Revoke, _) | (_, Access::None) => Current::Nothing,
        (_, access) => Current::Exactly(access),
    }
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

struct Dav {
    http: reqwest::Client,
    base: Url,
    bearer: Bearer,
}

struct Reply {
    status: StatusCode,
    body: String,
}

impl Dav {
    fn new(base: Url, bearer: Bearer) -> Result<Self, ErrorKind> {
        let http = reqwest::Client::builder()
            // A redirect would carry the owner's bearer somewhere this command
            // did not name. Stalwart answers DAV paths directly.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(concat!("dav-share/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| failed(format!("HTTP client: {e}")))?;
        Ok(Self { http, base, bearer })
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        depth: Option<&str>,
        body: String,
    ) -> Result<Reply, ErrorKind> {
        let url = self
            .base
            .join(path)
            .map_err(|e| failed(format!("cannot build URL for {path}: {e}")))?;
        if url.origin() != self.base.origin() {
            return Err(failed(format!("{path} resolves off the DAV origin")));
        }
        let method = Method::from_bytes(method.as_bytes())
            .map_err(|_| failed(format!("invalid method {method}")))?;
        let mut request = self
            .http
            .request(method.clone(), url)
            .bearer_auth(&self.bearer.0)
            .header(CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(body);
        if let Some(depth) = depth {
            request = request.header("Depth", depth);
        }
        // reqwest's error text names the URL and the cause, never headers.
        let mut response = request
            .send()
            .await
            .map_err(|e| failed(format!("{method} {path}: {e}")))?;
        let status = response.status();
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| failed(format!("{method} {path}: reading body: {e}")))?
        {
            if bytes.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(failed(format!("{method} {path}: response body too large")));
            }
            bytes.extend_from_slice(&chunk);
        }
        if status == StatusCode::UNAUTHORIZED {
            return Err(failed(format!(
                "{method} {path}: 401, the bearer was not accepted (expired, or not \
                 issued for the DAV audience)"
            )));
        }
        if status.is_redirection() {
            return Err(failed(format!(
                "{method} {path}: {status}, redirects are not followed with the owner's \
                 bearer; check --base-url"
            )));
        }
        Ok(Reply {
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        })
    }

    async fn propfind(&self, path: &str, body: String) -> Result<Reply, ErrorKind> {
        self.send("PROPFIND", path, Some("0"), body).await
    }

    async fn whoami(&self, kind: Kind) -> Result<String, ErrorKind> {
        let path = format!("/dav/{}/", kind.segment());
        let reply = self.propfind(&path, whoami_body()).await?;
        if reply.status != StatusCode::MULTI_STATUS {
            return Err(failed(format!("PROPFIND {path}: {}", reply.status)));
        }
        let href = parse_current_user_principal(&reply.body)?;
        normalize_href(&href, &self.base)
            .ok_or_else(|| failed(format!("current-user-principal {href:?} is not usable")))
    }

    async fn collection(
        &self,
        collection: &CollectionRef,
        kind: Kind,
    ) -> Result<CollectionState, ErrorKind> {
        let reply = self.propfind(&collection.path, collection_body()).await?;
        match reply.status {
            StatusCode::MULTI_STATUS => parse_collection_state(&reply.body, kind),
            StatusCode::NOT_FOUND => Err(refused(format!("{} does not exist", collection.path))),
            StatusCode::FORBIDDEN => Err(refused(format!(
                "{} is not readable with this bearer",
                collection.path
            ))),
            other => Err(failed(format!("PROPFIND {}: {other}", collection.path))),
        }
    }

    async fn lookup_principal(&self, email: &str) -> Result<PrincipalLookup, ErrorKind> {
        let path = format!("{PRINCIPAL_PREFIX}{email}/");
        let reply = self.propfind(&path, principal_body()).await?;
        match reply.status {
            StatusCode::MULTI_STATUS => parse_principal_lookup(&reply.body),
            other => Ok(PrincipalLookup::Status(other.to_string())),
        }
    }

    async fn set_acl(&self, path: &str, body: String) -> Result<(), ErrorKind> {
        let reply = self.send("ACL", path, None, body).await?;
        if reply.status.is_success() {
            return Ok(());
        }
        let condition = condition_of(&reply.body)
            .map(|c| format!(" (DAV:{c})"))
            .unwrap_or_default();
        Err(failed(format!("ACL {path}: {}{condition}", reply.status)))
    }
}

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------

async fn run(
    raw: &[String],
    env_bearer: Option<String>,
    stdin: impl Read,
) -> Result<Vec<String>, RunError> {
    let args = parse_args(raw)?;
    let bearer = read_bearer(args.bearer_stdin, env_bearer, stdin)?;
    let dav = Dav::new(args.base_url.clone(), bearer)?;
    let mut report = Vec::new();
    match execute(&args, &dav, &mut report).await {
        Ok(()) => Ok(report),
        Err(kind) => Err(RunError { kind, report }),
    }
}

async fn execute(args: &Args, dav: &Dav, report: &mut Vec<String>) -> Result<(), ErrorKind> {
    let collection = &args.collection;
    let grantee = &args.grantee;
    let (me, state) = owned_collection(args, dav).await?;
    let current = grantee_access(&state, grantee, &dav.base)?;
    let target = wanted(args.command, args.access);

    report.push(format!(
        "{} {} ({}), owner {me}",
        args.kind.label(),
        collection.path,
        state.display_name.as_deref().unwrap_or("no display name")
    ));
    report.push(format!("{} has: {current}", grantee.path));

    if args.command == Command::Verify {
        if current == target {
            report.push(format!("verified: {} has exactly {target}", grantee.path));
            return Ok(());
        }
        return Err(failed(format!(
            "verification failed: {} has {current}, expected {target}",
            grantee.path
        )));
    }

    // 3. Before granting, confirm the e-mail address names the grantee and
    //    that the grantee is one individual. A group or list address would
    //    reach everyone in it, so an unconfirmable lookup refuses.
    let body = match (args.command, args.grantee_email.as_deref()) {
        (Command::Grant, Some(email)) => {
            confirm_grantee(dav, email, grantee).await?;
            report.push(format!(
                "{email} resolves to {}, an individual",
                grantee.path
            ));
            acl_body(Some((email, args.access)))
        }
        _ => acl_body(None),
    };

    report.push(format!("wanted: {target}"));
    if current == target {
        report.push("already in place; nothing to write".to_owned());
        return Ok(());
    }
    report.push(format!("ACL {} with body:", collection.path));
    report.push(body.clone());
    if !args.apply {
        report.push("dry run: nothing written. Re-run with --apply to write.".to_owned());
        return Ok(());
    }
    write_and_verify(args, dav, body, &target, report).await
}

/// Steps 1 and 2: the bearer is the owner's, and the collection exists, is of
/// the named kind and is owned by the bearer.
async fn owned_collection(args: &Args, dav: &Dav) -> Result<(String, CollectionState), ErrorKind> {
    let kind = args.kind;
    let collection = &args.collection;

    // 1. The bearer must be the owner's. A delegate holding `write-acl` could
    //    otherwise re-share someone else's collection with this command.
    let me = dav.whoami(kind).await?;
    let owner_principal = format!("{PRINCIPAL_PREFIX}{}/", collection.owner);
    if me != owner_principal {
        return Err(refused(format!(
            "the bearer belongs to {me}, but {} is owned by {owner_principal}; only the \
             owner runs this command",
            collection.path
        )));
    }

    // 2. The collection must exist, be of the named kind, be owned by the
    //    bearer, and carry no grant this command cannot reproduce.
    let state = dav.collection(collection, kind).await?;
    if !state.is_kind {
        return Err(refused(format!(
            "{} is not {} collection",
            collection.path,
            match kind {
                Kind::Calendar => "a calendar",
                Kind::AddressBook => "an address book",
            }
        )));
    }
    match state
        .owner
        .as_deref()
        .and_then(|o| normalize_href(o, &dav.base))
    {
        Some(owner) if owner == me => {}
        Some(owner) => {
            return Err(refused(format!(
                "{} reports owner {owner}, not {me}",
                collection.path
            )));
        }
        None => return Err(refused(format!("{} reports no DAV:owner", collection.path))),
    }
    Ok((me, state))
}

async fn write_and_verify(
    args: &Args,
    dav: &Dav,
    body: String,
    target: &Current,
    report: &mut Vec<String>,
) -> Result<(), ErrorKind> {
    let (kind, collection, grantee) = (args.kind, &args.collection, &args.grantee);

    // 4. Write, then read back. A grant that does not read back as exactly the
    //    named grantee with exactly the wanted rights is removed again: the
    //    gate above guaranteed nobody else was on the list.
    dav.set_acl(&collection.path, body).await?;
    report.push("ACL written".to_owned());
    // From here a failure leaves a written ACL behind, so every error says so.
    let after = dav.collection(collection, kind).await.map_err(|error| {
        failed(format!(
            "the ACL was written but could not be read back ({error}); run `verify` \
             before anything else"
        ))
    })?;
    match grantee_access(&after, grantee, &dav.base) {
        Ok(read_back) if &read_back == target => {
            report.push(format!(
                "read-back verified: {} has {read_back}",
                grantee.path
            ));
            Ok(())
        }
        mismatch => {
            let seen = match mismatch {
                Ok(read_back) => read_back.to_string(),
                Err(error) => error.to_string(),
            };
            if args.command == Command::Grant {
                let unknown = |error: ErrorKind| {
                    failed(format!(
                        "read-back did not match (saw {seen}) and the rollback failed \
                         ({error}); run `verify` and `revoke` before anything else"
                    ))
                };
                dav.set_acl(&collection.path, acl_body(None))
                    .await
                    .map_err(unknown)?;
                let rolled = dav.collection(collection, kind).await.map_err(unknown)?;
                report.push(format!(
                    "rolled back: the collection now carries {} ACE(s)",
                    rolled.aces.len()
                ));
            }
            Err(failed(format!(
                "read-back did not match: wanted {target}, saw {seen}"
            )))
        }
    }
}

async fn confirm_grantee(dav: &Dav, email: &str, grantee: &PrincipalRef) -> Result<(), ErrorKind> {
    match dav.lookup_principal(email).await? {
        PrincipalLookup::Found {
            principal_url,
            user_type,
        } => {
            let resolved = principal_url
                .as_deref()
                .and_then(|href| normalize_href(href, &dav.base));
            if resolved.as_deref() != Some(grantee.path.as_str()) {
                return Err(refused(format!(
                    "{email} resolves to {}, not {}",
                    resolved.as_deref().unwrap_or("no principal-URL"),
                    grantee.path
                )));
            }
            if user_type.as_deref() != Some("INDIVIDUAL") {
                return Err(refused(format!(
                    "{email} is a {} principal, not an individual; group grants are refused",
                    user_type.as_deref().unwrap_or("untyped")
                )));
            }
            Ok(())
        }
        PrincipalLookup::Status(status) => Err(refused(format!(
            "cannot confirm who {email} is (server answered {status}). The owner needs \
             directory read access to the grantee's principal; see the prerequisites in \
             docs/sharing.md"
        ))),
    }
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_string, header, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    const TOKEN: &str = "owner-bearer-ey.J0.sig";
    const EMAIL: &str = "lucy@example.org";
    const COLLECTION: &str = "/dav/cal/julian/work/";

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    fn grant_args(base: &str, extra: &[&str]) -> Vec<String> {
        let mut args = strings(&[
            "grant",
            "--base-url",
            base,
            "--kind",
            "calendar",
            "--collection",
            COLLECTION,
            "--grantee-principal",
            "/dav/pal/lucy/",
            "--grantee-email",
            EMAIL,
            "--access",
            "read",
        ]);
        args.extend(strings(extra));
        args
    }

    fn multistatus(href: &str, props: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><D:multistatus xmlns:D="DAV:" xmlns:A="urn:ietf:params:xml:ns:caldav" xmlns:B="urn:ietf:params:xml:ns:carddav"><D:response><D:href>{href}</D:href><D:propstat><D:prop>{props}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#
        )
    }

    /// An ACE exactly as Stalwart renders one (`responses/acl.rs`).
    fn ace(principal: &str, privileges: &[&str]) -> String {
        let privileges = privileges
            .iter()
            .map(|p| format!("<D:privilege><D:{p}/></D:privilege>"))
            .collect::<Vec<_>>()
            .concat();
        format!(
            "<D:ace><D:principal><D:href>{principal}</D:href></D:principal><D:grant>{privileges}</D:grant></D:ace>"
        )
    }

    fn collection_xml(aces: &str) -> String {
        multistatus(
            COLLECTION,
            &format!(
                "<D:resourcetype><D:collection/><A:calendar/></D:resourcetype><D:displayname>Work</D:displayname><D:owner><D:href>/dav/pal/julian/</D:href></D:owner><D:acl>{aces}</D:acl>"
            ),
        )
    }

    fn lucy_read() -> String {
        ace(
            "/dav/pal/lucy/",
            &["read", "read-current-user-privilege-set"],
        )
    }

    fn principal_xml(name: &str, user_type: &str) -> String {
        multistatus(
            &format!("/dav/pal/{name}/"),
            &format!(
                "<D:resourcetype><D:collection/><D:principal/></D:resourcetype><D:principal-URL><D:href>/dav/pal/{name}/</D:href></D:principal-URL><A:calendar-user-type>{user_type}</A:calendar-user-type>"
            ),
        )
    }

    fn ms(body: String) -> ResponseTemplate {
        ResponseTemplate::new(207).set_body_string(body)
    }

    async fn mount_whoami(server: &MockServer, who: &str) {
        Mock::given(method("PROPFIND"))
            .and(path("/dav/cal/"))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .and(header("depth", "0"))
            .respond_with(ms(multistatus(
                "/dav/cal/",
                &format!("<D:current-user-principal><D:href>/dav/pal/{who}/</D:href></D:current-user-principal>"),
            )))
            .mount(server)
            .await;
    }

    /// The collection read before the write, then a different one after it.
    async fn mount_collection(server: &MockServer, before: String, after: Option<String>) {
        Mock::given(method("PROPFIND"))
            .and(path(COLLECTION))
            .respond_with(ms(before))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(server)
            .await;
        if let Some(after) = after {
            Mock::given(method("PROPFIND"))
                .and(path(COLLECTION))
                .respond_with(ms(after))
                .with_priority(2)
                .mount(server)
                .await;
        }
    }

    async fn mount_principal(server: &MockServer, template: ResponseTemplate) {
        Mock::given(method("PROPFIND"))
            .and(path(format!("/dav/pal/{EMAIL}/")))
            .respond_with(template)
            .mount(server)
            .await;
    }

    async fn run_with(args: &[String]) -> Result<Vec<String>, RunError> {
        run(args, Some(TOKEN.to_owned()), std::io::empty()).await
    }

    fn acl_requests(requests: &[Request]) -> Vec<String> {
        requests
            .iter()
            .filter(|r| r.method.as_str() == "ACL")
            .map(|r| String::from_utf8(r.body.clone()).unwrap())
            .collect()
    }

    fn assert_no_token(texts: &[String]) {
        for text in texts {
            assert!(!text.contains(TOKEN), "bearer leaked into output: {text}");
        }
    }

    // --- request shape -----------------------------------------------------

    #[test]
    fn acl_bodies_are_exact() {
        assert_eq!(
            acl_body(Some((EMAIL, Access::Read))),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/pal/lucy@example.org/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
        );
        assert_eq!(
            acl_body(Some((EMAIL, Access::ReadWrite))),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/pal/lucy@example.org/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:write-content/></D:privilege></D:grant></D:ace></D:acl>"
        );
        // An explicit end tag rather than `<D:acl/>`, so the revoke body does
        // not depend on how the server's tokenizer reports an empty element.
        assert_eq!(
            acl_body(None),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:acl xmlns:D=\"DAV:\"></D:acl>"
        );
    }

    #[test]
    fn no_body_can_name_a_broad_principal_or_dangerous_privilege() {
        for access in [Access::Read, Access::ReadWrite] {
            let body = acl_body(Some((EMAIL, access)));
            for forbidden in [
                "<D:all/>",
                "<D:authenticated/>",
                "<D:unauthenticated/>",
                "<D:self/>",
                "<D:property",
                "<D:deny",
                "<D:invert",
                "<D:write/>",
                "<D:write-acl/>",
            ] {
                assert!(!body.contains(forbidden), "{forbidden} in {body}");
            }
            assert_eq!(body.matches("<D:ace>").count(), 1);
            Document::parse(&body).unwrap();
        }
    }

    #[test]
    fn readback_mapping_matches_stalwart_rendering() {
        // `current_user_privilege_set` in crates/dav/src/common/acl.rs.
        let read = Access::Read.expected_readback();
        assert_eq!(
            read,
            ["{DAV:}read", "{DAV:}read-current-user-privilege-set"]
                .map(String::from)
                .into()
        );
        let read_write = Access::ReadWrite.expected_readback();
        assert!(read_write.is_superset(&read));
        assert!(read_write.contains("{DAV:}write-content"));
        assert!(read_write.contains("{DAV:}write-properties"));
        assert!(
            !read_write.contains("{DAV:}write"),
            "write would mean delete"
        );
        assert!(Access::None.expected_readback().is_empty());
    }

    // --- argument validation ----------------------------------------------

    #[test]
    fn collection_hrefs_are_exact() {
        let ok = parse_collection("/dav/cal/julian/work", Kind::Calendar).unwrap();
        assert_eq!(ok.path, "/dav/cal/julian/work/");
        assert_eq!(ok.owner, "julian");
        parse_collection("/dav/card/julian/default/", Kind::AddressBook).unwrap();

        for (href, kind) in [
            ("/dav/cal/julian/", Kind::Calendar),
            ("/dav/cal/", Kind::Calendar),
            ("/dav/cal/julian/work/extra/", Kind::Calendar),
            ("/dav/card/julian/work/", Kind::Calendar),
            ("/dav/cal/julian/work/", Kind::AddressBook),
            ("/dav/cal/julian/../work/", Kind::Calendar),
            ("/dav/cal/julian/./", Kind::Calendar),
            ("/dav/cal/julian/%2e%2e/", Kind::Calendar),
            ("/dav/cal/julian/work?x=1", Kind::Calendar),
            ("/dav/cal//work/", Kind::Calendar),
            ("dav/cal/julian/work/", Kind::Calendar),
            (
                "https://dav.example.org/dav/cal/julian/work/",
                Kind::Calendar,
            ),
            ("/dav/cal/_7/work/", Kind::Calendar),
            ("/dav/itip/julian/inbox/", Kind::Calendar),
        ] {
            assert!(
                matches!(parse_collection(href, kind), Err(ErrorKind::Usage(_))),
                "{href} accepted"
            );
        }
    }

    #[test]
    fn grantee_principal_must_name_one_person() {
        assert_eq!(parse_principal("/dav/pal/lucy/").unwrap().name, "lucy");
        assert_eq!(
            parse_principal("/dav/pal/lucy%40example.org/")
                .unwrap()
                .path,
            "/dav/pal/lucy@example.org/"
        );
        for href in [
            "/dav/pal/",
            "/dav/pal/_12/",
            "/dav/pal/lucy",
            "/dav/pal/lucy/x/",
            "/dav/pal/../",
            "/dav/pal/a%2fb/",
            "/dav/pal/%zz/",
            "/dav/cal/lucy/",
            "DAV:all",
            "all",
        ] {
            assert!(parse_principal(href).is_err(), "{href} accepted");
        }
    }

    #[test]
    fn grantee_email_must_be_plain() {
        assert_eq!(parse_email("Lucy@Example.org").unwrap(), "lucy@example.org");
        for email in [
            "lucy",
            "@example.org",
            "lucy@",
            "lucy@localhost",
            "lucy@example.org/",
            "lucy@example..org/../x",
            "lu cy@example.org",
            "lucy@-example.org",
            "lucy%40x@example.org",
            "<lucy@example.org>",
        ] {
            assert!(parse_email(email).is_err(), "{email} accepted");
        }
    }

    #[test]
    fn base_url_must_be_an_https_origin() {
        parse_base_url("https://dav.example.org").unwrap();
        parse_base_url("http://127.0.0.1:8080").unwrap();
        for url in [
            "http://dav.example.org",
            "https://dav.example.org/dav/",
            "https://user:pw@dav.example.org",
            "https://dav.example.org?x=1",
            "ftp://dav.example.org",
        ] {
            assert!(parse_base_url(url).is_err(), "{url} accepted");
        }
    }

    #[test]
    fn command_line_is_fail_closed() {
        let base = "https://dav.example.org";
        // `command` plus the flags every case shares, then the case's own.
        let cmd = |command: &str, tail: &[&str]| {
            let mut args = strings(&[
                command,
                "--base-url",
                base,
                "--kind",
                "calendar",
                "--collection",
                COLLECTION,
            ]);
            args.extend(strings(tail));
            args
        };
        let lucy = ["--grantee-principal", "/dav/pal/lucy/"];
        let with = |extra: &[&'static str]| [lucy.as_slice(), extra].concat();

        parse_args(&grant_args(base, &[])).unwrap();
        let cases: Vec<Vec<String>> = vec![
            grant_args(base, &["--access", "read"]),
            grant_args(base, &["--apply", "--apply"]),
            grant_args(base, &["--bogus"]),
            cmd("grant", &with(&["--access", "read"])),
            cmd(
                "grant",
                &with(&["--grantee-email", EMAIL, "--access", "none"]),
            ),
            cmd(
                "grant",
                &with(&["--grantee-email", EMAIL, "--access", "write"]),
            ),
            cmd(
                "grant",
                &with(&["--grantee-email", EMAIL, "--access", "all"]),
            ),
            cmd(
                "grant",
                &[
                    "--grantee-principal",
                    "/dav/pal/julian/",
                    "--grantee-email",
                    EMAIL,
                    "--access",
                    "read",
                ],
            ),
            cmd("revoke", &with(&["--access", "read"])),
            cmd("revoke", &with(&["--grantee-email", EMAIL])),
            cmd("verify", &with(&["--access", "read", "--apply"])),
            cmd("verify", &with(&[])),
            strings(&["share", "--base-url", base]),
            Vec::new(),
        ];
        for args in cases {
            assert!(
                matches!(parse_args(&args), Err(ErrorKind::Usage(_))),
                "{args:?} accepted"
            );
        }
        assert!(
            !parse_args(&grant_args(base, &[])).unwrap().apply,
            "dry run is the default"
        );
        parse_args(&cmd("revoke", &lucy)).unwrap();
        parse_args(&cmd("verify", &with(&["--access", "none"]))).unwrap();
    }

    // --- credential handling ----------------------------------------------

    #[test]
    fn bearer_input_is_strict_and_redacted() {
        let from_stdin = read_bearer(true, None, format!("{TOKEN}\n").as_bytes()).unwrap();
        assert_eq!(from_stdin.0, TOKEN);
        assert_eq!(format!("{from_stdin:?}"), "Bearer(<redacted>)");
        assert_eq!(
            read_bearer(false, Some(TOKEN.to_owned()), std::io::empty())
                .unwrap()
                .0,
            TOKEN
        );

        for (stdin_flag, env, input) in [
            (true, Some(TOKEN.to_owned()), ""),
            (false, None, ""),
            (true, None, ""),
            (true, None, "   \n"),
            (true, None, "julian:app-password"),
            (true, None, "Bearer abc"),
            (false, Some("am9objpwYXNz am9objpwYXNz".to_owned()), ""),
        ] {
            let result = read_bearer(stdin_flag, env, input.as_bytes());
            assert!(
                matches!(result, Err(ErrorKind::Usage(_))),
                "{input:?} accepted"
            );
        }
        let long = "a".repeat(MAX_BEARER_BYTES + 1);
        assert!(read_bearer(true, None, long.as_bytes()).is_err());
    }

    // --- response parsing -------------------------------------------------

    #[test]
    fn parses_stalwart_acl_readback() {
        let xml = collection_xml(&format!(
            "{}{}",
            lucy_read(),
            "<D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>"
        ));
        let state = parse_collection_state(&xml, Kind::Calendar).unwrap();
        assert!(state.is_kind);
        assert_eq!(state.owner.as_deref(), Some("/dav/pal/julian/"));
        assert_eq!(state.aces.len(), 2);
        assert_eq!(
            state.aces[0].principal,
            AcePrincipal::Href("/dav/pal/lucy/".into())
        );
        assert_eq!(state.aces[0].grant, Access::Read.expected_readback());
        assert_eq!(state.aces[1].principal, AcePrincipal::Broad("all".into()));
        assert!(
            !parse_collection_state(&xml, Kind::AddressBook)
                .unwrap()
                .is_kind
        );
    }

    #[test]
    fn missing_acl_property_fails_closed() {
        let xml = multistatus(
            COLLECTION,
            "<D:resourcetype><D:collection/><A:calendar/></D:resourcetype>",
        );
        assert!(matches!(
            parse_collection_state(&xml, Kind::Calendar),
            Err(ErrorKind::Failed(_))
        ));
    }

    #[test]
    fn gate_refuses_every_ace_it_cannot_reproduce() {
        let base = Url::parse("https://dav.example.org").unwrap();
        let lucy = parse_principal("/dav/pal/lucy/").unwrap();
        let state =
            |aces: &str| parse_collection_state(&collection_xml(aces), Kind::Calendar).unwrap();

        assert_eq!(
            grantee_access(&state(""), &lucy, &base).unwrap(),
            Current::Nothing
        );
        assert_eq!(
            grantee_access(&state(&lucy_read()), &lucy, &base).unwrap(),
            Current::Exactly(Access::Read)
        );
        // Percent-encoded and absolute same-origin spellings are the same principal.
        assert_eq!(
            grantee_access(
                &state(&ace(
                    "https://dav.example.org/dav/pal/lu%63y/",
                    &["read", "read-current-user-privilege-set"]
                )),
                &lucy,
                &base
            )
            .unwrap(),
            Current::Exactly(Access::Read)
        );
        assert!(matches!(
            grantee_access(&state(&ace("/dav/pal/lucy/", &["write"])), &lucy, &base).unwrap(),
            Current::Other(_)
        ));

        for aces in [
            ace("/dav/pal/bob/", &["read"]),
            ace("https://evil.example/dav/pal/lucy/", &["read"]),
            format!("{}{}", lucy_read(), lucy_read()),
            "<D:ace><D:principal><D:authenticated/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>".to_owned(),
            "<D:ace><D:principal><D:href>/dav/pal/lucy/</D:href></D:principal><D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>".to_owned(),
            "<D:ace><D:invert><D:principal><D:href>/dav/pal/lucy/</D:href></D:principal></D:invert><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>".to_owned(),
            "<D:ace><D:principal><D:href>/dav/pal/lucy/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant><D:protected/></D:ace>".to_owned(),
        ] {
            assert!(
                matches!(grantee_access(&state(&aces), &lucy, &base), Err(ErrorKind::Refused(_))),
                "{aces} accepted"
            );
        }
    }

    // --- end to end against a mock Stalwart --------------------------------

    #[tokio::test]
    async fn dry_run_reads_but_never_writes() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(&server, collection_xml(""), None).await;
        mount_principal(&server, ms(principal_xml("lucy", "INDIVIDUAL"))).await;

        let report = run_with(&grant_args(&server.uri(), &[])).await.unwrap();
        assert!(
            report
                .iter()
                .any(|l| l.starts_with("dry run: nothing written"))
        );
        assert!(report.contains(&acl_body(Some((EMAIL, Access::Read)))));
        assert_no_token(&report);
        let requests = server.received_requests().await.unwrap();
        assert!(acl_requests(&requests).is_empty());
        assert!(requests.iter().all(|r| r.method.as_str() == "PROPFIND"));
    }

    #[tokio::test]
    async fn apply_sends_exactly_one_ace_and_verifies_readback() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(
            &server,
            collection_xml(""),
            Some(collection_xml(&lucy_read())),
        )
        .await;
        mount_principal(&server, ms(principal_xml("lucy", "INDIVIDUAL"))).await;
        Mock::given(method("ACL"))
            .and(path(COLLECTION))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .and(header("content-type", "application/xml; charset=utf-8"))
            .and(body_string(acl_body(Some((EMAIL, Access::Read)))))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let report = run_with(&grant_args(&server.uri(), &["--apply"]))
            .await
            .unwrap();
        assert!(
            report
                .iter()
                .any(|l| l == "read-back verified: /dav/pal/lucy/ has read")
        );
        assert_no_token(&report);
    }

    #[tokio::test]
    async fn existing_identical_grant_is_not_rewritten() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(&server, collection_xml(&lucy_read()), None).await;
        mount_principal(&server, ms(principal_xml("lucy", "INDIVIDUAL"))).await;

        let report = run_with(&grant_args(&server.uri(), &["--apply"]))
            .await
            .unwrap();
        assert!(
            report
                .iter()
                .any(|l| l == "already in place; nothing to write")
        );
        assert!(acl_requests(&server.received_requests().await.unwrap()).is_empty());
    }

    async fn assert_refused_without_write(server: &MockServer, args: &[String]) -> String {
        let error = run_with(args).await.unwrap_err();
        let ErrorKind::Refused(message) = &error.kind else {
            panic!("expected a refusal, got {:?}", error.kind);
        };
        assert!(
            acl_requests(&server.received_requests().await.unwrap()).is_empty(),
            "an ACL was sent despite the refusal"
        );
        assert_no_token(std::slice::from_ref(message));
        message.clone()
    }

    #[tokio::test]
    async fn another_grantee_on_the_collection_refuses_before_writing() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(
            &server,
            collection_xml(&ace("/dav/pal/bob/", &["read"])),
            None,
        )
        .await;
        mount_principal(&server, ms(principal_xml("lucy", "INDIVIDUAL"))).await;
        let message =
            assert_refused_without_write(&server, &grant_args(&server.uri(), &["--apply"])).await;
        assert!(message.contains("/dav/pal/bob/"));
    }

    #[tokio::test]
    async fn group_grantee_refuses_before_writing() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(&server, collection_xml(""), None).await;
        mount_principal(&server, ms(principal_xml("lucy", "GROUP"))).await;
        assert_refused_without_write(&server, &grant_args(&server.uri(), &["--apply"])).await;
    }

    #[tokio::test]
    async fn email_resolving_to_someone_else_refuses_before_writing() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(&server, collection_xml(""), None).await;
        mount_principal(&server, ms(principal_xml("lucinda", "INDIVIDUAL"))).await;
        assert_refused_without_write(&server, &grant_args(&server.uri(), &["--apply"])).await;
    }

    #[tokio::test]
    async fn unconfirmable_grantee_refuses_before_writing() {
        // Stalwart answers a principal PROPFIND the owner may not read with a
        // 207 whose response carries a 403 status (`allowDirectoryQueries`
        // off and no `sysAccountQuery`).
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(&server, collection_xml(""), None).await;
        mount_principal(
            &server,
            ms(format!(
                r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/pal/{EMAIL}/</D:href><D:status>HTTP/1.1 403 Forbidden</D:status></D:response></D:multistatus>"#
            )),
        )
        .await;
        let message =
            assert_refused_without_write(&server, &grant_args(&server.uri(), &["--apply"])).await;
        assert!(message.contains("403"));
    }

    #[tokio::test]
    async fn non_owner_bearer_refuses_before_writing() {
        // The delegate's own bearer, on a collection that would even report
        // her as owner: the path names julian, so the bearer is refused on
        // that alone.
        let server = MockServer::start().await;
        mount_whoami(&server, "lucy").await;
        mount_collection(
            &server,
            collection_xml("").replace("/dav/pal/julian/", "/dav/pal/lucy/"),
            None,
        )
        .await;
        mount_principal(&server, ms(principal_xml("lucy", "INDIVIDUAL"))).await;
        let message =
            assert_refused_without_write(&server, &grant_args(&server.uri(), &["--apply"])).await;
        assert!(
            message.contains("only the owner runs this command"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn collection_reporting_another_owner_refuses_before_writing() {
        for owner in ["<D:owner><D:href>/dav/pal/bob/</D:href></D:owner>", ""] {
            let server = MockServer::start().await;
            mount_whoami(&server, "julian").await;
            mount_collection(
                &server,
                collection_xml("").replace(
                    "<D:owner><D:href>/dav/pal/julian/</D:href></D:owner>",
                    owner,
                ),
                None,
            )
            .await;
            mount_principal(&server, ms(principal_xml("lucy", "INDIVIDUAL"))).await;
            let message =
                assert_refused_without_write(&server, &grant_args(&server.uri(), &["--apply"]))
                    .await;
            assert!(message.contains("owner"), "{message}");
            assert!(!message.contains("only the owner runs"), "{message}");
        }
    }

    #[tokio::test]
    async fn wrong_collection_kind_refuses_before_writing() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(
            &server,
            multistatus(
                COLLECTION,
                "<D:resourcetype><D:collection/><B:addressbook/></D:resourcetype><D:owner><D:href>/dav/pal/julian/</D:href></D:owner><D:acl></D:acl>",
            ),
            None,
        )
        .await;
        mount_principal(&server, ms(principal_xml("lucy", "INDIVIDUAL"))).await;
        assert_refused_without_write(&server, &grant_args(&server.uri(), &["--apply"])).await;
    }

    #[tokio::test]
    async fn readback_mismatch_rolls_back_and_fails() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(
            &server,
            collection_xml(""),
            Some(collection_xml(&ace(
                "/dav/pal/lucinda/",
                &["read", "read-current-user-privilege-set"],
            ))),
        )
        .await;
        mount_principal(&server, ms(principal_xml("lucy", "INDIVIDUAL"))).await;
        Mock::given(method("ACL"))
            .and(path(COLLECTION))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let error = run_with(&grant_args(&server.uri(), &["--apply"]))
            .await
            .unwrap_err();
        assert!(
            matches!(error.kind, ErrorKind::Failed(_)),
            "{:?}",
            error.kind
        );
        let sent = acl_requests(&server.received_requests().await.unwrap());
        assert_eq!(
            sent,
            vec![acl_body(Some((EMAIL, Access::Read))), acl_body(None)]
        );
        assert!(error.report.iter().any(|l| l.starts_with("rolled back")));
    }

    #[tokio::test]
    async fn failed_readback_after_write_says_the_write_happened() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(&server, collection_xml(""), None).await;
        Mock::given(method("PROPFIND"))
            .and(path(COLLECTION))
            .respond_with(ResponseTemplate::new(500))
            .with_priority(2)
            .mount(&server)
            .await;
        mount_principal(&server, ms(principal_xml("lucy", "INDIVIDUAL"))).await;
        Mock::given(method("ACL"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let error = run_with(&grant_args(&server.uri(), &["--apply"]))
            .await
            .unwrap_err();
        let ErrorKind::Failed(message) = &error.kind else {
            panic!("expected a failure, got {:?}", error.kind);
        };
        assert!(message.contains("the ACL was written"), "{message}");
        assert!(error.report.iter().any(|l| l == "ACL written"));
    }

    #[tokio::test]
    async fn server_refusal_is_reported_with_its_condition() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(&server, collection_xml(""), None).await;
        mount_principal(&server, ms(principal_xml("lucy", "INDIVIDUAL"))).await;
        Mock::given(method("ACL"))
            .respond_with(ResponseTemplate::new(403).set_body_string(
                r#"<?xml version="1.0" encoding="UTF-8"?><D:error xmlns:D="DAV:"><D:allowed-principal/></D:error>"#,
            ))
            .mount(&server)
            .await;
        let error = run_with(&grant_args(&server.uri(), &["--apply"]))
            .await
            .unwrap_err();
        assert_eq!(
            error.kind,
            failed(format!(
                "ACL {COLLECTION}: 403 Forbidden (DAV:allowed-principal)"
            ))
        );
    }

    #[tokio::test]
    async fn revoke_sends_an_empty_acl_and_verifies() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(
            &server,
            collection_xml(&lucy_read()),
            Some(collection_xml("")),
        )
        .await;
        Mock::given(method("ACL"))
            .and(path(COLLECTION))
            .and(body_string(acl_body(None)))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let args = strings(&[
            "revoke",
            "--base-url",
            &server.uri(),
            "--kind",
            "calendar",
            "--collection",
            COLLECTION,
            "--grantee-principal",
            "/dav/pal/lucy/",
            "--apply",
        ]);
        let report = run_with(&args).await.unwrap();
        assert!(
            report
                .iter()
                .any(|l| l == "read-back verified: /dav/pal/lucy/ has no access")
        );
    }

    #[tokio::test]
    async fn verify_reports_mismatch_without_writing() {
        let server = MockServer::start().await;
        mount_whoami(&server, "julian").await;
        mount_collection(&server, collection_xml(&lucy_read()), None).await;
        let args = strings(&[
            "verify",
            "--base-url",
            &server.uri(),
            "--kind",
            "calendar",
            "--collection",
            COLLECTION,
            "--grantee-principal",
            "/dav/pal/lucy/",
            "--access",
            "read-write",
        ]);
        let error = run_with(&args).await.unwrap_err();
        assert!(matches!(error.kind, ErrorKind::Failed(_)));
        assert!(acl_requests(&server.received_requests().await.unwrap()).is_empty());
    }

    #[tokio::test]
    async fn redirect_is_not_followed_with_the_bearer() {
        let server = MockServer::start().await;
        let elsewhere = MockServer::start().await;
        Mock::given(method("PROPFIND"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/dav/cal/", elsewhere.uri())),
            )
            .mount(&server)
            .await;
        let error = run_with(&grant_args(&server.uri(), &["--apply"]))
            .await
            .unwrap_err();
        assert!(matches!(error.kind, ErrorKind::Failed(_)));
        assert!(elsewhere.received_requests().await.unwrap().is_empty());
        assert_no_token(&[error.kind.to_string()]);
    }

    #[tokio::test]
    async fn usage_errors_send_nothing() {
        let server = MockServer::start().await;
        let mut args = grant_args(&server.uri(), &["--apply"]);
        args[6] = "/dav/cal/julian/".to_owned();
        assert!(matches!(
            run_with(&args).await.unwrap_err().kind,
            ErrorKind::Usage(_)
        ));
        // A Basic-shaped credential is rejected before any request.
        let error = run(
            &grant_args(&server.uri(), &[]),
            Some("julian:secret".into()),
            std::io::empty(),
        )
        .await
        .unwrap_err();
        assert!(matches!(error.kind, ErrorKind::Usage(_)));
        assert!(!error.kind.to_string().contains("secret"));
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}
