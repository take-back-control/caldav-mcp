//! Owner-side sharing of one collection with one principal over `WebDAV` ACL
//! (RFC 3744), and the rights classification `list_calendars` reports.
//!
//! Everything here is pure: XML in, decisions and request bodies out. The
//! requests themselves are made by `CaldavClient::share_collection`.
//!
//! Stalwart semantics this relies on, read from its source at `v0.16.19` (the
//! deployed tag on 2026-10-05) and unchanged at `v0.16.25` in the files cited:
//!
//! - `ACL` stores exactly the ACEs in the request body and nothing else
//!   (`crates/dav/src/common/acl.rs`, `handle_acl_request`). It honours no
//!   precondition header, so a concurrent change cannot be detected.
//! - **An ACE read back from another grantee cannot be re-sent faithfully.**
//!   The read-back names a principal `/dav/pal/<login name>/`, but the `ACL`
//!   handler resolves a principal only as `/dav/pal/<e-mail address>/` or
//!   `/dav/pal/_<id>/` (`validate_uri` -> `account_id_from_email`, which needs
//!   an `@`); and the privileges are rendered through
//!   `current_user_privilege_set`, which has no spelling for several stored
//!   rights (`SchedulingInvite`, `ModifyItemsOwn`, ...). So keeping an
//!   unrelated ACE by restating it is not demonstrable: at best Stalwart
//!   refuses the whole request, at worst it silently changes that grant.
//!   [`plan`] therefore refuses whenever the collection carries any ACE other
//!   than the grantee's, and [`verify`] refuses the same after the write.
//! - `DAV:read` stores `Read` + `ReadItems`. `DAV:write` stores `Modify`,
//!   `Delete`, `AddItems`, `ModifyItems`, `RemoveItems`, which includes
//!   deleting the collection itself. `DAV:write-content` stores `AddItems`,
//!   `Modify`, `ModifyItems`. `DAV:bind` and `DAV:unbind` store nothing.

use std::collections::BTreeSet;

use rmcp::schemars;
use roxmltree::{Document, Node};
use serde::{Deserialize, Serialize};
use url::Url;

pub const DAV: &str = "DAV:";
pub const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
pub const PRINCIPAL_PREFIX: &str = "/dav/pal/";

/// The rights `share_collection` grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Rights {
    Read,
    ReadWrite,
}

impl Rights {
    /// The `DAV:` privileges sent, as the spec for this tool names them.
    pub const fn request_privileges(self) -> &'static [&'static str] {
        match self {
            Self::Read => &["read"],
            Self::ReadWrite => &["read", "write", "write-content", "bind", "unbind"],
        }
    }

    /// What Stalwart reports back for the rights stored by
    /// [`request_privileges`](Self::request_privileges).
    pub fn expected_readback(self) -> BTreeSet<String> {
        let names: &[&str] = match self {
            Self::Read => &["read", "read-current-user-privilege-set"],
            Self::ReadWrite => &[
                "read",
                "read-current-user-privilege-set",
                "write",
                "write-content",
                "write-properties",
            ],
        };
        names.iter().map(|name| qualified(DAV, name)).collect()
    }
}

pub fn qualified(namespace: &str, local: &str) -> String {
    format!("{{{namespace}}}{local}")
}

fn local_name(qualified: &str) -> &str {
    qualified.rsplit('}').next().unwrap_or(qualified)
}

/// `owner`, `read-write`, `read`, `none` or `custom`, from a
/// `current-user-privilege-set` or an ACE's grant.
pub fn classify(privileges: &BTreeSet<String>) -> &'static str {
    let has = |name: &str| privileges.contains(&qualified(DAV, name));
    if has("all") {
        "owner"
    } else if privileges.is_empty() {
        "none"
    } else if has("write-acl") {
        "custom"
    } else if has("read") && has("write") && has("write-content") {
        "read-write"
    } else if has("read") && !has("write") && !has("write-content") && !has("write-properties") {
        "read"
    } else {
        "custom"
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcePrincipal {
    Href(String),
    /// `all`, `authenticated`, `unauthenticated`, `self`, `property`, or
    /// anything else that is not one named principal.
    Broad(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclEntry {
    pub principal: AcePrincipal,
    pub privileges: BTreeSet<String>,
    /// `deny`, `invert`, `protected` or `inherited`, if present.
    pub oddity: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectionAcl {
    pub owner: Option<String>,
    pub is_calendar: bool,
    pub is_addressbook: bool,
    pub entries: Vec<AclEntry>,
}

/// One ACE as the tool returns it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlainEntry {
    pub principal: String,
    pub rights: &'static str,
    pub privileges: Vec<String>,
}

pub fn plain(acl: &CollectionAcl) -> Vec<PlainEntry> {
    acl.entries
        .iter()
        .map(|entry| PlainEntry {
            principal: match &entry.principal {
                AcePrincipal::Href(href) => href.clone(),
                AcePrincipal::Broad(kind) => format!("DAV:{kind}"),
            },
            rights: if entry.oddity.is_some() {
                "custom"
            } else {
                classify(&entry.privileges)
            },
            privileges: entry
                .privileges
                .iter()
                .map(|p| local_name(p).to_owned())
                .collect(),
        })
        .collect()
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

/// Properties from every `200` propstat of one response.
pub fn ok_props<'a, 'input>(response: Node<'a, 'input>) -> impl Iterator<Item = Node<'a, 'input>> {
    response
        .children()
        .filter(|n| n.has_tag_name((DAV, "propstat")) && status_is_ok(*n))
        .filter_map(|propstat| dav_child(propstat, "prop"))
        .flat_map(|prop| prop.children().filter(Node::is_element))
}

fn single_response<'a, 'input>(document: &'a Document<'input>) -> Result<Node<'a, 'input>, String> {
    let root = document.root_element();
    if !root.has_tag_name((DAV, "multistatus")) {
        return Err("response is not a DAV:multistatus".to_owned());
    }
    let mut responses = root
        .children()
        .filter(|n| n.has_tag_name((DAV, "response")));
    let first = responses
        .next()
        .ok_or_else(|| "multistatus carried no response".to_owned())?;
    if responses.next().is_some() {
        return Err("a Depth 0 PROPFIND returned more than one response".to_owned());
    }
    Ok(first)
}

/// The grant set of a `DAV:grant` or `current-user-privilege-set` element.
pub fn privileges_of(node: Node<'_, '_>) -> BTreeSet<String> {
    node.children()
        .filter(|n| n.has_tag_name((DAV, "privilege")))
        .filter_map(|privilege| privilege.children().find(Node::is_element))
        .map(|inner| {
            qualified(
                inner.tag_name().namespace().unwrap_or_default(),
                inner.tag_name().name(),
            )
        })
        .collect()
}

fn parse_ace(node: Node<'_, '_>) -> AclEntry {
    let principal_of = |principal: Node<'_, '_>| match principal.children().find(Node::is_element) {
        Some(href) if href.has_tag_name((DAV, "href")) => {
            AcePrincipal::Href(text_of(href).unwrap_or_default())
        }
        Some(other) => AcePrincipal::Broad(other.tag_name().name().to_owned()),
        None => AcePrincipal::Broad("empty".to_owned()),
    };
    let mut entry = AclEntry {
        principal: AcePrincipal::Broad("missing".to_owned()),
        privileges: BTreeSet::new(),
        oddity: None,
    };
    for child in node.children().filter(Node::is_element) {
        if child.has_tag_name((DAV, "principal")) {
            entry.principal = principal_of(child);
        } else if child.has_tag_name((DAV, "invert")) {
            entry.oddity.get_or_insert("invert");
            if let Some(principal) = dav_child(child, "principal") {
                entry.principal = principal_of(principal);
            }
        } else if child.has_tag_name((DAV, "grant")) {
            entry.privileges = privileges_of(child);
        } else if child.has_tag_name((DAV, "deny")) {
            entry.oddity.get_or_insert("deny");
        } else if child.has_tag_name((DAV, "protected")) {
            entry.oddity.get_or_insert("protected");
        } else if child.has_tag_name((DAV, "inherited")) {
            entry.oddity.get_or_insert("inherited");
        }
    }
    entry
}

/// A Depth 0 PROPFIND of `resourcetype`, `owner` and `acl` on one collection.
/// A missing `DAV:acl` is an error rather than an empty list: an absent
/// property must never read as "nobody else has access".
pub fn parse_collection_acl(xml: &str) -> Result<CollectionAcl, String> {
    let document = Document::parse(xml).map_err(|e| format!("PROPFIND XML: {e}"))?;
    let response = single_response(&document)?;
    let mut acl = CollectionAcl {
        owner: None,
        is_calendar: false,
        is_addressbook: false,
        entries: Vec::new(),
    };
    let mut saw_acl = false;
    for prop in ok_props(response) {
        if prop.has_tag_name((DAV, "resourcetype")) {
            acl.is_calendar = prop
                .children()
                .any(|n| n.has_tag_name((CALDAV, "calendar")));
            acl.is_addressbook = prop
                .children()
                .any(|n| n.has_tag_name(("urn:ietf:params:xml:ns:carddav", "addressbook")));
        } else if prop.has_tag_name((DAV, "owner")) {
            acl.owner = dav_child(prop, "href").and_then(text_of);
        } else if prop.has_tag_name((DAV, "acl")) {
            saw_acl = true;
            acl.entries = prop
                .children()
                .filter(|n| n.has_tag_name((DAV, "ace")))
                .map(parse_ace)
                .collect();
        }
    }
    if !saw_acl {
        return Err("Stalwart did not return DAV:acl for the collection".to_owned());
    }
    Ok(acl)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrincipalLookup {
    Found {
        principal_url: Option<String>,
        user_type: Option<String>,
    },
    /// Not readable or not found; the string is the status Stalwart gave.
    Unavailable(String),
}

pub fn parse_principal_lookup(xml: &str) -> PrincipalLookup {
    let Ok(document) = Document::parse(xml) else {
        return PrincipalLookup::Unavailable("unparseable response".to_owned());
    };
    let response = match single_response(&document) {
        Ok(response) => response,
        Err(error) => return PrincipalLookup::Unavailable(error),
    };
    if let Some(status) = dav_child(response, "status").and_then(text_of) {
        return PrincipalLookup::Unavailable(status);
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
        return PrincipalLookup::Unavailable("not a DAV:principal".to_owned());
    }
    PrincipalLookup::Found {
        principal_url,
        user_type,
    }
}

/// The `DAV:error` condition element of a refusal, if any.
pub fn condition_of(xml: &str) -> Option<String> {
    let document = Document::parse(xml).ok()?;
    let root = document.root_element();
    if root.tag_name().name() != "error" {
        return None;
    }
    root.children()
        .find(Node::is_element)
        .map(|n| n.tag_name().name().to_owned())
}

pub const COLLECTION_ACL_PROPFIND: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:propfind xmlns:D=\"DAV:\"><D:prop><D:resourcetype/><D:owner/><D:acl/></D:prop></D:propfind>";

pub const PRINCIPAL_PROPFIND: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:resourcetype/><D:principal-URL/><C:calendar-user-type/></D:prop></D:propfind>";

/// The complete ACL the collection will hold: one ACE for the grantee, or
/// none. Never anything else, because `ACL` replaces the whole list.
pub fn acl_body(grant: Option<(&str, Rights)>) -> String {
    let mut body =
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:acl xmlns:D=\"DAV:\">");
    if let Some((email, rights)) = grant {
        body.push_str("<D:ace><D:principal><D:href>");
        body.push_str(PRINCIPAL_PREFIX);
        body.push_str(email);
        body.push_str("/</D:href></D:principal><D:grant>");
        for privilege in rights.request_privileges() {
            body.push_str("<D:privilege><D:");
            body.push_str(privilege);
            body.push_str("/></D:privilege>");
        }
        body.push_str("</D:grant></D:ace>");
    }
    body.push_str("</D:acl>");
    body
}

pub fn percent_decode(value: &str) -> Option<String> {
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
pub fn normalize_href(href: &str, base: &Url) -> Option<String> {
    let path = if href.starts_with('/') && !href.starts_with("//") {
        href.split(['?', '#']).next()?.to_owned()
    } else {
        let url = Url::parse(href).ok()?;
        if url.origin() != base.origin() {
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

const fn is_segment_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '+')
}

fn checked_segment(segment: &str) -> Option<&str> {
    (!segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment.chars().all(is_segment_char))
    .then_some(segment)
}

/// `/dav/<kind>/<owner>/<collection>/`, exactly, returning the normalised
/// path and the owner segment. Homes, deeper paths, queries, `..` and
/// percent-encoding are refused.
pub fn parse_collection_href(
    href: &str,
    kind: &str,
    base: &Url,
) -> Result<(String, String), String> {
    let path = if href.starts_with('/') {
        href.to_owned()
    } else {
        let url =
            Url::parse(href).map_err(|_| "collection href is not a URL or path".to_owned())?;
        if url.origin() != base.origin() || url.query().is_some() || url.fragment().is_some() {
            return Err("collection href is not on the DAV origin".to_owned());
        }
        url.path().to_owned()
    };
    let shape = || format!("collection href must have the shape /dav/{kind}/<owner>/<collection>/");
    if path.contains("//") || path.contains(['?', '#']) {
        return Err(shape());
    }
    let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    let [first, dav, segment, owner, name] = parts.as_slice() else {
        return Err(shape());
    };
    if !first.is_empty() || *dav != "dav" || *segment != kind {
        return Err(shape());
    }
    let owner = checked_segment(owner).ok_or_else(shape)?;
    let name = checked_segment(name).ok_or_else(shape)?;
    Ok((format!("/dav/{kind}/{owner}/{name}/"), owner.to_owned()))
}

/// The grantee as given: an e-mail address (needed to write, because
/// Stalwart resolves an ACE principal only by address), a principal href
/// (needed to recognise the grantee in the read-back), or both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grantee {
    pub email: Option<String>,
    pub href: Option<String>,
}

fn parse_email(value: &str) -> Option<String> {
    let (local, domain) = value.split_once('@')?;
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
    (local_ok && domain_ok && value.len() <= 254).then(|| value.to_ascii_lowercase())
}

fn parse_principal_href(value: &str, base: &Url) -> Result<String, String> {
    let shape = || "principal href must have the shape /dav/pal/<name>/".to_owned();
    let path = normalize_href(value, base).ok_or_else(shape)?;
    let name = path
        .strip_prefix(PRINCIPAL_PREFIX)
        .and_then(|rest| rest.strip_suffix('/'))
        .and_then(checked_segment)
        .ok_or_else(shape)?;
    if name.starts_with('_') {
        return Err("name the principal, not a numeric account id".to_owned());
    }
    Ok(format!("{PRINCIPAL_PREFIX}{name}/"))
}

pub fn parse_grantee(
    principal: &str,
    principal_href: Option<&str>,
    base: &Url,
) -> Result<Grantee, String> {
    let principal = principal.trim();
    let (mut email, mut href) = (None, None);
    if principal.contains('/') {
        href = Some(parse_principal_href(principal, base)?);
    } else {
        email = Some(parse_email(principal).ok_or_else(|| {
            format!(
                "principal {principal:?} is neither a plain e-mail address nor /dav/pal/<name>/"
            )
        })?);
    }
    if let Some(extra) = principal_href {
        let extra = parse_principal_href(extra, base)?;
        if href.as_ref().is_some_and(|h| h != &extra) {
            return Err("principal and principal_href name different principals".to_owned());
        }
        href = Some(extra);
    }
    Ok(Grantee { email, href })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    NoChange,
    Write(String),
}

/// The fail-closed gate, applied before the write and again to the
/// read-back. Every ACE must be a plain grant to `target`; anything else
/// means the collection is shared in a way this tool cannot restate without
/// changing it. Returns the grantee's current privileges, if any.
pub fn gate<'a>(
    acl: &'a CollectionAcl,
    target: &str,
    base: &Url,
) -> Result<Option<&'a BTreeSet<String>>, String> {
    let mut found = None;
    for entry in &acl.entries {
        let AcePrincipal::Href(href) = &entry.principal else {
            return Err(unrelated_message(acl));
        };
        if entry.oddity.is_some() || normalize_href(href, base).as_deref() != Some(target) {
            return Err(unrelated_message(acl));
        }
        if found.replace(&entry.privileges).is_some() {
            return Err(format!(
                "the collection carries more than one ACE for {target}"
            ));
        }
    }
    Ok(found)
}

fn unrelated_message(acl: &CollectionAcl) -> String {
    let entries: Vec<String> = plain(acl)
        .into_iter()
        .map(|e| format!("{} ({})", e.principal, e.rights))
        .collect();
    format!(
        "the collection carries an ACE for someone other than the grantee: [{}]. Stalwart's ACL \
         method replaces the whole list and cannot take back another grantee's entry as it reads \
         it, so keeping it is not demonstrable; nothing was written. Remove or manage the other \
         entries by hand first",
        entries.join(", ")
    )
}

/// What to write so that `target` ends up with `desired` (`None` = no
/// access), or why not.
pub fn plan(
    acl: &CollectionAcl,
    target: &str,
    email: Option<&str>,
    desired: Option<Rights>,
    base: &Url,
) -> Result<Plan, String> {
    let current = gate(acl, target, base)?;
    match desired {
        None if current.is_none() => Ok(Plan::NoChange),
        None => Ok(Plan::Write(acl_body(None))),
        Some(rights) if current == Some(&rights.expected_readback()) => Ok(Plan::NoChange),
        Some(rights) => {
            let email = email.ok_or_else(|| {
                "granting needs the grantee's e-mail address: Stalwart resolves an ACE principal \
                 only by address"
                    .to_owned()
            })?;
            Ok(Plan::Write(acl_body(Some((email, rights)))))
        }
    }
}

/// The read-back must hold exactly what was asked for, and nothing else.
pub fn verify(
    acl: &CollectionAcl,
    target: &str,
    desired: Option<Rights>,
    base: &Url,
) -> Result<(), String> {
    let current = gate(acl, target, base)?;
    let ok = desired.map_or_else(
        || current.is_none(),
        |rights| current == Some(&rights.expected_readback()),
    );
    if ok {
        Ok(())
    } else {
        Err(format!(
            "read-back did not match: {target} has {}",
            current.map_or("no access", classify)
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://dav.example.org").unwrap()
    }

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

    fn acl_xml(aces: &str) -> String {
        format!(
            r#"<D:multistatus xmlns:D="DAV:" xmlns:A="urn:ietf:params:xml:ns:caldav"><D:response><D:href>/dav/cal/julian/work/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/><A:calendar/></D:resourcetype><D:owner><D:href>/dav/pal/julian/</D:href></D:owner><D:acl>{aces}</D:acl></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#
        )
    }

    fn acl(aces: &str) -> CollectionAcl {
        parse_collection_acl(&acl_xml(aces)).unwrap()
    }

    const LUCY: &str = "/dav/pal/lucy/";
    const EMAIL: &str = "lucy@example.org";

    fn lucy_read() -> String {
        ace(LUCY, &["read", "read-current-user-privilege-set"])
    }

    #[test]
    fn bodies_are_exact_and_carry_one_ace_at_most() {
        assert_eq!(
            acl_body(Some((EMAIL, Rights::Read))),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/pal/lucy@example.org/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"
        );
        assert_eq!(
            acl_body(Some((EMAIL, Rights::ReadWrite))),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/pal/lucy@example.org/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege><D:privilege><D:write-content/></D:privilege><D:privilege><D:bind/></D:privilege><D:privilege><D:unbind/></D:privilege></D:grant></D:ace></D:acl>"
        );
        assert_eq!(
            acl_body(None),
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:acl xmlns:D=\"DAV:\"></D:acl>"
        );
        for rights in [Rights::Read, Rights::ReadWrite] {
            let body = acl_body(Some((EMAIL, rights)));
            for forbidden in [
                "<D:all/>",
                "<D:authenticated/>",
                "<D:self/>",
                "<D:deny",
                "<D:write-acl/>",
            ] {
                assert!(!body.contains(forbidden), "{forbidden} in {body}");
            }
            Document::parse(&body).unwrap();
        }
    }

    #[test]
    fn readback_matches_stalwart_rendering() {
        // `current_user_privilege_set` in crates/dav/src/common/acl.rs.
        let read = Rights::Read.expected_readback();
        let read_write = Rights::ReadWrite.expected_readback();
        assert!(read_write.is_superset(&read));
        assert_eq!(classify(&read), "read");
        assert_eq!(classify(&read_write), "read-write");
        assert_eq!(classify(&BTreeSet::new()), "none");
    }

    #[test]
    fn classification_of_listing_privilege_sets() {
        let set = |names: &[&str]| {
            names
                .iter()
                .map(|n| qualified(DAV, n))
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(classify(&set(&["all", "read", "write"])), "owner");
        assert_eq!(classify(&set(&["read", "write-acl", "read-acl"])), "custom");
        assert_eq!(
            classify(&set(&["read", "write-content", "write-properties"])),
            "custom"
        );
        assert_eq!(classify(&set(&["write"])), "custom");
    }

    #[test]
    fn empty_acl_plans_one_ace() {
        assert_eq!(
            plan(&acl(""), LUCY, Some(EMAIL), Some(Rights::Read), &base()).unwrap(),
            Plan::Write(acl_body(Some((EMAIL, Rights::Read))))
        );
        assert_eq!(
            plan(&acl(""), LUCY, Some(EMAIL), None, &base()).unwrap(),
            Plan::NoChange
        );
    }

    #[test]
    fn grantees_own_entry_is_replaced_kept_or_removed() {
        let state = acl(&lucy_read());
        assert_eq!(
            plan(&state, LUCY, Some(EMAIL), Some(Rights::Read), &base()).unwrap(),
            Plan::NoChange
        );
        assert_eq!(
            plan(&state, LUCY, Some(EMAIL), Some(Rights::ReadWrite), &base()).unwrap(),
            Plan::Write(acl_body(Some((EMAIL, Rights::ReadWrite))))
        );
        assert_eq!(
            plan(&state, LUCY, None, None, &base()).unwrap(),
            Plan::Write(acl_body(None))
        );
        // Upgrading needs the address; the href alone cannot be written.
        assert!(plan(&state, LUCY, None, Some(Rights::ReadWrite), &base()).is_err());
    }

    #[test]
    fn any_unrelated_ace_refuses_grant_and_remove() {
        for aces in [
            ace("/dav/pal/bob/", &["read"]),
            format!("{}{}", lucy_read(), ace("/dav/pal/bob/", &["read"])),
            ace("https://evil.example/dav/pal/lucy/", &["read"]),
            format!("{}{}", lucy_read(), lucy_read()),
            "<D:ace><D:principal><D:all/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>".to_owned(),
            "<D:ace><D:principal><D:authenticated/></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>".to_owned(),
            "<D:ace><D:principal><D:href>/dav/pal/lucy/</D:href></D:principal><D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace>".to_owned(),
            "<D:ace><D:invert><D:principal><D:href>/dav/pal/lucy/</D:href></D:principal></D:invert><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace>".to_owned(),
            "<D:ace><D:principal><D:href>/dav/pal/lucy/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant><D:protected/></D:ace>".to_owned(),
        ] {
            let state = acl(&aces);
            for desired in [Some(Rights::Read), Some(Rights::ReadWrite), None] {
                assert!(plan(&state, LUCY, Some(EMAIL), desired, &base()).is_err(), "{aces} / {desired:?} planned");
                assert!(verify(&state, LUCY, desired, &base()).is_err(), "{aces} / {desired:?} verified");
            }
        }
    }

    #[test]
    fn refusal_names_the_entries_it_protects() {
        let error = plan(
            &acl(&ace("/dav/pal/bob/", &["read"])),
            LUCY,
            Some(EMAIL),
            Some(Rights::Read),
            &base(),
        )
        .unwrap_err();
        assert!(error.contains("/dav/pal/bob/ (read)"), "{error}");
        assert!(error.contains("nothing was written"), "{error}");
    }

    #[test]
    fn verify_requires_exact_rights() {
        assert!(verify(&acl(&lucy_read()), LUCY, Some(Rights::Read), &base()).is_ok());
        assert!(verify(&acl(&lucy_read()), LUCY, Some(Rights::ReadWrite), &base()).is_err());
        assert!(verify(&acl(&lucy_read()), LUCY, None, &base()).is_err());
        assert!(verify(&acl(""), LUCY, None, &base()).is_ok());
        // Spellings of the same principal compare equal.
        let encoded = acl(&ace(
            "https://dav.example.org/dav/pal/lu%63y",
            &["read", "read-current-user-privilege-set"],
        ));
        assert!(verify(&encoded, LUCY, Some(Rights::Read), &base()).is_ok());
    }

    #[test]
    fn missing_acl_property_is_an_error_not_an_empty_list() {
        let xml = r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/x/</D:href><D:propstat><D:prop><D:resourcetype/></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#;
        assert!(parse_collection_acl(xml).is_err());
        // A 403 propstat for acl is the same as missing.
        let forbidden = r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/x/</D:href><D:propstat><D:prop><D:acl/></D:prop><D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat></D:response></D:multistatus>"#;
        assert!(parse_collection_acl(forbidden).is_err());
    }

    #[test]
    fn collection_hrefs_are_exact() {
        assert_eq!(
            parse_collection_href("/dav/cal/julian/work", "cal", &base()).unwrap(),
            ("/dav/cal/julian/work/".to_owned(), "julian".to_owned())
        );
        parse_collection_href(
            "https://dav.example.org/dav/cal/julian/work/",
            "cal",
            &base(),
        )
        .unwrap();
        for href in [
            "/dav/cal/julian/",
            "/dav/cal/julian/work/x/",
            "/dav/card/julian/work/",
            "/dav/cal/julian/../",
            "/dav/cal/julian/%2e%2e/",
            "/dav/cal/julian/work?x",
            "/dav/cal//work/",
            "https://evil.example/dav/cal/julian/work/",
        ] {
            assert!(
                parse_collection_href(href, "cal", &base()).is_err(),
                "{href}"
            );
        }
    }

    #[test]
    fn grantee_parsing() {
        assert_eq!(
            parse_grantee("Lucy@Example.org", None, &base()).unwrap(),
            Grantee {
                email: Some(EMAIL.into()),
                href: None
            }
        );
        assert_eq!(
            parse_grantee("/dav/pal/lucy/", None, &base()).unwrap(),
            Grantee {
                email: None,
                href: Some(LUCY.into())
            }
        );
        assert_eq!(
            parse_grantee(EMAIL, Some("/dav/pal/lucy/"), &base()).unwrap(),
            Grantee {
                email: Some(EMAIL.into()),
                href: Some(LUCY.into())
            }
        );
        for (principal, href) in [
            ("lucy", None),
            ("/dav/pal/", None),
            ("/dav/pal/_7/", None),
            ("/dav/pal/a/b/", None),
            ("DAV:all", None),
            ("all", None),
            ("lucy@localhost", None),
            ("/dav/pal/lucy/", Some("/dav/pal/bob/")),
        ] {
            assert!(
                parse_grantee(principal, href, &base()).is_err(),
                "{principal} accepted"
            );
        }
    }

    #[test]
    fn principal_lookup_parsing() {
        let found = r#"<D:multistatus xmlns:D="DAV:" xmlns:A="urn:ietf:params:xml:ns:caldav"><D:response><D:href>/dav/pal/lucy@example.org/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/><D:principal/></D:resourcetype><D:principal-URL><D:href>/dav/pal/lucy/</D:href></D:principal-URL><A:calendar-user-type>INDIVIDUAL</A:calendar-user-type></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#;
        assert_eq!(
            parse_principal_lookup(found),
            PrincipalLookup::Found {
                principal_url: Some(LUCY.into()),
                user_type: Some("INDIVIDUAL".into())
            }
        );
        let forbidden = r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/pal/x/</D:href><D:status>HTTP/1.1 403 Forbidden</D:status></D:response></D:multistatus>"#;
        assert!(
            matches!(parse_principal_lookup(forbidden), PrincipalLookup::Unavailable(s) if s.contains("403"))
        );
    }
}
