//! Which tools this server offers.
//!
//! A tool that is switched off is missing from `tools/list` and refused by
//! `tools/call`, for every user.

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};
use rmcp::model::Tool;

/// `true` offers only tools that change nothing.
pub const ENV_READ_ONLY: &str = "CALDAV_MCP_READ_ONLY";
/// Comma-separated names to offer; `*` matches any text. Unset: all.
pub const ENV_TOOLS: &str = "CALDAV_MCP_TOOLS";
/// Comma-separated names to switch off. Wins over the list above.
pub const ENV_DISABLED_TOOLS: &str = "CALDAV_MCP_DISABLED_TOOLS";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ToolAccess {
    pub(crate) read_only: bool,
    only: Vec<String>,
    disabled: Vec<String>,
}

impl ToolAccess {
    pub fn from_env() -> Result<Self> {
        let var = |key| match std::env::var(key) {
            Err(std::env::VarError::NotPresent) => Ok(None),
            value => value.map(Some).with_context(|| key),
        };
        Self::parse(
            var(ENV_READ_ONLY)?.as_deref(),
            var(ENV_TOOLS)?.as_deref(),
            var(ENV_DISABLED_TOOLS)?.as_deref(),
        )
    }

    pub(crate) fn parse(
        read_only: Option<&str>,
        only: Option<&str>,
        disabled: Option<&str>,
    ) -> Result<Self> {
        let read_only = match read_only.map(str::trim) {
            None | Some("" | "false") => false,
            Some("true") => true,
            Some(other) => bail!("{ENV_READ_ONLY} must be true or false, got: {other}"),
        };
        Ok(Self {
            read_only,
            only: names(only),
            disabled: names(disabled),
        })
    }

    /// The names of the tools to switch off. A name that matches no tool is an
    /// error: a typing mistake must not leave a tool on.
    pub fn switched_off(&self, tools: &[Tool]) -> Result<BTreeSet<String>> {
        for (key, patterns) in [
            (ENV_TOOLS, &self.only),
            (ENV_DISABLED_TOOLS, &self.disabled),
        ] {
            for pattern in patterns {
                tools
                    .iter()
                    .any(|tool| matches(pattern, &tool.name))
                    .then_some(())
                    .with_context(|| format!("{key}: there is no tool named {pattern}"))?;
            }
        }
        let off: BTreeSet<String> = tools
            .iter()
            .filter(|tool| !self.offers(tool))
            .map(|tool| tool.name.to_string())
            .collect();
        if off.len() == tools.len() {
            bail!("{ENV_READ_ONLY}, {ENV_TOOLS} and {ENV_DISABLED_TOOLS} switch off every tool");
        }
        Ok(off)
    }

    fn offers(&self, tool: &Tool) -> bool {
        let named = |patterns: &[String]| patterns.iter().any(|p| matches(p, &tool.name));
        let reads = tool.annotations.as_ref().and_then(|a| a.read_only_hint) == Some(true);
        (!self.read_only || reads)
            && (self.only.is_empty() || named(&self.only))
            && !named(&self.disabled)
    }
}

fn names(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Whether `name` matches `pattern`, in which `*` stands for any text.
fn matches(pattern: &str, name: &str) -> bool {
    let Some((head, tail)) = pattern.split_once('*') else {
        return pattern == name;
    };
    name.strip_prefix(head).is_some_and(|rest| {
        rest.char_indices()
            .map(|(at, _)| at)
            .chain([rest.len()])
            .any(|at| matches(tail, &rest[at..]))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::mcp::CaldavMcpService;

    fn offered(
        read_only: Option<&str>,
        only: Option<&str>,
        disabled: Option<&str>,
    ) -> Result<Vec<String>> {
        let tools = CaldavMcpService::all_tools();
        let off = ToolAccess::parse(read_only, only, disabled)?.switched_off(&tools)?;
        Ok(tools
            .into_iter()
            .map(|tool| tool.name.to_string())
            .filter(|name| !off.contains(name))
            .collect())
    }

    #[test]
    fn everything_is_on_by_default() {
        let all = CaldavMcpService::all_tools().len();
        assert_eq!(offered(None, None, None).unwrap().len(), all);
        assert_eq!(offered(Some(""), Some(" "), Some(",")).unwrap().len(), all);
    }

    #[test]
    fn read_only_leaves_no_tool_that_writes() {
        let (reads, writes): (Vec<_>, Vec<_>) = CaldavMcpService::all_tools()
            .into_iter()
            .partition(|tool| tool.annotations.as_ref().unwrap().read_only_hint == Some(true));
        let on = offered(Some("true"), None, None).unwrap();
        assert_eq!(on.len(), reads.len());
        // Naming a write tool does not switch it back on.
        let write = writes[0].name.to_string();
        let both = format!("{write},{}", reads[0].name);
        let on = offered(Some("true"), Some(&both), None).unwrap();
        assert_eq!(on, [reads[0].name.to_string()]);
    }

    #[test]
    fn lists_take_names_and_patterns_and_off_wins() {
        let tools = CaldavMcpService::all_tools();
        let first = tools[0].name.to_string();
        let pattern = format!("{}*", &first[..first.len() - 1]);
        assert!(
            offered(None, Some(&pattern), None)
                .unwrap()
                .contains(&first)
        );
        let on = offered(None, None, Some(&pattern)).unwrap();
        assert!(!on.contains(&first) && on.len() < tools.len());
        assert!(offered(None, Some(&first), Some(&first)).is_err());
    }

    #[test]
    fn mistakes_stop_the_start() {
        for (read_only, only, disabled) in [
            (Some("yes"), None, None),
            (None, Some("no_such_tool"), None),
            (None, None, Some("no_such_*")),
            (None, None, Some("*")),
        ] {
            assert!(offered(read_only, only, disabled).is_err());
        }
    }

    #[test]
    fn a_star_matches_any_text() {
        for (pattern, name, expected) in [
            ("*", "x", true),
            ("a*c", "abc", true),
            ("a*c", "ac", true),
            ("a*c", "abcd", false),
            ("*b*", "abc", true),
            ("a", "ab", false),
        ] {
            assert_eq!(matches(pattern, name), expected, "{pattern} {name}");
        }
    }
}
