//! Pure validation rules, free of file access and clocks.

use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::{
    error::{target, Result},
    manifest::Channel,
};

/// Markers of unfinished text. `<insert` matches in any letter case.
pub const PLACEHOLDERS: [&str; 7] = ["TODO", "TBD", "FIXME", "{{", "}}", "<insert", "[要確認]"];

pub struct BodyDocument<'a> {
    pub preamble: Option<&'a str>,
    pub body: &'a str,
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub fn validate_single_line(field: &str, value: &str) -> Result<()> {
    if let Some(ch) = value
        .chars()
        .find(|&ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}') || is_bidi_control(ch))
    {
        return Err(target(format!(
            "{field} contains forbidden control or bidirectional character U+{:04X}",
            ch as u32
        )));
    }
    Ok(())
}

pub fn validate_body_chars(body: &str) -> Result<()> {
    if let Some(ch) = body
        .chars()
        .find(|&ch| (ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')) || is_bidi_control(ch))
    {
        return Err(target(format!(
            "body contains forbidden control or bidirectional character U+{:04X}",
            ch as u32
        )));
    }
    Ok(())
}

pub fn is_effectively_empty(value: &str) -> bool {
    value.chars().all(|ch| {
        ch.is_whitespace()
            || matches!(
                ch,
                '\u{FEFF}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}'
            )
    })
}

/// Splits at the first line that is exactly `---` and drops the line breaks right below it.
pub fn split_body(raw: &str) -> BodyDocument<'_> {
    let mut offset = 0;
    while offset <= raw.len() {
        let line_end = raw[offset..]
            .find('\n')
            .map_or(raw.len(), |index| offset + index);
        if raw[offset..line_end].trim_end_matches('\r') == "---" {
            return BodyDocument {
                preamble: Some(&raw[..offset]),
                body: raw[line_end..].trim_start_matches(['\n', '\r']),
            };
        }
        offset = line_end + 1;
    }
    BodyDocument {
        preamble: None,
        body: raw,
    }
}

pub fn basic_email_valid(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    if domain.contains('@')
        || local.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return false;
    }
    if address.chars().any(|ch| {
        ch.is_whitespace()
            || ch.is_control()
            || is_bidi_control(ch)
            || matches!(ch, ',' | ';' | '<' | '>' | '"' | '\\')
    }) {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels
            .iter()
            .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
}

/// Returns the address of `local@domain` or `Display Name <local@domain>`.
///
/// The display name may not contain characters that need quoting or that could pass for
/// another address or a list separator.
pub fn mailbox_address(mailbox: &str) -> Option<&str> {
    let address = match mailbox.strip_suffix('>') {
        None => mailbox,
        Some(rest) => {
            let (name, address) = rest.split_once(" <")?;
            if is_effectively_empty(name)
                || name.trim() != name
                || name.contains(['@', '<', '>', ',', ';', ':', '"', '\\', '(', ')'])
            {
                return None;
            }
            address
        }
    };
    basic_email_valid(address).then_some(address)
}

fn is_named(value: &str, sigil: char) -> bool {
    value.strip_prefix(sigil).is_some_and(|name| {
        !is_effectively_empty(name)
            && !name.starts_with(char::is_whitespace)
            && !name.contains([',', ';'])
    })
}

fn is_web_url(value: &str) -> bool {
    value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .is_some_and(|rest| {
            !rest.is_empty()
                && !rest.starts_with(['/', '?', '#'])
                && !rest.contains(char::is_whitespace)
        })
}

fn is_slack_id(value: &str) -> bool {
    value.len() >= 9
        && value.starts_with(['C', 'D', 'G', 'U', 'W'])
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

fn is_discord_id(value: &str) -> bool {
    (17..=20).contains(&value.len()) && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// Checks a recipient against its channel's format and returns the key that identifies it
/// for duplicate detection.
pub fn recipient_key(channel: Channel, recipient: &str) -> Result<String> {
    validate_single_line("recipient", recipient)?;
    if is_effectively_empty(recipient) {
        return Err(target("recipient must not be empty"));
    }
    let (valid, expected) = match channel {
        Channel::Email => {
            return mailbox_address(recipient)
                .map(str::to_ascii_lowercase)
                .ok_or_else(|| target(format!("invalid email address: {recipient}")));
        }
        Channel::Slack => (
            is_named(recipient, '#') || is_named(recipient, '@') || is_slack_id(recipient),
            "#channel, @user, or a Slack ID",
        ),
        Channel::Discord => (
            is_named(recipient, '#') || is_named(recipient, '@') || is_discord_id(recipient),
            "#channel, @user, or a Discord ID",
        ),
        Channel::Social => (
            is_named(recipient, '@') || is_web_url(recipient),
            "@account or an http(s) URL",
        ),
        Channel::Form => (is_web_url(recipient), "an http(s) URL"),
    };
    if !valid {
        return Err(target(format!(
            "invalid {} recipient: {recipient}; expected {expected}",
            channel.as_str()
        )));
    }
    Ok(recipient.to_string())
}

fn same_placeholder(pattern: &str, allowed: &str) -> bool {
    if pattern == "<insert" {
        allowed.eq_ignore_ascii_case(pattern)
    } else {
        allowed == pattern
    }
}

/// Parses a value of `--allow-placeholders`, so that a misspelled marker is not ignored.
pub fn parse_placeholder(value: &str) -> std::result::Result<String, String> {
    PLACEHOLDERS
        .into_iter()
        .find(|pattern| same_placeholder(pattern, value))
        .map(str::to_string)
        .ok_or_else(|| format!("expected one of {}", PLACEHOLDERS.join(", ")))
}

pub fn placeholder_hits(value: &str, allow: &[String]) -> Vec<&'static str> {
    PLACEHOLDERS
        .into_iter()
        .filter(|&pattern| {
            let matched = if pattern == "<insert" {
                value.to_ascii_lowercase().contains(pattern)
            } else {
                value.contains(pattern)
            };
            matched
                && !allow
                    .iter()
                    .any(|allowed| same_placeholder(pattern, allowed))
        })
        .collect()
}

pub fn check_approval_age(
    approved_at: DateTime<Utc>,
    now: DateTime<Utc>,
    limit: Duration,
) -> Result<()> {
    let age = (now - approved_at)
        .to_std()
        .map_err(|_| target("approval timestamp is in the future"))?;
    if age > limit {
        return Err(target(format!(
            "approval expired: timestamp {}, maximum age {} seconds",
            approved_at.to_rfc3339(),
            limit.as_secs()
        )));
    }
    Ok(())
}

pub fn trim_trailing_newlines(mut bytes: &[u8]) -> &[u8] {
    while let [rest @ .., b'\n' | b'\r'] = bytes {
        bytes = rest;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailboxes_accept_a_plain_display_name_only() {
        assert_eq!(
            mailbox_address("person+tag@sub.example.co.jp"),
            Some("person+tag@sub.example.co.jp")
        );
        assert_eq!(
            mailbox_address("Alice Smith <a@example.com>"),
            Some("a@example.com")
        );
        for bad in [
            "a@.",
            "a@.com",
            "a@example.",
            "a@b..c",
            "a@b.com;x",
            "<a@b.com>",
            " <a@b.com>",
            "\u{200B} <a@b.com>",
            "Alice<a@b.com>",
            "Alice  <a@b.com>",
            "Alice <a@b.com",
            "Alice <a@b.com>>",
            "Alice <a@b.com> <c@d.com>",
            "ceo@example.com <a@b.com>",
            "Smith, Alice <a@b.com>",
            "\"Alice\" <a@b.com>",
            ".a@example.com",
            "a@example.-com",
        ] {
            assert_eq!(mailbox_address(bad), None, "{bad}");
        }
    }

    #[test]
    fn each_channel_accepts_its_own_recipient_formats() {
        for (channel, good, bad) in [
            (
                Channel::Slack,
                vec!["#ops", "@alice", "C0123ABCD"],
                vec!["ops", "#", "# ops", "#a, #b", "c0123abcd"],
            ),
            (
                Channel::Discord,
                vec!["#releases", "@maintainers", "123456789012345678"],
                vec!["releases", "@", "1234"],
            ),
            (
                Channel::Social,
                vec!["@account", "@user@example.social", "https://example.com/u"],
                vec!["account", "#tag"],
            ),
            (
                Channel::Form,
                vec!["https://example.com/contact"],
                vec![
                    "@account",
                    "https://",
                    "https:///x",
                    "https://a b",
                    "file://x",
                ],
            ),
        ] {
            for recipient in good {
                assert!(recipient_key(channel, recipient).is_ok(), "{recipient}");
            }
            for recipient in bad {
                let error = recipient_key(channel, recipient).unwrap_err();
                assert_eq!(error.exit_code(), 254, "{recipient}");
            }
        }
    }

    /// The same cases are checked against the formal model in `lean/OutboundManifest.lean`.
    #[test]
    fn split_body_matches_the_formal_model_cases() {
        for (raw, preamble, body) in [
            ("body\n", None, "body\n"),
            ("memo\n---\nbody\n", Some("memo\n"), "body\n"),
            ("memo\r\n---\r\n\r\nbody", Some("memo\r\n"), "body"),
            ("---\nk: v\n---\nbody", Some(""), "k: v\n---\nbody"),
            ("a\n---\nb\n---\nc", Some("a\n"), "b\n---\nc"),
            ("a\n--- \nb", None, "a\n--- \nb"),
            ("a\n---", Some("a\n"), ""),
            ("", None, ""),
        ] {
            let document = split_body(raw);
            assert_eq!(
                (document.preamble, document.body),
                (preamble, body),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn placeholder_hits_matches_the_formal_model_cases() {
        for (value, allow, hits) in [
            ("TODO {{ x }}", vec![], vec!["TODO", "{{", "}}"]),
            ("TODO {{ x }}", vec!["{{", "}}"], vec!["TODO"]),
            ("<INSERT name>", vec![], vec!["<insert"]),
            ("<insert name>", vec!["<Insert"], vec![]),
            ("todo", vec![], vec![]),
        ] {
            let allow: Vec<String> = allow.into_iter().map(str::to_string).collect();
            assert_eq!(placeholder_hits(value, &allow), hits, "{value}");
        }
    }

    #[test]
    fn email_matches_the_formal_model_cases() {
        assert!(basic_email_valid("person+tag@sub.example.co.jp"));
        for bad in [
            "a@.",
            "a@.com",
            "a@example.",
            "a@b..c",
            "a@b.com;x",
            "<a@b.com>",
            "a b@c.d",
            "a@b@c.d",
            ".a@example.com",
            "a..b@example.com",
            "a@example.-com",
            "a@localhost",
            "@b.c",
            "a",
        ] {
            assert!(!basic_email_valid(bad), "{bad}");
        }
    }

    #[test]
    fn placeholder_names_are_checked() {
        assert_eq!(parse_placeholder("<INSERT").unwrap(), "<insert");
        assert_eq!(parse_placeholder("{{").unwrap(), "{{");
        assert!(parse_placeholder("todo").is_err());
    }

    #[test]
    fn only_trailing_line_breaks_are_trimmed() {
        assert_eq!(trim_trailing_newlines(b"\na \n\r\n"), b"\na ");
        assert_eq!(trim_trailing_newlines(b"\n\n"), b"");
    }
}
