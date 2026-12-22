use std::{
    collections::HashSet,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::{DateTime, Utc};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    error::{other, parameter, target, Result},
    files::{self, RegularFile, MAX_ATTACHMENT_BYTES},
};

#[derive(Clone, Debug, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
#[clap(rename_all = "snake_case")]
pub enum Channel {
    Email,
    Slack,
    Discord,
    Social,
    Form,
}

impl Channel {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Social => "social",
            Self::Form => "form",
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Manifest {
    schema: u32,
    channel: Channel,
    context: String,
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    #[serde(default)]
    bcc: Vec<String>,
    #[serde(default)]
    subject: Option<String>,
    body_file: PathBuf,
    #[serde(default)]
    attachments: Vec<Attachment>,
    #[serde(default)]
    allow_placeholders: Vec<String>,
    #[serde(default)]
    approval: Option<Approval>,
}

#[derive(Debug, Deserialize, Serialize)]
struct Attachment {
    path: PathBuf,
    sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct Approval {
    by: String,
    approved_at: DateTime<Utc>,
    note: String,
    content_sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CheckReport {
    pub manifest_file: PathBuf,
    pub channel: String,
    pub context: String,
    pub recipients: usize,
    pub body_bytes: u64,
    pub body_sha256: String,
    pub attachments: Vec<AttachmentReport>,
    pub content_sha256: String,
    pub sealed: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct AttachmentReport {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ReviewReport {
    pub manifest_file: PathBuf,
    pub channel: String,
    pub context: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: Option<String>,
    pub body_file: PathBuf,
    pub body: String,
    pub attachments: Vec<AttachmentReport>,
    pub content_sha256: String,
    pub sealed: bool,
}

impl ReviewReport {
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# External action review\n\n");
        out.push_str(&format!("- Manifest: {}\n", self.manifest_file.display()));
        out.push_str(&format!("- Channel: {}\n", self.channel));
        out.push_str(&format!("- Context: {}\n", self.context));
        out.push_str(&format!("- To: {}\n", self.to.join(", ")));
        out.push_str(&format!("- Cc: {}\n", self.cc.join(", ")));
        out.push_str(&format!("- Bcc: {}\n", self.bcc.join(", ")));
        out.push_str(&format!(
            "- Subject: {}\n",
            self.subject.as_deref().unwrap_or("")
        ));
        out.push_str(&format!("- Content SHA-256: {}\n", self.content_sha256));
        out.push_str(&format!("\n## Body ({})\n\n", self.body_file.display()));
        out.push_str(&self.body);
        if !self.body.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("\n## Attachments\n\n");
        if self.attachments.is_empty() {
            out.push_str("- (none)\n");
        }
        for attachment in &self.attachments {
            out.push_str(&format!(
                "- {} ({} bytes, sha256:{})\n",
                attachment.path.display(),
                attachment.bytes,
                attachment.sha256
            ));
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct DebugSummary {
    pub manifest_file: PathBuf,
    pub body_bytes: u64,
    pub has_preamble: bool,
    pub content_sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct VerifyReport {
    pub manifest_file: PathBuf,
    pub channel: String,
    pub context: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: Option<String>,
    pub recipients: usize,
    pub body_bytes: u64,
    pub body_sha256: String,
    pub body: String,
    pub attachments: Vec<AttachmentReport>,
    pub content_sha256: String,
    pub sealed: bool,
    pub actual_body_verified: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SealReport {
    pub manifest_file: PathBuf,
    pub approved_by: String,
    pub approved_at: String,
    pub approval_note: String,
    pub content_sha256: String,
}

#[derive(Serialize)]
struct CanonicalContent<'a> {
    schema: u32,
    channel: &'a str,
    context: &'a str,
    to: &'a [String],
    cc: &'a [String],
    bcc: &'a [String],
    subject: &'a Option<String>,
    body_file: &'a Path,
    body_sha256: &'a str,
    attachments: Vec<CanonicalAttachment<'a>>,
}

#[derive(Serialize)]
struct CanonicalAttachment<'a> {
    path: &'a Path,
    sha256: &'a str,
}

struct Snapshot {
    report: CheckReport,
    body: String,
    has_preamble: bool,
}

impl Snapshot {
    fn debug_summary(&self) -> DebugSummary {
        DebugSummary {
            manifest_file: self.report.manifest_file.clone(),
            body_bytes: self.report.body_bytes,
            has_preamble: self.has_preamble,
            content_sha256: self.report.content_sha256.clone(),
        }
    }
}

struct BodyDocument<'a> {
    preamble: Option<&'a str>,
    body: &'a str,
}

pub struct LoadedManifest {
    path: PathBuf,
    base: PathBuf,
    manifest: Manifest,
    stamp: Option<files::FileStamp>,
}

pub struct NewManifest {
    pub channel: Channel,
    pub context: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: Option<String>,
    pub body_file: PathBuf,
    pub attachments: Vec<PathBuf>,
}

#[cfg(test)]
pub fn create(path: &Path, input: NewManifest) -> Result<CheckReport> {
    create_with_debug(path, input).map(|(report, _)| report)
}

pub fn create_with_debug(path: &Path, input: NewManifest) -> Result<(CheckReport, DebugSummary)> {
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(target(format!("{} already exists", path.display()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(path_error(path, error)),
    }
    let mut loaded = LoadedManifest::new(
        path,
        Manifest {
            schema: 1,
            channel: input.channel,
            context: input.context,
            to: input.to,
            cc: input.cc,
            bcc: input.bcc,
            subject: input.subject,
            body_file: input.body_file,
            attachments: Vec::new(),
            allow_placeholders: Vec::new(),
            approval: None,
        },
    );
    let snapshot = evaluate(
        &loaded,
        input.attachments.iter().map(|path| (path.as_path(), None)),
    )?;
    loaded.manifest.attachments = snapshot
        .report
        .attachments
        .iter()
        .map(|attachment| Attachment {
            path: attachment.path.clone(),
            sha256: attachment.sha256.clone(),
        })
        .collect();
    atomic_write_json(path, &loaded.manifest, WriteMode::Create)?;
    let debug = snapshot.debug_summary();
    Ok((snapshot.report, debug))
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

impl LoadedManifest {
    fn new(path: &Path, manifest: Manifest) -> Self {
        Self {
            path: path.to_path_buf(),
            base: parent_dir(path).to_path_buf(),
            manifest,
            stamp: None,
        }
    }

    fn with_stamp(path: &Path, manifest: Manifest, stamp: files::FileStamp) -> Self {
        Self {
            stamp: Some(stamp),
            ..Self::new(path, manifest)
        }
    }
}

fn path_error(path: &Path, error: impl std::fmt::Display) -> crate::error::Error {
    target(format!("{}: {error}", path.display()))
}

pub fn load(path: &Path) -> Result<LoadedManifest> {
    let (raw, stamp) = files::read_path_with_meta(path).map_err(|error| path_error(path, error))?;
    let manifest = serde_json::from_slice(&raw).map_err(|error| path_error(path, error))?;
    Ok(LoadedManifest::with_stamp(path, manifest, stamp))
}

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn is_sha256(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn parse_expected_digest(digest: &str) -> std::result::Result<String, String> {
    if !is_sha256(digest) {
        return Err("expected a 64-digit hexadecimal SHA-256 digest".to_string());
    }
    Ok(digest.to_ascii_lowercase())
}

fn check_expected_digest(expected: Option<&str>, actual: &str) -> Result<()> {
    if let Some(expected) = expected {
        if !expected.eq_ignore_ascii_case(actual) {
            return Err(target(format!(
                "content sha256 does not match the expected digest: expected {expected}, current {actual}"
            )));
        }
    }
    Ok(())
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn validate_single_line(field: &str, value: &str) -> Result<()> {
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

fn validate_body_chars(body: &str) -> Result<()> {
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

fn is_effectively_empty(value: &str) -> bool {
    value.chars().all(|ch| {
        ch.is_whitespace()
            || matches!(
                ch,
                '\u{FEFF}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}'
            )
    })
}

fn validate_approval(approval: &Approval) -> Result<()> {
    if is_effectively_empty(&approval.by) || is_effectively_empty(&approval.note) {
        return Err(target("approval approver and note must be non-empty"));
    }
    validate_single_line("approval.by", &approval.by)?;
    validate_single_line("approval.note", &approval.note)?;
    if !is_sha256(&approval.content_sha256) {
        return Err(target(
            "approval content sha256 must be a 64-digit hexadecimal digest",
        ));
    }
    Ok(())
}

struct LoadedBody {
    text: String,
    identity: (u64, u64),
    has_preamble: bool,
}

fn split_body(raw: &str) -> BodyDocument<'_> {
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

fn read_body(loaded: &LoadedManifest) -> Result<LoadedBody> {
    let body_path = resolve(&loaded.base, &loaded.manifest.body_file);
    let (raw_bytes, stamp) =
        files::read_path_with_meta(&body_path).map_err(|error| path_error(&body_path, error))?;
    let raw = files::utf8(raw_bytes).map_err(|error| path_error(&body_path, error))?;
    let document = split_body(&raw);
    if is_effectively_empty(document.body) {
        return Err(target(match document.preamble {
            Some(_) => "body file has no content below the `---` separator",
            None => "body file is empty",
        }));
    }
    Ok(LoadedBody {
        text: document.body.to_string(),
        identity: stamp.identity(),
        has_preamble: document.preamble.is_some(),
    })
}

fn basic_email_valid(address: &str) -> bool {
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

fn placeholder_hits(value: &str, allow: &[String]) -> Vec<&'static str> {
    const PATTERNS: [&str; 7] = ["TODO", "TBD", "FIXME", "{{", "}}", "<insert", "[要確認]"];
    PATTERNS
        .into_iter()
        .filter(|&pattern| {
            let matched = if pattern == "<insert" {
                value.to_ascii_lowercase().contains(pattern)
            } else {
                value.contains(pattern)
            };
            matched
                && !allow.iter().any(|allowed| {
                    if pattern == "<insert" {
                        allowed.eq_ignore_ascii_case(pattern)
                    } else {
                        allowed == pattern
                    }
                })
        })
        .collect()
}

#[cfg(test)]
pub fn check(loaded: &LoadedManifest) -> Result<CheckReport> {
    check_with_debug(loaded).map(|(report, _)| report)
}

pub fn check_with_debug(loaded: &LoadedManifest) -> Result<(CheckReport, DebugSummary)> {
    let snapshot = snapshot(loaded)?;
    let debug = snapshot.debug_summary();
    Ok((snapshot.report, debug))
}

fn snapshot(loaded: &LoadedManifest) -> Result<Snapshot> {
    evaluate(
        loaded,
        loaded
            .manifest
            .attachments
            .iter()
            .map(|attachment| (attachment.path.as_path(), Some(attachment.sha256.as_str()))),
    )
}

fn evaluate<'a>(
    loaded: &LoadedManifest,
    attachments: impl IntoIterator<Item = (&'a Path, Option<&'a str>)>,
) -> Result<Snapshot> {
    let manifest = &loaded.manifest;
    if manifest.schema != 1 {
        return Err(target(format!(
            "unsupported manifest schema {}; expected 1",
            manifest.schema
        )));
    }
    validate_single_line("context", &manifest.context)?;
    if is_effectively_empty(&manifest.context) {
        return Err(target(
            "context must identify the exact thread, channel, account, or form",
        ));
    }
    if let Some(subject) = &manifest.subject {
        validate_single_line("subject", subject)?;
    }
    for recipient in manifest.to.iter().chain(&manifest.cc).chain(&manifest.bcc) {
        validate_single_line("recipient", recipient)?;
        if is_effectively_empty(recipient) {
            return Err(target("recipient must not be empty"));
        }
    }
    if matches!(manifest.channel, Channel::Email) {
        if manifest.to.is_empty() {
            return Err(target(
                "email manifest requires at least one recipient in `to`",
            ));
        }
        if manifest.subject.as_deref().is_none_or(is_effectively_empty) {
            return Err(target("email manifest requires a non-empty subject"));
        }
        for address in manifest.to.iter().chain(&manifest.cc).chain(&manifest.bcc) {
            if !basic_email_valid(address) {
                return Err(target(format!("invalid email address: {address}")));
            }
        }
    } else if let Some(subject) = &manifest.subject {
        if is_effectively_empty(subject) {
            return Err(target("subject must not be empty"));
        }
    }
    let mut seen_recipients = HashSet::new();
    for recipient in manifest.to.iter().chain(&manifest.cc).chain(&manifest.bcc) {
        let key = if matches!(manifest.channel, Channel::Email) {
            recipient.to_ascii_lowercase()
        } else {
            recipient.clone()
        };
        if !seen_recipients.insert(key) {
            return Err(target(format!("duplicate recipient: {recipient}")));
        }
    }
    if let Some(approval) = &manifest.approval {
        validate_approval(approval)?;
    }
    let manifest_identity = loaded.stamp.as_ref().map(files::FileStamp::identity);
    let LoadedBody {
        text: body,
        identity: body_identity,
        has_preamble,
    } = read_body(loaded)?;
    if Some(body_identity) == manifest_identity {
        return Err(target(format!(
            "body file cannot be the manifest file: {}",
            manifest.body_file.display()
        )));
    }
    validate_body_chars(&body)?;

    let mut locations = Vec::new();
    let mut hits = Vec::new();
    let mut collect_hits = |location: &'static str, field_hits: Vec<&'static str>| {
        if !field_hits.is_empty() {
            if !locations.contains(&location) {
                locations.push(location);
            }
            hits.extend(field_hits);
        }
    };
    collect_hits(
        "context",
        placeholder_hits(&manifest.context, &manifest.allow_placeholders),
    );
    for recipient in manifest.to.iter().chain(&manifest.cc).chain(&manifest.bcc) {
        collect_hits(
            "recipients",
            placeholder_hits(recipient, &manifest.allow_placeholders),
        );
    }
    if let Some(subject) = &manifest.subject {
        collect_hits(
            "subject",
            placeholder_hits(subject, &manifest.allow_placeholders),
        );
    }
    collect_hits(
        "body",
        placeholder_hits(&body, &manifest.allow_placeholders),
    );
    if !hits.is_empty() {
        hits.sort_unstable();
        hits.dedup();
        return Err(target(format!(
            "unresolved placeholder(s): {} (found in {}); remove or replace them before sealing",
            hits.join(", "),
            locations.join(", ")
        )));
    }

    let body_bytes = body.len() as u64;
    let body_sha256 = sha256(body.as_bytes());
    let mut seen = HashSet::new();
    let mut attachment_reports = Vec::new();
    for (attachment, expected) in attachments {
        let path = resolve(&loaded.base, attachment);
        let file = RegularFile::open(&path, MAX_ATTACHMENT_BYTES)
            .map_err(|error| path_error(&path, error))?;
        let identity = file.identity();
        if Some(identity) == manifest_identity {
            return Err(target(format!(
                "attachment cannot be the manifest file: {}",
                attachment.display()
            )));
        }
        if identity == body_identity {
            return Err(target(format!(
                "attachment cannot be the body file: {}",
                attachment.display()
            )));
        }
        if !seen.insert(identity) {
            return Err(target(format!(
                "duplicate attachment: {}",
                attachment.display()
            )));
        }
        let (bytes, sha256) = file
            .digest(MAX_ATTACHMENT_BYTES)
            .map_err(|error| path_error(&path, error))?;
        if bytes == 0 {
            return Err(target(format!(
                "attachment is empty: {}",
                attachment.display()
            )));
        }
        if let Some(expected) = expected {
            if !is_sha256(expected) {
                return Err(target(format!(
                    "invalid attachment sha256 for {}: expected a 64-digit hexadecimal digest",
                    attachment.display(),
                )));
            }
            if !expected.eq_ignore_ascii_case(&sha256) {
                return Err(target(format!(
                    "attachment sha256 mismatch for {}: manifest {expected}, actual {sha256}",
                    attachment.display(),
                )));
            }
        }
        attachment_reports.push(AttachmentReport {
            path: attachment.to_path_buf(),
            bytes,
            sha256,
        });
    }

    let canonical = CanonicalContent {
        schema: manifest.schema,
        channel: manifest.channel.as_str(),
        context: &manifest.context,
        to: &manifest.to,
        cc: &manifest.cc,
        bcc: &manifest.bcc,
        subject: &manifest.subject,
        body_file: &manifest.body_file,
        body_sha256: &body_sha256,
        attachments: attachment_reports
            .iter()
            .map(|attachment| CanonicalAttachment {
                path: &attachment.path,
                sha256: &attachment.sha256,
            })
            .collect(),
    };
    let encoded = serde_json::to_vec(&canonical).map_err(|error| other(error.to_string()))?;
    let content_sha256 = sha256(&encoded);
    let sealed = manifest.approval.as_ref().is_some_and(|approval| {
        approval
            .content_sha256
            .eq_ignore_ascii_case(&content_sha256)
    });
    let report = CheckReport {
        manifest_file: loaded.path.clone(),
        channel: manifest.channel.as_str().to_string(),
        context: manifest.context.clone(),
        recipients: manifest.to.len() + manifest.cc.len() + manifest.bcc.len(),
        body_bytes,
        body_sha256,
        attachments: attachment_reports,
        content_sha256,
        sealed,
    };
    Ok(Snapshot {
        report,
        body,
        has_preamble,
    })
}

#[cfg(test)]
pub fn review(loaded: &LoadedManifest) -> Result<ReviewReport> {
    review_with_debug(loaded).map(|(report, _)| report)
}

pub fn review_with_debug(loaded: &LoadedManifest) -> Result<(ReviewReport, DebugSummary)> {
    let snapshot = snapshot(loaded)?;
    let debug = snapshot.debug_summary();
    let Snapshot { report, body, .. } = snapshot;
    let manifest = &loaded.manifest;
    Ok((
        ReviewReport {
            manifest_file: report.manifest_file,
            channel: report.channel,
            context: report.context,
            to: manifest.to.clone(),
            cc: manifest.cc.clone(),
            bcc: manifest.bcc.clone(),
            subject: manifest.subject.clone(),
            body_file: manifest.body_file.clone(),
            body,
            attachments: report.attachments,
            content_sha256: report.content_sha256,
            sealed: report.sealed,
        },
        debug,
    ))
}

#[cfg(test)]
pub fn seal(
    path: &Path,
    approved_by: String,
    approval_note: String,
    approved_at: Option<String>,
    expected_digest: Option<&str>,
) -> Result<SealReport> {
    seal_with_debug(
        path,
        approved_by,
        approval_note,
        approved_at,
        expected_digest,
    )
    .map(|(report, _)| report)
}

pub fn seal_with_debug(
    path: &Path,
    approved_by: String,
    approval_note: String,
    approved_at: Option<String>,
    expected_digest: Option<&str>,
) -> Result<(SealReport, DebugSummary)> {
    if is_effectively_empty(&approved_by) || is_effectively_empty(&approval_note) {
        return Err(parameter(
            "--approved-by and --approval-note must be non-empty",
        ));
    }
    validate_single_line("approved_by", &approved_by)?;
    validate_single_line("approval_note", &approval_note)?;
    let approved_at = match approved_at {
        Some(value) => DateTime::parse_from_rfc3339(&value)
            .map_err(|_| parameter("--approved-at must be RFC 3339"))?
            .with_timezone(&Utc),
        None => Utc::now(),
    };
    let loaded = load(path)?;
    seal_loaded(
        loaded,
        approved_by,
        approval_note,
        approved_at,
        expected_digest,
    )
}

fn seal_loaded(
    mut loaded: LoadedManifest,
    approved_by: String,
    approval_note: String,
    approved_at: DateTime<Utc>,
    expected_digest: Option<&str>,
) -> Result<(SealReport, DebugSummary)> {
    let snapshot = snapshot(&loaded)?;
    let debug = snapshot.debug_summary();
    let report = snapshot.report;
    check_expected_digest(expected_digest, &report.content_sha256)?;
    let stamp = loaded
        .stamp
        .as_ref()
        .ok_or_else(|| other("loaded manifest is missing its file metadata stamp"))?;
    loaded.manifest.approval = Some(Approval {
        by: approved_by.clone(),
        approved_at,
        note: approval_note.clone(),
        content_sha256: report.content_sha256.clone(),
    });
    atomic_write_json(&loaded.path, &loaded.manifest, WriteMode::Replace(stamp))?;
    Ok((
        SealReport {
            manifest_file: loaded.path,
            approved_by,
            approved_at: approved_at.to_rfc3339(),
            approval_note,
            content_sha256: report.content_sha256,
        },
        debug,
    ))
}

#[derive(Default)]
pub struct VerifyOptions<'a> {
    pub actual_body: Option<&'a [u8]>,
    pub expected_digest: Option<&'a str>,
    pub max_approval_age: Option<Duration>,
}

fn check_approval_age(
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

#[cfg(test)]
pub fn verify(loaded: &LoadedManifest, options: VerifyOptions<'_>) -> Result<VerifyReport> {
    verify_with_debug(loaded, options).map(|(report, _)| report)
}

pub fn verify_with_debug(
    loaded: &LoadedManifest,
    options: VerifyOptions<'_>,
) -> Result<(VerifyReport, DebugSummary)> {
    let snapshot = snapshot(loaded)?;
    let debug = snapshot.debug_summary();
    let Snapshot { report, body, .. } = snapshot;
    let approval = loaded.manifest.approval.as_ref().ok_or_else(|| {
        target(
            "manifest is not sealed by an explicit user approval; run review-manifest, obtain user approval, and run seal-manifest",
        )
    })?;
    validate_approval(approval)?;
    if !approval
        .content_sha256
        .eq_ignore_ascii_case(&report.content_sha256)
    {
        return Err(target(format!(
            "approved content changed: sealed {}, current {}; re-run review-manifest and seal-manifest after fresh approval",
            approval.content_sha256, report.content_sha256
        )));
    }
    check_expected_digest(options.expected_digest, &report.content_sha256)?;
    if let Some(limit) = options.max_approval_age {
        check_approval_age(approval.approved_at, Utc::now(), limit)?;
    }
    if let Some(actual) = options.actual_body {
        let actual_sha256 = sha256(actual);
        if actual_sha256 != report.body_sha256 {
            return Err(target(format!(
                "actual body does not match approved body: approved {} ({} bytes), actual {} ({} bytes)",
                report.body_sha256,
                report.body_bytes,
                actual_sha256,
                actual.len()
            )));
        }
    }
    let manifest = &loaded.manifest;
    Ok((
        VerifyReport {
            manifest_file: report.manifest_file,
            channel: report.channel,
            context: report.context,
            to: manifest.to.clone(),
            cc: manifest.cc.clone(),
            bcc: manifest.bcc.clone(),
            subject: manifest.subject.clone(),
            recipients: report.recipients,
            body_bytes: report.body_bytes,
            body_sha256: report.body_sha256,
            body,
            attachments: report.attachments,
            content_sha256: report.content_sha256,
            sealed: report.sealed,
            actual_body_verified: options.actual_body.is_some(),
        },
        debug,
    ))
}

enum WriteMode<'a> {
    Create,
    Replace(&'a files::FileStamp),
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T, mode: WriteMode<'_>) -> Result<()> {
    let parent = parent_dir(path);
    fs::create_dir_all(parent).map_err(|error| path_error(parent, error))?;
    let mut encoded = serde_json::to_vec_pretty(value).map_err(|error| other(error.to_string()))?;
    encoded.push(b'\n');
    if encoded.len() as u64 > files::MAX_INPUT_BYTES {
        return Err(target(format!(
            "{}: manifest exceeds the {}-byte limit",
            path.display(),
            files::MAX_INPUT_BYTES
        )));
    }
    let mut temporary =
        tempfile::NamedTempFile::new_in(parent).map_err(|error| path_error(parent, error))?;
    if let WriteMode::Replace(stamp) = mode {
        temporary
            .as_file()
            .set_permissions(stamp.permissions().clone())
            .map_err(|error| path_error(path, error))?;
    }
    temporary
        .write_all(&encoded)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|error| path_error(path, error))?;
    let persisted = match mode {
        WriteMode::Create => temporary.persist_noclobber(path),
        WriteMode::Replace(stamp) => {
            let current = fs::symlink_metadata(path).map_err(|error| path_error(path, error))?;
            if !stamp.matches_metadata(&current) {
                return Err(target(format!(
                    "{}: manifest changed while it was being sealed",
                    path.display()
                )));
            }
            temporary.persist(path)
        }
    };
    persisted.map_err(|error| {
        if error.error.kind() == io::ErrorKind::AlreadyExists {
            target(format!("{} already exists", path.display()))
        } else {
            path_error(path, error.error)
        }
    })?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| path_error(parent, error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let body = directory.path().join("body.md");
        let attachment = directory.path().join("contract.pdf");
        let manifest = directory.path().join("outbound.json");
        fs::write(&body, "Hello,\n\nPlease see the attached file.\n").unwrap();
        fs::write(&attachment, b"%PDF-1.4 fixture").unwrap();
        let value = Manifest {
            schema: 1,
            channel: Channel::Email,
            context: "Gmail sender@example.com thread: onboarding".to_string(),
            to: vec!["person@example.com".to_string()],
            cc: vec![],
            bcc: vec![],
            subject: Some("Onboarding documents".to_string()),
            body_file: PathBuf::from("body.md"),
            attachments: vec![Attachment {
                path: PathBuf::from("contract.pdf"),
                sha256: sha256(&fs::read(&attachment).unwrap()),
            }],
            allow_placeholders: vec![],
            approval: None,
        };
        atomic_write_json(&manifest, &value, WriteMode::Create).unwrap();
        (directory, manifest)
    }

    fn approve(path: &Path, content_sha256: String) {
        let mut loaded = load(path).unwrap();
        loaded.manifest.approval = Some(Approval {
            by: "user".to_string(),
            approved_at: Utc::now(),
            note: "approved in chat".to_string(),
            content_sha256,
        });
        let stamp = loaded.stamp.as_ref().unwrap();
        atomic_write_json(path, &loaded.manifest, WriteMode::Replace(stamp)).unwrap();
    }

    #[test]
    fn loaded_manifest_uses_dot_for_bare_filename() {
        let (_directory, path) = fixture();
        let manifest: Manifest = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let loaded = LoadedManifest::new(Path::new("m.json"), manifest);
        assert_eq!(loaded.base, Path::new("."));
    }

    #[test]
    fn seal_preserves_permissions_and_rejects_concurrent_modification() {
        use std::os::unix::fs::PermissionsExt;
        let (_directory, path) = fixture();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        seal(
            &path,
            "user".to_string(),
            "approved".to_string(),
            None,
            None,
        )
        .unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        let loaded = load(&path).unwrap();
        let mut tampered: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        tampered["context"] = serde_json::Value::String("Gmail sender@example.com / other".into());
        let tampered_bytes = serde_json::to_vec_pretty(&tampered).unwrap();
        fs::write(&path, &tampered_bytes).unwrap();

        let error = seal_loaded(
            loaded,
            "user".to_string(),
            "re-approved".to_string(),
            Utc::now(),
            None,
        )
        .unwrap_err();
        assert_eq!(error.exit_code(), 254);
        assert!(error.message().contains("changed while"));
        assert_eq!(fs::read(&path).unwrap(), tampered_bytes);
    }

    fn error_message<T>(result: Result<T>) -> String {
        match result {
            Ok(_) => panic!("expected an error"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn no_clobber_at_persist_keeps_the_existing_file() {
        let (_directory, path) = fixture();
        let before = fs::read(&path).unwrap();
        let error = atomic_write_json(&path, &"replacement", WriteMode::Create).unwrap_err();
        assert_eq!(error.exit_code(), 254);
        assert!(error.message().contains("already exists"));
        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[test]
    fn age_limit_includes_the_boundary_but_not_the_next_nanosecond() {
        let approval = DateTime::<Utc>::UNIX_EPOCH;
        let limit = Duration::from_secs(60);
        let boundary = approval + chrono::Duration::seconds(60);
        check_approval_age(approval, boundary, limit).unwrap();
        let expired = boundary + chrono::Duration::nanoseconds(1);
        assert!(error_message(check_approval_age(approval, expired, limit))
            .contains("approval expired"));
    }

    #[test]
    fn seal_and_verify_detect_body_changes() {
        let (directory, path) = fixture();
        let report = check(&load(&path).unwrap()).unwrap();
        approve(&path, report.content_sha256);
        let verified = verify(&load(&path).unwrap(), VerifyOptions::default()).unwrap();
        assert_eq!(verified.body, "Hello,\n\nPlease see the attached file.\n");
        assert!(!verified.actual_body_verified);
        let verified_actual = verify(
            &load(&path).unwrap(),
            VerifyOptions {
                actual_body: Some(b"Hello,\n\nPlease see the attached file.\n"),
                ..VerifyOptions::default()
            },
        )
        .unwrap();
        assert!(verified_actual.actual_body_verified);
        assert!(error_message(verify(
            &load(&path).unwrap(),
            VerifyOptions {
                actual_body: Some(b"wrong\n"),
                ..VerifyOptions::default()
            }
        ))
        .contains("actual body does not match approved body"));
        fs::write(directory.path().join("body.md"), "changed\n").unwrap();
        assert!(
            error_message(verify(&load(&path).unwrap(), VerifyOptions::default()))
                .contains("approved content changed")
        );
    }

    #[test]
    fn unresolved_placeholder_is_rejected() {
        let (directory, path) = fixture();
        fs::write(directory.path().join("body.md"), "Hello TODO\n").unwrap();
        assert!(error_message(check(&load(&path).unwrap())).contains("unresolved placeholder"));
    }

    #[test]
    fn preamble_stays_out_of_the_body() {
        let (directory, path) = fixture();
        let body = directory.path().join("body.md");
        let preamble =
            "- Recipient: person@example.com\n- Decision notes: TODO choose option A or option B\n\n---\n\n";
        fs::write(&body, format!("{preamble}Hello,\n")).unwrap();
        let report = check(&load(&path).unwrap()).unwrap();
        assert_eq!(report.body_bytes, "Hello,\n".len() as u64);
        assert_eq!(
            report.body_sha256,
            hex::encode(Sha256::digest("Hello,\n".as_bytes()))
        );

        approve(&path, report.content_sha256);
        let raw_with_preamble =
            "- Recipient: person@example.com\n- Confirmed option A\n\n---\n\nHello,\n";
        fs::write(&body, raw_with_preamble).unwrap();
        let verified = verify(
            &load(&path).unwrap(),
            VerifyOptions {
                actual_body: Some(b"Hello,\n"),
                ..VerifyOptions::default()
            },
        )
        .unwrap();
        assert_eq!(verified.body, "Hello,\n");
        assert!(verified.actual_body_verified);
        assert!(error_message(verify(
            &load(&path).unwrap(),
            VerifyOptions {
                actual_body: Some(raw_with_preamble.as_bytes()),
                ..VerifyOptions::default()
            }
        ))
        .contains("actual body does not match approved body"));
        fs::write(
            &body,
            "- Recipient: person@example.com\n- Confirmed option A\n\n---\n\nHello!\n",
        )
        .unwrap();
        assert!(
            error_message(verify(&load(&path).unwrap(), VerifyOptions::default()))
                .contains("approved content changed")
        );
    }

    #[test]
    fn a_file_without_a_separator_is_all_body() {
        let (directory, path) = fixture();
        fs::write(directory.path().join("body.md"), "Hello,\n").unwrap();
        let report = check(&load(&path).unwrap()).unwrap();
        assert_eq!(report.body_bytes, "Hello,\n".len() as u64);
    }

    #[test]
    fn a_separator_without_a_body_is_rejected() {
        let (directory, path) = fixture();
        fs::write(
            directory.path().join("body.md"),
            "- Recipient: person\n\n---\n",
        )
        .unwrap();
        assert!(error_message(check(&load(&path).unwrap()))
            .contains("no content below the `---` separator"));
    }

    #[test]
    fn changed_attachment_is_rejected_before_sealing() {
        let (directory, path) = fixture();
        fs::write(directory.path().join("contract.pdf"), b"different").unwrap();
        assert!(error_message(check(&load(&path).unwrap())).contains("attachment sha256 mismatch"));
    }

    #[test]
    fn check_failures_are_target_errors() {
        let (directory, path) = fixture();
        fs::write(directory.path().join("body.md"), "Hello TODO\n").unwrap();
        let error = check(&load(&path).unwrap()).unwrap_err();
        assert_eq!(error.exit_code(), 254);
    }

    #[test]
    fn check_and_review_reflect_current_seal_validity_and_reject_malformed_approval() {
        let (directory, path) = fixture();
        let initial = check(&load(&path).unwrap()).unwrap();
        assert!(!initial.sealed);
        approve(&path, initial.content_sha256.to_ascii_uppercase());

        // Uppercase SHA-256 in approval and attachments is accepted as valid and sealed.
        let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let upper_attach = raw["attachments"][0]["sha256"]
            .as_str()
            .unwrap()
            .to_ascii_uppercase();
        raw["attachments"][0]["sha256"] = serde_json::Value::String(upper_attach);
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        assert!(check(&load(&path).unwrap()).unwrap().sealed);
        assert!(review(&load(&path).unwrap()).unwrap().sealed);
        assert!(
            verify(&load(&path).unwrap(), VerifyOptions::default())
                .unwrap()
                .sealed
        );

        // Modifying body after seal makes check/review report Sealed: false while verify fails 254.
        fs::write(directory.path().join("body.md"), "Modified body\n").unwrap();
        assert!(!check(&load(&path).unwrap()).unwrap().sealed);
        assert!(!review(&load(&path).unwrap()).unwrap().sealed);
        assert_eq!(
            verify(&load(&path).unwrap(), VerifyOptions::default())
                .unwrap_err()
                .exit_code(),
            254
        );

        // Malformed approval is rejected even by check-manifest.
        raw["approval"]["content_sha256"] = serde_json::Value::String("not-hex".into());
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        let err = check(&load(&path).unwrap()).unwrap_err();
        assert_eq!(err.exit_code(), 254);
        assert!(err.message().contains("64-digit hexadecimal"));
    }

    #[test]
    fn attachments_reject_body_file_and_manifest_file() {
        let (directory, path) = fixture();
        let dir = directory.path();
        fs::hard_link(dir.join("body.md"), dir.join("body-link.md")).unwrap();

        let err_body = create(
            &dir.join("m2.json"),
            NewManifest {
                channel: Channel::Slack,
                context: "Slack #ops".into(),
                to: vec![],
                cc: vec![],
                bcc: vec![],
                subject: None,
                body_file: PathBuf::from("body.md"),
                attachments: vec![PathBuf::from("body-link.md")],
            },
        )
        .unwrap_err();
        assert_eq!(err_body.exit_code(), 254);
        assert!(err_body.message().contains("cannot be the body file"));

        let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        raw["attachments"] = serde_json::json!([
            {"path": "outbound.json", "sha256": "0".repeat(64)}
        ]);
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        let err_manifest = check(&load(&path).unwrap()).unwrap_err();
        assert_eq!(err_manifest.exit_code(), 254);
        assert!(err_manifest
            .message()
            .contains("cannot be the manifest file"));
    }

    #[test]
    fn metadata_and_body_reject_control_bidi_invalid_emails_duplicates_and_placeholders() {
        let (directory, path) = fixture();
        let dir = directory.path();

        for bad_email in [
            "a@.",
            "a@.com",
            "a@example.",
            "a@b..c",
            "a@b.com;x",
            "<a@b.com>",
            "Alice <a@b.com>",
            ".a@example.com",
            "a@example.-com",
        ] {
            assert!(!basic_email_valid(bad_email), "{bad_email}");
        }
        assert!(basic_email_valid("person+tag@sub.example.co.jp"));

        let base_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let assert_invalid_json = |mutate: &dyn Fn(&mut serde_json::Value), expected: &str| {
            let mut value = base_json.clone();
            mutate(&mut value);
            fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
            let err = check(&load(&path).unwrap()).unwrap_err();
            assert_eq!(err.exit_code(), 254, "expected 254 for {expected}");
            assert!(
                err.message().contains(expected),
                "expected {expected:?} in {:?}",
                err.message()
            );
        };

        assert_invalid_json(
            &|v| v["subject"] = serde_json::json!("Line 1\nBcc: attacker@example.com"),
            "subject contains forbidden control",
        );
        assert_invalid_json(
            &|v| v["context"] = serde_json::json!("Thread\r\n- To: spoof@example.com"),
            "context contains forbidden control",
        );
        assert_invalid_json(
            &|v| v["context"] = serde_json::json!("Thread \u{202E}spoof"),
            "context contains forbidden control",
        );
        assert_invalid_json(
            &|v| v["cc"] = serde_json::json!(["PERSON@example.com"]),
            "duplicate recipient",
        );
        assert_invalid_json(
            &|v| {
                v["channel"] = serde_json::json!("slack");
                v["to"] = serde_json::json!(["   "]);
            },
            "recipient must not be empty",
        );
        assert_invalid_json(
            &|v| v["to"] = serde_json::json!(["TODO@example.com"]),
            "(found in recipients)",
        );

        // Restore valid manifest and test body ANSI/BiDi and case-insensitive <INSERT ...>.
        fs::write(&path, serde_json::to_vec_pretty(&base_json).unwrap()).unwrap();
        fs::write(dir.join("body.md"), "Hello \x1b[31mred\x1b[0m\n").unwrap();
        assert_eq!(check(&load(&path).unwrap()).unwrap_err().exit_code(), 254);

        fs::write(dir.join("body.md"), "Hello \u{2066}hidden\u{2069}\n").unwrap();
        assert_eq!(check(&load(&path).unwrap()).unwrap_err().exit_code(), 254);

        fs::write(dir.join("body.md"), "Hello <INSERT name>\n").unwrap();
        let placeholder_err = check(&load(&path).unwrap()).unwrap_err();
        assert_eq!(placeholder_err.exit_code(), 254);
        assert!(placeholder_err.message().contains("(found in body)"));
        assert!(placeholder_err.message().contains("before sealing"));
    }

    #[test]
    fn review_markdown_uses_ascii_attachment_format_and_bom_only_body_is_rejected() {
        let (directory, path) = fixture();
        let markdown = review(&load(&path).unwrap()).unwrap().to_markdown();
        assert!(
            markdown.contains("- contract.pdf (16 bytes, sha256:"),
            "{markdown}"
        );
        assert!(!markdown.contains('\u{2014}'));
        assert!(!markdown.contains('\u{30FB}'));
        assert!(!markdown.contains('\u{00B7}'));

        // 3-byte UTF-8 BOM only body file is rejected with 254.
        fs::write(directory.path().join("body.md"), "\u{FEFF}").unwrap();
        let err = check(&load(&path).unwrap()).unwrap_err();
        assert_eq!(err.exit_code(), 254);
        assert!(err.message().contains("body file is empty"));
    }

    #[test]
    fn allow_placeholders_crlf_separator_schema_and_empty_attachment_edges() {
        let (directory, path) = fixture();
        let dir = directory.path();

        // CRLF `---\r\n` splits preamble cleanly while trailing space `--- \n` does not.
        fs::write(dir.join("body.md"), "draft notes\r\n---\r\n\r\nHello\r\n").unwrap();
        let crlf_report = check(&load(&path).unwrap()).unwrap();
        assert_eq!(crlf_report.body_bytes, "Hello\r\n".len() as u64);

        let unsplit = split_body("note\n--- \nbody\n");
        assert!(unsplit.preamble.is_none());
        assert_eq!(unsplit.body, "note\n--- \nbody\n");

        // `[要確認]` and `{{...}}` are rejected by default and accepted when listed in allow_placeholders.
        fs::write(
            dir.join("body.md"),
            "Expression ${{ github.ref }} [要確認]\n",
        )
        .unwrap();
        let unallowed = check(&load(&path).unwrap()).unwrap_err();
        assert_eq!(unallowed.exit_code(), 254);
        assert!(unallowed.message().contains("[要確認]"));

        let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        raw["allow_placeholders"] = serde_json::json!(["{{", "}}", "[要確認]"]);
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        assert!(check(&load(&path).unwrap()).is_ok());

        // 0-byte attachment is rejected with 254.
        fs::write(dir.join("contract.pdf"), b"").unwrap();
        let empty_att = check(&load(&path).unwrap()).unwrap_err();
        assert_eq!(empty_att.exit_code(), 254);
        assert!(empty_att.message().contains("attachment is empty"));
        fs::write(dir.join("contract.pdf"), b"%PDF-1.4 fixture").unwrap();

        // Unsupported schema != 1 is rejected with 254.
        raw["schema"] = serde_json::json!(2);
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        let bad_schema = check(&load(&path).unwrap()).unwrap_err();
        assert_eq!(bad_schema.exit_code(), 254);
        assert!(bad_schema
            .message()
            .contains("unsupported manifest schema 2"));
    }

    mod pbt {
        use super::*;
        use proptest::prelude::*;

        fn non_separator_preamble() -> impl Strategy<Value = String> {
            prop::collection::vec("[^\n]{0,32}", 1..5)
                .prop_filter("must not contain a standalone --- line", |lines| {
                    lines
                        .iter()
                        .all(|line| line.trim_end_matches('\r') != "---")
                })
                .prop_map(|lines| lines.join("\n"))
        }

        #[derive(Clone, Debug, PartialEq, Eq)]
        struct OwnedCanonical {
            schema: u32,
            channel: &'static str,
            context: String,
            to: Vec<String>,
            cc: Vec<String>,
            bcc: Vec<String>,
            subject: Option<String>,
            body_file: String,
            body_sha256: String,
            attachments: Vec<(String, String)>,
        }

        impl OwnedCanonical {
            fn digest(&self) -> String {
                let attachments: Vec<CanonicalAttachment<'_>> = self
                    .attachments
                    .iter()
                    .map(|(path, sha)| CanonicalAttachment {
                        path: Path::new(path),
                        sha256: sha,
                    })
                    .collect();
                let canonical = CanonicalContent {
                    schema: self.schema,
                    channel: self.channel,
                    context: &self.context,
                    to: &self.to,
                    cc: &self.cc,
                    bcc: &self.bcc,
                    subject: &self.subject,
                    body_file: Path::new(&self.body_file),
                    body_sha256: &self.body_sha256,
                    attachments,
                };
                sha256(&serde_json::to_vec(&canonical).unwrap())
            }
        }

        fn owned_canonical_strategy() -> impl Strategy<Value = OwnedCanonical> {
            (
                1u32..=2,
                prop::sample::select(vec!["email", "slack", "discord", "social", "form"]),
                any::<String>(),
                prop::collection::vec(any::<String>(), 0..4),
                prop::collection::vec(any::<String>(), 0..4),
                prop::collection::vec(any::<String>(), 0..4),
                prop_oneof![
                    Just(None),
                    Just(Some(String::new())),
                    Just(Some("null".to_string())),
                    any::<String>().prop_map(Some),
                ],
                any::<String>(),
                "[0-9a-f]{64}",
                prop::collection::vec((any::<String>(), "[0-9a-f]{64}"), 0..3),
            )
                .prop_map(
                    |(
                        schema,
                        channel,
                        context,
                        to,
                        cc,
                        bcc,
                        subject,
                        body_file,
                        body_sha256,
                        attachments,
                    )| OwnedCanonical {
                        schema,
                        channel,
                        context,
                        to,
                        cc,
                        bcc,
                        subject,
                        body_file,
                        body_sha256,
                        attachments,
                    },
                )
        }

        proptest! {
            #[test]
            fn split_body_is_invariant_under_preamble_edits(
                p1 in non_separator_preamble(),
                p2 in non_separator_preamble(),
                sep1 in prop::sample::select(vec!["\n---\n", "\r\n---\r\n", "\n---\n\n\r\n"]),
                sep2 in prop::sample::select(vec!["\n---\n", "\r\n---\r\n", "\n---\r\n\n"]),
                body in "[^\r\n][\\s\\S]{0,64}",
            ) {
                let raw1 = format!("{p1}{sep1}{body}");
                let raw2 = format!("{p2}{sep2}{body}");
                let d1 = split_body(&raw1);
                let d2 = split_body(&raw2);
                prop_assert!(d1.preamble.is_some());
                prop_assert!(d2.preamble.is_some());
                prop_assert_eq!(d1.body, body.as_str());
                prop_assert_eq!(d1.body, d2.body);

                let no_sep = split_body(&p1);
                prop_assert!(no_sep.preamble.is_none());
                prop_assert_eq!(no_sep.body, p1.as_str());
            }

            #[test]
            fn canonical_content_is_injective_across_field_boundaries(
                base in owned_canonical_strategy(),
                other in owned_canonical_strategy(),
                extra_recipient in any::<String>(),
            ) {
                if base != other {
                    prop_assert_ne!(base.digest(), other.digest());
                }

                // Moving a recipient from `to` to `cc` or `bcc` always changes the digest.
                let mut in_to = base.clone();
                in_to.to.push(extra_recipient.clone());

                let mut in_cc = base.clone();
                in_cc.cc.insert(0, extra_recipient.clone());

                let mut in_bcc = base.clone();
                in_bcc.bcc.insert(0, extra_recipient);

                prop_assert_ne!(in_to.digest(), in_cc.digest());
                prop_assert_ne!(in_cc.digest(), in_bcc.digest());
                prop_assert_ne!(in_to.digest(), in_bcc.digest());

                // `subject: None`, `Some("")`, and `Some("null")` never collide.
                let mut sub_none = base.clone();
                sub_none.subject = None;
                let mut sub_empty = base.clone();
                sub_empty.subject = Some(String::new());
                let mut sub_null_str = base;
                sub_null_str.subject = Some("null".to_string());

                prop_assert_ne!(sub_none.digest(), sub_empty.digest());
                prop_assert_ne!(sub_none.digest(), sub_null_str.digest());
                prop_assert_ne!(sub_empty.digest(), sub_null_str.digest());
            }
        }
    }
}
