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

pub use crate::approval::SignatureCheck;
use crate::{
    approval::Approval,
    digest::Sha256Hex,
    error::{other, parameter, target, Error, Result},
    export::Staged,
    files::{self, parent_dir, FileStamp, RegularFile, MAX_ATTACHMENT_BYTES, MAX_INPUT_BYTES},
    ledger,
    rules::{
        check_approval_age, is_effectively_empty, parse_placeholder, placeholder_hits,
        recipient_key, split_body, trim_trailing_newlines, validate_body_chars,
        validate_single_line,
    },
};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ValueEnum)]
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
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Social => "social",
            Self::Form => "form",
        }
    }
}

/// Where the body file and attachments may be.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PathPolicy {
    /// Relative paths at or below the manifest directory, without symlinks.
    #[default]
    ManifestDirectory,
    /// Any path, including absolute paths, `..`, and symlinked parent directories.
    AllowOutside,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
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

impl Manifest {
    fn recipients(&self) -> impl Iterator<Item = &String> {
        self.to.iter().chain(&self.cc).chain(&self.bcc)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Attachment {
    path: PathBuf,
    sha256: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CheckReport {
    pub manifest_file: PathBuf,
    pub channel: String,
    pub context: String,
    pub recipients: usize,
    pub body_bytes: u64,
    pub body_sha256: Sha256Hex,
    /// Bytes of the body file that are not part of the body: the preamble and its separator.
    pub excluded_bytes: u64,
    pub attachments: Vec<AttachmentReport>,
    pub content_sha256: Sha256Hex,
    pub sealed: bool,
    /// `None` without an approval, and `Some(false)` when the content changed after it.
    pub seal_matches_content: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct AttachmentReport {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: Sha256Hex,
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
    pub allow_placeholders: Vec<String>,
    pub body_file: PathBuf,
    pub excluded_bytes: u64,
    pub attachments: Vec<AttachmentReport>,
    pub body: String,
    pub content_sha256: Sha256Hex,
    pub sealed: bool,
    pub seal_matches_content: Option<bool>,
}

/// A code fence longer than every backtick run in the body, so the body cannot close it.
fn code_fence(body: &str) -> String {
    let longest = body
        .split(|ch| ch != '`')
        .map(str::len)
        .max()
        .unwrap_or_default();
    "`".repeat(longest.max(2) + 1)
}

impl ReviewReport {
    /// Renders the body last and fenced, so no body text can pass for another section.
    pub fn to_markdown(&self) -> String {
        let mut out = String::from("# External action review\n\n");
        let mut item = |name: &str, value: &str| out.push_str(&format!("- {name}: {value}\n"));
        item("Manifest", &self.manifest_file.display().to_string());
        item("Channel", &self.channel);
        item("Context", &self.context);
        item("To", &self.to.join(", "));
        item("Cc", &self.cc.join(", "));
        item("Bcc", &self.bcc.join(", "));
        item("Subject", self.subject.as_deref().unwrap_or(""));
        item("Allowed placeholders", &self.allow_placeholders.join(", "));
        item(
            "Excluded from the body file",
            &format!("{} bytes", self.excluded_bytes),
        );
        item(
            "Seal",
            match self.seal_matches_content {
                None => "not sealed",
                Some(true) => "matches this content",
                Some(false) => "does not match this content",
            },
        );
        item("Content SHA-256", self.content_sha256.as_str());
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
        let fence = code_fence(&self.body);
        out.push_str(&format!(
            "\n## Body ({}, {} bytes)\n\n{fence}text\n{}",
            self.body_file.display(),
            self.body.len(),
            self.body
        ));
        if !self.body.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&fence);
        out.push('\n');
        out
    }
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
    pub body_sha256: Sha256Hex,
    pub body: String,
    pub attachments: Vec<AttachmentReport>,
    pub content_sha256: Sha256Hex,
    pub sealed: bool,
    pub approved_by: String,
    pub approved_at: String,
    pub approval_note: String,
    /// Whole seconds since the approval, negative when it is dated in the future.
    pub approval_age_seconds: i64,
    pub approval_id: Sha256Hex,
    pub actual_body_verified: bool,
    /// Whether the actual body has the approved bytes, `None` when none was given.
    pub actual_body_exact: Option<bool>,
    pub signature_verified: bool,
    pub signer_fingerprint: Option<String>,
    pub ledger_recorded: bool,
    pub exported_body_file: Option<PathBuf>,
    /// Copies in the order of `attachments`.
    pub exported_attachments: Vec<PathBuf>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ApprovalReport {
    pub manifest_file: PathBuf,
    pub approved_by: String,
    pub approved_at: String,
    pub approval_note: String,
    pub content_sha256: Sha256Hex,
    pub approval_id: Sha256Hex,
    /// The exact text to sign.
    pub approval_statement: String,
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

#[derive(Debug)]
struct Loaded {
    path: PathBuf,
    base: PathBuf,
    policy: PathPolicy,
    manifest: Manifest,
    stamp: Option<FileStamp>,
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
    pub allow_placeholders: Vec<String>,
}

fn path_error(path: &Path, error: impl std::fmt::Display) -> Error {
    target(format!("{}: {error}", path.display()))
}

impl Loaded {
    fn new(path: &Path, manifest: Manifest, policy: PathPolicy) -> Self {
        Self {
            path: path.to_path_buf(),
            base: parent_dir(path).to_path_buf(),
            policy,
            manifest,
            stamp: None,
        }
    }

    fn open(&self, path: &Path, limit: u64) -> Result<RegularFile> {
        // Joining an absolute path replaces the base.
        let resolved = self.base.join(path);
        match self.policy {
            PathPolicy::ManifestDirectory => RegularFile::open_beneath(&self.base, path, limit),
            PathPolicy::AllowOutside => RegularFile::open(&resolved, limit),
        }
        .map_err(|error| path_error(&resolved, error))
    }

    /// Writes the manifest over the version it was loaded from.
    fn save(&mut self) -> Result<()> {
        let stamp = self
            .stamp
            .as_ref()
            .ok_or_else(|| other("loaded manifest is missing its file metadata stamp"))?;
        let written = atomic_write_json(&self.path, &self.manifest, WriteMode::Replace(stamp))?;
        self.stamp = Some(written);
        Ok(())
    }

    fn set_attachments(&mut self, reports: &[AttachmentReport]) {
        self.manifest.attachments = reports
            .iter()
            .map(|report| Attachment {
                path: report.path.clone(),
                sha256: report.sha256.to_string(),
            })
            .collect();
    }
}

struct LoadedBody {
    text: String,
    identity: (u64, u64),
    excluded_bytes: u64,
}

fn read_body(loaded: &Loaded) -> Result<LoadedBody> {
    let body_file = &loaded.manifest.body_file;
    let resolved = loaded.base.join(body_file);
    let (raw_bytes, stamp) = loaded
        .open(body_file, MAX_INPUT_BYTES)?
        .read()
        .map_err(|error| path_error(&resolved, error))?;
    let raw = files::utf8(raw_bytes).map_err(|error| path_error(&resolved, error))?;
    let document = split_body(&raw);
    if document.preamble == Some("") {
        return Err(target(
            "body file starts with a `---` line, so front matter would become the body; put a preamble above the separator or remove the line",
        ));
    }
    if is_effectively_empty(document.body) {
        return Err(target(match document.preamble {
            Some(_) => "body file has no content below the `---` separator",
            None => "body file is empty",
        }));
    }
    Ok(LoadedBody {
        text: document.body.to_string(),
        identity: stamp.identity(),
        excluded_bytes: (raw.len() - document.body.len()) as u64,
    })
}

fn validate_metadata(manifest: &Manifest) -> Result<()> {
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
        if is_effectively_empty(subject) && manifest.channel != Channel::Email {
            return Err(target("subject must not be empty"));
        }
    }
    validate_single_line("body_file", &manifest.body_file.to_string_lossy())?;
    for placeholder in &manifest.allow_placeholders {
        validate_single_line("allow_placeholders", placeholder)?;
        parse_placeholder(placeholder)
            .map_err(|error| target(format!("allow_placeholders: {error}")))?;
    }
    let mut seen_recipients = HashSet::new();
    for recipient in manifest.recipients() {
        if !seen_recipients.insert(recipient_key(manifest.channel, recipient)?) {
            return Err(target(format!("duplicate recipient: {recipient}")));
        }
    }
    if manifest.channel == Channel::Email {
        if manifest.to.is_empty() {
            return Err(target(
                "email manifest requires at least one recipient in `to`",
            ));
        }
        if manifest.subject.as_deref().is_none_or(is_effectively_empty) {
            return Err(target("email manifest requires a non-empty subject"));
        }
    }
    Ok(())
}

fn reject_placeholders(manifest: &Manifest, body: &str) -> Result<()> {
    let fields = std::iter::once(("context", manifest.context.as_str()))
        .chain(
            manifest
                .recipients()
                .map(|value| ("recipients", value.as_str())),
        )
        .chain(manifest.subject.as_deref().map(|value| ("subject", value)))
        .chain(std::iter::once(("body", body)));
    let mut locations = Vec::new();
    let mut hits = Vec::new();
    for (location, value) in fields {
        let found = placeholder_hits(value, &manifest.allow_placeholders);
        if !found.is_empty() && !locations.contains(&location) {
            locations.push(location);
        }
        hits.extend(found);
    }
    if hits.is_empty() {
        return Ok(());
    }
    hits.sort_unstable();
    hits.dedup();
    Err(target(format!(
        "unresolved placeholder(s): {} (found in {}); remove or replace them before sealing, or list intended ones in create-manifest --allow-placeholders",
        hits.join(", "),
        locations.join(", ")
    )))
}

fn evaluate<'a>(
    loaded: &Loaded,
    attachments: impl IntoIterator<Item = (&'a Path, Option<&'a str>)>,
) -> Result<(CheckReport, String)> {
    let manifest = &loaded.manifest;
    validate_metadata(manifest)?;
    let approved = manifest
        .approval
        .as_ref()
        .map(Approval::validate)
        .transpose()?;
    let manifest_identity = loaded.stamp.as_ref().map(FileStamp::identity);
    let LoadedBody {
        text: body,
        identity: body_identity,
        excluded_bytes,
    } = read_body(loaded)?;
    if Some(body_identity) == manifest_identity {
        return Err(target(format!(
            "body file cannot be the manifest file: {}",
            manifest.body_file.display()
        )));
    }
    validate_body_chars(&body)?;
    reject_placeholders(manifest, &body)?;

    let mut seen = HashSet::new();
    let mut attachment_reports = Vec::new();
    for (attachment, expected) in attachments {
        validate_single_line("attachment path", &attachment.to_string_lossy())?;
        let file = loaded.open(attachment, MAX_ATTACHMENT_BYTES)?;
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
            .map_err(|error| path_error(&loaded.base.join(attachment), error))?;
        if bytes == 0 {
            return Err(target(format!(
                "attachment is empty: {}",
                attachment.display()
            )));
        }
        if let Some(expected) = expected {
            let parsed: Sha256Hex = expected.parse().map_err(|_| {
                target(format!(
                    "invalid attachment sha256 for {}: expected a 64-digit hexadecimal digest",
                    attachment.display(),
                ))
            })?;
            if parsed != sha256 {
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

    let body_sha256 = Sha256Hex::of(body.as_bytes());
    let canonical = CanonicalContent {
        schema: manifest.schema,
        channel: manifest.channel.as_str(),
        context: &manifest.context,
        to: &manifest.to,
        cc: &manifest.cc,
        bcc: &manifest.bcc,
        subject: &manifest.subject,
        body_file: &manifest.body_file,
        body_sha256: body_sha256.as_str(),
        attachments: attachment_reports
            .iter()
            .map(|attachment| CanonicalAttachment {
                path: &attachment.path,
                sha256: attachment.sha256.as_str(),
            })
            .collect(),
    };
    let encoded = serde_json::to_vec(&canonical).map_err(|error| other(error.to_string()))?;
    let content_sha256 = Sha256Hex::of(&encoded);
    let seal_matches_content = approved.map(|approved| approved == content_sha256);
    let report = CheckReport {
        manifest_file: loaded.path.clone(),
        channel: manifest.channel.as_str().to_string(),
        context: manifest.context.clone(),
        recipients: manifest.recipients().count(),
        body_bytes: body.len() as u64,
        body_sha256,
        excluded_bytes,
        attachments: attachment_reports,
        content_sha256,
        sealed: seal_matches_content == Some(true),
        seal_matches_content,
    };
    Ok((report, body))
}

/// A manifest whose content is not checked yet.
#[derive(Debug)]
pub struct Draft(Loaded);

impl Draft {
    pub fn load(path: &Path, policy: PathPolicy) -> Result<Self> {
        let (raw, stamp) =
            files::read_path_with_meta(path).map_err(|error| path_error(path, error))?;
        let manifest = serde_json::from_slice(&raw).map_err(|error| path_error(path, error))?;
        let mut loaded = Loaded::new(path, manifest, policy);
        loaded.stamp = Some(stamp);
        Ok(Self(loaded))
    }

    /// Validates a new manifest and writes it to a path that does not exist.
    pub fn create(path: &Path, input: NewManifest, policy: PathPolicy) -> Result<Checked> {
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(target(format!("{} already exists", path.display()))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(path_error(path, error)),
        }
        let allow_placeholders = input
            .allow_placeholders
            .iter()
            .map(|value| {
                parse_placeholder(value).map_err(|error| parameter(format!("{value}: {error}")))
            })
            .collect::<Result<_>>()?;
        let mut loaded = Loaded::new(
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
                allow_placeholders,
                approval: None,
            },
            policy,
        );
        let (report, body) = evaluate(
            &loaded,
            input.attachments.iter().map(|path| (path.as_path(), None)),
        )?;
        loaded.set_attachments(&report.attachments);
        let stamp = atomic_write_json(path, &loaded.manifest, WriteMode::Create)?;
        loaded.stamp = Some(stamp);
        Ok(Checked {
            loaded,
            report,
            body,
        })
    }

    pub fn check(self) -> Result<Checked> {
        let (report, body) =
            evaluate(
                &self.0,
                self.0.manifest.attachments.iter().map(|attachment| {
                    (attachment.path.as_path(), Some(attachment.sha256.as_str()))
                }),
            )?;
        Ok(Checked {
            loaded: self.0,
            report,
            body,
        })
    }

    /// Records the current digest of every attachment in a manifest that has no approval.
    pub fn refresh(self) -> Result<Checked> {
        let mut loaded = self.0;
        if loaded.manifest.approval.is_some() {
            return Err(target(
                "manifest has an approval, so its attachments cannot be refreshed; create a new manifest for the changed content",
            ));
        }
        let (report, body) = evaluate(
            &loaded,
            loaded
                .manifest
                .attachments
                .iter()
                .map(|attachment| (attachment.path.as_path(), None)),
        )?;
        loaded.set_attachments(&report.attachments);
        loaded.save()?;
        Ok(Checked {
            loaded,
            report,
            body,
        })
    }
}

/// The user's approval of one reviewed content digest.
#[derive(Clone, Debug)]
pub struct SealRequest {
    approved_by: String,
    approval_note: String,
    approved_at: DateTime<Utc>,
    expected_digest: Sha256Hex,
    /// Replace an approval that the manifest already has.
    pub reseal: bool,
    /// Also record the approval in this ledger.
    pub ledger_file: Option<PathBuf>,
}

impl SealRequest {
    /// `approved_at` defaults to the current time.
    pub fn new(
        approved_by: String,
        approval_note: String,
        approved_at: Option<DateTime<Utc>>,
        expected_digest: Sha256Hex,
    ) -> Result<Self> {
        if is_effectively_empty(&approved_by) || is_effectively_empty(&approval_note) {
            return Err(parameter(
                "--approved-by and --approval-note must be non-empty",
            ));
        }
        validate_single_line("approved_by", &approved_by)?;
        validate_single_line("approval_note", &approval_note)?;
        let now = Utc::now();
        let approved_at = approved_at.unwrap_or(now);
        if approved_at > now {
            return Err(parameter("--approved-at must not be in the future"));
        }
        Ok(Self {
            approved_by,
            approval_note,
            approved_at,
            expected_digest,
            reseal: false,
            ledger_file: None,
        })
    }
}

fn check_expected_digest(expected: &Sha256Hex, actual: &Sha256Hex) -> Result<()> {
    if expected != actual {
        return Err(target(format!(
            "content sha256 does not match the expected digest: expected {expected}, current {actual}"
        )));
    }
    Ok(())
}

/// A manifest whose content passed every check.
#[derive(Debug)]
pub struct Checked {
    loaded: Loaded,
    report: CheckReport,
    body: String,
}

impl Checked {
    pub fn report(&self) -> &CheckReport {
        &self.report
    }

    pub fn review(&self) -> ReviewReport {
        let report = self.report.clone();
        let manifest = &self.loaded.manifest;
        ReviewReport {
            manifest_file: report.manifest_file,
            channel: report.channel,
            context: report.context,
            to: manifest.to.clone(),
            cc: manifest.cc.clone(),
            bcc: manifest.bcc.clone(),
            subject: manifest.subject.clone(),
            allow_placeholders: manifest.allow_placeholders.clone(),
            body_file: manifest.body_file.clone(),
            excluded_bytes: report.excluded_bytes,
            attachments: report.attachments,
            body: self.body.clone(),
            content_sha256: report.content_sha256,
            sealed: report.sealed,
            seal_matches_content: report.seal_matches_content,
        }
    }

    /// Writes the approval into the manifest, and into the ledger when one is requested.
    pub fn seal(mut self, request: SealRequest) -> Result<Sealed> {
        check_expected_digest(&request.expected_digest, &self.report.content_sha256)?;
        if self.loaded.manifest.approval.is_some() && !request.reseal {
            return Err(target(
                "manifest already has an approval; pass --reseal to replace it after fresh approval",
            ));
        }
        let approval = Approval {
            by: request.approved_by,
            approved_at: request.approved_at,
            note: request.approval_note,
            content_sha256: self.report.content_sha256.to_string(),
        };
        let pending = request
            .ledger_file
            .as_deref()
            .map(|path| ledger::approve(path, &approval.id()?, &self.report.content_sha256))
            .transpose()?;
        self.loaded.manifest.approval = Some(approval.clone());
        self.loaded.save()?;
        if let Some(pending) = pending {
            pending.commit()?;
        }
        self.report.sealed = true;
        self.report.seal_matches_content = Some(true);
        Ok(Sealed {
            checked: self,
            approval,
        })
    }

    /// Accepts the approval in the manifest when it covers the checked content.
    pub fn into_sealed(self) -> Result<Sealed> {
        let approval = self.loaded.manifest.approval.clone().ok_or_else(|| {
            target(
                "manifest is not sealed by an explicit user approval; run review-manifest, obtain user approval, and run seal-manifest",
            )
        })?;
        let approved = approval.validate()?;
        if approved != self.report.content_sha256 {
            return Err(target(format!(
                "approved content changed: sealed {approved}, current {}; re-run review-manifest and seal-manifest after fresh approval",
                self.report.content_sha256
            )));
        }
        Ok(Sealed {
            checked: self,
            approval,
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct VerifyOptions<'a> {
    pub actual_body: Option<&'a [u8]>,
    /// Accept an actual body that differs only in its trailing line breaks.
    pub ignore_trailing_newlines: bool,
    pub expected_digest: Option<&'a Sha256Hex>,
    pub max_approval_age: Option<Duration>,
    pub signature: Option<SignatureCheck<'a>>,
    /// Require the approval in this ledger and use it up.
    pub ledger_file: Option<&'a Path>,
    /// Copy the verified body and attachments into this new directory.
    pub export_dir: Option<&'a Path>,
}

/// A manifest whose checked content has a matching approval.
#[derive(Debug)]
pub struct Sealed {
    checked: Checked,
    approval: Approval,
}

impl Sealed {
    pub fn report(&self) -> &CheckReport {
        self.checked.report()
    }

    pub fn approval(&self) -> Result<ApprovalReport> {
        Ok(ApprovalReport {
            manifest_file: self.checked.report.manifest_file.clone(),
            approved_by: self.approval.by.clone(),
            approved_at: self.approval.approved_at.to_rfc3339(),
            approval_note: self.approval.note.clone(),
            content_sha256: self.checked.report.content_sha256.clone(),
            approval_id: self.approval.id()?,
            approval_statement: self.approval.statement()?,
        })
    }

    /// Returns whether the actual body has exactly the approved bytes.
    fn check_actual_body(&self, actual: &[u8], ignore_trailing_newlines: bool) -> Result<bool> {
        let Checked { report, body, .. } = &self.checked;
        if actual == body.as_bytes() {
            return Ok(true);
        }
        let same_text = trim_trailing_newlines(actual) == trim_trailing_newlines(body.as_bytes());
        if same_text && ignore_trailing_newlines {
            return Ok(false);
        }
        Err(target(format!(
            "actual body does not match approved body: approved {} ({} bytes), actual {} ({} bytes){}",
            report.body_sha256,
            report.body_bytes,
            Sha256Hex::of(actual),
            actual.len(),
            if same_text {
                "; they differ only in trailing line breaks, which --ignore-trailing-newlines accepts"
            } else {
                ""
            }
        )))
    }

    fn stage_export(&self, destination: &Path) -> Result<Staged> {
        let Checked {
            loaded,
            report,
            body,
        } = &self.checked;
        let mut staged = Staged::new(destination, body)?;
        for attachment in &report.attachments {
            let file = loaded.open(&attachment.path, MAX_ATTACHMENT_BYTES)?;
            staged.add(&attachment.path, file, &attachment.sha256)?;
        }
        Ok(staged)
    }

    /// Runs every requested check, then uses up the ledger entry, then publishes the export.
    pub fn verify(self, options: VerifyOptions<'_>) -> Result<Verified> {
        let report = &self.checked.report;
        let now = Utc::now();
        if let Some(expected) = options.expected_digest {
            check_expected_digest(expected, &report.content_sha256)?;
        }
        if let Some(limit) = options.max_approval_age {
            check_approval_age(self.approval.approved_at, now, limit)?;
        }
        let actual_body_exact = options
            .actual_body
            .map(|actual| self.check_actual_body(actual, options.ignore_trailing_newlines))
            .transpose()?;
        let approval = self.approval()?;
        let signer_fingerprint = options
            .signature
            .map(|signature| signature.verify(&approval.approval_statement))
            .transpose()?;
        let pending = options
            .ledger_file
            .map(|path| ledger::consume(path, &approval.approval_id, &report.content_sha256))
            .transpose()?;
        let ledger_recorded = pending.is_some();
        let staged = options
            .export_dir
            .map(|path| self.stage_export(path))
            .transpose()?;
        if let Some(pending) = pending {
            pending.commit()?;
        }
        let exported = staged.map(Staged::publish).transpose()?;

        let Checked {
            loaded,
            report,
            body,
        } = self.checked;
        let manifest = loaded.manifest;
        Ok(Verified(VerifyReport {
            manifest_file: report.manifest_file,
            channel: report.channel,
            context: report.context,
            to: manifest.to,
            cc: manifest.cc,
            bcc: manifest.bcc,
            subject: manifest.subject,
            recipients: report.recipients,
            body_bytes: report.body_bytes,
            body_sha256: report.body_sha256,
            body,
            attachments: report.attachments,
            content_sha256: report.content_sha256,
            sealed: report.sealed,
            approved_by: approval.approved_by,
            approved_at: approval.approved_at,
            approval_note: approval.approval_note,
            approval_age_seconds: (now - self.approval.approved_at).num_seconds(),
            approval_id: approval.approval_id,
            actual_body_verified: actual_body_exact.is_some(),
            actual_body_exact,
            signature_verified: signer_fingerprint.is_some(),
            signer_fingerprint,
            ledger_recorded,
            exported_body_file: exported.as_ref().map(|exported| exported.body_file.clone()),
            exported_attachments: exported
                .map(|exported| exported.attachments)
                .unwrap_or_default(),
        }))
    }
}

/// Content that passed every requested verification and is ready to hand to a sender.
#[derive(Debug)]
pub struct Verified(VerifyReport);

impl Verified {
    pub fn report(&self) -> &VerifyReport {
        &self.0
    }

    pub fn body(&self) -> &str {
        &self.0.body
    }
}

enum WriteMode<'a> {
    Create,
    Replace(&'a FileStamp),
}

fn atomic_write_json<T: Serialize>(
    path: &Path,
    value: &T,
    mode: WriteMode<'_>,
) -> Result<FileStamp> {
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
                    "{}: manifest changed while it was being updated",
                    path.display()
                )));
            }
            temporary.persist(path)
        }
    };
    let file = persisted.map_err(|error| {
        if error.error.kind() == io::ErrorKind::AlreadyExists {
            target(format!("{} already exists", path.display()))
        } else {
            path_error(path, error.error)
        }
    })?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| path_error(parent, error))?;
    let metadata = file.metadata().map_err(|error| path_error(path, error))?;
    Ok(FileStamp::from_metadata(&metadata))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(path: &Path) -> Result<Draft> {
        Draft::load(path, PathPolicy::default())
    }

    fn check(draft: Draft) -> Result<CheckReport> {
        draft.check().map(|checked| checked.report().clone())
    }

    fn review(draft: Draft) -> Result<ReviewReport> {
        draft.check().map(|checked| checked.review())
    }

    fn verify(draft: Draft, options: VerifyOptions<'_>) -> Result<VerifyReport> {
        draft
            .check()?
            .into_sealed()?
            .verify(options)
            .map(|verified| verified.0)
    }

    fn request(note: &str, digest: Sha256Hex) -> SealRequest {
        SealRequest::new("user".to_string(), note.to_string(), None, digest).unwrap()
    }

    fn sha256(bytes: &[u8]) -> String {
        Sha256Hex::of(bytes).to_string()
    }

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

    fn approve(path: &Path, content_sha256: impl ToString) {
        let mut loaded = load(path).unwrap().0;
        loaded.manifest.approval = Some(Approval {
            by: "user".to_string(),
            approved_at: Utc::now(),
            note: "approved in chat".to_string(),
            content_sha256: content_sha256.to_string(),
        });
        loaded.save().unwrap();
    }

    #[test]
    fn loaded_manifest_uses_dot_for_bare_filename() {
        let (_directory, path) = fixture();
        let manifest: Manifest = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let loaded = Loaded::new(Path::new("m.json"), manifest, PathPolicy::default());
        assert_eq!(loaded.base, Path::new("."));
    }

    #[test]
    fn seal_preserves_permissions_and_rejects_concurrent_modification() {
        use std::os::unix::fs::PermissionsExt;
        let (_directory, path) = fixture();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let checked = load(&path).unwrap().check().unwrap();
        let digest = checked.report().content_sha256.clone();
        checked.seal(request("approved", digest.clone())).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        let checked = load(&path).unwrap().check().unwrap();
        let mut tampered: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        tampered["context"] = serde_json::Value::String("Gmail sender@example.com / other".into());
        let tampered_bytes = serde_json::to_vec_pretty(&tampered).unwrap();
        fs::write(&path, &tampered_bytes).unwrap();

        let mut again = request("re-approved", digest);
        again.reseal = true;
        let error = checked.seal(again).unwrap_err();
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
        let report = check(load(&path).unwrap()).unwrap();
        approve(&path, report.content_sha256);
        let verified = verify(load(&path).unwrap(), VerifyOptions::default()).unwrap();
        assert_eq!(verified.body, "Hello,\n\nPlease see the attached file.\n");
        assert!(!verified.actual_body_verified);
        let verified_actual = verify(
            load(&path).unwrap(),
            VerifyOptions {
                actual_body: Some(b"Hello,\n\nPlease see the attached file.\n"),
                ..VerifyOptions::default()
            },
        )
        .unwrap();
        assert!(verified_actual.actual_body_verified);
        assert!(error_message(verify(
            load(&path).unwrap(),
            VerifyOptions {
                actual_body: Some(b"wrong\n"),
                ..VerifyOptions::default()
            }
        ))
        .contains("actual body does not match approved body"));
        fs::write(directory.path().join("body.md"), "changed\n").unwrap();
        assert!(
            error_message(verify(load(&path).unwrap(), VerifyOptions::default()))
                .contains("approved content changed")
        );
    }

    #[test]
    fn unresolved_placeholder_is_rejected() {
        let (directory, path) = fixture();
        fs::write(directory.path().join("body.md"), "Hello TODO\n").unwrap();
        assert!(error_message(check(load(&path).unwrap())).contains("unresolved placeholder"));
    }

    #[test]
    fn preamble_stays_out_of_the_body() {
        let (directory, path) = fixture();
        let body = directory.path().join("body.md");
        let preamble =
            "- Recipient: person@example.com\n- Decision notes: TODO choose option A or option B\n\n---\n\n";
        fs::write(&body, format!("{preamble}Hello,\n")).unwrap();
        let report = check(load(&path).unwrap()).unwrap();
        assert_eq!(report.body_bytes, "Hello,\n".len() as u64);
        assert_eq!(report.body_sha256, Sha256Hex::of(b"Hello,\n"));

        approve(&path, report.content_sha256);
        let raw_with_preamble =
            "- Recipient: person@example.com\n- Confirmed option A\n\n---\n\nHello,\n";
        fs::write(&body, raw_with_preamble).unwrap();
        let verified = verify(
            load(&path).unwrap(),
            VerifyOptions {
                actual_body: Some(b"Hello,\n"),
                ..VerifyOptions::default()
            },
        )
        .unwrap();
        assert_eq!(verified.body, "Hello,\n");
        assert!(verified.actual_body_verified);
        assert!(error_message(verify(
            load(&path).unwrap(),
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
            error_message(verify(load(&path).unwrap(), VerifyOptions::default()))
                .contains("approved content changed")
        );
    }

    #[test]
    fn a_file_without_a_separator_is_all_body() {
        let (directory, path) = fixture();
        fs::write(directory.path().join("body.md"), "Hello,\n").unwrap();
        let report = check(load(&path).unwrap()).unwrap();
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
        assert!(error_message(check(load(&path).unwrap()))
            .contains("no content below the `---` separator"));
    }

    #[test]
    fn changed_attachment_is_rejected_before_sealing() {
        let (directory, path) = fixture();
        fs::write(directory.path().join("contract.pdf"), b"different").unwrap();
        assert!(error_message(check(load(&path).unwrap())).contains("attachment sha256 mismatch"));
    }

    #[test]
    fn check_failures_are_target_errors() {
        let (directory, path) = fixture();
        fs::write(directory.path().join("body.md"), "Hello TODO\n").unwrap();
        let error = check(load(&path).unwrap()).unwrap_err();
        assert_eq!(error.exit_code(), 254);
    }

    #[test]
    fn check_and_review_reflect_current_seal_validity_and_reject_malformed_approval() {
        let (directory, path) = fixture();
        let initial = check(load(&path).unwrap()).unwrap();
        assert!(!initial.sealed);
        approve(&path, initial.content_sha256.as_str().to_ascii_uppercase());

        // Uppercase SHA-256 in approval and attachments is accepted as valid and sealed.
        let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let upper_attach = raw["attachments"][0]["sha256"]
            .as_str()
            .unwrap()
            .to_ascii_uppercase();
        raw["attachments"][0]["sha256"] = serde_json::Value::String(upper_attach);
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        assert!(check(load(&path).unwrap()).unwrap().sealed);
        assert!(review(load(&path).unwrap()).unwrap().sealed);
        assert!(
            verify(load(&path).unwrap(), VerifyOptions::default())
                .unwrap()
                .sealed
        );

        // Modifying body after seal makes check/review report Sealed: false while verify fails 254.
        fs::write(directory.path().join("body.md"), "Modified body\n").unwrap();
        assert!(!check(load(&path).unwrap()).unwrap().sealed);
        assert!(!review(load(&path).unwrap()).unwrap().sealed);
        assert_eq!(
            verify(load(&path).unwrap(), VerifyOptions::default())
                .unwrap_err()
                .exit_code(),
            254
        );

        // Malformed approval is rejected even by check-manifest.
        raw["approval"]["content_sha256"] = serde_json::Value::String("not-hex".into());
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        let err = check(load(&path).unwrap()).unwrap_err();
        assert_eq!(err.exit_code(), 254);
        assert!(err.message().contains("64-digit hexadecimal"));
    }

    #[test]
    fn attachments_reject_body_file_and_manifest_file() {
        let (directory, path) = fixture();
        let dir = directory.path();
        fs::hard_link(dir.join("body.md"), dir.join("body-link.md")).unwrap();

        let err_body = Draft::create(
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
                allow_placeholders: vec![],
            },
            PathPolicy::default(),
        )
        .unwrap_err();
        assert_eq!(err_body.exit_code(), 254);
        assert!(err_body.message().contains("cannot be the body file"));

        let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        raw["attachments"] = serde_json::json!([
            {"path": "outbound.json", "sha256": "0".repeat(64)}
        ]);
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        let err_manifest = check(load(&path).unwrap()).unwrap_err();
        assert_eq!(err_manifest.exit_code(), 254);
        assert!(err_manifest
            .message()
            .contains("cannot be the manifest file"));
    }

    #[test]
    fn metadata_and_body_reject_control_bidi_invalid_emails_duplicates_and_placeholders() {
        let (directory, path) = fixture();
        let dir = directory.path();

        let base_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let assert_invalid_json = |mutate: &dyn Fn(&mut serde_json::Value), expected: &str| {
            let mut value = base_json.clone();
            mutate(&mut value);
            fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
            let err = check(load(&path).unwrap()).unwrap_err();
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
        assert_eq!(check(load(&path).unwrap()).unwrap_err().exit_code(), 254);

        fs::write(dir.join("body.md"), "Hello \u{2066}hidden\u{2069}\n").unwrap();
        assert_eq!(check(load(&path).unwrap()).unwrap_err().exit_code(), 254);

        fs::write(dir.join("body.md"), "Hello <INSERT name>\n").unwrap();
        let placeholder_err = check(load(&path).unwrap()).unwrap_err();
        assert_eq!(placeholder_err.exit_code(), 254);
        assert!(placeholder_err.message().contains("(found in body)"));
        assert!(placeholder_err.message().contains("before sealing"));
    }

    #[test]
    fn review_markdown_uses_ascii_attachment_format_and_bom_only_body_is_rejected() {
        let (directory, path) = fixture();
        let markdown = review(load(&path).unwrap()).unwrap().to_markdown();
        assert!(
            markdown.contains("- contract.pdf (16 bytes, sha256:"),
            "{markdown}"
        );
        assert!(!markdown.contains('\u{2014}'));
        assert!(!markdown.contains('\u{30FB}'));
        assert!(!markdown.contains('\u{00B7}'));

        // 3-byte UTF-8 BOM only body file is rejected with 254.
        fs::write(directory.path().join("body.md"), "\u{FEFF}").unwrap();
        let err = check(load(&path).unwrap()).unwrap_err();
        assert_eq!(err.exit_code(), 254);
        assert!(err.message().contains("body file is empty"));
    }

    #[test]
    fn allow_placeholders_crlf_separator_schema_and_empty_attachment_edges() {
        let (directory, path) = fixture();
        let dir = directory.path();

        // CRLF `---\r\n` splits preamble cleanly while trailing space `--- \n` does not.
        fs::write(dir.join("body.md"), "draft notes\r\n---\r\n\r\nHello\r\n").unwrap();
        let crlf_report = check(load(&path).unwrap()).unwrap();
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
        let unallowed = check(load(&path).unwrap()).unwrap_err();
        assert_eq!(unallowed.exit_code(), 254);
        assert!(unallowed.message().contains("[要確認]"));

        let mut raw: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        raw["allow_placeholders"] = serde_json::json!(["{{", "}}", "[要確認]"]);
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        assert!(check(load(&path).unwrap()).is_ok());

        // 0-byte attachment is rejected with 254.
        fs::write(dir.join("contract.pdf"), b"").unwrap();
        let empty_att = check(load(&path).unwrap()).unwrap_err();
        assert_eq!(empty_att.exit_code(), 254);
        assert!(empty_att.message().contains("attachment is empty"));
        fs::write(dir.join("contract.pdf"), b"%PDF-1.4 fixture").unwrap();

        // Unsupported schema != 1 is rejected with 254.
        raw["schema"] = serde_json::json!(2);
        fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
        let bad_schema = check(load(&path).unwrap()).unwrap_err();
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
