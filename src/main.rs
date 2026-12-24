mod grammar;
mod output;

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::{DateTime, Utc};
use clap::{Args, CommandFactory, Parser, Subcommand};
use outbound_manifest::{
    digest::Sha256Hex,
    error::{other, target, Result},
    files,
    manifest::{
        Channel, CheckReport, Draft, NewManifest, PathPolicy, SealRequest, SignatureCheck,
        VerifyOptions,
    },
    rules::parse_placeholder,
};
use serde::Serialize;
use serde_json::Value;

use output::{OutputFormat, Response};

#[derive(Parser)]
#[command(
    name = "outbound-manifest",
    version,
    about = "Review, seal, and verify external communications"
)]
struct Cli {
    /// Output format
    #[arg(long, global = true, help_heading = "Global Options", value_enum, default_value_t = OutputFormat::Json)]
    output: OutputFormat,
    /// Print debug logs to stderr
    #[arg(long, global = true, help_heading = "Global Options")]
    debug: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create, check, review, seal, and verify outbound manifests
    #[command(subcommand)]
    Manifest(ManifestCommand),
}

#[derive(Subcommand)]
enum ManifestCommand {
    /// Write a new manifest that fixes the channel, context, recipients, subject, body file, and attachments
    #[command(name = "create-manifest")]
    Create(CreateManifestArgs),
    /// Check placeholders, recipients, and the body and attachment hashes
    #[command(name = "check-manifest")]
    Check(ManifestFileArgs),
    /// Record the current attachment hashes in a manifest that has no approval
    #[command(name = "refresh-manifest")]
    Refresh(ManifestFileArgs),
    /// Show the recipients, body, attachments, and content hash for approval (use --output text to read it)
    #[command(name = "review-manifest")]
    Review(ManifestFileArgs),
    /// Record the user's explicit approval of the reviewed content hash. Run only after the user approved this exact content
    #[command(name = "seal-manifest")]
    Seal(SealManifestArgs),
    /// Show the approval of a sealed manifest (--output text prints the exact statement to sign)
    #[command(name = "describe-approval")]
    DescribeApproval(ManifestFileArgs),
    /// Fail unless the current content matches the sealed approval. Run right before sending
    #[command(name = "verify-manifest")]
    Verify(VerifyManifestArgs),
}

#[derive(Args)]
struct CreateManifestArgs {
    /// Path of the manifest JSON to create
    #[arg(long)]
    manifest_file: PathBuf,
    /// Channel of the outbound message
    #[arg(long, value_enum)]
    channel: Channel,
    /// The exact thread, channel, account, or form the message goes to
    #[arg(long)]
    context: String,
    /// Recipients (space-separated)
    #[arg(long, num_args = 1..)]
    to: Vec<String>,
    /// Cc recipients (space-separated)
    #[arg(long, num_args = 1..)]
    cc: Vec<String>,
    /// Bcc recipients (space-separated)
    #[arg(long, num_args = 1..)]
    bcc: Vec<String>,
    /// Subject (required for email)
    #[arg(long)]
    subject: Option<String>,
    /// Path of the body file, relative to the manifest directory. Only the text below the first `---` line is the body
    #[arg(long)]
    body_file: PathBuf,
    /// Attachment paths relative to the manifest directory (space-separated)
    #[arg(long, num_args = 1..)]
    attachments: Vec<PathBuf>,
    /// Placeholder markers that the message contains on purpose (space-separated)
    #[arg(long, num_args = 1.., value_parser = parse_placeholder)]
    allow_placeholders: Vec<String>,
    /// Permit body and attachment paths outside the manifest directory or through symlinked directories
    #[arg(long)]
    allow_outside_paths: bool,
}

#[derive(Args)]
struct ManifestFileArgs {
    /// Path of the manifest JSON
    #[arg(long)]
    manifest_file: PathBuf,
    /// Permit body and attachment paths outside the manifest directory or through symlinked directories
    #[arg(long)]
    allow_outside_paths: bool,
}

fn path_policy(allow_outside_paths: bool) -> PathPolicy {
    if allow_outside_paths {
        PathPolicy::AllowOutside
    } else {
        PathPolicy::ManifestDirectory
    }
}

impl ManifestFileArgs {
    fn load(&self) -> Result<Draft> {
        Draft::load(&self.manifest_file, path_policy(self.allow_outside_paths))
    }
}

fn parse_approved_at(value: &str) -> std::result::Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(value)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|_| "--approved-at must be RFC 3339".to_string())
}

#[derive(Args)]
struct VerifyManifestArgs {
    #[command(flatten)]
    manifest: ManifestFileArgs,
    /// Exact body text to compare against the approved BodySha256 (supports file:// and file:///dev/stdin)
    #[arg(long, group = "actual")]
    actual_body: Option<String>,
    /// Path of a file (or `-` for stdin) whose raw bytes are compared against the approved BodySha256
    #[arg(long, group = "actual")]
    actual_body_file: Option<PathBuf>,
    /// Accept an actual body that differs only in its trailing line breaks
    #[arg(long, requires = "actual")]
    ignore_trailing_newlines: bool,
    /// Require the content digest stored separately at review time
    #[arg(long)]
    expected_content_sha256: Option<Sha256Hex>,
    /// Reject approvals older than this many seconds or dated in the future
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    max_approval_age_seconds: Option<u64>,
    /// SSH signature of the describe-approval statement, made with `ssh-keygen -Y sign -n outbound-manifest`
    #[arg(long, requires = "trusted_keys_file")]
    signature_file: Option<PathBuf>,
    /// OpenSSH Ed25519 public keys that may approve, one per line
    #[arg(long, requires = "signature_file")]
    trusted_keys_file: Option<PathBuf>,
    /// Require the approval in this ledger and record its single use
    #[arg(long)]
    ledger_file: Option<PathBuf>,
    /// Copy the verified body and attachments into this new directory
    #[arg(long)]
    export_dir: Option<PathBuf>,
}

#[derive(Args)]
struct SealManifestArgs {
    #[command(flatten)]
    manifest: ManifestFileArgs,
    /// Who approved the content
    #[arg(long, default_value = "user")]
    approved_by: String,
    /// Where and how the approval was given
    #[arg(long)]
    approval_note: String,
    /// Approval time in RFC 3339 (defaults to now)
    #[arg(long, value_parser = parse_approved_at)]
    approved_at: Option<DateTime<Utc>>,
    /// ContentSha256 of the review that the user approved
    #[arg(long)]
    expected_content_sha256: Sha256Hex,
    /// Replace the approval that the manifest already has
    #[arg(long)]
    reseal: bool,
    /// Record the approval in this append-only ledger, which is created when missing
    #[arg(long)]
    ledger_file: Option<PathBuf>,
}

fn main() {
    let code = match run() {
        Ok(()) => 0,
        Err(error) => {
            let _ = writeln!(io::stderr(), "error: {error}");
            error.exit_code()
        }
    };
    std::process::exit(code);
}

fn to_value<T: Serialize>(value: &T) -> Result<Value> {
    serde_json::to_value(value).map_err(|error| other(error.to_string()))
}

fn response<T: Serialize>(report: &T, text: Option<String>) -> Result<Response> {
    Ok(Response {
        value: to_value(report)?,
        text,
    })
}

/// Logs sizes and digests only, never the payload or the approval note.
fn log_debug(enabled: bool, name: &str, report: &CheckReport) {
    if enabled {
        let _ = writeln!(
            io::stderr(),
            "debug: manifest {name} completed (manifest={}, body_bytes={}, preamble={}, content_sha256={})",
            report.manifest_file.display(),
            report.body_bytes,
            report.excluded_bytes > 0,
            report.content_sha256
        );
    }
}

fn run() -> Result<()> {
    let mut root = Cli::command();
    root.build();
    let argv = grammar::prepare(&root, std::env::args_os().collect())?;

    let cli = match Cli::try_parse_from(&argv) {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { 252 } else { 0 };
            let _ = error.print();
            std::process::exit(code);
        }
    };

    let Command::Manifest(command) = cli.command;
    let debug = cli.debug;
    let (name, response) = match command {
        ManifestCommand::Create(args) => {
            let checked = Draft::create(
                &args.manifest_file,
                NewManifest {
                    channel: args.channel,
                    context: args.context,
                    to: args.to,
                    cc: args.cc,
                    bcc: args.bcc,
                    subject: args.subject,
                    body_file: args.body_file,
                    attachments: args.attachments,
                    allow_placeholders: args.allow_placeholders,
                },
                path_policy(args.allow_outside_paths),
            )?;
            log_debug(debug, "create-manifest", checked.report());
            ("create-manifest", response(checked.report(), None)?)
        }
        ManifestCommand::Check(args) => {
            let checked = args.load()?.check()?;
            log_debug(debug, "check-manifest", checked.report());
            ("check-manifest", response(checked.report(), None)?)
        }
        ManifestCommand::Refresh(args) => {
            let checked = args.load()?.refresh()?;
            log_debug(debug, "refresh-manifest", checked.report());
            ("refresh-manifest", response(checked.report(), None)?)
        }
        ManifestCommand::Review(args) => {
            let checked = args.load()?.check()?;
            log_debug(debug, "review-manifest", checked.report());
            let review = checked.review();
            (
                "review-manifest",
                response(&review, Some(review.to_markdown()))?,
            )
        }
        ManifestCommand::Seal(args) => {
            let mut request = SealRequest::new(
                args.approved_by,
                args.approval_note,
                args.approved_at,
                args.expected_content_sha256,
            )?;
            request.reseal = args.reseal;
            request.ledger_file = args.ledger_file;
            let sealed = args.manifest.load()?.check()?.seal(request)?;
            log_debug(debug, "seal-manifest", sealed.report());
            ("seal-manifest", response(&sealed.approval()?, None)?)
        }
        ManifestCommand::DescribeApproval(args) => {
            let sealed = args.load()?.check()?.into_sealed()?;
            log_debug(debug, "describe-approval", sealed.report());
            let approval = sealed.approval()?;
            let statement = approval.approval_statement.clone();
            ("describe-approval", response(&approval, Some(statement))?)
        }
        ManifestCommand::Verify(args) => {
            let actual_body = match (args.actual_body, args.actual_body_file) {
                (Some(body), _) => Some(body.into_bytes()),
                (None, Some(path)) if path == Path::new("-") => Some(
                    files::read_bounded(io::stdin().lock(), files::MAX_INPUT_BYTES)
                        .map_err(|error| target(format!("stdin: {error}")))?,
                ),
                (None, Some(path)) => Some(
                    files::read_path(&path)
                        .map_err(|error| target(format!("{}: {error}", path.display())))?,
                ),
                (None, None) => None,
            };
            let signature = args
                .signature_file
                .as_deref()
                .zip(args.trusted_keys_file.as_deref())
                .map(|(signature_file, trusted_keys_file)| SignatureCheck {
                    signature_file,
                    trusted_keys_file,
                });
            let sealed = args.manifest.load()?.check()?.into_sealed()?;
            let summary = sealed.report().clone();
            let verified = sealed.verify(VerifyOptions {
                actual_body: actual_body.as_deref(),
                ignore_trailing_newlines: args.ignore_trailing_newlines,
                expected_digest: args.expected_content_sha256.as_ref(),
                max_approval_age: args.max_approval_age_seconds.map(Duration::from_secs),
                signature,
                ledger_file: args.ledger_file.as_deref(),
                export_dir: args.export_dir.as_deref(),
            })?;
            log_debug(debug, "verify-manifest", &summary);
            let text = verified.body().to_string();
            ("verify-manifest", response(verified.report(), Some(text))?)
        }
    };
    let rendered = output::render(&grammar::pascal_case(name), response, cli.output)?;
    match io::stdout().lock().write_all(rendered.as_bytes()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(other(format!("stdout: {error}"))),
    }
}
