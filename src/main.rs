mod error;
mod files;
mod grammar;
mod manifest;
mod output;

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use clap::{Args, CommandFactory, Parser, Subcommand};
use serde::Serialize;
use serde_json::Value;

use error::{other, parameter, target, Result};
use manifest::{Channel, NewManifest, VerifyOptions};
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
    /// Show the recipients, body, attachments, and content hash for approval (use --output text to read it)
    #[command(name = "review-manifest")]
    Review(ManifestFileArgs),
    /// Record the user's explicit approval of the reviewed content hash. Run only after the user approved this exact content
    #[command(name = "seal-manifest")]
    Seal(SealManifestArgs),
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
}

#[derive(Args)]
struct ManifestFileArgs {
    /// Path of the manifest JSON
    #[arg(long)]
    manifest_file: PathBuf,
}

#[derive(Args)]
struct VerifyManifestArgs {
    /// Path of the manifest JSON
    #[arg(long)]
    manifest_file: PathBuf,
    /// Exact body text to compare against the approved BodySha256 (supports file:// and file:///dev/stdin)
    #[arg(long, allow_hyphen_values = true, conflicts_with = "actual_body_file")]
    actual_body: Option<String>,
    /// Path of a file (or `-` for stdin) whose raw bytes are compared against the approved BodySha256
    #[arg(long, conflicts_with = "actual_body")]
    actual_body_file: Option<PathBuf>,
    /// Require the content digest stored separately at review time
    #[arg(long, value_parser = manifest::parse_expected_digest)]
    expected_content_sha256: Option<String>,
    /// Reject approvals older than this many seconds or dated in the future
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    max_approval_age_seconds: Option<u64>,
}

#[derive(Args)]
struct SealManifestArgs {
    /// Path of the manifest JSON
    #[arg(long)]
    manifest_file: PathBuf,
    /// Who approved the content
    #[arg(long, default_value = "user")]
    approved_by: String,
    /// Where and how the approval was given
    #[arg(long)]
    approval_note: String,
    /// Approval time in RFC 3339 (defaults to now)
    #[arg(long)]
    approved_at: Option<String>,
    /// Require this digest from the approved review before replacing the seal
    #[arg(long, value_parser = manifest::parse_expected_digest)]
    expected_content_sha256: Option<String>,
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

fn run() -> Result<()> {
    let mut root = Cli::command();
    root.build();
    let (argv, stdin_consumed) = grammar::prepare(&root, std::env::args_os().collect())?;

    let cli = match Cli::try_parse_from(&argv) {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { 252 } else { 0 };
            let _ = error.print();
            std::process::exit(code);
        }
    };

    let Command::Manifest(command) = cli.command;
    let (name, response, debug) = match command {
        ManifestCommand::Create(args) => {
            let (report, debug) = manifest::create_with_debug(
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
                },
            )?;
            ("create-manifest", response(&report, None)?, debug)
        }
        ManifestCommand::Check(args) => {
            let (report, debug) =
                manifest::check_with_debug(&manifest::load(&args.manifest_file)?)?;
            ("check-manifest", response(&report, None)?, debug)
        }
        ManifestCommand::Review(args) => {
            let (report, debug) =
                manifest::review_with_debug(&manifest::load(&args.manifest_file)?)?;
            let text = report.to_markdown();
            ("review-manifest", response(&report, Some(text))?, debug)
        }
        ManifestCommand::Seal(args) => {
            let (report, debug) = manifest::seal_with_debug(
                &args.manifest_file,
                args.approved_by,
                args.approval_note,
                args.approved_at,
                args.expected_content_sha256.as_deref(),
            )?;
            ("seal-manifest", response(&report, None)?, debug)
        }
        ManifestCommand::Verify(args) => {
            let actual_bytes = match (args.actual_body, args.actual_body_file) {
                (Some(body), None) => Some(body.into_bytes()),
                (None, Some(path)) => {
                    let bytes = if path == Path::new("-") {
                        if stdin_consumed {
                            return Err(parameter(
                                "Error parsing parameter: standard input cannot be read more than once in a single command",
                            ));
                        }
                        files::read_bounded(io::stdin().lock(), files::MAX_INPUT_BYTES)
                            .map_err(|error| target(format!("stdin: {error}")))?
                    } else {
                        files::read_path(&path)
                            .map_err(|error| target(format!("{}: {error}", path.display())))?
                    };
                    Some(bytes)
                }
                (None, None) => None,
                (Some(_), Some(_)) => unreachable!("clap enforces conflicts_with"),
            };
            let (report, debug) = manifest::verify_with_debug(
                &manifest::load(&args.manifest_file)?,
                VerifyOptions {
                    actual_body: actual_bytes.as_deref(),
                    expected_digest: args.expected_content_sha256.as_deref(),
                    max_approval_age: args.max_approval_age_seconds.map(Duration::from_secs),
                },
            )?;
            let text = report.body.clone();
            ("verify-manifest", response(&report, Some(text))?, debug)
        }
    };
    if cli.debug {
        let _ = writeln!(
            io::stderr(),
            "debug: manifest {name} completed (manifest={}, body_bytes={}, preamble={}, content_sha256={})",
            debug.manifest_file.display(),
            debug.body_bytes,
            debug.has_preamble,
            debug.content_sha256
        );
    }
    let rendered = output::render(&grammar::pascal_case(name), response, cli.output)?;
    match io::stdout().lock().write_all(rendered.as_bytes()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(other(format!("stdout: {error}"))),
    }
}
