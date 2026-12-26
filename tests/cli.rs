use std::{fs, path::Path, process::Output};

use serde_json::Value;

fn run(directory: &Path, args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_outbound-manifest"))
        .current_dir(directory)
        .args(args)
        .output()
        .unwrap()
}

fn json(output: &Output) -> Value {
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn fixture() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    fs::create_dir(directory.path().join("task")).unwrap();
    fs::write(
        directory.path().join("task/body.md"),
        "- Review notes: TODO\n\n---\n\nHello,\n",
    )
    .unwrap();
    fs::write(directory.path().join("task/doc.pdf"), b"%PDF-1.4 fixture").unwrap();
    directory
}

const CREATE: &[&str] = &[
    "manifest",
    "create-manifest",
    "--manifest-file",
    "task/outbound.json",
    "--channel",
    "email",
    "--context",
    "Gmail sender@example.com / thread",
    "--to",
    "a@example.com",
    "b@example.com",
    "--subject",
    "Documents",
    "--body-file",
    "body.md",
    "--attachments",
    "doc.pdf",
];

const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const MANIFEST: &[&str] = &["--manifest-file", "task/outbound.json"];

fn with(prefix: &[&'static str], rest: &[&'static str]) -> Vec<&'static str> {
    prefix.iter().chain(rest).copied().collect()
}

/// Seals the current content the way an approver does: review it, then pin its digest.
fn seal(directory: &Path, manifest: &str, options: &[&str]) -> Output {
    let target = ["--manifest-file", manifest];
    let review = [&["manifest", "review-manifest"][..], &target].concat();
    let reviewed = json(&run(directory, &review));
    let digest = reviewed["ContentSha256"].as_str().unwrap();
    let command = [
        "manifest",
        "seal-manifest",
        "--expected-content-sha256",
        digest,
    ];
    run(directory, &[&command[..], &target, options].concat())
}

#[test]
fn create_check_review_seal_and_verify() {
    let directory = fixture();
    let dir = directory.path();
    let created = json(&run(dir, CREATE));
    assert_eq!(created["Recipients"], 2);
    assert_eq!(created["Sealed"], false);
    let content = created["ContentSha256"].clone();

    let checked = json(&run(dir, &with(&["manifest", "check-manifest"], MANIFEST)));
    assert_eq!(checked["ContentSha256"], content);

    let review = run(
        dir,
        &with(
            &["manifest", "review-manifest", "--output", "text"],
            MANIFEST,
        ),
    );
    let review = String::from_utf8(review.stdout).unwrap();
    assert!(review.starts_with("# External action review\n"));
    assert!(review.contains("- To: a@example.com, b@example.com\n"));
    assert!(review.contains("\nHello,\n"));
    assert!(review.contains("- doc.pdf (16 bytes, sha256:"));
    assert!(review.contains("- Excluded from the body file: 27 bytes\n"));
    assert!(review.contains("- Seal: not sealed\n"));
    assert!(!review.contains('\u{2014}'));
    assert!(!review.contains("Review notes"));

    let unsealed = run(dir, &with(&["manifest", "verify-manifest"], MANIFEST));
    assert_eq!(unsealed.status.code(), Some(254));

    let sealed = json(&seal(
        dir,
        "task/outbound.json",
        &["--approval-note", "chat: send it"],
    ));
    assert_eq!(sealed["ContentSha256"], content);
    assert_eq!(sealed["ApprovedBy"], "user");

    let verified = json(&run(dir, &with(&["manifest", "verify-manifest"], MANIFEST)));
    assert_eq!(verified["Sealed"], true);

    fs::write(
        dir.join("task/body.md"),
        "- Review notes\n\n---\n\nHello!\n",
    )
    .unwrap();
    let changed = run(dir, &with(&["manifest", "verify-manifest"], MANIFEST));
    assert_eq!(changed.status.code(), Some(254));
    assert!(String::from_utf8_lossy(&changed.stderr).contains("approved content changed"));
}

#[test]
fn a_manifest_sealed_by_the_earlier_format_still_verifies() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    fs::write(
        dir.join("body.md"),
        "- 宛先メモ\n\n---\n\nHello,\n\n本文です。\n",
    )
    .unwrap();
    fs::write(dir.join("a.pdf"), b"%PDF-1.4 x").unwrap();
    fs::write(
        dir.join("m.json"),
        r#"{
  "schema": 1,
  "channel": "email",
  "context": "Gmail a@example.com / test",
  "to": ["p@example.com"],
  "cc": [],
  "bcc": [],
  "subject": "Docs",
  "body_file": "body.md",
  "attachments": [
    {"path": "a.pdf", "sha256": "fc022288f3e49d09353987de1c32fc1427bd2a8b3657a340e86efb8e34efe003"}
  ],
  "allow_placeholders": [],
  "approval": {
    "by": "user",
    "approved_at": "2026-11-02T21:31:16.023256391Z",
    "note": "old seal",
    "content_sha256": "65ce9c6482b4bc1d350ddd5527b8d6c9ab085d3fceac4c8afcf4cba6a6c9d2a9"
  }
}
"#,
    )
    .unwrap();
    let verified = json(&run(
        dir,
        &["manifest", "verify-manifest", "--manifest-file", "m.json"],
    ));
    assert_eq!(
        verified["ContentSha256"],
        "65ce9c6482b4bc1d350ddd5527b8d6c9ab085d3fceac4c8afcf4cba6a6c9d2a9"
    );
}

#[test]
fn help_is_available_at_every_level() {
    let directory = tempfile::tempdir().unwrap();
    for (args, expected) in [
        (vec!["help"], "Usage:"),
        (vec!["manifest", "help"], "Usage:"),
        (vec!["manifest", "seal-manifest", "help"], "--approval-note"),
    ] {
        let output = run(directory.path(), &args);
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Usage:"), "{args:?}");
        assert!(stdout.contains(expected), "{args:?}");
    }
}

fn assert_parameter_error(output: Output, expected_stderr: &str) {
    assert_eq!(
        output.status.code(),
        Some(252),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "a parameter error must not emit stdout"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(expected_stderr), "{stderr}");
}

#[test]
fn syntax_errors_exit_252() {
    let directory = tempfile::tempdir().unwrap();
    let cases: &[(&[&str], &str)] = &[
        (&[], "Usage:"),
        (&["manifest", "check-manifest"], "--manifest-file"),
        (
            &["check", "--manifest", "m.json"],
            "unrecognized subcommand",
        ),
        (
            &[
                "manifest",
                "create-manifest",
                "--manifest-file",
                "m.json",
                "--context",
                "file://missing",
            ],
            "Unable to load paramfile file://missing",
        ),
        (
            &[
                "manifest",
                "seal-manifest",
                "--manifest-file",
                "m.json",
                "--approval-note",
                "approved",
            ],
            "--expected-content-sha256",
        ),
        (
            &[
                "manifest",
                "seal-manifest",
                "--manifest-file",
                "m.json",
                "--approval-note",
                "--reseal",
            ],
            "a value is required for '--approval-note",
        ),
        (
            &[
                "manifest",
                "verify-manifest",
                "--manifest-file",
                "m.json",
                "--ignore-trailing-newlines",
            ],
            "required arguments were not provided",
        ),
        (
            &[
                "manifest",
                "verify-manifest",
                "--manifest-file",
                "m.json",
                "--signature-file",
                "approval.sig",
            ],
            "--trusted-keys-file",
        ),
        (
            &[
                "manifest",
                "create-manifest",
                "--allow-placeholders",
                "TODOO",
            ],
            "expected one of TODO",
        ),
        (
            &[
                "manifest",
                "check-manifest",
                "--manifest-file",
                "m.json",
                "help",
            ],
            "unexpected argument 'help'",
        ),
        (
            &["manifest", "seal-manifest", "--typo", "help"],
            "unexpected argument '--typo'",
        ),
        (
            &[
                "manifest",
                "verify-manifest",
                "--manifest-file",
                "m.json",
                "--actual-body-file",
                "--debug",
            ],
            "a value is required for '--actual-body-file",
        ),
        (
            &[
                "manifest",
                "seal-manifest",
                "--manifest-file",
                "m.json",
                "--expected-content-sha256",
                DIGEST,
                "--approval-note",
                "",
            ],
            "--approved-by and --approval-note must be non-empty",
        ),
        (
            &[
                "manifest",
                "seal-manifest",
                "--manifest-file",
                "m.json",
                "--approval-note",
                "approved",
                "--approved-at",
                "not-rfc3339",
            ],
            "--approved-at must be RFC 3339",
        ),
        (
            &[
                "manifest",
                "seal-manifest",
                "--manifest-file",
                "m.json",
                "--expected-content-sha256",
                DIGEST,
                "--approval-note",
                "approved",
                "--approved-at",
                "2999-01-01T00:00:00Z",
            ],
            "--approved-at must not be in the future",
        ),
    ];
    for (args, expected_stderr) in cases {
        assert_parameter_error(run(directory.path(), args), expected_stderr);
    }
}

#[test]
fn file_values_fill_parameters() {
    let directory = fixture();
    let dir = directory.path();
    fs::write(dir.join("context.txt"), "Slack #general").unwrap();
    let created = json(&run(
        dir,
        &[
            "manifest",
            "create-manifest",
            "--manifest-file",
            "task/outbound.json",
            "--channel",
            "slack",
            "--context",
            "file://context.txt",
            "--body-file",
            "body.md",
            "--attachments",
            "doc.pdf",
        ],
    ));
    assert_eq!(created["Channel"], "slack");
    assert_eq!(created["Context"], "Slack #general");
    assert_eq!(created["Attachments"][0]["Path"], "doc.pdf");
}

#[test]
fn text_output() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    let output = run(
        dir,
        &with(
            &["manifest", "check-manifest", "--output", "text"],
            MANIFEST,
        ),
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.starts_with("task/outbound.json\temail\t"),
        "{stdout}"
    );
    assert!(stdout.contains("\nATTACHMENTS\tdoc.pdf\t16\t"), "{stdout}");
}

/// Runs the CLI with a Unix socket as stdin. Reopening `/dev/stdin` fails for a socket, as it
/// does for a pipe owned by sshd, so this passes only when stdin is read from the descriptor.
fn run_with_socket_stdin(
    directory: &std::path::Path,
    args: &[&str],
    input: &str,
) -> std::process::Output {
    use std::io::Write;
    let (mut writer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
    writer.write_all(input.as_bytes()).unwrap();
    writer.shutdown(std::net::Shutdown::Write).unwrap();
    std::process::Command::new(env!("CARGO_BIN_EXE_outbound-manifest"))
        .current_dir(directory)
        .args(args)
        .stdin(std::process::Stdio::from(std::os::fd::OwnedFd::from(
            reader,
        )))
        .output()
        .unwrap()
}

#[test]
fn file_dev_stdin_reads_a_socket_stdin() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("body.md"), "Hello,\n").unwrap();
    let output = run_with_socket_stdin(
        directory.path(),
        &[
            "manifest",
            "create-manifest",
            "--manifest-file",
            "m.json",
            "--channel",
            "slack",
            "--context",
            "file:///dev/stdin",
            "--body-file",
            "body.md",
        ],
        "Slack #ops",
    );
    assert_eq!(json(&output)["Context"], "Slack #ops");
}

#[test]
fn file_urls_are_literal_outside_free_text_options() {
    let directory = fixture();
    let dir = directory.path();
    fs::write(dir.join("secret.txt"), "b@example.com").unwrap();
    assert_target_error(
        run(
            dir,
            &[
                "manifest",
                "create-manifest",
                "--manifest-file",
                "task/outbound.json",
                "--channel",
                "email",
                "--context",
                "Gmail thread",
                "--to",
                "file://secret.txt",
                "--subject",
                "Documents",
                "--body-file",
                "body.md",
            ],
        ),
        "invalid email address: file://secret.txt",
    );
    assert_target_error(
        run(
            dir,
            &[
                "manifest",
                "check-manifest",
                "--manifest-file",
                "file://secret.txt",
            ],
        ),
        "file://secret.txt: No such file",
    );
}

#[test]
fn verify_manifest_outputs_body_and_checks_actual_body() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    json(&seal(
        dir,
        "task/outbound.json",
        &["--approval-note", "chat: send it"],
    ));

    let verified = json(&run(dir, &with(&["manifest", "verify-manifest"], MANIFEST)));
    assert_eq!(verified["Body"], "Hello,\n");
    assert_eq!(verified["Subject"], "Documents");
    assert_eq!(verified["ActualBodyVerified"], false);

    let text_out = run(
        dir,
        &with(
            &["manifest", "verify-manifest", "--output", "text"],
            MANIFEST,
        ),
    );
    assert_eq!(text_out.status.code(), Some(0));
    assert_eq!(String::from_utf8(text_out.stdout).unwrap(), "Hello,\n");

    let payload = dir.join("payload.txt");
    fs::write(&payload, "Hello,\n").unwrap();
    let checked_file = json(&run(
        dir,
        &[
            "manifest",
            "verify-manifest",
            "--manifest-file",
            "task/outbound.json",
            "--actual-body-file",
            "payload.txt",
        ],
    ));
    assert_eq!(checked_file["ActualBodyVerified"], true);

    // Passing the raw draft file (including preamble above `---`) must fail with 254.
    let raw_preamble = run(
        dir,
        &[
            "manifest",
            "verify-manifest",
            "--manifest-file",
            "task/outbound.json",
            "--actual-body-file",
            "task/body.md",
        ],
    );
    assert_eq!(raw_preamble.status.code(), Some(254));
    assert!(String::from_utf8_lossy(&raw_preamble.stderr)
        .contains("actual body does not match approved body"));

    // Passing exact body via `--actual-body-file -` on stdin succeeds.
    let stdin_ok = run_with_socket_stdin(
        dir,
        &[
            "manifest",
            "verify-manifest",
            "--manifest-file",
            "task/outbound.json",
            "--actual-body-file",
            "-",
        ],
        "Hello,\n",
    );
    assert_eq!(stdin_ok.status.code(), Some(0));
    assert_eq!(json(&stdin_ok)["ActualBodyVerified"], true);

    // Passing both flags is a syntax error (252).
    let conflict = run(
        dir,
        &[
            "manifest",
            "verify-manifest",
            "--manifest-file",
            "task/outbound.json",
            "--actual-body",
            "Hello,\n",
            "--actual-body-file",
            "payload.txt",
        ],
    );
    assert_parameter_error(conflict, "cannot be used with");
}

#[test]
fn verify_manifest_actual_body_allows_leading_hyphen() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    fs::write(dir.join("body.md"), "- memo\n\n---\n- bullet body\n").unwrap();
    json(&run(
        dir,
        &[
            "manifest",
            "create-manifest",
            "--manifest-file",
            "m.json",
            "--channel",
            "form",
            "--context",
            "Web form",
            "--body-file",
            "body.md",
        ],
    ));
    json(&seal(dir, "m.json", &["--approval-note", "approved"]));
    let stdin_ok = run_with_socket_stdin(
        dir,
        &[
            "manifest",
            "verify-manifest",
            "--manifest-file",
            "m.json",
            "--actual-body",
            "file:///dev/stdin",
        ],
        "- bullet body\n",
    );
    assert_eq!(stdin_ok.status.code(), Some(0));
    assert_eq!(json(&stdin_ok)["ActualBodyVerified"], true);
}

fn assert_target_error(output: Output, text: &str) {
    assert_eq!(
        output.status.code(),
        Some(254),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty(), "a failure must not emit a report");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(text), "{stderr}");
}

#[test]
fn invalid_create_never_publishes_and_existing_output_is_preserved() {
    let directory = fixture();
    let dir = directory.path();
    let path = dir.join("task/outbound.json");
    fs::write(dir.join("task/body.md"), "TODO\n").unwrap();
    assert_target_error(run(dir, CREATE), "unresolved placeholder");
    assert!(!path.exists());

    fs::write(&path, "existing").unwrap();
    assert_target_error(run(dir, CREATE), "already exists");
    assert_eq!(fs::read_to_string(path).unwrap(), "existing");
}

#[test]
fn special_attachment_paths_do_not_pass_validation() {
    use std::os::unix::fs::symlink;
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    let attachment = dir.join("task/doc.pdf");
    let other = dir.join("task/other.pdf");
    fs::rename(&attachment, &other).unwrap();
    symlink("other.pdf", &attachment).unwrap();
    let args = with(&["manifest", "check-manifest"], MANIFEST);
    assert_target_error(run(dir, &args), "not a symlink or special file");

    fs::remove_file(&attachment).unwrap();
    assert_target_error(run(dir, &args), "doc.pdf:");
    fs::create_dir(&attachment).unwrap();
    assert_target_error(run(dir, &args), "expected a regular file");
}

#[test]
fn duplicate_attachment_inode_and_oversize_attachment_are_rejected() {
    let directory = fixture();
    let dir = directory.path();
    let attachment = dir.join("task/doc.pdf");
    fs::hard_link(&attachment, dir.join("task/copy.pdf")).unwrap();
    assert_target_error(
        run(dir, &with(CREATE, &["copy.pdf"])),
        "duplicate attachment",
    );
    assert!(!dir.join("task/outbound.json").exists());

    let sparse = fs::File::create(attachment).unwrap();
    sparse.set_len(1024 * 1024 * 1024 + 1).unwrap();
    assert_target_error(run(dir, CREATE), "1073741824-byte limit");
    assert!(!dir.join("task/outbound.json").exists());
}

#[test]
fn sealing_can_require_the_digest_from_the_review() {
    let directory = fixture();
    let dir = directory.path();
    let created = json(&run(dir, CREATE));
    let reviewed = json(&run(dir, &with(&["manifest", "review-manifest"], MANIFEST)));
    assert_eq!(created["ContentSha256"], reviewed["ContentSha256"]);
    let digest = reviewed["ContentSha256"].as_str().unwrap();
    let seal = with(
        &["manifest", "seal-manifest", "--approval-note", "approved"],
        MANIFEST,
    );
    let seal = [seal, vec!["--expected-content-sha256", digest]].concat();
    let path = dir.join("task/outbound.json");
    let before = fs::read(&path).unwrap();

    fs::write(dir.join("task/body.md"), "Changed after review\n").unwrap();
    assert_target_error(run(dir, &seal), "does not match the expected digest");
    assert_eq!(fs::read(&path).unwrap(), before);

    // Editing only the review preamble must not invalidate schema-1 approvals.
    fs::write(dir.join("task/body.md"), "New review notes\n---\nHello,\n").unwrap();
    assert_eq!(json(&run(dir, &seal))["ContentSha256"], digest);

    let verify = with(&["manifest", "verify-manifest"], MANIFEST);
    let uppercase = digest.to_ascii_uppercase();
    let pinned = |value| [verify.clone(), vec!["--expected-content-sha256", value]].concat();
    assert_eq!(
        json(&run(dir, &pinned(&uppercase)))["ContentSha256"],
        digest
    );
    let wrong = "0".repeat(64);
    assert_target_error(
        run(dir, &pinned(&wrong)),
        "does not match the expected digest",
    );
    assert_parameter_error(
        run(dir, &pinned("bad")),
        "expected a 64-digit hexadecimal SHA-256 digest",
    );
}

#[test]
fn approval_freshness_is_opt_in_and_metadata_is_validated() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    let verify = with(&["manifest", "verify-manifest"], MANIFEST);
    let fresh = [verify.clone(), vec!["--max-approval-age-seconds", "3600"]].concat();
    let note = ["--approval-note", "approved"];
    json(&seal(
        dir,
        "task/outbound.json",
        &[&note[..], &["--approved-at", "2000-01-01T00:00:00Z"]].concat(),
    ));
    json(&run(dir, &verify));
    assert_target_error(run(dir, &fresh), "approval expired");

    let path = dir.join("task/outbound.json");
    let sealed = fs::read(&path).unwrap();
    assert_target_error(seal(dir, "task/outbound.json", &note), "pass --reseal");
    assert_eq!(fs::read(&path).unwrap(), sealed);
    json(&seal(
        dir,
        "task/outbound.json",
        &[&note[..], &["--reseal"]].concat(),
    ));
    let verified = json(&run(dir, &fresh));
    assert_eq!(verified["ApprovedBy"], "user");
    assert_eq!(verified["ApprovalNote"], "approved");
    assert!(verified["ApprovedAt"].is_string());
    assert!((0..60).contains(&verified["ApprovalAgeSeconds"].as_i64().unwrap()));

    let mut manifest: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    manifest["approval"]["approved_at"] = Value::String("2999-01-01T00:00:00Z".into());
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert_target_error(run(dir, &fresh), "approval timestamp is in the future");

    let mut manifest: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    manifest["approval"]["note"] = Value::String(String::new());
    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert_target_error(run(dir, &verify), "approver and note must be non-empty");
}

#[test]
fn debug_logs_do_not_include_the_payload_or_approval_note() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    let output = seal(
        dir,
        "task/outbound.json",
        &["--debug", "--approval-note", "synthetic private note"],
    );
    let sealed = json(&output);
    let digest = sealed["ContentSha256"].as_str().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("debug: manifest seal-manifest completed"));
    assert!(stderr.contains("manifest=task/outbound.json"));
    assert!(stderr.contains("body_bytes=7"));
    assert!(stderr.contains("preamble=true"));
    assert!(stderr.contains(&format!("content_sha256={digest}")));
    assert!(!stderr.contains("synthetic private note"));
    assert!(!stderr.contains("Hello,"));
    assert!(!stderr.contains("Review notes"));
}

#[test]
fn canonical_digest_ignores_json_key_order_but_keeps_recipient_order() {
    let directory = fixture();
    let dir = directory.path();
    let created = json(&run(dir, CREATE));
    json(&seal(
        dir,
        "task/outbound.json",
        &["--approval-note", "approved"],
    ));

    let path = dir.join("task/outbound.json");
    let manifest: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut reversed = Value::Object(
        manifest
            .as_object()
            .unwrap()
            .iter()
            .rev()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    );
    fs::write(&path, serde_json::to_vec(&reversed).unwrap()).unwrap();

    let verify = with(&["manifest", "verify-manifest"], MANIFEST);
    assert_eq!(
        json(&run(dir, &verify))["ContentSha256"],
        created["ContentSha256"]
    );

    reversed["to"].as_array_mut().unwrap().reverse();
    fs::write(&path, serde_json::to_vec(&reversed).unwrap()).unwrap();
    assert_target_error(run(dir, &verify), "approved content changed");
}

#[test]
fn a_parameter_file_is_used_as_literal_data() {
    let directory = fixture();
    let dir = directory.path();
    fs::write(dir.join("context.txt"), "--help").unwrap();
    let created = json(&run(
        dir,
        &[
            "manifest",
            "create-manifest",
            "--manifest-file",
            "task/outbound.json",
            "--channel",
            "email",
            "--context",
            "file://context.txt",
            "--to",
            "a@example.com",
            "b@example.com",
            "c@example.com",
            "--subject",
            "Documents",
            "--body-file",
            "body.md",
        ],
    ));
    assert_eq!(created["Context"], "--help");
    assert_eq!(created["Recipients"], 3);
}

#[test]
fn double_stdin_consumption_exits_252() {
    let directory = fixture();
    let dir = directory.path();
    let two_paramfiles = run_with_socket_stdin(
        dir,
        &[
            "manifest",
            "create-manifest",
            "--manifest-file",
            "task/m2.json",
            "--channel",
            "slack",
            "--context",
            "file:///dev/stdin",
            "--subject",
            "file:///dev/fd/0",
            "--body-file",
            "body.md",
        ],
        "Slack #ops",
    );
    assert_parameter_error(
        two_paramfiles,
        "standard input cannot be read more than once",
    );
}

#[test]
fn table_output_renders_aligned_boxes_and_subtables() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    let table_out = run(
        dir,
        &with(
            &["manifest", "check-manifest", "--output", "table"],
            MANIFEST,
        ),
    );
    assert_eq!(table_out.status.code(), Some(0));
    let rendered = String::from_utf8(table_out.stdout).unwrap();
    assert!(rendered.contains("CheckManifest"), "{rendered}");
    assert!(rendered.contains("Attachments"), "{rendered}");
    assert!(rendered.contains("doc.pdf"), "{rendered}");

    json(&run(
        dir,
        &[
            "manifest",
            "create-manifest",
            "--manifest-file",
            "task/discord.json",
            "--channel",
            "discord",
            "--context",
            "Discord #releases",
            "--to",
            "@maintainers",
            "--body-file",
            "body.md",
        ],
    ));
    let review_table = run(
        dir,
        &[
            "manifest",
            "review-manifest",
            "--output",
            "table",
            "--manifest-file",
            "task/discord.json",
        ],
    );
    assert_eq!(review_table.status.code(), Some(0));
    let review_str = String::from_utf8(review_table.stdout).unwrap();
    assert!(review_str.contains("None"), "{review_str}");
    assert!(review_str.contains("@maintainers"), "{review_str}");
}

#[test]
fn cc_bcc_non_email_recipients_and_subject_placeholders() {
    let directory = fixture();
    let dir = directory.path();
    let created_cc = json(&run(
        dir,
        &[
            "manifest",
            "create-manifest",
            "--manifest-file",
            "task/cc.json",
            "--channel",
            "email",
            "--context",
            "Gmail thread",
            "--to",
            "a@example.com",
            "--cc",
            "b@example.com",
            "--bcc",
            "c@example.com",
            "--subject",
            "Release packet",
            "--body-file",
            "body.md",
        ],
    ));
    assert_eq!(created_cc["Recipients"], 3);

    let created_to_only = json(&run(
        dir,
        &[
            "manifest",
            "create-manifest",
            "--manifest-file",
            "task/to-only.json",
            "--channel",
            "email",
            "--context",
            "Gmail thread",
            "--to",
            "a@example.com",
            "b@example.com",
            "--bcc",
            "c@example.com",
            "--subject",
            "Release packet",
            "--body-file",
            "body.md",
        ],
    ));
    assert_ne!(
        created_cc["ContentSha256"],
        created_to_only["ContentSha256"]
    );

    let md = String::from_utf8(
        run(
            dir,
            &[
                "manifest",
                "review-manifest",
                "--output",
                "text",
                "--manifest-file",
                "task/cc.json",
            ],
        )
        .stdout,
    )
    .unwrap();
    assert!(md.contains("- Cc: b@example.com\n"), "{md}");
    assert!(md.contains("- Bcc: c@example.com\n"), "{md}");

    assert_target_error(
        run(
            dir,
            &[
                "manifest",
                "create-manifest",
                "--manifest-file",
                "task/bad-subj.json",
                "--channel",
                "email",
                "--context",
                "Gmail thread",
                "--to",
                "a@example.com",
                "--subject",
                "Release {{version}}",
                "--body-file",
                "body.md",
            ],
        ),
        "(found in subject)",
    );
    assert_target_error(
        run(
            dir,
            &[
                "manifest",
                "create-manifest",
                "--manifest-file",
                "task/bad-email.json",
                "--channel",
                "email",
                "--context",
                "Gmail thread",
                "--to",
                "a@.com",
                "--subject",
                "Release",
                "--body-file",
                "body.md",
            ],
        ),
        "invalid email address",
    );
    assert_target_error(
        run(
            dir,
            &[
                "manifest",
                "create-manifest",
                "--manifest-file",
                "task/dup-slack.json",
                "--channel",
                "slack",
                "--context",
                "Slack workspace",
                "--to",
                "#ops",
                "--cc",
                "#ops",
                "--body-file",
                "body.md",
            ],
        ),
        "duplicate recipient",
    );
}

#[test]
fn seal_validity_attachment_boundaries_symlink_manifest_and_input_limit() {
    use std::os::unix::fs::symlink;
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));

    assert_target_error(
        run(
            dir,
            &[
                "manifest",
                "create-manifest",
                "--manifest-file",
                "task/leak.json",
                "--channel",
                "slack",
                "--context",
                "Slack #ops",
                "--body-file",
                "body.md",
                "--attachments",
                "body.md",
            ],
        ),
        "cannot be the body file",
    );
    assert_target_error(
        run(
            dir,
            &[
                "manifest",
                "create-manifest",
                "--manifest-file",
                "task/self.json",
                "--channel",
                "slack",
                "--context",
                "Slack #ops",
                "--body-file",
                "body.md",
                "--attachments",
                "self.json",
            ],
        ),
        "self.json",
    );

    let saved_manifest = fs::read(dir.join("task/outbound.json")).unwrap();
    let mut self_attach: Value = serde_json::from_slice(&saved_manifest).unwrap();
    self_attach["attachments"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "path": "outbound.json",
            "sha256": "0".repeat(64),
        }));
    fs::write(
        dir.join("task/outbound.json"),
        serde_json::to_vec_pretty(&self_attach).unwrap(),
    )
    .unwrap();
    assert_target_error(
        run(dir, &with(&["manifest", "check-manifest"], MANIFEST)),
        "cannot be the manifest file",
    );
    fs::write(dir.join("task/outbound.json"), &saved_manifest).unwrap();

    json(&seal(
        dir,
        "task/outbound.json",
        &["--approval-note", "approved"],
    ));
    assert_eq!(
        json(&run(dir, &with(&["manifest", "check-manifest"], MANIFEST)))["Sealed"],
        true
    );
    fs::write(dir.join("task/body.md"), "Updated after seal\n").unwrap();
    assert_eq!(
        json(&run(dir, &with(&["manifest", "check-manifest"], MANIFEST)))["Sealed"],
        false
    );
    let stale = json(&run(dir, &with(&["manifest", "review-manifest"], MANIFEST)));
    assert_eq!(stale["Sealed"], false);
    assert_eq!(stale["SealMatchesContent"], false);
    assert_target_error(
        run(dir, &with(&["manifest", "verify-manifest"], MANIFEST)),
        "re-run review-manifest and seal-manifest",
    );

    symlink("outbound.json", dir.join("task/link.json")).unwrap();
    assert_target_error(
        run(
            dir,
            &[
                "manifest",
                "check-manifest",
                "--manifest-file",
                "task/link.json",
            ],
        ),
        "not a symlink or special file",
    );

    fs::write(dir.join("task/body.md"), "\u{FEFF}").unwrap();
    assert_target_error(
        run(dir, &with(&["manifest", "check-manifest"], MANIFEST)),
        "body file is empty",
    );

    let big_body = fs::File::create(dir.join("task/body.md")).unwrap();
    big_body.set_len(16 * 1024 * 1024 + 1).unwrap();
    assert_target_error(
        run(dir, &with(&["manifest", "check-manifest"], MANIFEST)),
        "16777216-byte limit",
    );
}

#[test]
fn broken_pipe_on_stdout_exits_zero_silently() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));

    let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
    drop(reader);
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_outbound-manifest"))
        .current_dir(dir)
        .args(["manifest", "review-manifest", "--output", "text"])
        .args(MANIFEST)
        .stdout(std::process::Stdio::from(std::os::fd::OwnedFd::from(
            writer,
        )))
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn create_form(dir: &Path, options: &[&str]) -> Output {
    let command = [
        "manifest",
        "create-manifest",
        "--manifest-file",
        "task/form.json",
        "--channel",
        "form",
        "--body-file",
        "body.md",
    ];
    run(dir, &[&command[..], options].concat())
}

#[test]
fn front_matter_is_rejected_and_excluded_bytes_are_reported() {
    let directory = fixture();
    let dir = directory.path();
    fs::write(
        dir.join("task/body.md"),
        "---\ninternal: secret\n---\nHello,\n",
    )
    .unwrap();
    assert_target_error(run(dir, CREATE), "body file starts with a `---` line");

    fs::write(dir.join("task/body.md"), "Hello,\n\n---\nSignature\n").unwrap();
    let created = json(&run(dir, CREATE));
    assert_eq!(created["ExcludedBytes"], "Hello,\n\n---\n".len());
    assert_eq!(created["SealMatchesContent"], Value::Null);
}

#[test]
fn intended_placeholders_are_declared_and_reviewed_and_unknown_fields_fail() {
    let directory = fixture();
    let dir = directory.path();
    fs::write(dir.join("task/body.md"), "Use ${{ github.ref }}\n").unwrap();
    let context = ["--context", "Web form"];
    assert_target_error(create_form(dir, &context), "--allow-placeholders");
    json(&create_form(
        dir,
        &[&context[..], &["--allow-placeholders", "{{", "}}"]].concat(),
    ));
    let review = [
        "manifest",
        "review-manifest",
        "--manifest-file",
        "task/form.json",
    ];
    let reviewed = json(&run(dir, &review));
    assert_eq!(
        reviewed["AllowPlaceholders"],
        serde_json::json!(["{{", "}}"])
    );
    let text = run(dir, &[&review[..], &["--output", "text"]].concat());
    assert!(String::from_utf8_lossy(&text.stdout).contains("- Allowed placeholders: {{, }}\n"));

    let path = dir.join("task/form.json");
    let manifest: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut root = manifest.clone();
    root["allow_placeholder"] = serde_json::json!([]);
    let mut attachment = manifest.clone();
    attachment["attachments"] = serde_json::json!([{"path": "a", "sha256": DIGEST, "size": 1}]);
    let mut approval = manifest;
    approval["approval"] = serde_json::json!({
        "by": "user",
        "approved_at": "2026-01-01T00:00:00Z",
        "note": "approved",
        "content_sha256": DIGEST,
        "signature": "",
    });
    for value in [root, attachment, approval] {
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert_target_error(run(dir, &review), "unknown field");
    }
}

#[test]
fn free_text_accepts_separate_values_that_start_with_a_hyphen() {
    let directory = fixture();
    let dir = directory.path();
    let created = json(&create_form(
        dir,
        &["--context", "-10% form", "--subject", "- item"],
    ));
    assert_eq!(created["Context"], "-10% form");
    let sealed = json(&seal(
        dir,
        "task/form.json",
        &["--approval-note", "--> send it"],
    ));
    assert_eq!(sealed["ApprovalNote"], "--> send it");
}

#[test]
fn paths_outside_the_manifest_directory_need_an_explicit_option() {
    use std::os::unix::fs::symlink;
    let directory = fixture();
    let dir = directory.path();
    fs::write(dir.join("outside.pdf"), "outside").unwrap();
    fs::create_dir(dir.join("shared")).unwrap();
    fs::write(dir.join("shared/linked.pdf"), "linked").unwrap();
    symlink("../shared", dir.join("task/shared")).unwrap();
    let absolute = dir.join("outside.pdf");
    let context = ["--context", "Web form", "--attachments"];
    for (path, reason) in [
        ("../outside.pdf", "must stay inside the manifest directory"),
        (
            absolute.to_str().unwrap(),
            "must stay inside the manifest directory",
        ),
        ("shared/linked.pdf", "symlink or not a directory"),
    ] {
        assert_target_error(create_form(dir, &[&context[..], &[path]].concat()), reason);
        json(&create_form(
            dir,
            &[&context[..], &[path, "--allow-outside-paths"]].concat(),
        ));
        let check = [
            "manifest",
            "check-manifest",
            "--manifest-file",
            "task/form.json",
        ];
        assert_target_error(run(dir, &check), reason);
        json(&run(
            dir,
            &[&check[..], &["--allow-outside-paths"]].concat(),
        ));
        fs::remove_file(dir.join("task/form.json")).unwrap();
    }
}

#[test]
fn the_review_body_cannot_imitate_another_section() {
    let directory = fixture();
    let dir = directory.path();
    let body = "Hello,\n```\n\n## Attachments\n\n- (none)\n````\n";
    fs::write(dir.join("task/body.md"), body).unwrap();
    json(&run(dir, CREATE));
    let review = run(
        dir,
        &with(
            &["manifest", "review-manifest", "--output", "text"],
            MANIFEST,
        ),
    );
    let review = String::from_utf8(review.stdout).unwrap();
    let attachments = review.find("## Attachments").unwrap();
    assert!(attachments < review.find("## Body").unwrap());
    assert!(
        review.ends_with(&format!("\n`````text\n{body}`````\n")),
        "{review}"
    );
}

#[test]
fn trailing_line_breaks_get_a_hint_and_an_opt_in_comparison() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    json(&seal(
        dir,
        "task/outbound.json",
        &["--approval-note", "approved"],
    ));
    let verify = |options: &[&'static str]| {
        run(
            dir,
            &[&["manifest", "verify-manifest"], MANIFEST, options].concat(),
        )
    };
    assert_target_error(
        verify(&["--actual-body", "Hello,"]),
        "differ only in trailing line breaks",
    );
    let relaxed = json(&verify(&[
        "--actual-body",
        "Hello,",
        "--ignore-trailing-newlines",
    ]));
    assert_eq!(relaxed["ActualBodyVerified"], true);
    assert_eq!(relaxed["ActualBodyExact"], false);
    let changed = verify(&["--actual-body", "Hello", "--ignore-trailing-newlines"]);
    assert!(!String::from_utf8_lossy(&changed.stderr).contains("trailing"));
    assert_target_error(changed, "actual body does not match approved body");
}

#[test]
fn display_names_and_channel_recipient_formats() {
    let directory = fixture();
    let dir = directory.path();
    let create = |channel: &str, recipients: &[&str]| {
        let command = [
            "manifest",
            "create-manifest",
            "--manifest-file",
            "task/recipient.json",
            "--context",
            "Thread",
            "--subject",
            "Documents",
            "--body-file",
            "body.md",
            "--channel",
            channel,
            "--to",
        ];
        run(dir, &[&command[..], recipients].concat())
    };
    assert_target_error(
        create("email", &["Alice <a@example.com>", "A@example.com"]),
        "duplicate recipient",
    );
    assert_target_error(
        create("email", &["ceo@example.com <a@example.com>"]),
        "invalid email address",
    );
    assert_target_error(create("slack", &["ops"]), "expected #channel, @user");
    assert_target_error(create("form", &["contact"]), "expected an http(s) URL");
    json(&create("email", &["Alice <a@example.com>"]));
}

#[test]
fn refresh_records_changed_attachments_only_without_an_approval() {
    let directory = fixture();
    let dir = directory.path();
    let created = json(&run(dir, CREATE));
    fs::write(dir.join("task/doc.pdf"), "replacement").unwrap();
    let refresh = with(&["manifest", "refresh-manifest"], MANIFEST);
    let refreshed = json(&run(dir, &refresh));
    assert_ne!(refreshed["ContentSha256"], created["ContentSha256"]);
    let checked = json(&run(dir, &with(&["manifest", "check-manifest"], MANIFEST)));
    assert_eq!(checked["ContentSha256"], refreshed["ContentSha256"]);

    json(&seal(
        dir,
        "task/outbound.json",
        &["--approval-note", "approved"],
    ));
    let sealed = fs::read(dir.join("task/outbound.json")).unwrap();
    assert_target_error(run(dir, &refresh), "manifest has an approval");
    assert_eq!(fs::read(dir.join("task/outbound.json")).unwrap(), sealed);
}

#[test]
fn a_ledger_accepts_a_recorded_approval_once() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    let verify = [
        &["manifest", "verify-manifest"],
        MANIFEST,
        &["--ledger-file", "ledger.jsonl"],
    ]
    .concat();
    json(&seal(
        dir,
        "task/outbound.json",
        &["--approval-note", "approved"],
    ));
    assert_target_error(run(dir, &verify), "ledger.jsonl: No such file");
    json(&seal(
        dir,
        "task/outbound.json",
        &[
            "--approval-note",
            "approved",
            "--reseal",
            "--ledger-file",
            "ledger.jsonl",
        ],
    ));

    // An edited approval time identifies another approval, which the ledger does not have.
    let path = dir.join("task/outbound.json");
    let sealed = fs::read(&path).unwrap();
    let mut edited: Value = serde_json::from_slice(&sealed).unwrap();
    edited["approval"]["approved_at"] = Value::String("2026-01-01T00:00:00Z".into());
    fs::write(&path, serde_json::to_vec(&edited).unwrap()).unwrap();
    assert_target_error(run(dir, &verify), "not recorded in the ledger");
    fs::write(&path, sealed).unwrap();

    // A failed check does not use the approval up.
    let wrong = [&verify[..], &["--actual-body", "wrong"]].concat();
    assert_target_error(run(dir, &wrong), "actual body does not match");
    assert_eq!(json(&run(dir, &verify))["LedgerRecorded"], true);
    let replay = [&verify[..], &["--export-dir", "out"]].concat();
    assert_target_error(run(dir, &replay), "approval was already used");
    assert!(!dir.join("out").exists());
    assert_eq!(
        fs::read_to_string(dir.join("ledger.jsonl"))
            .unwrap()
            .lines()
            .count(),
        2
    );
}

#[test]
fn a_full_ledger_is_rejected_before_anything_is_written() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    let manifest = dir.join("task/outbound.json");
    let ledger = dir.join("ledger.jsonl");
    let approval = &[
        "--approval-note",
        "approved",
        "--ledger-file",
        "ledger.jsonl",
    ];
    json(&seal(dir, "task/outbound.json", approval));
    let sealed = fs::read(&manifest).unwrap();
    let recorded = fs::read_to_string(&ledger).unwrap();
    let padding = " ".repeat((16 << 20) - recorded.len());
    let full = format!("{}{padding}\n", recorded.trim_end());
    fs::write(&ledger, &full).unwrap();

    let verify = [
        &["manifest", "verify-manifest"],
        MANIFEST,
        &["--ledger-file", "ledger.jsonl", "--export-dir", "out"],
    ]
    .concat();
    assert_target_error(run(dir, &verify), "ledger has no room");
    assert!(!dir.join("out").exists());
    let reseal = [&approval[..], &["--reseal"]].concat();
    assert_target_error(
        seal(dir, "task/outbound.json", &reseal),
        "ledger has no room",
    );
    assert_eq!(fs::read(&manifest).unwrap(), sealed);
    assert!(fs::read_to_string(&ledger).unwrap() == full);
}

#[test]
fn export_writes_the_verified_bytes_to_a_new_directory() {
    let directory = fixture();
    let dir = directory.path();
    fs::create_dir(dir.join("task/sub")).unwrap();
    fs::write(dir.join("task/sub/doc.pdf"), "second").unwrap();
    json(&run(dir, &with(CREATE, &["sub/doc.pdf"])));
    json(&seal(
        dir,
        "task/outbound.json",
        &["--approval-note", "approved"],
    ));
    let verify = [
        &["manifest", "verify-manifest"],
        MANIFEST,
        &["--export-dir", "out"],
    ]
    .concat();
    let verified = json(&run(dir, &verify));
    assert_eq!(verified["ExportedBodyFile"], "out/body.txt");
    assert_eq!(
        verified["ExportedAttachments"],
        serde_json::json!(["out/attachments/1/doc.pdf", "out/attachments/2/doc.pdf"])
    );
    let read = |path: &str| fs::read_to_string(dir.join(path)).unwrap();
    assert_eq!(read("out/body.txt"), "Hello,\n");
    assert_eq!(read("out/attachments/1/doc.pdf"), "%PDF-1.4 fixture");
    assert_eq!(read("out/attachments/2/doc.pdf"), "second");
    assert_target_error(run(dir, &verify), "out already exists");
}

#[test]
fn a_signature_covers_every_approval_field() {
    use ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    json(&seal(
        dir,
        "task/outbound.json",
        &["--approval-note", "approved"],
    ));
    let statement = run(
        dir,
        &with(
            &["manifest", "describe-approval", "--output", "text"],
            MANIFEST,
        ),
    )
    .stdout;
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
    let other = PrivateKey::from(Ed25519Keypair::from_seed(&[8; 32]));
    let sign = |namespace: &str| {
        key.sign(namespace, HashAlg::Sha512, &statement)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
    };
    fs::write(dir.join("approval.sig"), sign("outbound-manifest")).unwrap();
    fs::write(dir.join("file.sig"), sign("file")).unwrap();
    let public = |key: &PrivateKey| key.public_key().to_openssh().unwrap();
    fs::write(
        dir.join("trusted.pub"),
        format!("# approvers\n{}\n{}\n", public(&other), public(&key)),
    )
    .unwrap();
    fs::write(dir.join("other.pub"), public(&other)).unwrap();
    let verify = |signature: &'static str, keys: &'static str| {
        run(
            dir,
            &[
                &["manifest", "verify-manifest"],
                MANIFEST,
                &["--signature-file", signature, "--trusted-keys-file", keys],
            ]
            .concat(),
        )
    };
    let verified = json(&verify("approval.sig", "trusted.pub"));
    assert_eq!(verified["SignatureVerified"], true);
    assert_eq!(
        verified["SignerFingerprint"],
        key.fingerprint(HashAlg::Sha256).to_string()
    );
    let invalid = "approval signature is not valid";
    assert_target_error(verify("approval.sig", "other.pub"), invalid);
    assert_target_error(verify("file.sig", "trusted.pub"), invalid);
    assert_target_error(
        verify("trusted.pub", "trusted.pub"),
        "invalid SSH signature",
    );

    let path = dir.join("task/outbound.json");
    let sealed: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for (field, value) in [
        ("by", "someone"),
        ("approved_at", "2026-01-01T00:00:00Z"),
        ("note", "edited"),
    ] {
        let mut edited = sealed.clone();
        edited["approval"][field] = Value::String(value.into());
        fs::write(&path, serde_json::to_vec(&edited).unwrap()).unwrap();
        assert_target_error(verify("approval.sig", "trusted.pub"), invalid);
    }
}

#[test]
fn rejects_invalid_and_multiline_allow_placeholders_on_load() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    let path = dir.join("task/outbound.json");
    let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();

    for (bad, expected) in [
        ("{{\n- To: spoof@example.com", "forbidden control"),
        ("\u{001b}[31mspoof", "forbidden control"),
        ("\u{202e}spoof", "forbidden control"),
        ("UNKNOWN", "allow_placeholders: expected one of"),
    ] {
        let mut edited = original.clone();
        edited["allow_placeholders"] = Value::Array(vec![Value::String(bad.to_string())]);
        fs::write(&path, serde_json::to_vec(&edited).unwrap()).unwrap();
        assert_target_error(
            run(dir, &with(&["manifest", "check-manifest"], MANIFEST)),
            expected,
        );
        assert_target_error(
            run(
                dir,
                &with(
                    &["manifest", "review-manifest", "--output", "text"],
                    MANIFEST,
                ),
            ),
            expected,
        );
    }
}
