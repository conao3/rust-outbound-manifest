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
        "- 判断材料: TODO\n\n---\n\nHello,\n",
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

const MANIFEST: &[&str] = &["--manifest-file", "task/outbound.json"];

fn with(prefix: &[&'static str], rest: &[&'static str]) -> Vec<&'static str> {
    prefix.iter().chain(rest).copied().collect()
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
    assert!(!review.contains("判断材料"));

    let unsealed = run(dir, &with(&["manifest", "verify-manifest"], MANIFEST));
    assert_eq!(unsealed.status.code(), Some(254));

    let sealed = json(&run(
        dir,
        &with(
            &[
                "manifest",
                "seal-manifest",
                "--approval-note",
                "chat: 送って",
            ],
            MANIFEST,
        ),
    ));
    assert_eq!(sealed["ContentSha256"], content);
    assert_eq!(sealed["ApprovedBy"], "user");

    let verified = json(&run(dir, &with(&["manifest", "verify-manifest"], MANIFEST)));
    assert_eq!(verified["Sealed"], true);

    fs::write(dir.join("task/body.md"), "- 判断材料\n\n---\n\nHello!\n").unwrap();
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
    for args in [
        vec!["help"],
        vec!["manifest", "help"],
        vec!["manifest", "seal-manifest", "help"],
    ] {
        let output = run(directory.path(), &args);
        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("Usage:"));
    }
    let output = run(directory.path(), &["manifest", "seal-manifest", "help"]);
    assert!(String::from_utf8_lossy(&output.stdout).contains("--approval-note"));
}

#[test]
fn syntax_errors_exit_252() {
    let directory = tempfile::tempdir().unwrap();
    for args in [
        vec![],
        vec!["manifest", "check-manifest"],
        vec!["check", "--manifest", "m.json"],
        vec![
            "manifest",
            "check-manifest",
            "--manifest-file",
            "file://missing",
        ],
    ] {
        assert_eq!(
            run(directory.path(), &args).status.code(),
            Some(252),
            "{args:?}"
        );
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
    let output = run_with_socket_stdin(
        directory.path(),
        &[
            "manifest",
            "check-manifest",
            "--manifest-file",
            "file:///dev/stdin",
        ],
        "missing-from-stdin.json",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("Unable to load paramfile"), "{stderr}");
    assert!(
        stderr.contains("missing-from-stdin.json: No such file"),
        "{stderr}"
    );
}

#[test]
fn verify_manifest_outputs_body_and_checks_actual_body() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    json(&run(
        dir,
        &with(
            &[
                "manifest",
                "seal-manifest",
                "--approval-note",
                "chat: 送って",
            ],
            MANIFEST,
        ),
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
    assert_eq!(conflict.status.code(), Some(252));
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
    json(&run(
        dir,
        &[
            "manifest",
            "seal-manifest",
            "--manifest-file",
            "m.json",
            "--approval-note",
            "approved",
        ],
    ));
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
    assert_eq!(run(dir, &pinned("bad")).status.code(), Some(252));
}

#[test]
fn approval_freshness_is_opt_in_and_metadata_is_validated() {
    let directory = fixture();
    let dir = directory.path();
    json(&run(dir, CREATE));
    let seal = with(
        &["manifest", "seal-manifest", "--approval-note", "approved"],
        MANIFEST,
    );
    let verify = with(&["manifest", "verify-manifest"], MANIFEST);
    let fresh = [verify.clone(), vec!["--max-approval-age-seconds", "3600"]].concat();
    for (timestamp, reason) in [
        ("2000-01-01T00:00:00Z", "approval expired"),
        (
            "2999-01-01T00:00:00Z",
            "approval timestamp is in the future",
        ),
    ] {
        json(&run(
            dir,
            &[seal.clone(), vec!["--approved-at", timestamp]].concat(),
        ));
        json(&run(dir, &verify));
        assert_target_error(run(dir, &fresh), reason);
    }
    json(&run(dir, &seal));
    json(&run(dir, &fresh));

    let path = dir.join("task/outbound.json");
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
    let output = run(
        dir,
        &with(
            &[
                "manifest",
                "seal-manifest",
                "--debug",
                "--approval-note",
                "synthetic private note",
            ],
            MANIFEST,
        ),
    );
    json(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("debug: manifest seal-manifest completed"));
    assert!(!stderr.contains("synthetic private note"));
}

#[test]
fn canonical_digest_ignores_json_key_order_but_keeps_recipient_order() {
    let directory = fixture();
    let dir = directory.path();
    let created = json(&run(dir, CREATE));
    json(&run(
        dir,
        &with(
            &["manifest", "seal-manifest", "--approval-note", "approved"],
            MANIFEST,
        ),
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
fn a_parameter_file_is_used_as_literal_data_and_lists_accept_file_values() {
    let directory = fixture();
    let dir = directory.path();
    fs::write(dir.join("context.txt"), "--help").unwrap();
    fs::write(dir.join("recipient.txt"), "b@example.com").unwrap();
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
            "file://recipient.txt",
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
