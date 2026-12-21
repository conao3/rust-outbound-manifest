<p align="center">
  <img src="docs/assets/banner.png" alt="outbound-manifest: approval-sealed manifests for validating outbound messages and attachments before sending" width="880">
</p>

<p align="center"><strong>Seal the message you approved, and catch any change to it before you send</strong></p>

<p align="center">
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/version-0.2.0-blue" alt="Version 0.2.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/conao3/rust-outbound-manifest" alt="License: Apache-2.0"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-2021_edition-orange?logo=rust" alt="Rust 2021 edition"></a>
  <a href="flake.nix"><img src="https://img.shields.io/badge/Nix-flake-5277C3?logo=nixos&logoColor=white" alt="Nix flake"></a>
  <a href="https://github.com/conao3/rust-outbound-manifest/stargazers"><img src="https://img.shields.io/github/stars/conao3/rust-outbound-manifest?style=flat" alt="GitHub stars"></a>
</p>

<p align="center">
  <a href="#install">Install</a> |
  <a href="#workflow">Workflow</a> |
  <a href="#checks">Checks</a> |
  <a href="#commands">Commands</a> |
  <a href="#development">Development</a>
</p>

# outbound-manifest

Use a JSON manifest to review the recipients, subject, body, attachments and context
of an email, Slack or Discord message, social post or form submission.
The CLI records a SHA-256 digest after approval so an agent can check for changes
immediately before sending. The CLI never sends messages itself.

Run `review-manifest --output text` to show the user a Markdown preview.
After approval, run `seal-manifest` to record the digest and `verify-manifest` to check it.

## Install

```sh
cargo install outbound-manifest
```

Alternatively, install with Nix.

```sh
nix profile install github:conao3/rust-outbound-manifest
```

## Workflow

```sh
outbound-manifest manifest create-manifest \
  --manifest-file .claude-dev/task/outbound.json \
  --channel email \
  --context 'Gmail sender@example.com / thread subject' \
  --to person@example.com other@example.com \
  --cc team@example.com \
  --subject 'Documents' \
  --body-file body.md \
  --attachments document.pdf

outbound-manifest manifest check-manifest --manifest-file .claude-dev/task/outbound.json
outbound-manifest manifest review-manifest --manifest-file .claude-dev/task/outbound.json --output text

# Seal only after the user explicitly approves the recipients, body and attachments.
outbound-manifest manifest seal-manifest \
  --manifest-file .claude-dev/task/outbound.json \
  --approved-by user \
  --approval-note '2026-08-28 chat: Send it'

# Verify immediately before sending. Read the verified body with --output text or from .Body in JSON.
outbound-manifest manifest verify-manifest --manifest-file .claude-dev/task/outbound.json

# To compare the final payload against BodySha256, supply the exact bytes to send.
outbound-manifest manifest verify-manifest \
  --manifest-file .claude-dev/task/outbound.json \
  --actual-body-file payload.txt
```

### Body file preamble

You can put context, sources and review notes above the first line containing only `---`.
All four check, review, seal and verify commands use only the text below that line.
Editing the preamble after approval leaves the digest unchanged. Editing the body fails verification.
Without a separator the entire file is the body.

```markdown
- Recipient: person@example.com
- Source: incoming email (thread subject)

---
Write the message to send here.
```

## Checks

`check-manifest` rejects empty bodies, invalid email addresses, duplicate, empty or missing attachments,
changed attachment digests and placeholders such as `TODO`, `TBD`, `FIXME`, `{{...}}`, `<insert...>` and `[要確認]`.
The sealed content digest covers the body and attachment hashes. Changes to the recipients, subject,
body, attachments or context cause verification to fail and require fresh review and approval.

> [!IMPORTANT]
> Sealing records approval. Agents must obtain explicit user approval before running `seal-manifest`.

### Pin the reviewed digest and limit approval age

Save the review's JSON `ContentSha256` at approval time in a trusted place
separate from the editable manifest. Passing it to `seal-manifest` prevents
accidentally sealing a draft that changed between review and approval. The same
option in `verify-manifest` checks against that separately held digest as well
as the seal in the manifest.

```sh
# REVIEWED_SHA256 is the digest from the explicitly approved review.
outbound-manifest manifest seal-manifest \
  --manifest-file outbound.json \
  --expected-content-sha256 "$REVIEWED_SHA256" \
  --approval-note 'Approved in chat'

outbound-manifest manifest verify-manifest \
  --manifest-file outbound.json \
  --expected-content-sha256 "$REVIEWED_SHA256" \
  --max-approval-age-seconds 3600
```

Both options are opt-in; existing schema-1 content digests and seals are
unchanged. The age check takes a positive integer and rejects expired approvals
and timestamps in the future relative to the verifier's clock. A seal is not
a signature: it does not authenticate the approver, protect the approval
timestamp from edits, or prevent repeated use. A sender that needs single-use
approvals must track that state separately.

### Local file safety

Creation validates the draft before publishing a manifest and does not replace
an existing path. Review and verification return the body bytes from the same
read used to calculate the digest. Attachments are streamed, and two paths
that open the same file are rejected. File reads are limited to 16 MiB for the
manifest, draft body, actual body, and `file://` arguments, and to 1 GiB per
attachment. Use regular files: the final path component may not be a symlink
or special file. The documented stdin forms are exempt from the regular-file
requirement but still subject to the input limit.

Use a trusted directory and protect its parent paths. The CLI does not sandbox
paths or lock files across commands, and verifies only the bytes it read.
Use the returned body and ensure the sender consumes the same attachment bytes
that were verified, rather than mutable files it might reopen later.

## Commands

Use the AWS CLI command structure `outbound-manifest [global options] <command> <subcommand> [--parameter value ...]`.

| subcommand | parameters | output |
|---|---|---|
| `manifest create-manifest` | `--manifest-file` `--channel email\|slack\|discord\|social\|form` `--context` `--body-file` (required), `--to` `--cc` `--bcc` `--attachments` (space-separated lists), `--subject` (required for email) | Check results |
| `manifest check-manifest` | `--manifest-file` | `ManifestFile` `Channel` `Context` `Recipients` `BodyBytes` `BodySha256` `Attachments` `ContentSha256` `Sealed` |
| `manifest review-manifest` | `--manifest-file` | Recipients, subject, `Body`, attachments and `ContentSha256`. Use `--output text` for Markdown. |
| `manifest seal-manifest` | `--manifest-file` `--approval-note` (required), `--approved-by` (default `user`), `--approved-at` (RFC 3339, defaults to now) | `ManifestFile` `ApprovedBy` `ApprovedAt` `ApprovalNote` `ContentSha256` |
| `manifest verify-manifest` | `--manifest-file` (required), `--actual-body` / `--actual-body-file` (optional, use `-` for stdin) | Check results + `To` `Cc` `Bcc` `Subject` `Body` `ActualBodyVerified`. Use `--output text` for the approved body without the preamble. Verification fails on a content digest or actual body hash mismatch. |

- Body and attachment paths resolve relative to the manifest directory.
- Use `file://` to read a value from a file, as in `--context file://context.txt`. Pass paths directly to path parameters.
- Global options include `--output json|text|table` (default `json`), `--debug` and `--version`. Output keys use PascalCase.
- Run `outbound-manifest help`, `outbound-manifest manifest help` or `outbound-manifest manifest <subcommand> help` for help at each level.
- Pipe JSON to `jq -r .ContentSha256` to extract the digest.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 252 | Invalid syntax or parameters |
| 254 | Manifest validation failure, changes after approval, or unreadable manifest, body or attachment |
| 255 | Other errors |

The JSON manifest (`schema: 1`, snake_case keys, `body_file`, `approval`) and digest calculation are independent of CLI syntax.

## Development

The flake provides a development shell and formatter. Run these checks locally.

```sh
nix develop -c cargo fmt --check
nix develop -c cargo clippy --all-targets -- -D warnings
nix develop -c cargo test
```

`tests/cli.rs` exercises the binary end to end.

## Release

Once crates.io Trusted Publishing is configured for `release.yml`, maintainers can
publish a patch release from `master` with GitHub CLI.

```sh
gh workflow run release.yml --repo conao3/rust-outbound-manifest --ref master -f version_bump=patch
```

Use `minor` or `major` for larger version bumps. The workflow updates Cargo and Nix,
pushes the commit and annotated tag together, publishes the crate and creates a GitHub Release.

## License

Apache-2.0. See [LICENSE](LICENSE).
