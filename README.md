<p align="center">
  <img src="docs/assets/banner.png" alt="outbound-manifest: approval-sealed manifests for validating outbound messages and attachments before sending" width="880">
</p>

<p align="center"><strong>Seal the message you approved, and catch any change to it before you send</strong></p>

<p align="center">
  <a href="https://crates.io/crates/outbound-manifest"><img src="https://img.shields.io/crates/v/outbound-manifest" alt="crates.io"></a>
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

**Problem**: Drafts approved in chat can silently drift before an agent or script sends them, or leak unresolved placeholders (`TODO`, `{{...}}`), internal review preambles, or unapproved attachments to external recipients.

**Solution**: Seal the approved SHA-256 content digest once, then run a single verification command right before sending to enforce an exact match and emit only the approved body (`outbound-manifest` never sends messages itself):

```sh
outbound-manifest manifest verify-manifest --manifest-file outbound.json --output text
```

**Before / After**:

```text
# If recipients, subject, body, context, or attachments changed after approval (exit 254):
error: approved content changed: sealed 65ce9c64..., current 91a4f02b...; re-run review-manifest and seal-manifest after fresh approval

# When the current draft matches the sealed approval (exit 0, approved body without preamble):
Hello,

Please see the attached file.
```

`outbound-manifest` targets Unix platforms (Linux and macOS).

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

# Seal only after the user explicitly approves the recipients, body, and attachments.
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

You can put context, sources, and review notes above the first line containing only `---`.
All four check, review, seal, and verify commands use only the text below that line (stripping leading line breaks immediately following `---`).
Editing the preamble after approval leaves the digest unchanged. Editing the body fails verification.
Without a separator, the entire file is the body.

```markdown
- Recipient: person@example.com
- Source: incoming email (thread subject)

---
Write the message to send here.
```

## Checks

`check-manifest` rejects empty or BOM/zero-width-only bodies, control or bidirectional spoofing characters, invalid or duplicate recipients, empty or missing attachments, attachments aliasing `body_file` or `manifest_file`, changed attachment digests, and placeholders (`TODO`, `TBD`, `FIXME`, `{{`, `}}`, `<insert...>`, `[要確認]`) across `context`, recipients, `subject`, and `body`.
`Sealed` in `check-manifest` and `review-manifest` is `true` only when a valid approval matches the current `ContentSha256`. Changes to recipients, subject, body, attachments, or context flip `Sealed` to `false` and cause `verify-manifest` to fail with exit code `254`.

> [!IMPORTANT]
> Sealing records approval. Agents must obtain explicit user approval before running `seal-manifest`.

### Pin the reviewed digest and limit approval age

Save the review's JSON `ContentSha256` at approval time in a trusted place separate from the editable manifest. Passing it to `seal-manifest` prevents accidentally sealing a draft that changed between review and approval. The same option in `verify-manifest` checks against that separately held digest as well as the seal in the manifest.

```sh
outbound-manifest manifest seal-manifest \
  --manifest-file outbound.json \
  --expected-content-sha256 "$REVIEWED_SHA256" \
  --approval-note 'Approved in chat'

outbound-manifest manifest verify-manifest \
  --manifest-file outbound.json \
  --expected-content-sha256 "$REVIEWED_SHA256" \
  --max-approval-age-seconds 3600
```

Both options are opt-in; existing schema-1 content digests and seals are unchanged. The age check takes a positive integer and rejects expired approvals and timestamps in the future relative to the verifier's clock. A seal is not a signature: it does not authenticate the approver, protect the approval timestamp from edits, or prevent repeated use.

### Local file safety

Creation validates the draft before publishing a manifest and does not replace an existing path. Sealing preserves file permissions, detects concurrent edits to the manifest file before replacing it, and syncs the parent directory. Review and verification return the body bytes from the same read used to calculate the digest. Attachments are streamed, and duplicate inodes or attachments aliasing `body_file` or `manifest_file` are rejected. File reads are limited to 16 MiB for inputs and `file://` arguments, and to 1 GiB per attachment. Use regular Unix files: the final path component may not be a symlink or special file. Stdin forms may be consumed at most once per command.

## Commands

Use the AWS CLI command structure `outbound-manifest [global options] <command> <subcommand> [--parameter value ...]`.

| subcommand | parameters | output |
|---|---|---|
| `manifest create-manifest` | `--manifest-file` `--channel email\|slack\|discord\|social\|form` `--context` `--body-file` (required), `--to` `--cc` `--bcc` `--attachments` (space-separated lists), `--subject` (required for email) | `ManifestFile` `Channel` `Context` `Recipients` `BodyBytes` `BodySha256` `Attachments` `ContentSha256` `Sealed` |
| `manifest check-manifest` | `--manifest-file` (required) | `ManifestFile` `Channel` `Context` `Recipients` `BodyBytes` `BodySha256` `Attachments` `ContentSha256` `Sealed` |
| `manifest review-manifest` | `--manifest-file` (required) | `ManifestFile` `Channel` `Context` `To` `Cc` `Bcc` `Subject` `BodyFile` `Body` `Attachments` `ContentSha256` `Sealed`. Use `--output text` for Markdown. |
| `manifest seal-manifest` | `--manifest-file` `--approval-note` (required), `--approved-by` (default `user`), `--approved-at` (RFC 3339, defaults to now), `--expected-content-sha256` (optional) | `ManifestFile` `ApprovedBy` `ApprovedAt` `ApprovalNote` `ContentSha256` |
| `manifest verify-manifest` | `--manifest-file` (required), `--actual-body` / `--actual-body-file` (optional, use `-` for stdin), `--expected-content-sha256` (optional), `--max-approval-age-seconds` (optional, positive integer) | `ManifestFile` `Channel` `Context` `To` `Cc` `Bcc` `Subject` `Recipients` `BodyBytes` `BodySha256` `Body` `Attachments` `ContentSha256` `Sealed` `ActualBodyVerified`. Use `--output text` for the approved body without the preamble. |

- Supported platforms: Unix (Linux and macOS).
- Body and attachment paths resolve relative to the manifest directory.
- Pass `--option=-value` (for example `--subject=-10%`) when a free-text option value starts with `-`.
- Use `file://` to read a value from a file, as in `--context file://context.txt` (or `file:///dev/stdin` once per command). Pass paths directly to path parameters.
- Global options include `--output json|text|table` (default `json`), `--debug`, and `--version`. Output keys use PascalCase.
- Run `outbound-manifest help`, `outbound-manifest manifest help`, or `outbound-manifest manifest <subcommand> help` for help at each level.
- Pipe JSON to `jq -r .ContentSha256` to extract the digest.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 252 | Invalid syntax or parameters |
| 254 | Manifest validation failure, changes after approval, or unreadable manifest, body, or attachment |
| 255 | Other errors |

The JSON manifest (`schema: 1`, snake_case keys, `body_file`, `approval`) and digest calculation are independent of CLI syntax.

## Development

The flake provides the development shell, formatter, and package build. Run the unified verification suite locally:

```sh
nix fmt -- --ci
nix develop --command make check
nix build --no-link
```

`tests/cli.rs` exercises the binary end to end, and unit tests include property-based invariant checks with `proptest`.

## Release

Maintainers publish a release from `master` with GitHub CLI using crates.io Trusted Publishing:

```sh
gh workflow run release.yml --repo conao3/rust-outbound-manifest --ref master -f version_bump=patch
```

Use `minor` or `major` for larger version bumps. The workflow lints and tests the workspace, updates Cargo and Nix versions, pushes the commit and annotated tag together, publishes the crate to crates.io, and creates a GitHub Release.

## License

Apache-2.0. See [LICENSE](LICENSE).
