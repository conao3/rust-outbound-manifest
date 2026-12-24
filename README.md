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
# REVIEWED_SHA256 is the ContentSha256 that the approved review showed.
outbound-manifest manifest seal-manifest \
  --manifest-file .claude-dev/task/outbound.json \
  --expected-content-sha256 "$REVIEWED_SHA256" \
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
Every command uses only the text below that line. All line breaks right below the separator are removed too, so a body cannot start with a blank line.
`ExcludedBytes`, also shown in the review, counts the bytes of the file that are not part of the body. Check it when the message itself contains a `---` line, because everything above the first one is excluded.
A file whose first line is `---` is rejected, because YAML front matter would otherwise become the body.
Editing the preamble after approval leaves the digest unchanged. Editing the body fails verification.
Without a separator, the entire file is the body.

```markdown
- Recipient: person@example.com
- Source: incoming email (thread subject)

---
Write the message to send here.
```

## Checks

`check-manifest` rejects empty or BOM/zero-width-only bodies, control or bidirectional spoofing characters, unknown manifest fields, invalid or duplicate recipients, paths outside the manifest directory, empty or missing attachments, attachments aliasing `body_file` or `manifest_file`, changed attachment digests, and placeholders (`TODO`, `TBD`, `FIXME`, `{{`, `}}`, `<insert...>`, `[要確認]`) across `context`, recipients, `subject`, and `body`.
When a message contains such a marker on purpose, list it in `create-manifest --allow-placeholders`, for example `--allow-placeholders '{{' '}}'`. The review shows the allowed markers. They are not part of `ContentSha256`.
`SealMatchesContent` is `null` without an approval and `false` when the content changed after it. `Sealed` in `check-manifest` and `review-manifest` is `true` only when a valid approval matches the current `ContentSha256`. Changes to recipients, subject, body, attachments, or context flip `Sealed` to `false` and cause `verify-manifest` to fail with exit code `254`.

> [!IMPORTANT]
> Sealing records approval. Agents must obtain explicit user approval before running `seal-manifest`.

### Recipient formats

Email needs at least one `--to` recipient. Other channels accept a manifest without recipients, where `context` names the destination.

| channel | recipient |
|---|---|
| `email` | `person@example.com` or `Alice <person@example.com>`. The name may not contain quotes, `@`, or list separators. Duplicates are found by address. |
| `slack` | `#channel`, `@user`, or a Slack ID such as `C0123ABCD` |
| `discord` | `#channel`, `@user`, or a numeric Discord ID |
| `social` | `@account` or an `http(s)` URL |
| `form` | an `http(s)` URL |

### Pin the reviewed digest and limit approval age

Save the review's JSON `ContentSha256` at approval time in a trusted place separate from the editable manifest. `seal-manifest` requires it, so a draft that changed between review and approval is not sealed. The same option in `verify-manifest` checks against that separately held digest as well as the seal in the manifest.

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

`seal-manifest` rejects an `--approved-at` in the future and replaces an existing approval only with `--reseal`. Both options of `verify-manifest` are opt-in. The age check takes a positive integer and rejects expired approvals and timestamps in the future relative to the verifier's clock.

### Compare the final payload

`--actual-body` and `--actual-body-file` require the approved bytes. When only the trailing line breaks differ, the error says so, and `--ignore-trailing-newlines` accepts that difference. `ActualBodyExact` is then `false`.

### Authenticate approvals and limit them to one use

A seal alone is plain JSON: anyone who can write the manifest can write an approval. Three opt-in measures cover this.

**Signature.** The approver signs the approval statement, which covers the approver, time, note, and content digest, with an Ed25519 SSH key. Keep the private key out of reach of the agent, and the trusted public keys out of its write access. A trusted keys file has one OpenSSH public key per line.

```sh
outbound-manifest manifest describe-approval --manifest-file outbound.json --output text |
  ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n outbound-manifest > approval.sig

outbound-manifest manifest verify-manifest \
  --manifest-file outbound.json \
  --signature-file approval.sig \
  --trusted-keys-file approvers.pub
```

**Ledger.** `seal-manifest --ledger-file` appends the approval to a JSON Lines file, and `verify-manifest --ledger-file` accepts only a recorded approval and records its use, so a second verification fails. Run it once, right before sending: the approval stays used even if sending fails. Keep the ledger outside the reach of whoever edits the manifest. It works on a file with the append-only attribute. A manifest that was sealed without the ledger needs `--reseal`.

**Export.** `verify-manifest --export-dir` creates a new directory with `body.txt` and `attachments/<number>/<file name>`, whose bytes are checked against the approved digests while they are copied. Send these copies instead of reading the original paths again.

### Local file safety

Creation validates the draft before publishing a manifest and does not replace an existing path. Sealing preserves file permissions, detects concurrent edits to the manifest file before replacing it, and syncs the parent directory. Review and verification return the body bytes from the same read used to calculate the digest. Attachments are streamed, and duplicate inodes or attachments aliasing `body_file` or `manifest_file` are rejected. File reads are limited to 16 MiB for inputs and `file://` arguments, and to 1 GiB per attachment. Use regular Unix files: the final path component may not be a symlink or special file. Stdin forms may be consumed at most once per command.

`body_file` and attachments must be relative paths inside the manifest directory. Absolute paths, `..`, and symlinked directories are rejected unless `--allow-outside-paths` is given. The option is not stored in the manifest, so every command that reads such a manifest needs it.

## Commands

Use the AWS CLI command structure `outbound-manifest [global options] <command> <subcommand> [--parameter value ...]`.

| subcommand | parameters | output |
|---|---|---|
| `manifest create-manifest` | `--manifest-file` `--channel email\|slack\|discord\|social\|form` `--context` `--body-file` (required), `--to` `--cc` `--bcc` `--attachments` `--allow-placeholders` (space-separated lists), `--subject` (required for email) | `ManifestFile` `Channel` `Context` `Recipients` `BodyBytes` `BodySha256` `ExcludedBytes` `Attachments` `ContentSha256` `Sealed` `SealMatchesContent` |
| `manifest check-manifest` | `--manifest-file` (required) | Same as `create-manifest` |
| `manifest refresh-manifest` | `--manifest-file` (required). Records the current attachment digests, only in a manifest without an approval. | Same as `create-manifest` |
| `manifest review-manifest` | `--manifest-file` (required) | `ManifestFile` `Channel` `Context` `To` `Cc` `Bcc` `Subject` `AllowPlaceholders` `BodyFile` `ExcludedBytes` `Attachments` `Body` `ContentSha256` `Sealed` `SealMatchesContent`. Use `--output text` for Markdown. |
| `manifest seal-manifest` | `--manifest-file` `--approval-note` `--expected-content-sha256` (required), `--approved-by` (default `user`), `--approved-at` (RFC 3339, defaults to now), `--reseal` `--ledger-file` (optional) | `ManifestFile` `ApprovedBy` `ApprovedAt` `ApprovalNote` `ContentSha256` `ApprovalId` `ApprovalStatement` |
| `manifest describe-approval` | `--manifest-file` (required) | Same as `seal-manifest`. Use `--output text` for the exact statement to sign. |
| `manifest verify-manifest` | `--manifest-file` (required), `--actual-body` / `--actual-body-file` (optional, use `-` for stdin), `--ignore-trailing-newlines` (with an actual body), `--expected-content-sha256` `--ledger-file` `--export-dir` (optional), `--signature-file` with `--trusted-keys-file` (optional), `--max-approval-age-seconds` (optional, positive integer) | `ManifestFile` `Channel` `Context` `To` `Cc` `Bcc` `Subject` `Recipients` `BodyBytes` `BodySha256` `Body` `Attachments` `ContentSha256` `Sealed` `ApprovedBy` `ApprovedAt` `ApprovalNote` `ApprovalAgeSeconds` `ApprovalId` `ActualBodyVerified` `ActualBodyExact` `SignatureVerified` `SignerFingerprint` `LedgerRecorded` `ExportedBodyFile` `ExportedAttachments`. Use `--output text` for the approved body without the preamble. |

- Supported platforms: Unix (Linux and macOS).
- Body and attachment paths resolve relative to the manifest directory. Every subcommand accepts `--allow-outside-paths`.
- The free-text options are `--context`, `--subject`, `--approval-note`, and `--actual-body`. Their values may start with `-`, as in `--subject -10%`. Use `--subject=--output` when the value is also the name of an option.
- Only the free-text options read a value from a file, as in `--context file://context.txt` (or `file:///dev/stdin` once per command). Recipients, paths, and digests are used literally.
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

## Rust library

The `outbound_manifest` crate exposes the same checks to other Rust programs. Each state is a type, so the approved body is reachable only through a successful verification:

```rust
use outbound_manifest::manifest::{Draft, PathPolicy, VerifyOptions};

let verified = Draft::load("outbound.json".as_ref(), PathPolicy::ManifestDirectory)?
    .check()?
    .into_sealed()?
    .verify(VerifyOptions::default())?;
send(verified.body());
```

## Development

The flake provides the development shell, formatter, and package build. Run the unified verification suite locally:

```sh
nix fmt -- --ci
nix develop --command make check
nix build --no-link
nix build --no-link .#checks.x86_64-linux.lean
```

`tests/cli.rs` exercises the binary end to end, and unit tests include property-based invariant checks with `proptest`. `lean/OutboundManifest.lean` models body splitting, placeholders, email addresses, approval age, and the seal decision in Lean 4 and proves invariants of the model. It is not generated from the Rust code; shared example cases for the first three connect them. On Apple silicon, use `aarch64-darwin` in the last command.

## Release

Maintainers publish a release from `master` with GitHub CLI using crates.io Trusted Publishing:

```sh
gh workflow run release.yml --repo conao3/rust-outbound-manifest --ref master -f version_bump=patch
```

Use `minor` or `major` for larger version bumps. The workflow lints and tests the workspace, updates Cargo and Nix versions, pushes the commit and annotated tag together, publishes the crate to crates.io, and creates a GitHub Release.

## License

Apache-2.0. See [LICENSE](LICENSE).
