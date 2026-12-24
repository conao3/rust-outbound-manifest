# AGENTS.md

Repository guidelines and invariants for AI agents and contributors working on `outbound-manifest`.

## Purpose and Approval Boundary

`outbound-manifest` validates, seals, and verifies external communications (email, Slack, Discord, social posts, and form submissions) on Unix targets (Linux and macOS). It never transmits messages itself.

- Never run `seal-manifest` unless a human user has explicitly approved the exact `ContentSha256` and draft content from `review-manifest`.
- Immediately before sending, run `verify-manifest` (optionally with `--expected-content-sha256`, `--max-approval-age-seconds`, `--actual-body` / `--actual-body-file`, `--signature-file` with `--trusted-keys-file`, `--ledger-file`, and `--export-dir`) and pass the verified body bytes to the sender.
- Never pass `--reseal` or `--allow-outside-paths` unless the user approved that replacement or those paths.

## Architecture and Modules

- `src/lib.rs`: Library crate root. `main.rs`, `grammar.rs`, and `output.rs` belong to the binary crate and use the library's public API.
- `src/main.rs`: Clap CLI definitions, `--actual-body-file -` input, non-sensitive `--debug` diagnostics, and `BrokenPipe`-safe stdout handling.
- `src/grammar.rs`: AWS CLI style argument preprocessing (`file://` expansion and hyphen-leading values for `FREE_TEXT_OPTIONS` only, inherited fd read for `file:///dev/stdin`, standalone `help` leaf translation, and single-consumption stdin tracking).
- `src/manifest.rs`: Schema-1 JSON model, the `Draft` -> `Checked` -> `Sealed` -> `Verified` states, reports, canonical SHA-256 digest computation (`CanonicalContent`), atomic persistence with permission preservation and parent directory `fsync`, and TOCTOU seal protection.
- `src/rules.rs`: Pure rules without file access or clocks: characters, recipients per channel, placeholders, approval age, and `---` preamble splitting (`split_body`).
- `src/digest.rs`: `Sha256Hex`, a validated lowercase digest.
- `src/approval.rs`: Approval record, signed approval statement, and SSH signature verification.
- `src/ledger.rs`: Locked, append-only JSON Lines ledger of recorded and used approvals.
- `src/export.rs`: Staged copies of the verified body and attachments for `--export-dir`.
- `lean/OutboundManifest.lean`: Lean 4 model and proofs of the pure rules. Change it together with `src/rules.rs` and the seal conditions.
- `src/files.rs`: `openat`-based containment in the manifest directory (`open_beneath`), Unix regular-file enforcement (`O_NOFOLLOW | O_NONBLOCK` on open followed by clearing `O_NONBLOCK`), pre/post-read metadata stamp checks (`FileStamp`), streaming SHA-256 digests, and size caps (16 MiB inputs, 1 GiB attachments).
- `src/output.rs`: `json`, `text` (TSV or raw payload for `review-manifest` / `verify-manifest` / `describe-approval`), and `table` renderers with Unicode width alignment and control-character sanitization.
- `src/error.rs`: Exit-code mapping (`0` success, `252` CLI syntax/parameter error, `254` target/validation/verification failure, `255` unexpected internal error).

## Compatibility and Safety Invariants

- **Schema-1 Digest Compatibility**: Do not alter field order, field names, or serialization format of `CanonicalContent` / `CanonicalAttachment`, or the `---` preamble splitting semantics verified by `a_manifest_sealed_by_the_earlier_format_still_verifies` in `tests/cli.rs`, without an explicit schema bump approved by the user.
- **File Boundary Safety**: Every manifest, body file, and attachment must be a regular Unix file. Attachments must never alias each other, `body_file`, or `manifest_file` by `(dev, ino)`. Body and attachment paths stay inside the manifest directory unless `--allow-outside-paths` is given.
- **Approval Statement Compatibility**: Existing signatures and ledger entries depend on the exact bytes of `Statement` in `src/approval.rs`. Changing them requires a new `statement` version name.
- **Review Integrity**: `review-manifest --output text` renders the body last, in a fence longer than any backtick run in it. Metadata values are single-line.
- **CLI Grammar**: Follow the AWS CLI style (`outbound-manifest [global options] manifest <subcommand> [--parameter value ...]`). Only free-text options expand `file://`; recipients, paths, and digests are literal.
- **Language and Typography**: Write all code, comments, tests, commit messages, and documentation in English (preserving only intentional specification fixtures such as `[要確認]`, wide-character alignment tests, and historical golden digest fixtures). Never introduce `U+30FB`, `U+00B7`, or `U+2014`.

## Verification Commands

Run all checks inside the Nix development environment (set `CARGO_BUILD_JOBS=4` on shared hosts):

```sh
nix fmt -- --ci
CARGO_BUILD_JOBS=4 nix develop --command make check
nix build --no-link
nix build --no-link .#checks.x86_64-linux.lean
```

When committing, use concise English commit messages without `Co-authored-by` trailers.
