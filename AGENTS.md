# AGENTS.md

Repository guidelines and invariants for AI agents and contributors working on `outbound-manifest`.

## Purpose and Approval Boundary

`outbound-manifest` validates, seals, and verifies external communications (email, Slack, Discord, social posts, and form submissions) on Unix targets (Linux and macOS). It never transmits messages itself.

- Never run `seal-manifest` unless a human user has explicitly approved the exact `ContentSha256` and draft content from `review-manifest`.
- Immediately before sending, run `verify-manifest` (optionally with `--expected-content-sha256`, `--max-approval-age-seconds`, and `--actual-body` / `--actual-body-file`) and pass the verified body bytes to the sender.

## Architecture and Modules

- `src/main.rs`: Clap CLI definitions, single-consumption stdin guard for `--actual-body-file -`, non-sensitive `--debug` diagnostics, and `BrokenPipe`-safe stdout handling.
- `src/grammar.rs`: AWS CLI style argument preprocessing (`file://` value expansion, inherited fd read for `file:///dev/stdin`, standalone `help` leaf translation, and single-consumption stdin tracking).
- `src/manifest.rs`: Schema-1 JSON model, metadata/recipient/body/placeholder validation, `---` preamble splitting (`split_body`), canonical SHA-256 digest computation (`CanonicalContent`), atomic persistence with permission preservation and parent directory `fsync`, and TOCTOU seal protection.
- `src/files.rs`: Unix regular-file enforcement (`O_NOFOLLOW | O_NONBLOCK` on open followed by clearing `O_NONBLOCK`), pre/post-read metadata stamp checks (`FileStamp`), streaming SHA-256 digests, and size caps (16 MiB inputs, 1 GiB attachments).
- `src/output.rs`: `json`, `text` (TSV or raw payload for `review-manifest` / `verify-manifest`), and `table` renderers with Unicode width alignment and control-character sanitization.
- `src/error.rs`: Exit-code mapping (`0` success, `252` CLI syntax/parameter error, `254` target/validation/verification failure, `255` unexpected internal error).

## Compatibility and Safety Invariants

- **Schema-1 Digest Compatibility**: Do not alter field order, field names, or serialization format of `CanonicalContent` / `CanonicalAttachment`, or the `---` preamble splitting semantics verified by `a_manifest_sealed_by_the_earlier_format_still_verifies` in `tests/cli.rs`, without an explicit schema bump approved by the user.
- **File Boundary Safety**: Every manifest, body file, and attachment must be a regular Unix file. Attachments must never alias each other, `body_file`, or `manifest_file` by `(dev, ino)`.
- **CLI Grammar**: Follow the AWS CLI style (`outbound-manifest [global options] manifest <subcommand> [--parameter value ...]`). Pass `--option=-value` for free-text values beginning with `-`.
- **Language and Typography**: Write all code, comments, tests, commit messages, and documentation in English (preserving only intentional specification fixtures such as `[要確認]`, wide-character alignment tests, and historical golden digest fixtures). Never introduce `U+30FB`, `U+00B7`, or `U+2014`.

## Verification Commands

Run all checks inside the Nix development environment (set `CARGO_BUILD_JOBS=4` on shared hosts):

```sh
nix fmt -- --ci
CARGO_BUILD_JOBS=4 nix develop --command make check
nix build --no-link
```

When committing, use concise English commit messages without `Co-authored-by` trailers.
