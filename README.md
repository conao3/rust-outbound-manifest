<p align="center"><img src="docs/assets/banner.png" alt="outbound-manifest: approval-sealed manifests for validating outbound messages and attachments before sending" width="880"></p>
<p align="center"><strong>Seal the message you approved, and catch any change to it before you send</strong></p>
<p align="center"><a href="https://crates.io/crates/outbound-manifest"><img src="https://img.shields.io/crates/v/outbound-manifest" alt="crates.io"></a> <a href="https://github.com/conao3/rust-outbound-manifest/actions/workflows/ci.yml"><img src="https://github.com/conao3/rust-outbound-manifest/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI"></a> <a href="LICENSE"><img src="https://img.shields.io/github/license/conao3/rust-outbound-manifest" alt="License: Apache-2.0"></a> <a href="https://github.com/conao3/rust-outbound-manifest/stargazers"><img src="https://img.shields.io/github/stars/conao3/rust-outbound-manifest?style=flat" alt="GitHub stars"></a></p>
<p align="center"><a href="#quick-start">Quick start</a> | <a href="#workflow">Workflow</a> | <a href="#documentation">Documentation</a> | <a href="#license">License</a></p>
<h1>outbound-manifest</h1>

Outbound emails, release notes, and agent-drafted messages frequently change between review and delivery, allowing stray `TODO` markers, unresolved template variables, review preambles, or unapproved attachments to slip through. `outbound-manifest` records SHA-256 digests of the approved body and every attachment in a manifest file and validates them immediately before dispatch. It emits only the verified message body and leaves network delivery to your existing mail or messaging tool.

## Quick start

Supported on Unix, Linux, and macOS.

```bash
# Install from crates.io (0.2.1)
cargo install outbound-manifest

# Or install with Nix
nix profile install github:conao3/rust-outbound-manifest
```

Seal a reviewed draft and verify it before handing it off to a sender:

```bash
# 1. Seal the approved body and attachments into a manifest
outbound-manifest manifest create-manifest --help

# 2. Inspect the sealed manifest before approval
outbound-manifest manifest review-manifest --help

# 3. Verify digests and emit the clean body right before sending
outbound-manifest manifest check-manifest --help
```

## Workflow

| Command | Purpose |
| --- | --- |
| `outbound-manifest manifest create-manifest` | Hashes the message body and attachments (SHA-256) into a new approval manifest |
| `outbound-manifest manifest review-manifest` | Displays the sealed manifest contents and attachment digests for human inspection |
| `outbound-manifest manifest check-manifest` | Verifies body and attachment digests against the manifest and prints the verified body |
| `outbound-manifest manifest refresh-manifest` | Updates an existing manifest after an intentional revision for re-approval |

Before emitting the body, `check-manifest` blocks delivery when it detects:

```text
FAIL  body digest mismatch (file modified after approval)
FAIL  unresolved placeholder detected: {{recipient_name}}
FAIL  unresolved marker detected: TODO
FAIL  review preamble detected in outbound body
FAIL  unapproved attachment not listed in manifest: invoice-v2.pdf
```

## Documentation

- [docs/reference.md](docs/reference.md): Full CLI arguments, manifest format, validation checks, exit codes, and integration patterns.
- [crates.io/crates/outbound-manifest](https://crates.io/crates/outbound-manifest): Published crate releases (`0.2.1`).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright `conao3`.
