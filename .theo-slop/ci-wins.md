# CI execution time

One opportunity in `.github/workflows/ci.yml` is reuse of Cargo build artifacts across runs. No workflow edits. WORKFLOW_ACTIONS_LOCK_NEEDED: no

## Local cache comparison

Codex Cloud Linux x86_64, Rust 1.96.0, locked dependencies already downloaded. One empty Cargo target directory followed by one unchanged rerun in that directory. Each wall time uses Python perf_counter_ns around a subprocess with captured output. Both passes use CARGO_BUILD_JOBS=2 and RUST_TEST_THREADS=2. All commands exit 0.

| Makefile command | Empty target (s) | Reused target (s) |
| --- | ---: | ---: |
| `cargo clippy --locked --all-targets -- -D warnings` | 24.696237059 | 0.256411346 |
| `cargo test --locked` | 29.126412365 | 3.355998352 |
| `cargo build --locked` | 6.133049518 | 0.104312893 |
| Total | 59.955698942 | 3.716722591 |

The observed difference is 56.239 seconds for an unchanged tree. This single local comparison excludes queue time, Nix setup, cache transfers and the release package build. Actual GitHub savings depend on invalidation and upload/restore time. Trial a CI-only cache keyed by runner OS, architecture, compiler, flake.lock and Cargo.lock. Measure net execution time on real PRs before adopting it. Keep release jobs isolated from PR build outputs.

## Workflow coverage

CI cancels superseded runs per ref and sets a 20-minute timeout. The manual release workflow serializes releases and sets job limits of 45, 10, 30 and 10 minutes. Neither workflow configures cross-run Cargo or project Nix store caching. Nix can still substitute upstream packages. Neither forces a single Nix job or installs tools via cargo install. All action references use version tags.

Keep the separate Nix package and Lean checks. The default Cargo build after tests incurs compilation in the empty target measurement. Release dry-run packaging and publication run under distinct permissions. No redundant build removal is justified by these measurements.
