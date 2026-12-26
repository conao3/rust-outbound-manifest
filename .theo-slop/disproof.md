# Stage 2 independent review

Pinned audit 686b23461e1ee05381fc1d53a7fe495391964d90

4 survived, 5 disproved, 0 vetoed. WORKFLOW_ACTIONS_LOCK_NEEDED: no

Static review of the pinned tree. Neither Cargo nor Nix was available. No Rust tests rerun. Disproved includes true observations that fail the action threshold.

Preserve every public symbol, CLI contract, schema fixture and approval statement byte. No victim sleeps found in src or tests. No production, test or workflow edits.

## S01 (survived) Ledger writes can exceed the read limit

src/ledger.rs:74,138-145

src/files.rs:39-51 accepts exactly 16,777,216 bytes. A valid approved entry padded with JSON spaces before LF to this size passes ledger::open. consume for that unused ID returns Pending. commit appends a nonempty used record plus LF without a size check. The next open fails before parsing. approve has the same defect. Existing ledger tests cover replay and damage, while tests/cli.rs:1463 checks a two-line ledger. Check the exact serialized line including LF under lock during preparation, before manifest save or export staging (src/manifest.rs:769-777,903-914). Test both events at projected limit and limit plus one, including unchanged files on rejection.

## S02 (disproved) Three identical path error helpers

src/export.rs:30, src/ledger.rs:43, src/manifest.rs:295

All three private helpers are live. Each converts a path and displayable cause to a target error (254). Export creation, locked ledger reads and manifest persistence all need that context. Sharing one formatting expression changes imports and callers without fixing any divergence. Keep the path prefix relied on by tests/cli.rs:1478.

## S03 (disproved) Approval report serializes the statement twice

src/manifest.rs:841-842, src/approval.rs:63-65

Approval::id does serialize the same validated statement again. The immutable fields and final LF agree on both calls. The ID also serves ledger approval at src/manifest.rs:772. Verification uses both report fields at lines 898-905, and tests/cli.rs:1561 signs the exact text output. No mismatch or measured 1.5x improvement supports changing this byte-sensitive path. The Markdown benchmark measures a different operation.

## S04 (disproved) Single-use to_value wrapper

src/main.rs:211-217

The private helper maps serde_json errors to Other (255). Its one caller, response, serves all seven commands in src/main.rs:270-345. Inlining moves a live conversion and its error handling without removing work or correcting behavior.

## S05 (survived) Two identical TODO fixtures

src/manifest.rs:1195,1273

Both tests overwrite body.md with the same Hello TODO line and run the same load and check helpers. error_message only extracts the diagnostic. Assert both the unresolved placeholder substring and exit code 254 on one error. This removes one temporary fixture, including attachment hashing and file and directory syncs (src/manifest.rs:1001,1024,1062-1087), without dropping either contract.

## S06 (survived) Repeated leaf help process

tests/cli.rs:182-189

run launches a fresh process (tests/cli.rs:5-11). The loop and final call use identical leaf arguments and working directory, with no intervening change. Both take the standalone help rewrite in src/grammar.rs:160-164. Check --approval-note on the loop's leaf output and retain status and Usage checks for all three levels. This reduces launches from four to three.

## S07 (disproved) Socket success status checked twice

tests/cli.rs:13-21,554-555,607-608

json checks the same status with stderr context. The explicit assertions are redundant, but deleting them only saves two integer checks. Both distinct socket inputs, process launches, JSON parses and ActualBodyVerified checks remain necessary. This is low-signal cleanup.

## S08 (survived) Wide character alignment can pass with no rows

src/output.rs:244-249

The width assertion passes for zero or one line. More importantly, skipping the row loop at src/output.rs:178-188 still leaves equal-width borders and a title satisfying the property test's three-line minimum. The CLI table test at tests/cli.rs:875 checks other values. Require the wide sample and ab on distinct data lines in order before comparing all display widths.

## S09 (disproved) Comments restate the adjacent fixtures and assertions

src/manifest.rs:1470,1477

The comments label separate cases in a multi-case test that mutates and restores shared files. The assertions already specify both errors, but deleting the labels only changes navigation. Keep the separator whitespace explanation as well.

## Performance and CI

Recalculation from the 12 pairs in 10wh.md gives 1.583251x geometric mean and 1.298362x lower 95% bound, below 1.5x. The local warm target comparison in ci-wins.md excludes CI transfers and invalidation. Neither supports a change. Baseline runs establish no comparative speedup.
