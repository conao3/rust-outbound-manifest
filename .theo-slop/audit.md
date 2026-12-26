# Stage 1 audit

Base `7c9b5154fe00d4484e888dbd02461725f7ba069c`. Full review of all 14 source and test files listed in `audit.json`. All nine findings require independent verification before changes. A temporary Rust unit test reproduces S01 in a separate copy. It pads a valid JSON entry with spaces before its newline to exactly 16 MiB, appends a distinct approval successfully, then observes a 16777216-byte limit error on consume.

No wholly infallible test identified.
No dead legacy path identified. The historical schema fixture tests compatibility.
No fixed sleeps or victim sleeps found.

## S01  Ledger writes can exceed the read limit

bug | `src/ledger.rs:74,138-145`

A valid ledger at 16 MiB passes read_bounded. Appending a nonempty JSON line succeeds, but the next open rejects the entire ledger. Check projected size under the lock before any dependent write. Test the exact limit and one byte over.

## S02  Three identical path error helpers

duplicate logic | `src/export.rs:30, src/ledger.rs:43, src/manifest.rs:295`

Each formats the path and error into a target error. A crate-private helper can preserve the same display string and exit code 254.

## S03  Approval report serializes the statement twice

duplicate work | `src/manifest.rs:841-842, src/approval.rs:63-65`

Approval::id calls statement, then the report requests the same statement again. Compute the ID from the exact returned bytes including the final newline. Keep the standalone ID operation for ledger callers.

## S04  Single-use to_value wrapper

wrapper | `src/main.rs:211-217`

Only response calls this private helper. The conversion and error mapping fit directly in the value initializer.

## S05  Two identical TODO fixtures

test overlap | `src/manifest.rs:1195,1273`

Both write the same body and check the same draft failure. A combined test must assert both the diagnostic and exit code 254.

## S06  Repeated leaf help process

test overlap | `tests/cli.rs:182-189`

The loop already captures seal-manifest help. Check the approval-note option on that output while retaining usage and status checks at every level.

## S07  Socket success status checked twice

redundant assertion | `tests/cli.rs:13-21,554-555,607-608`

Both stdin cases assert status zero immediately before json checks it with stderr context. Keep the parsed ActualBodyVerified checks.

## S08  Wide character alignment can pass with no rows

weak assertion | `src/output.rs:244-249`

windows(2).all is true for zero or one line. Assert that both sample lines appear before comparing widths. The property test checks a minimum height independently.

## S09  Comments restate the adjacent fixtures and assertions

repetitive comment | `src/manifest.rs:1470,1477`

The empty attachment and schema 2 cases each spell out the input and expected 254 in code. Preserve the separate explanation of separator whitespace.
