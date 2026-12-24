//! Validate, seal, and verify outbound-message manifests.
//!
//! A manifest moves through one type per state, so a caller cannot reach the
//! approved bytes without passing every check on the way:
//!
//! ```text
//! Draft --check--> Checked --seal / into_sealed--> Sealed --verify--> Verified
//! ```
//!
//! Every state after [`manifest::Draft`] works on the bytes read by the check.
//! Load a new `Draft` right before sending.
//!
//! ```no_run
//! use outbound_manifest::manifest::{Draft, PathPolicy, VerifyOptions};
//!
//! # fn main() -> outbound_manifest::error::Result<()> {
//! let verified = Draft::load("outbound.json".as_ref(), PathPolicy::ManifestDirectory)?
//!     .check()?
//!     .into_sealed()?
//!     .verify(VerifyOptions::default())?;
//! println!("{}", verified.body());
//! # Ok(())
//! # }
//! ```

pub mod approval;
pub mod digest;
pub mod error;
mod export;
pub mod files;
mod ledger;
pub mod manifest;
pub mod rules;
