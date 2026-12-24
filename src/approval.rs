//! The approval record, the statement that identifies it, and its detached signature.

use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, PublicKey, SshSig};

use crate::{
    digest::Sha256Hex,
    error::{other, target, Result},
    files,
    rules::{is_effectively_empty, validate_single_line},
};

/// Namespace of `ssh-keygen -Y sign -n`, which keeps signatures made for other uses out.
pub const SIGNATURE_NAMESPACE: &str = "outbound-manifest";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    pub by: String,
    pub approved_at: DateTime<Utc>,
    pub note: String,
    pub content_sha256: String,
}

#[derive(Serialize)]
struct Statement<'a> {
    statement: &'static str,
    by: &'a str,
    approved_at: DateTime<Utc>,
    note: &'a str,
    content_sha256: &'a Sha256Hex,
}

impl Approval {
    /// Validates every field and returns the approved content digest.
    pub fn validate(&self) -> Result<Sha256Hex> {
        if is_effectively_empty(&self.by) || is_effectively_empty(&self.note) {
            return Err(target("approval approver and note must be non-empty"));
        }
        validate_single_line("approval.by", &self.by)?;
        validate_single_line("approval.note", &self.note)?;
        self.content_sha256
            .parse()
            .map_err(|_| target("approval content sha256 must be a 64-digit hexadecimal digest"))
    }

    /// One JSON line that covers every approval field. This is the text to sign.
    pub fn statement(&self) -> Result<String> {
        let mut line = serde_json::to_string(&Statement {
            statement: "outbound-manifest-approval-v1",
            by: &self.by,
            approved_at: self.approved_at,
            note: &self.note,
            content_sha256: &self.validate()?,
        })
        .map_err(|error| other(error.to_string()))?;
        line.push('\n');
        Ok(line)
    }

    pub fn id(&self) -> Result<Sha256Hex> {
        Ok(Sha256Hex::of(self.statement()?.as_bytes()))
    }
}

/// A detached SSH signature and the public keys trusted to approve.
#[derive(Clone, Copy, Debug)]
pub struct SignatureCheck<'a> {
    pub signature_file: &'a Path,
    pub trusted_keys_file: &'a Path,
}

impl SignatureCheck<'_> {
    /// Returns the fingerprint of the trusted key that signed the statement.
    pub(crate) fn verify(&self, statement: &str) -> Result<String> {
        let read = |path: &Path| {
            files::read_path(path)
                .and_then(files::utf8)
                .map_err(|error| target(format!("{}: {error}", path.display())))
        };
        let signature = SshSig::from_pem(read(self.signature_file)?).map_err(|error| {
            target(format!(
                "{}: invalid SSH signature: {error}",
                self.signature_file.display()
            ))
        })?;
        let keys = read(self.trusted_keys_file)?
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                PublicKey::from_openssh(line).map_err(|error| {
                    target(format!(
                        "{}: invalid OpenSSH public key: {error}",
                        self.trusted_keys_file.display()
                    ))
                })
            })
            .collect::<Result<Vec<_>>>()?;
        keys.iter()
            .find(|key| {
                key.verify(SIGNATURE_NAMESPACE, statement.as_bytes(), &signature)
                    .is_ok()
            })
            .map(|key| key.fingerprint(HashAlg::Sha256).to_string())
            .ok_or_else(|| {
                target("approval signature is not valid for this approval under any trusted key")
            })
    }
}
