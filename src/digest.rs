use std::{fmt, str::FromStr};

use serde::Serialize;
use sha2::{Digest, Sha256};

/// A SHA-256 digest held as 64 lowercase hexadecimal digits.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct Sha256Hex(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseSha256Error;

impl fmt::Display for ParseSha256Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("expected a 64-digit hexadecimal SHA-256 digest")
    }
}

impl std::error::Error for ParseSha256Error {}

impl Sha256Hex {
    pub fn of(bytes: &[u8]) -> Self {
        Self::finish(Sha256::new_with_prefix(bytes))
    }

    pub(crate) fn finish(hash: Sha256) -> Self {
        Self(hex::encode(hash.finalize()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Sha256Hex {
    type Err = ParseSha256Error;

    /// Accepts either letter case and normalizes to lowercase.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            Ok(Self(value.to_ascii_lowercase()))
        } else {
            Err(ParseSha256Error)
        }
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_normalizes_case_and_rejects_other_shapes() {
        let digest = Sha256Hex::of(b"abc");
        assert_eq!(
            digest.as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest.as_str().to_ascii_uppercase().parse::<Sha256Hex>(),
            Ok(digest)
        );
        for bad in ["", "abc", &"g".repeat(64), &"0".repeat(65)] {
            assert_eq!(bad.parse::<Sha256Hex>(), Err(ParseSha256Error), "{bad}");
        }
    }
}
