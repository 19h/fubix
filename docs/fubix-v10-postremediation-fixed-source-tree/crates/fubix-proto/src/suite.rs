//! Versioned algorithm suites.
//!
//! `R-CRYPTO-02` requires that the algorithm identifier and protocol version be
//! *authenticated*, not merely configured. Every encrypted object binds its suite
//! in associated data and every signed object includes it in the signed bytes, so
//! a downgrade from a hybrid suite to a classical one is a detectable forgery
//! rather than a silent negotiation.
//!
//! Adding a suite is an additive change: a new discriminant, a new mapping, and a
//! new row in the compatibility table. Nothing in the object schemas changes.

use core::fmt;

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::hpke::KemId;

/// The protocol version implemented by this crate.
pub const PROTOCOL_VERSION: u16 = 10;

/// An algorithm suite identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum Suite {
    /// Classical suite: `DHKEM(X25519, HKDF-SHA256)`, HKDF-SHA-256,
    /// XChaCha20-Poly1305, Ed25519, BLAKE3.
    ///
    /// The protocol v10 default. Post-quantum confidentiality is *not* claimed.
    #[default]
    Classical = 1,

    /// Hybrid suite: identical to [`Suite::Classical`] except that Grant delivery
    /// uses the `X-Wing` KEM (X25519 + ML-KEM-768).
    ///
    /// Selected per deployment for long-lived Grant envelopes, where assumption
    /// `A-20` — captured ciphertext outliving server expiry — motivates
    /// resistance to harvest-now-decrypt-later. Signatures remain Ed25519: a
    /// signature only needs to be unforgeable *while it is being relied on*, so
    /// ML-DSA buys nothing here and costs several kilobytes per revision.
    Hybrid = 2,
}

impl Suite {
    /// The wire code point.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Parses a wire code point.
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::Classical),
            2 => Some(Self::Hybrid),
            _ => None,
        }
    }

    /// The KEM used for Grant delivery under this suite.
    pub const fn kem(self) -> KemId {
        match self {
            Self::Classical => KemId::X25519HkdfSha256,
            Self::Hybrid => KemId::XWing,
        }
    }

    /// Whether Grant delivery under this suite resists a future quantum adversary.
    pub const fn is_post_quantum(self) -> bool {
        self.kem().is_post_quantum()
    }

    /// A short human-facing name, as shown in the security-state panel.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::Hybrid => "hybrid-pq",
        }
    }

    /// Every suite this build implements.
    pub const ALL: &'static [Self] = &[Self::Classical, Self::Hybrid];
}

impl fmt::Display for Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Encode for Suite {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(u64::from(self.code()));
    }
}

impl Decode for Suite {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let code = reader.u16()?;
        Self::from_code(code).ok_or(codec::CodecError::Invalid("unsupported algorithm suite"))
    }
}

/// The `(version, suite)` pair carried by every protocol object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Version {
    /// Protocol version.
    pub protocol: u16,
    /// Algorithm suite.
    pub suite: Suite,
}

impl Version {
    /// The version this build produces.
    pub const CURRENT: Self = Self {
        protocol: PROTOCOL_VERSION,
        suite: Suite::Classical,
    };

    /// The current protocol version with an explicit suite.
    pub const fn with_suite(suite: Suite) -> Self {
        Self {
            protocol: PROTOCOL_VERSION,
            suite,
        }
    }

    /// Whether this build can process objects at this version.
    pub const fn is_supported(self) -> bool {
        self.protocol == PROTOCOL_VERSION
    }
}

impl Default for Version {
    fn default() -> Self {
        Self::CURRENT
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}/{}", self.protocol, self.suite)
    }
}

impl Encode for Version {
    fn encode(&self, writer: &mut Writer) {
        let mut map = writer.map(2);
        map.key(1).uint(u64::from(self.protocol));
        map.key(2).uint(u64::from(self.suite.code()));
        map.finish();
    }
}

impl Decode for Version {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let mut map = reader.map()?;
        let protocol = map.key(1)?.u16()?;
        let suite = Suite::decode(map.key(2)?)?;
        map.end()?;
        if protocol != PROTOCOL_VERSION {
            return Err(codec::CodecError::Invalid("unsupported protocol version"));
        }
        Ok(Self { protocol, suite })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_points_round_trip() {
        for suite in Suite::ALL {
            assert_eq!(Suite::from_code(suite.code()), Some(*suite));
            assert_eq!(
                Suite::from_canonical(&suite.to_canonical()).unwrap(),
                *suite
            );
        }
        assert_eq!(Suite::from_code(0), None);
        assert_eq!(Suite::from_code(999), None);
    }

    #[test]
    fn unknown_suites_are_rejected_rather_than_ignored() {
        let mut writer = Writer::new();
        writer.uint(7);
        assert!(Suite::from_canonical(&writer.into_vec()).is_err());
    }

    #[test]
    fn a_version_from_another_protocol_is_rejected() {
        let mut writer = Writer::new();
        let mut map = writer.map(2);
        map.key(1).uint(2);
        map.key(2).uint(1);
        map.finish();
        assert!(Version::from_canonical(&writer.into_vec()).is_err());
    }

    #[test]
    fn hybrid_selects_the_post_quantum_kem() {
        assert!(!Suite::Classical.is_post_quantum());
        assert!(Suite::Hybrid.is_post_quantum());
        assert_eq!(Suite::Hybrid.kem(), KemId::XWing);
    }

    #[test]
    fn versions_round_trip() {
        for suite in Suite::ALL {
            let version = Version::with_suite(*suite);
            assert_eq!(
                Version::from_canonical(&version.to_canonical()).unwrap(),
                version
            );
            assert!(version.is_supported());
        }
    }
}
