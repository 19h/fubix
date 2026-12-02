//! Opaque protocol identifiers.
//!
//! Every identifier is a fixed-size random or derived byte string in its own
//! newtype. The types are not interchangeable, which is the point: a `Locator` is
//! a server-visible access handle, a `GrantId` is a revocation key, and a
//! `RevisionId` is a client-side DAG label. Passing one where another is expected
//! would in several cases leak the very linkage the identity model exists to
//! prevent, so the compiler is made to care.
//!
//! Identifiers are rendered for humans in unpadded, uppercase RFC 4648 base32
//! (no `0`/`1`/`8`/`9` ambiguity in the alphabet's letter range and no
//! case-sensitivity hazard when transcribed or spoken).

use core::fmt;

use data_encoding::BASE32_NOPAD;
use subtle::ConstantTimeEq;

use crate::codec::{self, Decode, Encode, Reader, Writer};
use crate::crypto::{RandomError, random_array};

macro_rules! opaque_id {
    ($(#[$meta:meta])* $name:ident, $len:literal) => {
        opaque_id!(@body $(#[$meta])* $name, $len);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.to_base32())
            }
        }
    };
    ($(#[$meta:meta])* redacted $name:ident, $len:literal) => {
        opaque_id!(@body $(#[$meta])* $name, $len);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({}..)"), self.short())
            }
        }
    };
    (@body $(#[$meta:meta])* $name:ident, $len:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Length of this identifier in bytes.
            pub const LEN: usize = $len;

            /// Wraps raw identifier bytes.
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Returns the raw identifier bytes.
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Returns the raw identifier bytes by value.
            pub const fn to_bytes(self) -> [u8; $len] {
                self.0
            }

            /// Generates a fresh identifier from the operating-system CSPRNG.
            pub fn random() -> Result<Self, RandomError> {
                random_array::<$len>().map(Self)
            }

            /// Attempts to wrap a slice of exactly `LEN` bytes.
            pub fn from_slice(bytes: &[u8]) -> Option<Self> {
                <[u8; $len]>::try_from(bytes).ok().map(Self)
            }

            /// Renders the identifier in unpadded uppercase base32.
            pub fn to_base32(self) -> String {
                BASE32_NOPAD.encode(&self.0)
            }

            /// Parses an identifier from its base32 rendering, case-insensitively.
            pub fn from_base32(text: &str) -> Option<Self> {
                let normalized = text.trim().to_ascii_uppercase();
                let bytes = BASE32_NOPAD.decode(normalized.as_bytes()).ok()?;
                Self::from_slice(&bytes)
            }

            /// A short prefix suitable for display in a dense list.
            pub fn short(self) -> String {
                self.to_base32().chars().take(10).collect()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_base32())
            }
        }

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> subtle::Choice {
                self.0.ct_eq(&other.0)
            }
        }

        impl Encode for $name {
            fn encode(&self, writer: &mut Writer) {
                writer.bytes(&self.0);
            }
        }

        impl Decode for $name {
            fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
                reader.byte_array::<$len>().map(Self)
            }
        }

        impl From<[u8; $len]> for $name {
            fn from(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }
        }
    };
}

opaque_id! {
    /// A server-visible object address.
    ///
    /// A locator is not a decryption key, but it is a stable access and existence
    /// handle, which is why §6.2.21 keeps it out of request paths, query strings,
    /// metric labels, and trace attributes. It travels only inside padded request
    /// bodies.
    redacted Locator, 32
}

opaque_id! {
    /// The per-Drop scope nonce, written `D` in §12.
    ///
    /// Every per-Drop key — Persona, content root, authorization — descends from
    /// the root hierarchy through this value, so two Drops share no key material
    /// and expose no common public value to the server (`R-ID-02`).
    DropScope, 16
}

opaque_id! {
    /// Identifies one revision within a Drop's DAG.
    RevisionId, 16
}

opaque_id! {
    /// Identifies one visibility event.
    EventId, 16
}

opaque_id! {
    /// Identifies a Grant, and is the handle through which it is revoked.
    GrantId, 16
}

opaque_id! {
    /// Identifies a one-time invitation.
    InvitationId, 16
}

opaque_id! {
    /// A single-use request nonce, providing replay detection and idempotency.
    RequestNonce, 16
}

opaque_id! {
    /// A client-chosen stable operation identifier for journalled multi-step work.
    OperationId, 16
}

/// The Grant identifier reserved for authority held directly by a Drop's creator.
///
/// The root authority is not delegated, so it has no Grant object; it needs an
/// identifier nonetheless, because every mutation request names the grant whose
/// key signed it.
pub const ROOT_GRANT_ID: GrantId = GrantId::from_bytes([0u8; 16]);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_round_trips_and_is_case_insensitive() {
        let locator = Locator::from_bytes([0xA5; 32]);
        let text = locator.to_base32();
        assert_eq!(Locator::from_base32(&text), Some(locator));
        assert_eq!(Locator::from_base32(&text.to_lowercase()), Some(locator));
        assert_eq!(Locator::from_base32(&format!("  {text} ")), Some(locator));
    }

    #[test]
    fn wrong_length_base32_is_rejected() {
        assert_eq!(Locator::from_base32("AAAA"), None);
        assert_eq!(Locator::from_base32("not base32 !!"), None);
    }

    #[test]
    fn identifiers_round_trip_through_the_codec() {
        let id = GrantId::from_bytes([1; 16]);
        assert_eq!(GrantId::from_canonical(&id.to_canonical()).unwrap(), id);
        let locator = Locator::from_bytes([2; 32]);
        assert_eq!(
            Locator::from_canonical(&locator.to_canonical()).unwrap(),
            locator
        );
    }

    #[test]
    fn a_locator_sized_value_does_not_decode_as_a_grant_id() {
        let locator = Locator::from_bytes([3; 32]);
        assert!(GrantId::from_canonical(&locator.to_canonical()).is_err());
    }

    #[test]
    fn random_identifiers_are_distinct() {
        assert_ne!(Locator::random().unwrap(), Locator::random().unwrap());
        assert_ne!(DropScope::random().unwrap(), DropScope::random().unwrap());
    }

    #[test]
    fn short_form_is_a_prefix_of_the_full_form() {
        let locator = Locator::random().unwrap();
        assert!(locator.to_base32().starts_with(&locator.short()));
        assert_eq!(locator.short().len(), 10);
    }
}
