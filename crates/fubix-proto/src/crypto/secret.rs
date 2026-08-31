//! Fixed-size secret byte strings with zeroization and constant-time equality.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A fixed-size secret.
///
/// The type deliberately provides no `Copy`, no `Deref<Target = [u8]>`, and a
/// `Debug` implementation that reveals nothing. Reading the bytes requires an
/// explicit [`Secret::expose`] call, which makes every point where key material
/// crosses an abstraction boundary greppable.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// Wraps existing key material.
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Generates `N` bytes from the operating-system CSPRNG.
    pub fn random() -> Result<Self, super::RandomError> {
        super::random_array::<N>().map(Self)
    }

    /// A secret consisting entirely of zero bytes, for well-defined defaults.
    pub const fn zero() -> Self {
        Self([0u8; N])
    }

    /// Borrows the raw bytes.
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }

    /// Borrows the raw bytes as a slice.
    pub fn expose_slice(&self) -> &[u8] {
        &self.0
    }

    /// Length of the secret in bytes.
    pub const fn len(&self) -> usize {
        N
    }

    /// Always `false`; present so `len` does not trip the `len_without_is_empty` lint.
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    /// Attempts to wrap a slice of exactly `N` bytes.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; N]>::try_from(bytes).ok().map(Self)
    }
}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret<{N}>(redacted)")
    }
}

impl<const N: usize> ConstantTimeEq for Secret<N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl<const N: usize> PartialEq for Secret<N> {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl<const N: usize> Eq for Secret<N> {}

impl<const N: usize> From<[u8; N]> for Secret<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

/// A 256-bit symmetric key, the only symmetric key size used by protocol v10.
pub type SymmetricKey = Secret<32>;
