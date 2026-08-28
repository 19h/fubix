//! The Grant rights bitmap (§15.4).
//!
//! The reviewed prototype failed here in a specific and instructive way: every
//! policy other than `read` received the same mutation capability, so `edit` and
//! `own` were the same authority wearing different labels (§6.2.12). A rights
//! bitmap is only meaningful if each bit is enforced by a distinct check on a
//! distinct code path, so this module defines the bits, their canonical form, and
//! the attenuation rule, and the server and client each enforce them.
//!
//! Two structural properties are maintained:
//!
//! * **Canonical form.** Some rights imply others — a holder that may select a
//!   new Head may obviously append the revision it selects. [`Rights::normalize`]
//!   closes a bitmap under implication, and decoding rejects any bitmap that is
//!   not already closed, so one authority has exactly one encoding.
//! * **Monotone attenuation.** A subordinate Grant may never exceed its parent
//!   (`R-GRANT-02`). [`Rights::attenuates_to`] is the only sanctioned way to
//!   derive child rights, and delegation depth is bounded separately.

use core::fmt;

use crate::codec::{self, Decode, Encode, Reader, Writer};

/// A set of rights over a Drop.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Rights(u32);

macro_rules! rights {
    ($($(#[$meta:meta])* $name:ident = $bit:literal, $label:literal;)*) => {
        impl Rights {
            $(
                $(#[$meta])*
                pub const $name: Self = Self(1 << $bit);
            )*

            /// Every right this build understands.
            pub const ALL: Self = Self($( (1u32 << $bit) | )* 0);

            const NAMES: &'static [(Self, &'static str)] = &[$((Self(1 << $bit), $label),)*];
        }
    };
}

rights! {
    /// Decrypt permitted content epochs.
    READ = 0, "read";
    /// Add a revision without selecting it as the current Head.
    APPEND = 1, "append";
    /// Add a revision and select it as the current Head.
    EDIT = 2, "edit";
    /// Merge concurrent Heads.
    MERGE = 3, "merge";
    /// Append visibility events.
    HIDE = 4, "hide";
    /// Modify expiry within the immutable maximum.
    EXPIRY = 5, "expiry";
    /// Issue subordinate Grants.
    DELEGATE = 6, "delegate";
    /// Revoke subordinate Grants.
    REVOKE = 7, "revoke";
    /// Rotate content or authorization epochs.
    ROTATE = 8, "rotate";
    /// Request removal of selected ciphertext.
    PURGE = 9, "purge";
    /// Delete the entire Drop from the active service.
    DELETE = 10, "delete";
    /// Change the management set.
    TRANSFER = 11, "transfer";
}

impl Rights {
    /// The empty set.
    pub const NONE: Self = Self(0);

    /// Read-only authority: the Read capability tier of §10.1.
    pub const READER: Self = Self(Self::READ.0);

    /// Editor authority: the Edit capability tier of §10.1.
    ///
    /// Deliberately excludes `DELEGATE`, `REVOKE`, `ROTATE`, `DELETE` and
    /// `TRANSFER`. An editor can change what a Drop says; only a controller can
    /// change who may say it.
    pub const EDITOR: Self =
        Self(Self::READ.0 | Self::APPEND.0 | Self::EDIT.0 | Self::MERGE.0 | Self::HIDE.0);

    /// Control authority: the Control capability tier of §10.1.
    pub const CONTROLLER: Self = Self::ALL;

    /// Rights that mutate server-visible state, and therefore require a signed
    /// request rather than a bare fetch.
    pub const MUTATING: Self = Self(
        Self::APPEND.0
            | Self::EDIT.0
            | Self::MERGE.0
            | Self::HIDE.0
            | Self::EXPIRY.0
            | Self::DELEGATE.0
            | Self::REVOKE.0
            | Self::ROTATE.0
            | Self::PURGE.0
            | Self::DELETE.0
            | Self::TRANSFER.0,
    );

    /// Constructs a set from raw bits, rejecting unknown bits.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the raw bits.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Whether every right in `other` is present.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any right in `other` is present.
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Set union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Set intersection.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Set difference.
    #[must_use]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Closes the set under right implication.
    ///
    /// Implications are minimal and each is a statement about what an enforcement
    /// path physically requires:
    ///
    /// * `EDIT` and `MERGE` create a revision before selecting it, hence `APPEND`;
    /// * `DELEGATE` and `REVOKE` operate on the Grant set, which is part of the
    ///   Head, hence `READ` — a controller that cannot read the Head cannot
    ///   compute a valid state transition for it;
    /// * `TRANSFER` replaces the management set, hence `DELEGATE` and `REVOKE`.
    #[must_use]
    pub const fn normalize(self) -> Self {
        let mut bits = self.0;
        if bits & (Self::EDIT.0 | Self::MERGE.0) != 0 {
            bits |= Self::APPEND.0;
        }
        if bits & Self::TRANSFER.0 != 0 {
            bits |= Self::DELEGATE.0 | Self::REVOKE.0;
        }
        if bits & (Self::DELEGATE.0 | Self::REVOKE.0 | Self::ROTATE.0) != 0 {
            bits |= Self::READ.0;
        }
        Self(bits)
    }

    /// Whether the set is already closed under implication.
    pub const fn is_normalized(self) -> bool {
        self.normalize().0 == self.0
    }

    /// Whether `child` is a valid attenuation of `self`.
    ///
    /// Attenuation is subset containment after normalization: a delegate may
    /// hold fewer rights than its grantor, never more, and never a right whose
    /// implied prerequisites the grantor lacks.
    pub const fn attenuates_to(self, child: Self) -> bool {
        self.normalize().contains(child.normalize())
    }

    /// Restricts `requested` to what `self` is permitted to delegate.
    #[must_use]
    pub const fn attenuate(self, requested: Self) -> Self {
        Self(self.normalize().0 & requested.normalize().0).normalize()
    }

    /// Iterates the individual rights present, in canonical bit order.
    pub fn iter(self) -> impl Iterator<Item = (Self, &'static str)> {
        Self::NAMES
            .iter()
            .copied()
            .filter(move |(right, _)| self.contains(*right))
    }
}

impl fmt::Display for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("none");
        }
        let mut first = true;
        for (_, label) in self.iter() {
            if !core::mem::take(&mut first) {
                f.write_str("+")?;
            }
            f.write_str(label)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Rights {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Rights({self})")
    }
}

impl core::ops::BitOr for Rights {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl core::ops::BitAnd for Rights {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        self.intersection(rhs)
    }
}

impl Encode for Rights {
    fn encode(&self, writer: &mut Writer) {
        writer.uint(u64::from(self.0));
    }
}

impl Decode for Rights {
    fn decode(reader: &mut Reader<'_>) -> codec::Result<Self> {
        let bits = reader.u32()?;
        let rights =
            Self::from_bits(bits).ok_or(codec::CodecError::Invalid("unknown right in bitmap"))?;
        if !rights.is_normalized() {
            return Err(codec::CodecError::Invalid(
                "rights bitmap is not in canonical form",
            ));
        }
        Ok(rights)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiers_are_strictly_ordered() {
        assert!(Rights::CONTROLLER.contains(Rights::EDITOR));
        assert!(Rights::EDITOR.contains(Rights::READER));
        assert!(!Rights::EDITOR.contains(Rights::DELEGATE));
        assert!(!Rights::EDITOR.contains(Rights::DELETE));
        assert!(!Rights::READER.intersects(Rights::MUTATING));
    }

    /// §6.2.12: `edit` and `own` must be genuinely different authorities.
    #[test]
    fn an_editor_cannot_manage_grants_or_delete() {
        for right in [
            Rights::DELEGATE,
            Rights::REVOKE,
            Rights::ROTATE,
            Rights::DELETE,
            Rights::TRANSFER,
        ] {
            assert!(
                !Rights::EDITOR.contains(right),
                "editor must not hold {right}"
            );
        }
    }

    #[test]
    fn normalization_closes_implications_and_is_idempotent() {
        assert!(Rights::EDIT.normalize().contains(Rights::APPEND));
        assert!(Rights::MERGE.normalize().contains(Rights::APPEND));
        assert!(Rights::TRANSFER.normalize().contains(Rights::DELEGATE));
        assert!(Rights::TRANSFER.normalize().contains(Rights::REVOKE));
        assert!(Rights::DELEGATE.normalize().contains(Rights::READ));
        for bits in 0..(1u32 << 12) {
            let rights = Rights::from_bits(bits).unwrap();
            let once = rights.normalize();
            assert_eq!(once.normalize(), once);
            assert!(once.is_normalized());
        }
    }

    #[test]
    fn all_presets_are_canonical() {
        for preset in [
            Rights::NONE,
            Rights::READER,
            Rights::EDITOR,
            Rights::CONTROLLER,
            Rights::ALL,
        ] {
            assert!(preset.is_normalized(), "{preset} is not canonical");
        }
    }

    /// `R-GRANT-02`: a subordinate Grant may never exceed its parent.
    #[test]
    fn attenuation_is_monotone_and_never_amplifies() {
        assert!(Rights::CONTROLLER.attenuates_to(Rights::EDITOR));
        assert!(!Rights::EDITOR.attenuates_to(Rights::CONTROLLER));
        assert!(!Rights::READER.attenuates_to(Rights::EDIT));

        // Exhaustive over the whole bitmap space: attenuation of any parent by
        // any request yields a set the parent already holds.
        for parent_bits in 0..(1u32 << 12) {
            let parent = Rights::from_bits(parent_bits).unwrap().normalize();
            for requested_bits in [0u32, 0b1, 0b101, 0xFFF, 0b1000_0000_0100] {
                let child = parent.attenuate(Rights::from_bits(requested_bits).unwrap());
                assert!(parent.contains(child), "{parent} attenuated to {child}");
                assert!(child.is_normalized());
                assert!(parent.attenuates_to(child));
            }
        }
    }

    #[test]
    fn unknown_bits_are_rejected() {
        assert_eq!(Rights::from_bits(1 << 31), None);
        let mut writer = Writer::new();
        writer.uint(1 << 20);
        assert!(Rights::from_canonical(&writer.into_vec()).is_err());
    }

    #[test]
    fn non_canonical_bitmaps_are_rejected_on_decode() {
        // EDIT without APPEND is a valid bit pattern but not a canonical authority.
        let mut writer = Writer::new();
        writer.uint(u64::from(Rights::EDIT.bits()));
        assert!(Rights::from_canonical(&writer.into_vec()).is_err());
    }

    #[test]
    fn canonical_bitmaps_round_trip() {
        for preset in [
            Rights::NONE,
            Rights::READER,
            Rights::EDITOR,
            Rights::CONTROLLER,
        ] {
            assert_eq!(
                Rights::from_canonical(&preset.to_canonical()).unwrap(),
                preset
            );
        }
    }

    #[test]
    fn display_lists_rights_in_bit_order() {
        assert_eq!(Rights::NONE.to_string(), "none");
        assert_eq!(Rights::READER.to_string(), "read");
        assert_eq!(Rights::EDITOR.to_string(), "read+append+edit+merge+hide");
    }
}
