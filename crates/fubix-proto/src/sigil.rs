//! Sigils: deterministic local identicons and aliases for a Persona (§12).
//!
//! ```text
//! sigil_seed = SHA-256("drop-sigil-v10" || persona_public_key)
//! ```
//!
//! Everything here is rendered locally from that seed. Nothing is fetched, and no
//! avatar service is contacted — §19.1 forbids third-party requests from the key
//! origin, and an avatar URL is a third-party request that carries an identifier.
//!
//! # What a Sigil is for, and what it is not for
//!
//! A Sigil makes a Persona *recognisable across the revisions of one Drop*. It is
//! a recognition aid, not an authenticator. Attack `V-11` is real: short visual
//! and textual fingerprints can be ground for collisions the way vanity SSH
//! randomart and Bitcoin addresses can, and humans compare them badly.
//!
//! The API therefore exposes three renderings at three strengths, and names them
//! honestly:
//!
//! * [`Sigil::alias`] — two words. For telling participants apart at a glance.
//!   14 bits. **Grindable in milliseconds.** Never use it to make a trust decision.
//! * [`Sigil::short_fingerprint`] — four base32 characters. 20 bits. For a dense
//!   list. Also grindable.
//! * [`Sigil::fingerprint`] — 26 base32 characters over the full 128-bit prefix.
//!   This is the value to compare out of band when identity actually matters.
//!
//! Per §12, reusing one Persona across Drops is an explicit opt-in, and the
//! interface must state that anyone able to decrypt two such Drops can correlate
//! them.

use core::fmt;

use data_encoding::BASE32_NOPAD;

use crate::crypto::{VerifyingKey, hash};
use crate::labels;

/// Width and height of the identicon grid.
pub const GRID: usize = 7;

/// Number of independently chosen columns; the rest are mirrored.
const UNIQUE_COLUMNS: usize = GRID.div_ceil(2);

/// A deterministic visual and textual identity derived from a Persona public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sigil {
    seed: [u8; 32],
}

impl Sigil {
    /// Derives a Sigil from a Persona public key, exactly as §12 specifies.
    pub fn from_persona(persona: VerifyingKey) -> Self {
        Self {
            seed: hash::sha256(&[labels::DROP_SIGIL, &persona.to_bytes()]),
        }
    }

    /// Derives a Sigil from arbitrary seed bytes, for tests and for identities
    /// that are not Ed25519 Personas.
    pub fn from_seed_bytes(bytes: &[u8]) -> Self {
        Self {
            seed: hash::sha256(&[labels::DROP_SIGIL, bytes]),
        }
    }

    /// The raw seed.
    pub const fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// A two-word alias, such as `Silent-Cobalt`.
    ///
    /// 14 bits of entropy. A recognition aid only.
    pub fn alias(&self) -> String {
        let index = u16::from_be_bytes([self.seed[0], self.seed[1]]);
        let adjective = ADJECTIVES[usize::from(index >> 9) % ADJECTIVES.len()];
        let noun = NOUNS[usize::from(index & 0x7F) % NOUNS.len()];
        format!("{adjective}-{noun}")
    }

    /// Four base32 characters, such as `7P4M`.
    ///
    /// 20 bits of entropy. A recognition aid only.
    pub fn short_fingerprint(&self) -> String {
        BASE32_NOPAD
            .encode(&self.seed[2..5])
            .chars()
            .take(4)
            .collect()
    }

    /// The 128-bit fingerprint, as 26 base32 characters.
    ///
    /// This is the value to compare when a trust decision depends on it.
    pub fn fingerprint(&self) -> String {
        BASE32_NOPAD.encode(&self.seed[..16])
    }

    /// The one-line rendering used throughout the interface: `Silent-Cobalt · 7P4M`.
    pub fn label(&self) -> String {
        format!("{} \u{b7} {}", self.alias(), self.short_fingerprint())
    }

    /// A mirrored [`GRID`]-by-[`GRID`] identicon.
    ///
    /// Mirrored because a bilaterally symmetric pattern is markedly easier for a
    /// person to recall and to match than an arbitrary one; the cost is that the
    /// image carries only the bits of its left half, which is why the image is
    /// never the strongest rendering on offer.
    pub fn identicon(&self) -> [[bool; GRID]; GRID] {
        let mut grid = [[false; GRID]; GRID];
        let mut bit = 0usize;
        for row in &mut grid {
            for column in 0..UNIQUE_COLUMNS {
                let byte = self.seed[8 + (bit / 8) % 16];
                let set = byte >> (bit % 8) & 1 == 1;
                row[column] = set;
                row[GRID - 1 - column] = set;
                bit += 1;
            }
        }
        grid
    }

    /// The identicon's foreground colour, as 24-bit sRGB.
    ///
    /// Lightness is clamped into a band that stays legible on both the dark and
    /// the light interface, so a Sigil never renders as near-invisible.
    pub fn colour(&self) -> [u8; 3] {
        let hue = f64::from(self.seed[6]) / 255.0 * 360.0;
        hsl_to_rgb(hue, 0.62, 0.58)
    }

    /// Renders the identicon as text, for terminals and for accessible output.
    pub fn to_ascii_art(&self) -> String {
        let grid = self.identicon();
        let mut out = String::with_capacity(GRID * (GRID * 2 + 1));
        for row in grid {
            for cell in row {
                out.push_str(if cell { "\u{2588}\u{2588}" } else { "  " });
            }
            out.push('\n');
        }
        out
    }
}

impl fmt::Debug for Sigil {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sigil({})", self.label())
    }
}

impl fmt::Display for Sigil {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "hue is derived from a byte scaled into [0, 360), so the sextant is 0..6"
)]
fn hsl_to_rgb(hue: f64, saturation: f64, lightness: f64) -> [u8; 3] {
    let chroma = (1.0 - (2.0f64.mul_add(lightness, -1.0)).abs()) * saturation;
    let sector = hue / 60.0;
    let second = chroma * (1.0 - (sector % 2.0 - 1.0).abs());
    let (red, green, blue) = match sector as u32 {
        0 => (chroma, second, 0.0),
        1 => (second, chroma, 0.0),
        2 => (0.0, chroma, second),
        3 => (0.0, second, chroma),
        4 => (second, 0.0, chroma),
        _ => (chroma, 0.0, second),
    };
    let offset = lightness - chroma / 2.0;
    let channel = |value: f64| ((value + offset).clamp(0.0, 1.0) * 255.0).round() as u8;
    [channel(red), channel(green), channel(blue)]
}

/// 128 adjectives, chosen to be short, common, and unambiguous when spoken.
const ADJECTIVES: [&str; 128] = [
    "Amber",
    "Ancient",
    "Arctic",
    "Autumn",
    "Azure",
    "Bitter",
    "Blazing",
    "Bold",
    "Brave",
    "Brisk",
    "Bronze",
    "Calm",
    "Candid",
    "Careful",
    "Certain",
    "Clever",
    "Cobalt",
    "Cold",
    "Copper",
    "Coral",
    "Crimson",
    "Crisp",
    "Curious",
    "Daring",
    "Dawn",
    "Deep",
    "Distant",
    "Drifting",
    "Dry",
    "Dusty",
    "Eager",
    "Early",
    "Earnest",
    "Eastern",
    "Echo",
    "Elder",
    "Empty",
    "Exact",
    "Faint",
    "Fallow",
    "Fast",
    "Fearless",
    "Fine",
    "First",
    "Flint",
    "Fluent",
    "Foggy",
    "Forest",
    "Frozen",
    "Gentle",
    "Gilded",
    "Glacial",
    "Golden",
    "Grave",
    "Green",
    "Grey",
    "Hidden",
    "High",
    "Hollow",
    "Honest",
    "Humble",
    "Idle",
    "Indigo",
    "Inner",
    "Iron",
    "Jade",
    "Keen",
    "Kindly",
    "Late",
    "Lively",
    "Lone",
    "Long",
    "Loyal",
    "Lucid",
    "Marble",
    "Mellow",
    "Midnight",
    "Mild",
    "Modest",
    "Narrow",
    "Neutral",
    "Nimble",
    "Northern",
    "Olive",
    "Open",
    "Outer",
    "Pale",
    "Patient",
    "Plain",
    "Polar",
    "Prime",
    "Quiet",
    "Rapid",
    "Rare",
    "Restless",
    "Rugged",
    "Russet",
    "Sable",
    "Sage",
    "Scarlet",
    "Sharp",
    "Silent",
    "Silver",
    "Slate",
    "Slender",
    "Solemn",
    "Sombre",
    "Southern",
    "Spare",
    "Steady",
    "Stern",
    "Still",
    "Stony",
    "Subtle",
    "Sudden",
    "Summer",
    "Swift",
    "Tawny",
    "Tender",
    "Thorough",
    "Timber",
    "Twilight",
    "Umber",
    "Upper",
    "Vivid",
    "Wandering",
    "Western",
    "Winter",
];

/// 128 concrete nouns, chosen for the same reasons.
const NOUNS: [&str; 128] = [
    "Alder",
    "Anchor",
    "Anvil",
    "Arbour",
    "Arrow",
    "Ash",
    "Aspen",
    "Badger",
    "Basalt",
    "Beacon",
    "Beech",
    "Bellows",
    "Birch",
    "Bison",
    "Bramble",
    "Bridge",
    "Brook",
    "Burrow",
    "Cairn",
    "Canyon",
    "Cedar",
    "Chalk",
    "Cinder",
    "Cliff",
    "Clover",
    "Cobalt",
    "Compass",
    "Copse",
    "Cove",
    "Crane",
    "Crest",
    "Crow",
    "Cypress",
    "Delta",
    "Drift",
    "Dune",
    "Elm",
    "Ember",
    "Falcon",
    "Fathom",
    "Fennel",
    "Fern",
    "Ferry",
    "Finch",
    "Fjord",
    "Flint",
    "Forge",
    "Fossil",
    "Foundry",
    "Gable",
    "Garnet",
    "Glade",
    "Granite",
    "Grotto",
    "Grove",
    "Gully",
    "Harbour",
    "Harrow",
    "Hazel",
    "Heath",
    "Hemlock",
    "Heron",
    "Hollow",
    "Ivory",
    "Juniper",
    "Kestrel",
    "Lantern",
    "Larch",
    "Ledge",
    "Lichen",
    "Linden",
    "Lodestone",
    "Loom",
    "Magpie",
    "Mallow",
    "Maple",
    "Marsh",
    "Meadow",
    "Mesa",
    "Millstone",
    "Mistral",
    "Moraine",
    "Mortar",
    "Moss",
    "Nettle",
    "Oak",
    "Onyx",
    "Orchard",
    "Osprey",
    "Otter",
    "Pallet",
    "Parapet",
    "Pebble",
    "Pillar",
    "Pine",
    "Plover",
    "Prairie",
    "Quarry",
    "Quartz",
    "Quill",
    "Raven",
    "Reef",
    "Ridge",
    "Rookery",
    "Rowan",
    "Rudder",
    "Sable",
    "Sandbar",
    "Sedge",
    "Shale",
    "Sorrel",
    "Spindle",
    "Spire",
    "Spruce",
    "Steppe",
    "Stonecrop",
    "Summit",
    "Tamarisk",
    "Thicket",
    "Thistle",
    "Timber",
    "Trellis",
    "Tundra",
    "Vellum",
    "Warren",
    "Willow",
    "Yarrow",
    "Yew",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{SigningKey, SymmetricKey};
    use std::collections::HashSet;

    fn persona(byte: u8) -> VerifyingKey {
        SigningKey::from_seed(&SymmetricKey::new([byte; 32])).verifying_key()
    }

    #[test]
    fn word_lists_have_no_duplicates() {
        assert_eq!(
            ADJECTIVES.iter().collect::<HashSet<_>>().len(),
            ADJECTIVES.len()
        );
        assert_eq!(NOUNS.iter().collect::<HashSet<_>>().len(), NOUNS.len());
    }

    #[test]
    fn word_lists_are_alphabetically_ordered() {
        // Ordering is not required by the protocol; it is required for review,
        // because an unsorted list makes a duplicate invisible in a diff.
        let mut sorted = ADJECTIVES;
        sorted.sort_unstable();
        assert_eq!(sorted, ADJECTIVES);
        let mut sorted = NOUNS;
        sorted.sort_unstable();
        assert_eq!(sorted, NOUNS);
    }

    #[test]
    fn sigils_are_deterministic_and_persona_dependent() {
        let first = Sigil::from_persona(persona(1));
        assert_eq!(first, Sigil::from_persona(persona(1)));
        assert_ne!(first, Sigil::from_persona(persona(2)));
        assert_eq!(first.label(), Sigil::from_persona(persona(1)).label());
    }

    #[test]
    fn the_seed_matches_the_specified_derivation() {
        let key = persona(7);
        let expected = hash::sha256(&[b"drop-sigil-v10", &key.to_bytes()]);
        assert_eq!(Sigil::from_persona(key).seed(), &expected);
    }

    #[test]
    fn renderings_have_their_documented_shapes() {
        let sigil = Sigil::from_persona(persona(3));
        assert_eq!(sigil.short_fingerprint().len(), 4);
        assert_eq!(sigil.fingerprint().len(), 26); // 16 bytes in base32.
        assert!(sigil.alias().contains('-'));
        assert!(sigil.label().contains(" \u{b7} "));
    }

    #[test]
    fn identicons_are_horizontally_mirrored() {
        let grid = Sigil::from_persona(persona(11)).identicon();
        for row in grid {
            for column in 0..GRID {
                assert_eq!(row[column], row[GRID - 1 - column]);
            }
        }
    }

    #[test]
    fn identicons_are_not_degenerate() {
        // A rendering that is always empty or always full would convey nothing.
        let mut all_empty = 0;
        let mut all_full = 0;
        for byte in 1..64u8 {
            let grid = Sigil::from_persona(persona(byte)).identicon();
            let set = grid.iter().flatten().filter(|cell| **cell).count();
            if set == 0 {
                all_empty += 1;
            }
            if set == GRID * GRID {
                all_full += 1;
            }
        }
        assert_eq!(all_empty, 0);
        assert_eq!(all_full, 0);
    }

    #[test]
    fn distinct_personas_mostly_produce_distinct_labels() {
        // 34 displayed bits over 200 samples: collisions should be absent, and the
        // full fingerprint must be unique regardless.
        let mut labels = HashSet::new();
        let mut fingerprints = HashSet::new();
        for byte in 1..=200u8 {
            let sigil = Sigil::from_persona(persona(byte));
            labels.insert(sigil.label());
            assert!(
                fingerprints.insert(sigil.fingerprint()),
                "128-bit fingerprint collided"
            );
        }
        assert!(labels.len() > 190, "alias space is unexpectedly degenerate");
    }

    #[test]
    fn colours_stay_within_a_legible_lightness_band() {
        for byte in 0..64u8 {
            let [red, green, blue] = Sigil::from_persona(persona(byte)).colour();
            let luminance = 0.2126f64.mul_add(
                f64::from(red),
                0.7152f64.mul_add(f64::from(green), 0.0722 * f64::from(blue)),
            );
            assert!(
                (60.0..=220.0).contains(&luminance),
                "luminance {luminance} out of band"
            );
        }
    }

    #[test]
    fn ascii_art_has_one_line_per_row() {
        let art = Sigil::from_persona(persona(2)).to_ascii_art();
        assert_eq!(art.lines().count(), GRID);
    }
}
