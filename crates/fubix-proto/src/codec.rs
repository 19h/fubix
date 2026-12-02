//! Deterministic canonical binary encoding for every signed, hashed, or
//! authenticated protocol object.
//!
//! Requirement `R-CRYPTO-01` demands that all signed objects use a deterministic
//! canonical serialization. This module implements a deliberately small subset of
//! CBOR (RFC 8949) restricted to the *core deterministic encoding* rules of
//! §4.2.1, and — critically — a decoder that **rejects any input that is not in
//! canonical form**.
//!
//! That rejection is the security-relevant half. A canonical *encoder* alone
//! does not prevent an attacker from presenting a semantically equal but
//! byte-different re-encoding of a signed object; only a decoder that refuses
//! non-canonical input makes `bytes -> value -> bytes` an identity, and therefore
//! makes "this signature covers this value" equivalent to "this signature covers
//! these bytes". Canonicalization ambiguity is a classic forgery vector, so the
//! parser is strict to the point of pedantry:
//!
//! * definite lengths only — indefinite-length items are rejected;
//! * minimal-length argument encoding — `0x18 0x05` is rejected in favour of `0x05`;
//! * map keys are unsigned integers in strictly ascending order — duplicate or
//!   out-of-order keys are rejected, so field order is not a degree of freedom;
//! * no tags, no floating point, no `undefined`, no unassigned simple values;
//! * text strings must be valid UTF-8;
//! * a bounded nesting depth;
//! * trailing bytes after a top-level item are rejected.
//!
//! Schemas are *closed*: an unknown map key is an error rather than an ignored
//! field. Protocol evolution is expressed through the explicit version field that
//! every top-level object carries, never through silent field tolerance.

use core::fmt;

/// Maximum structural nesting depth accepted by the decoder.
///
/// The deepest object in protocol v10 nests only a few levels; the limit exists to
/// bound decoder stack usage on hostile input, not to constrain the schema.
pub const MAX_DEPTH: u32 = 16;

/// CBOR major types used by this profile.
mod major {
    pub(super) const UINT: u8 = 0;
    pub(super) const NINT: u8 = 1;
    pub(super) const BYTES: u8 = 2;
    pub(super) const TEXT: u8 = 3;
    pub(super) const ARRAY: u8 = 4;
    pub(super) const MAP: u8 = 5;
    pub(super) const SIMPLE: u8 = 7;
}

const SIMPLE_FALSE: u8 = 20;
const SIMPLE_TRUE: u8 = 21;
const SIMPLE_NULL: u8 = 22;

/// A failure encountered while decoding a canonical object.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// The input ended in the middle of an item.
    #[error("truncated input at offset {offset}")]
    Truncated {
        /// Byte offset at which more input was required.
        offset: usize,
    },
    /// A major type other than the one the schema requires.
    #[error("expected {expected} at offset {offset}, found major type {found}")]
    Unexpected {
        /// Human-readable description of the expected item.
        expected: &'static str,
        /// The CBOR major type actually present.
        found: u8,
        /// Byte offset of the offending item.
        offset: usize,
    },
    /// A well-formed but non-canonical encoding.
    #[error("non-canonical encoding at offset {offset}: {reason}")]
    NonCanonical {
        /// Why the encoding was rejected.
        reason: &'static str,
        /// Byte offset of the offending item.
        offset: usize,
    },
    /// A map key that is unknown to the schema, out of order, or duplicated.
    #[error("invalid map key {key} at offset {offset}: {reason}")]
    Key {
        /// The offending key.
        key: u64,
        /// Why the key was rejected.
        reason: &'static str,
        /// Byte offset of the key.
        offset: usize,
    },
    /// A value outside the range the schema permits.
    #[error("value out of range at offset {offset}: {reason}")]
    Range {
        /// Why the value was rejected.
        reason: &'static str,
        /// Byte offset of the value.
        offset: usize,
    },
    /// A byte string whose length differs from the fixed schema length.
    #[error("expected {expected} bytes at offset {offset}, found {found}")]
    Length {
        /// Length required by the schema.
        expected: usize,
        /// Length actually present.
        found: usize,
        /// Byte offset of the item.
        offset: usize,
    },
    /// Nesting deeper than [`MAX_DEPTH`].
    #[error("nesting deeper than {MAX_DEPTH} at offset {offset}")]
    Depth {
        /// Byte offset at which the limit was exceeded.
        offset: usize,
    },
    /// A text string that is not valid UTF-8.
    #[error("invalid UTF-8 text at offset {offset}")]
    Utf8 {
        /// Byte offset of the item.
        offset: usize,
    },
    /// Bytes remained after a complete top-level item.
    #[error("{count} trailing byte(s) after top-level item")]
    Trailing {
        /// Number of unconsumed bytes.
        count: usize,
    },
    /// A structurally valid object that violates a semantic invariant.
    #[error("invalid object: {0}")]
    Invalid(&'static str),
}

/// Result alias for decoding.
pub type Result<T> = core::result::Result<T, CodecError>;

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

/// A canonical encoder writing into an owned buffer.
///
/// Encoding is infallible: every operation appends a canonical representation of
/// its argument. Structural discipline (writing exactly the declared number of
/// map entries, in ascending key order) is enforced by [`MapWriter`] and
/// [`ArrayWriter`] in debug builds.
#[derive(Debug, Default, Clone)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// Creates an empty encoder.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates an encoder with a preallocated buffer.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Consumes the encoder and returns the encoded bytes.
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    /// Borrows the bytes written so far.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Writes a major-type head with the shortest possible argument encoding.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "each match arm has already established that the argument fits its width"
    )]
    fn head(&mut self, major: u8, argument: u64) {
        let tag = major << 5;
        match argument {
            0..=23 => self.buf.push(tag | (argument as u8)),
            24..=0xFF => {
                self.buf.push(tag | 0x18);
                self.buf.push(argument as u8);
            }
            0x100..=0xFFFF => {
                self.buf.push(tag | 0x19);
                self.buf.extend_from_slice(&(argument as u16).to_be_bytes());
            }
            0x1_0000..=0xFFFF_FFFF => {
                self.buf.push(tag | 0x1A);
                self.buf.extend_from_slice(&(argument as u32).to_be_bytes());
            }
            _ => {
                self.buf.push(tag | 0x1B);
                self.buf.extend_from_slice(&argument.to_be_bytes());
            }
        }
    }

    /// Writes an unsigned integer.
    pub fn uint(&mut self, value: u64) {
        self.head(major::UINT, value);
    }

    /// Writes a signed integer.
    pub fn int(&mut self, value: i64) {
        if value >= 0 {
            self.head(major::UINT, value.cast_unsigned());
        } else {
            // CBOR encodes a negative integer as -1-n; bitwise negation is
            // exactly `-1 - value`, and is total over the whole of `i64`.
            self.head(major::NINT, (!value).cast_unsigned());
        }
    }

    /// Writes a boolean.
    pub fn bool(&mut self, value: bool) {
        self.buf
            .push((major::SIMPLE << 5) | if value { SIMPLE_TRUE } else { SIMPLE_FALSE });
    }

    /// Writes the `null` simple value, used only for schema-declared optional fields.
    pub fn null(&mut self) {
        self.buf.push((major::SIMPLE << 5) | SIMPLE_NULL);
    }

    /// Writes a byte string.
    pub fn bytes(&mut self, value: &[u8]) {
        self.head(major::BYTES, value.len() as u64);
        self.buf.extend_from_slice(value);
    }

    /// Writes a text string.
    pub fn text(&mut self, value: &str) {
        self.head(major::TEXT, value.len() as u64);
        self.buf.extend_from_slice(value.as_bytes());
    }

    /// Opens a definite-length array of `len` items.
    pub fn array(&mut self, len: usize) -> ArrayWriter<'_> {
        self.head(major::ARRAY, len as u64);
        ArrayWriter {
            writer: self,
            remaining: len,
        }
    }

    /// Opens a definite-length map of `len` entries with ascending integer keys.
    pub fn map(&mut self, len: usize) -> MapWriter<'_> {
        self.head(major::MAP, len as u64);
        MapWriter {
            writer: self,
            remaining: len,
            last_key: None,
        }
    }
}

/// Guard enforcing that a map is written with the declared entry count and in
/// strictly ascending key order.
#[derive(Debug)]
pub struct MapWriter<'a> {
    writer: &'a mut Writer,
    remaining: usize,
    last_key: Option<u64>,
}

impl MapWriter<'_> {
    /// Writes a map key and returns the encoder positioned to write its value.
    pub fn key(&mut self, key: u64) -> &mut Writer {
        debug_assert!(self.remaining > 0, "wrote more map entries than declared");
        debug_assert!(
            self.last_key.is_none_or(|previous| key > previous),
            "map keys must be strictly ascending"
        );
        self.last_key = Some(key);
        self.remaining = self.remaining.saturating_sub(1);
        self.writer.uint(key);
        self.writer
    }

    /// Asserts, in debug builds, that the declared entry count was written.
    pub fn finish(self) {
        debug_assert_eq!(self.remaining, 0, "wrote fewer map entries than declared");
    }
}

/// Guard enforcing that an array is written with the declared item count.
#[derive(Debug)]
pub struct ArrayWriter<'a> {
    writer: &'a mut Writer,
    remaining: usize,
}

impl ArrayWriter<'_> {
    /// Returns the encoder positioned to write the next item.
    pub fn item(&mut self) -> &mut Writer {
        debug_assert!(self.remaining > 0, "wrote more array items than declared");
        self.remaining = self.remaining.saturating_sub(1);
        self.writer
    }

    /// Asserts, in debug builds, that the declared item count was written.
    pub fn finish(self) {
        debug_assert_eq!(self.remaining, 0, "wrote fewer array items than declared");
    }
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

/// A strict canonical decoder over a borrowed buffer.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    depth: u32,
}

impl<'a> Reader<'a> {
    /// Creates a decoder over `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            depth: 0,
        }
    }

    /// Current byte offset, for diagnostics.
    pub fn offset(&self) -> usize {
        self.pos
    }

    /// Consumes the decoder, requiring that the whole buffer was used.
    pub fn finish(self) -> Result<()> {
        let count = self.buf.len().saturating_sub(self.pos);
        if count == 0 {
            Ok(())
        } else {
            Err(CodecError::Trailing { count })
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CodecError::Truncated { offset: self.pos })?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(CodecError::Truncated { offset: self.pos })?;
        self.pos = end;
        Ok(slice)
    }

    /// Reads a head, enforcing definite length and minimal argument encoding.
    fn head(&mut self) -> Result<(u8, u64, usize)> {
        let at = self.pos;
        let initial = *self
            .buf
            .get(at)
            .ok_or(CodecError::Truncated { offset: at })?;
        self.pos = at.saturating_add(1);
        let major = initial >> 5;
        let additional = initial & 0x1F;
        let argument = match additional {
            0..=23 => u64::from(additional),
            24 => {
                let raw = *self
                    .take(1)?
                    .first()
                    .ok_or(CodecError::Truncated { offset: at })?;
                if raw < 24 {
                    return Err(CodecError::NonCanonical {
                        reason: "one-byte argument encodable in the head",
                        offset: at,
                    });
                }
                u64::from(raw)
            }
            25 => {
                let value = u64::from(u16::from_be_bytes(array_from(self.take(2)?, at)?));
                if value <= 0xFF {
                    return Err(CodecError::NonCanonical {
                        reason: "two-byte argument encodable in one byte",
                        offset: at,
                    });
                }
                value
            }
            26 => {
                let value = u64::from(u32::from_be_bytes(array_from(self.take(4)?, at)?));
                if value <= 0xFFFF {
                    return Err(CodecError::NonCanonical {
                        reason: "four-byte argument encodable in two bytes",
                        offset: at,
                    });
                }
                value
            }
            27 => {
                let value = u64::from_be_bytes(array_from(self.take(8)?, at)?);
                if value <= 0xFFFF_FFFF {
                    return Err(CodecError::NonCanonical {
                        reason: "eight-byte argument encodable in four bytes",
                        offset: at,
                    });
                }
                value
            }
            31 => {
                return Err(CodecError::NonCanonical {
                    reason: "indefinite-length item",
                    offset: at,
                });
            }
            _ => {
                return Err(CodecError::NonCanonical {
                    reason: "reserved additional-information value",
                    offset: at,
                });
            }
        };
        Ok((major, argument, at))
    }

    fn expect(&mut self, want: u8, expected: &'static str) -> Result<(u64, usize)> {
        let (major, argument, at) = self.head()?;
        if major == want {
            Ok((argument, at))
        } else {
            Err(CodecError::Unexpected {
                expected,
                found: major,
                offset: at,
            })
        }
    }

    /// Reads an unsigned integer.
    pub fn uint(&mut self) -> Result<u64> {
        Ok(self.expect(major::UINT, "unsigned integer")?.0)
    }

    /// Reads an unsigned integer that must fit in `u32`.
    pub fn u32(&mut self) -> Result<u32> {
        let at = self.pos;
        u32::try_from(self.uint()?).map_err(|_| CodecError::Range {
            reason: "value exceeds u32",
            offset: at,
        })
    }

    /// Reads an unsigned integer that must fit in `u16`.
    pub fn u16(&mut self) -> Result<u16> {
        let at = self.pos;
        u16::try_from(self.uint()?).map_err(|_| CodecError::Range {
            reason: "value exceeds u16",
            offset: at,
        })
    }

    /// Reads an unsigned integer that must fit in `u8`.
    pub fn u8(&mut self) -> Result<u8> {
        let at = self.pos;
        u8::try_from(self.uint()?).map_err(|_| CodecError::Range {
            reason: "value exceeds u8",
            offset: at,
        })
    }

    /// Reads a signed integer.
    pub fn int(&mut self) -> Result<i64> {
        let (major, argument, at) = self.head()?;
        match major {
            major::UINT => i64::try_from(argument).map_err(|_| CodecError::Range {
                reason: "value exceeds i64",
                offset: at,
            }),
            major::NINT => i64::try_from(argument)
                .map(|n| !n)
                .map_err(|_| CodecError::Range {
                    reason: "value below i64::MIN",
                    offset: at,
                }),
            found => Err(CodecError::Unexpected {
                expected: "integer",
                found,
                offset: at,
            }),
        }
    }

    /// Reads a boolean.
    pub fn bool(&mut self) -> Result<bool> {
        let (major, argument, at) = self.head()?;
        match (major, argument) {
            (major::SIMPLE, a) if a == u64::from(SIMPLE_FALSE) => Ok(false),
            (major::SIMPLE, a) if a == u64::from(SIMPLE_TRUE) => Ok(true),
            (found, _) => Err(CodecError::Unexpected {
                expected: "boolean",
                found,
                offset: at,
            }),
        }
    }

    /// Reads the `null` simple value.
    pub fn null(&mut self) -> Result<()> {
        let (major, argument, at) = self.head()?;
        if major == major::SIMPLE && argument == u64::from(SIMPLE_NULL) {
            Ok(())
        } else {
            Err(CodecError::Unexpected {
                expected: "null",
                found: major,
                offset: at,
            })
        }
    }

    /// Reads either `null` or a value produced by `read`.
    pub fn option<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T>) -> Result<Option<T>> {
        let saved = self.pos;
        match self.head() {
            Ok((major::SIMPLE, argument, _)) if argument == u64::from(SIMPLE_NULL) => Ok(None),
            _ => {
                self.pos = saved;
                read(self).map(Some)
            }
        }
    }

    /// Reads a byte string.
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let (len, at) = self.expect(major::BYTES, "byte string")?;
        let len = usize::try_from(len).map_err(|_| CodecError::Range {
            reason: "byte string too long",
            offset: at,
        })?;
        self.take(len)
    }

    /// Reads a byte string of exactly `N` bytes.
    pub fn byte_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let at = self.pos;
        let slice = self.bytes()?;
        <[u8; N]>::try_from(slice).map_err(|_| CodecError::Length {
            expected: N,
            found: slice.len(),
            offset: at,
        })
    }

    /// Reads a byte string with a schema-imposed maximum length.
    pub fn bytes_max(&mut self, max: usize) -> Result<&'a [u8]> {
        let at = self.pos;
        let slice = self.bytes()?;
        if slice.len() > max {
            return Err(CodecError::Range {
                reason: "byte string exceeds schema limit",
                offset: at,
            });
        }
        Ok(slice)
    }

    /// Reads a text string with a schema-imposed maximum byte length.
    pub fn text_max(&mut self, max: usize) -> Result<&'a str> {
        let (len, at) = self.expect(major::TEXT, "text string")?;
        let len = usize::try_from(len).map_err(|_| CodecError::Range {
            reason: "text string too long",
            offset: at,
        })?;
        if len > max {
            return Err(CodecError::Range {
                reason: "text string exceeds schema limit",
                offset: at,
            });
        }
        let raw = self.take(len)?;
        core::str::from_utf8(raw).map_err(|_| CodecError::Utf8 { offset: at })
    }

    /// Opens an array, rejecting more than `max` items.
    pub fn array(&mut self, max: usize) -> Result<ArrayReader<'a, '_>> {
        let (len, at) = self.expect(major::ARRAY, "array")?;
        let len = usize::try_from(len).map_err(|_| CodecError::Range {
            reason: "array too long",
            offset: at,
        })?;
        if len > max {
            return Err(CodecError::Range {
                reason: "array exceeds schema limit",
                offset: at,
            });
        }
        self.enter(at)?;
        Ok(ArrayReader {
            reader: self,
            remaining: len,
        })
    }

    /// Opens a map with integer keys.
    pub fn map(&mut self) -> Result<MapReader<'a, '_>> {
        let (len, at) = self.expect(major::MAP, "map")?;
        let len = usize::try_from(len).map_err(|_| CodecError::Range {
            reason: "map too large",
            offset: at,
        })?;
        self.enter(at)?;
        Ok(MapReader {
            reader: self,
            remaining: len,
            last_key: None,
        })
    }

    fn enter(&mut self, at: usize) -> Result<()> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_DEPTH {
            Err(CodecError::Depth { offset: at })
        } else {
            Ok(())
        }
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

fn array_from<const N: usize>(slice: &[u8], offset: usize) -> Result<[u8; N]> {
    <[u8; N]>::try_from(slice).map_err(|_| CodecError::Truncated { offset })
}

/// Cursor over a definite-length map with strictly ascending integer keys.
#[derive(Debug)]
pub struct MapReader<'a, 'r> {
    reader: &'r mut Reader<'a>,
    remaining: usize,
    last_key: Option<u64>,
}

impl<'a> MapReader<'a, '_> {
    /// Number of encoded fields not yet consumed. This permits an explicit,
    /// bounded migration tail while preserving strict key ordering.
    pub const fn remaining(&self) -> usize {
        self.remaining
    }

    /// Consumes the next key, which must equal `expected`, and returns the
    /// decoder positioned at its value.
    ///
    /// Because the schema is closed and keys are canonically ordered, requiring
    /// the exact next key is equivalent to a field lookup and rejects unknown,
    /// reordered, duplicated, and omitted fields in one check.
    pub fn key(&mut self, expected: u64) -> Result<&mut Reader<'a>> {
        let at = self.reader.offset();
        if self.remaining == 0 {
            return Err(CodecError::Key {
                key: expected,
                reason: "missing field",
                offset: at,
            });
        }
        let key = self.reader.uint()?;
        if key != expected {
            return Err(CodecError::Key {
                key,
                reason: "unknown or out-of-order field",
                offset: at,
            });
        }
        if self.last_key.is_some_and(|previous| key <= previous) {
            return Err(CodecError::Key {
                key,
                reason: "duplicate or descending key",
                offset: at,
            });
        }
        self.last_key = Some(key);
        self.remaining = self.remaining.saturating_sub(1);
        Ok(self.reader)
    }

    /// Requires that every declared entry was consumed.
    pub fn end(self) -> Result<()> {
        if self.remaining == 0 {
            Ok(())
        } else {
            Err(CodecError::Invalid(
                "map contains fields not present in the schema",
            ))
        }
    }
}

impl Drop for MapReader<'_, '_> {
    fn drop(&mut self) {
        self.reader.leave();
    }
}

/// Cursor over a definite-length array.
#[derive(Debug)]
pub struct ArrayReader<'a, 'r> {
    reader: &'r mut Reader<'a>,
    remaining: usize,
}

impl<'a> ArrayReader<'a, '_> {
    /// Number of items not yet consumed.
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    /// Returns the decoder positioned at the next item, or `None` when exhausted.
    pub fn next_item(&mut self) -> Option<&mut Reader<'a>> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining = self.remaining.saturating_sub(1);
        Some(self.reader)
    }

    /// Collects every remaining item through `read`.
    pub fn collect<T>(
        mut self,
        mut read: impl FnMut(&mut Reader<'a>) -> Result<T>,
    ) -> Result<Vec<T>> {
        let available = self.reader.buf.len().saturating_sub(self.reader.pos);
        let initial_cap = self.remaining.min(available).min(64);
        let mut out = Vec::with_capacity(initial_cap);
        while let Some(reader) = self.next_item() {
            out.push(read(reader)?);
        }
        Ok(out)
    }
}

impl Drop for ArrayReader<'_, '_> {
    fn drop(&mut self) {
        self.reader.leave();
    }
}

// ---------------------------------------------------------------------------
// Traits
// ---------------------------------------------------------------------------

/// An object with a canonical byte representation.
pub trait Encode {
    /// Appends the canonical encoding of `self` to `writer`.
    fn encode(&self, writer: &mut Writer);

    /// Returns the canonical encoding of `self`.
    fn to_canonical(&self) -> Vec<u8> {
        let mut writer = Writer::with_capacity(256);
        self.encode(&mut writer);
        writer.into_vec()
    }
}

/// An object decodable from its canonical byte representation.
pub trait Decode: Sized {
    /// Decodes one instance from `reader`.
    fn decode(reader: &mut Reader<'_>) -> Result<Self>;

    /// Decodes exactly one instance from `bytes`, rejecting trailing input.
    fn from_canonical(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        let value = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(value)
    }
}

impl<T: Encode + ?Sized> Encode for &T {
    fn encode(&self, writer: &mut Writer) {
        (**self).encode(writer);
    }
}

/// Formats a byte slice as lowercase hexadecimal, for diagnostics and vectors.
pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_arguments_are_minimal() {
        let cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (255, &[0x18, 0xFF]),
            (256, &[0x19, 0x01, 0x00]),
            (65535, &[0x19, 0xFF, 0xFF]),
            (65536, &[0x1A, 0x00, 0x01, 0x00, 0x00]),
            (u64::from(u32::MAX), &[0x1A, 0xFF, 0xFF, 0xFF, 0xFF]),
            (u64::from(u32::MAX) + 1, &[0x1B, 0, 0, 0, 1, 0, 0, 0, 0]),
        ];
        for (value, expected) in cases {
            let mut writer = Writer::new();
            writer.uint(*value);
            assert_eq!(writer.as_slice(), *expected, "encoding {value}");
            assert_eq!(Reader::new(expected).uint().unwrap(), *value);
        }
    }

    #[test]
    fn non_minimal_arguments_are_rejected() {
        for encoding in [
            &[0x18, 0x05][..],
            &[0x19, 0x00, 0x05][..],
            &[0x1A, 0x00, 0x00, 0x01, 0x00][..],
            &[0x1B, 0, 0, 0, 0, 0, 0, 0x01, 0x00][..],
        ] {
            let err = Reader::new(encoding).uint().unwrap_err();
            assert!(
                matches!(err, CodecError::NonCanonical { .. }),
                "{encoding:?} -> {err}"
            );
        }
    }

    #[test]
    fn indefinite_lengths_are_rejected() {
        // 0x5F = indefinite-length byte string.
        let err = Reader::new(&[0x5F, 0x41, 0x61, 0xFF]).bytes().unwrap_err();
        assert!(matches!(
            err,
            CodecError::NonCanonical {
                reason: "indefinite-length item",
                ..
            }
        ));
    }

    #[test]
    fn signed_integers_round_trip() {
        for value in [i64::MIN, -65537, -256, -24, -1, 0, 1, 23, 24, i64::MAX] {
            let mut writer = Writer::new();
            writer.int(value);
            let encoded = writer.into_vec();
            let mut reader = Reader::new(&encoded);
            assert_eq!(reader.int().unwrap(), value);
            reader.finish().unwrap();
        }
    }

    #[test]
    fn map_keys_must_be_ascending_and_complete() {
        let mut writer = Writer::new();
        let mut map = writer.map(2);
        map.key(1).uint(7);
        map.key(4).bytes(b"xyz");
        map.finish();
        let encoded = writer.into_vec();

        let mut reader = Reader::new(&encoded);
        {
            let mut map = reader.map().unwrap();
            assert_eq!(map.key(1).unwrap().uint().unwrap(), 7);
            assert_eq!(map.key(4).unwrap().bytes().unwrap(), b"xyz");
            map.end().unwrap();
        }
        reader.finish().unwrap();

        // Requesting a key the encoder did not write is a schema violation.
        let mut reader = Reader::new(&encoded);
        let mut map = reader.map().unwrap();
        assert!(map.key(2).is_err());
    }

    #[test]
    fn extra_map_entries_are_rejected() {
        let mut writer = Writer::new();
        let mut map = writer.map(2);
        map.key(1).uint(1);
        map.key(2).uint(2);
        map.finish();
        let encoded = writer.into_vec();

        let mut reader = Reader::new(&encoded);
        let mut map = reader.map().unwrap();
        map.key(1).unwrap().uint().unwrap();
        assert!(matches!(map.end(), Err(CodecError::Invalid(_))));
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut reader = Reader::new(&[0x01, 0x02]);
        reader.uint().unwrap();
        assert!(matches!(
            reader.finish(),
            Err(CodecError::Trailing { count: 1 })
        ));
    }

    fn descend(reader: &mut Reader<'_>, depth: u32) -> Result<()> {
        if depth == 0 {
            return reader.uint().map(|_| ());
        }
        let mut map = reader.map()?;
        descend(map.key(1)?, depth.saturating_sub(1))?;
        map.end()
    }

    #[test]
    fn nesting_depth_is_bounded() {
        let mut encoded = Vec::new();
        for _ in 0..=MAX_DEPTH {
            encoded.push(0xA1); // map(1)
            encoded.push(0x01); // key 1
        }
        encoded.push(0x00);

        let mut reader = Reader::new(&encoded);
        assert!(matches!(
            descend(&mut reader, MAX_DEPTH + 1),
            Err(CodecError::Depth { .. })
        ));
    }

    #[test]
    fn depth_is_released_on_scope_exit() {
        // A wide-but-shallow structure must not accumulate depth.
        let mut writer = Writer::new();
        let mut array = writer.array(64);
        for index in 0..64u64 {
            let mut map = array.item().map(1);
            map.key(1).uint(index);
            map.finish();
        }
        array.finish();
        let encoded = writer.into_vec();

        let mut reader = Reader::new(&encoded);
        let values = reader
            .array(64)
            .unwrap()
            .collect(|item| {
                let mut map = item.map()?;
                let value = map.key(1)?.uint()?;
                map.end()?;
                Ok(value)
            })
            .unwrap();
        assert_eq!(values.len(), 64);
        reader.finish().unwrap();
    }

    #[test]
    fn fixed_length_byte_arrays_are_checked() {
        let mut writer = Writer::new();
        writer.bytes(&[1, 2, 3]);
        let encoded = writer.into_vec();
        assert!(matches!(
            Reader::new(&encoded).byte_array::<32>(),
            Err(CodecError::Length {
                expected: 32,
                found: 3,
                ..
            })
        ));
    }

    #[test]
    fn optional_fields_round_trip() {
        let mut writer = Writer::new();
        writer.null();
        writer.uint(9);
        let encoded = writer.into_vec();
        let mut reader = Reader::new(&encoded);
        assert_eq!(reader.option(Reader::uint).unwrap(), None);
        assert_eq!(reader.option(Reader::uint).unwrap(), Some(9));
        reader.finish().unwrap();
    }
}
