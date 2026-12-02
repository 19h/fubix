//! Compression, applied before encryption and only ever inside a padded frame.
//!
//! Compressing before encrypting is safe here *because* the result is padded to a
//! length class (§20.3). Without padding, compressed length is a content oracle:
//! that is the CRIME/BREACH family, and it works whenever an attacker can
//! influence part of a secret-bearing plaintext. Two rules follow, and both are
//! structural rather than advisory:
//!
//! * compression is applied to one complete object at a time, so no compression
//!   context is ever shared between two Drops or between attacker-influenced and
//!   secret data;
//! * the compressor is only *permitted* to win — [`compress`] emits the stored
//!   form only when it is actually smaller, so pathological input never inflates.
//!
//! Decompression is bounded. An attacker who can write ciphertext to a Drop the
//! victim reads could otherwise supply a decompression bomb, and the client
//! decompresses before it can authenticate anything about the content.

use miniz_oxide::deflate::compress_to_vec;
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::{DecompressorOxide, decompress as raw_decompress, inflate_flags};

/// Marker byte for a stored-uncompressed frame.
const RAW: u8 = 0;
/// Marker byte for a DEFLATE-compressed frame.
const DEFLATE: u8 = 1;

/// Compression level: 6 is the usual quality/latency knee for text.
const LEVEL: u8 = 6;

/// Largest plaintext [`decompress`] will produce.
pub const MAX_DECOMPRESSED: usize = 16 << 20;

/// A compressed frame was malformed or exceeded the expansion limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CompressError {
    /// The frame is empty or its marker byte is unknown.
    #[error("compressed frame is malformed")]
    Malformed,
    /// Decompression exceeded [`MAX_DECOMPRESSED`].
    #[error("decompressed size exceeds the {MAX_DECOMPRESSED}-byte limit")]
    TooLarge,
}

/// Frames `data`, compressing it only if that is smaller.
pub fn compress(data: &[u8]) -> Vec<u8> {
    let compressed = compress_to_vec(data, LEVEL);
    if compressed.len() < data.len() {
        let mut out = Vec::with_capacity(compressed.len().saturating_add(1));
        out.push(DEFLATE);
        out.extend_from_slice(&compressed);
        out
    } else {
        let mut out = Vec::with_capacity(data.len().saturating_add(1));
        out.push(RAW);
        out.extend_from_slice(data);
        out
    }
}

/// Reverses [`compress`], refusing to expand beyond [`MAX_DECOMPRESSED`].
pub fn decompress(frame: &[u8]) -> Result<Vec<u8>, CompressError> {
    let (marker, body) = frame.split_first().ok_or(CompressError::Malformed)?;
    match *marker {
        RAW => {
            if body.len() > MAX_DECOMPRESSED {
                return Err(CompressError::TooLarge);
            }
            Ok(body.to_vec())
        }
        DEFLATE => inflate_exact_with_limit(body, MAX_DECOMPRESSED),
        _ => Err(CompressError::Malformed),
    }
}

fn inflate_exact_with_limit(
    mut input: &[u8],
    max_output_size: usize,
) -> Result<Vec<u8>, CompressError> {
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let initial = input.len().saturating_mul(2).clamp(64, max_output_size);
    let mut out = vec![0u8; initial];
    let mut decomp = Box::<DecompressorOxide>::default();
    let mut out_pos = 0usize;

    loop {
        let (status, in_consumed, out_consumed) =
            raw_decompress(&mut decomp, input, &mut out, out_pos, flags);
        out_pos = out_pos.saturating_add(out_consumed);
        match status {
            TINFLStatus::Done => {
                // Canonical frames must not carry unconsumed trailing garbage
                // after the DEFLATE end-of-block marker.
                if in_consumed != input.len() {
                    return Err(CompressError::Malformed);
                }
                out.truncate(out_pos);
                return Ok(out);
            }
            TINFLStatus::HasMoreOutput => {
                let Some(rest) = input.get(in_consumed..) else {
                    return Err(CompressError::Malformed);
                };
                input = rest;
                if out.len() >= max_output_size {
                    return Err(CompressError::TooLarge);
                }
                let next_len = out.len().saturating_mul(2).min(max_output_size);
                out.resize(next_len, 0);
            }
            _ => return Err(CompressError::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressible_input_round_trips_and_shrinks() {
        let data = "the same sentence, many times over. "
            .repeat(200)
            .into_bytes();
        let frame = compress(&data);
        assert_eq!(frame.first(), Some(&DEFLATE));
        assert!(frame.len() < data.len() / 4);
        assert_eq!(decompress(&frame).unwrap(), data);
    }

    #[test]
    fn incompressible_input_is_stored_rather_than_inflated() {
        let data = crate::crypto::random_array::<4096>().unwrap().to_vec();
        let frame = compress(&data);
        assert_eq!(frame.first(), Some(&RAW));
        assert_eq!(frame.len(), data.len() + 1);
        assert_eq!(decompress(&frame).unwrap(), data);
    }

    #[test]
    fn empty_input_round_trips() {
        assert_eq!(decompress(&compress(b"")).unwrap(), b"");
    }

    #[test]
    fn malformed_frames_are_rejected() {
        assert_eq!(decompress(&[]), Err(CompressError::Malformed));
        assert_eq!(decompress(&[9, 1, 2, 3]), Err(CompressError::Malformed));
        assert_eq!(
            decompress(&[DEFLATE, 0xFF, 0xFF]),
            Err(CompressError::Malformed)
        );
    }

    #[test]
    fn a_decompression_bomb_is_refused() {
        let bomb = vec![0u8; MAX_DECOMPRESSED + (1 << 20)];
        let frame = compress(&bomb);
        assert_eq!(
            frame.first(),
            Some(&DEFLATE),
            "the test premise requires compression"
        );
        assert_eq!(decompress(&frame), Err(CompressError::TooLarge));
    }

    #[test]
    fn compression_never_expands_the_frame_beyond_one_byte() {
        for length in [0usize, 1, 17, 1000, 65_536] {
            let data = crate::crypto::random_array::<32>()
                .unwrap()
                .repeat(length.div_ceil(32));
            let data = &data[..length.min(data.len())];
            assert!(compress(data).len() <= data.len() + 1);
        }
    }
}
