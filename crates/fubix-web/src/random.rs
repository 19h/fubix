//! The one capability this engine asks of its host.
//!
//! A WebAssembly module has no entropy of its own. Rather than pull in a binding
//! generator to reach `crypto.getRandomValues`, the engine declares a single
//! import and the host provides it. The whole of the engine's dependence on the
//! outside world for secret material is therefore two lines of interface, in one
//! file, with a name that says what it is.
//!
//! That matters more here than the convenience does. Assumption `A-03` — that the
//! Recovery Key carries 256 CSPRNG bits — is what every other confidentiality
//! claim rests on, and its falsification probe is "replace the RNG with
//! predictable output and verify catastrophic failure". A reviewer can find the
//! entire attack surface for that assumption by reading this file and the one
//! host function it names.
//!
//! Randomness failures are surfaced as errors, never as zeros or a fallback
//! generator. A client that cannot get entropy must refuse to create keys.

#![cfg(target_family = "wasm")]

#[expect(
    unsafe_code,
    reason = "single WASM host import for cryptographic randomness (crypto.getRandomValues)"
)]
#[link(wasm_import_module = "fubix")]
unsafe extern "C" {
    /// The host's cryptographic random source.
    ///
    /// The host must fill `len` bytes at `pointer` from a cryptographically
    /// secure generator — `crypto.getRandomValues` in a browser — and return
    /// zero. Any other return value means it could not, and the engine fails
    /// closed rather than proceeding with predictable material.
    #[link_name = "host_random"]
    fn host_random(pointer: *mut u8, len: usize) -> u32;
}

/// The error reported when the host cannot supply entropy.
///
/// Constructed in `getrandom`'s custom range so that it is distinguishable from
/// any error the library itself defines.
const HOST_UNAVAILABLE: getrandom::Error = getrandom::Error::new_custom(1);

/// `getrandom`'s custom backend hook.
///
/// # Safety
///
/// `dest` must address `len` writable bytes.
#[expect(
    unsafe_code,
    reason = "getrandom custom backend symbol and FFI call to host_random"
)]
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    if len == 0 {
        return Ok(());
    }
    // SAFETY: the caller guarantees `dest` addresses `len` writable bytes, and
    // the host contract is that it writes exactly that many.
    let status = unsafe { host_random(dest, len) };
    if status == 0 {
        Ok(())
    } else {
        Err(HOST_UNAVAILABLE)
    }
}
