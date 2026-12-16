// SPDX-License-Identifier: Apache-2.0

//! Volatile zeroization primitives for sensitive in-memory authentication tokens.
//!
//! Confines the single `ptr::write_volatile` block required by ANSSI-PA-074 R23/R27
//! into a minimal dependency-free crate so `pacgate-core` and the `pacgate` binary
//! enforce `#![forbid(unsafe_code)]`.

use core::fmt;
use core::ptr;
use core::sync::atomic::{Ordering, compiler_fence};

/// Marker constant for crate wiring.
pub const CRATE_NAME: &str = "pacgate-secret";

/// Overwrites every byte in `buf` with `0u8` using volatile writes and a compiler
/// memory fence so optimizing compilers cannot elide secret scrubbing (ANSSI-PA-074 R23).
pub fn zeroize_slice(buf: &mut [u8]) {
    let ptr = buf.as_mut_ptr();
    for offset in 0..buf.len() {
        // SAFETY: `offset < buf.len()` and `ptr` originates from an exclusive `&mut [u8]`,
        // so `ptr.add(offset)` is valid, aligned for `u8`, and uniquely writable.
        unsafe {
            ptr::write_volatile(ptr.add(offset), 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Owned byte buffer holding sensitive authentication material (e.g., SSPI tokens).
///
/// Call [`SecretBytes::zeroize`] explicitly immediately after transmitting a token
/// (ANSSI-PA-074 R27); [`Drop`] also scrubs the buffer as defense-in-depth (R23/R25).
pub struct SecretBytes {
    inner: Vec<u8>,
}

impl SecretBytes {
    /// Wraps an owned byte vector in a volatile-zeroizing guard.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    /// Returns a read-only view of the underlying sensitive bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    /// Returns the number of sensitive bytes currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when the buffer contains zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Explicitly zeroes all bytes currently stored in the buffer and clears its length.
    ///
    /// Infallible by design so it can safely be called both explicitly (R27) and from `Drop` (R25).
    pub fn zeroize(&mut self) {
        zeroize_slice(self.inner.as_mut_slice());
        self.inner.clear();
    }
}

impl Drop for SecretBytes {
    // SAFETY/REVIEW (ANSSI-PA-074 R24/R25): Deterministic, infallible scrubbing of
    // sensitive token buffers before deallocation; cannot panic.
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// Owned UTF-8 string holding sensitive header values (e.g., Base64 `Proxy-Authorization`).
///
/// Backed by [`SecretBytes`] so all scrubbing shares a single volatile implementation and
/// `Debug` never prints secret contents.
pub struct SecretString {
    inner: SecretBytes,
}

impl SecretString {
    /// Wraps an owned UTF-8 `String` in a volatile-zeroizing guard.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self {
            inner: SecretBytes::new(value.into_bytes()),
        }
    }

    /// Returns the string contents as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // `SecretString` is only ever constructed from a valid `String` and cleared to empty.
        core::str::from_utf8(self.inner.as_slice()).unwrap_or("")
    }

    /// Returns the byte length of the secret string.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Explicitly zeroes the underlying UTF-8 bytes and clears the string (ANSSI-PA-074 R27).
    pub fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::{CRATE_NAME, SecretBytes, SecretString, zeroize_slice};

    #[test]
    fn crate_name_matches() {
        assert_eq!(CRATE_NAME, "pacgate-secret");
    }

    #[test]
    fn zeroize_slice_overwrites_all_bytes() {
        let mut buf = vec![0x41u8, 0x42, 0x43, 0xff, 0x10];
        zeroize_slice(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn secret_bytes_zeroize_clears_and_redacts_debug() {
        let mut secret = SecretBytes::new(b"kerberos-token-bytes".to_vec());
        assert_eq!(secret.len(), 20);
        assert!(!secret.is_empty());
        assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])");
        assert_eq!(secret.as_slice(), b"kerberos-token-bytes");

        secret.zeroize();
        assert!(secret.is_empty());
        assert_eq!(secret.len(), 0);
    }

    #[test]
    fn secret_string_zeroize_clears_and_redacts_debug() {
        let mut secret = SecretString::new("Negotiate YIIFakeToken".to_owned());
        assert_eq!(secret.as_str(), "Negotiate YIIFakeToken");
        assert_eq!(format!("{secret:?}"), "SecretString([REDACTED])");

        secret.zeroize();
        assert!(secret.is_empty());
        assert_eq!(secret.as_str(), "");
    }
}
