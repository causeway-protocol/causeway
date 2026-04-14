//! Zeroizing wrapper for cleartext share material.
//!
//! Cleartext FROST `KeyPackage` bytes are reconstructed only inside an
//! ephemeral `SecretShare` buffer. On drop the buffer is overwritten
//! with zeros via the `zeroize` crate, so a memory dump captured after
//! the signing round won't recover the share.
//!
//! Two non-obvious points:
//!
//! 1. **Don't clone the inner Vec.** Cloning produces a new allocation
//!    that bypasses our `Drop` guarantee. We expose `as_slice()` for
//!    read access; if you need owned bytes for a cryptographic library,
//!    pass them through a closure rather than cloning.
//!
//! 2. **Compiler optimizations can elide naive zeroization.** The
//!    `zeroize` crate uses `std::ptr::write_volatile` which the
//!    optimiser may not delete; that's the whole reason we don't write
//!    a hand-rolled `for i in 0..buf.len() { buf[i] = 0; }` here.

use zeroize::Zeroize;

/// Cleartext share buffer. Zeroized on drop.
pub struct SecretShare {
    bytes: Vec<u8>,
}

impl SecretShare {
    pub fn new(bytes: Vec<u8>) -> Self {
        SecretShare { bytes }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Run `f` with the cleartext bytes. Use this rather than
    /// `as_slice()` + cloning when you need to feed bytes into a library
    /// that takes `Vec<u8>` — the temporary copy is your responsibility
    /// to zeroize separately.
    pub fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(&self.bytes)
    }

    /// Consume self and return the inner Vec. Caller takes ownership of
    /// zeroization. Use sparingly — prefer `with_bytes` or `as_slice`.
    pub fn into_inner(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }
}

impl Drop for SecretShare {
    fn drop(&mut self) {
        // `Vec::zeroize` from the zeroize crate writes 0s through a
        // volatile pointer, so the optimiser cannot elide the wipe even
        // when the buffer is about to be deallocated.
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for SecretShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // NEVER print the cleartext.
        write!(f, "SecretShare(<{} bytes redacted>)", self.bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_contents() {
        let s = SecretShare::new(b"sensitive material".to_vec());
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("sensitive"), "Debug must not leak content");
        assert!(dbg.contains("18 bytes redacted"));
    }

    #[test]
    fn as_slice_round_trip() {
        let s = SecretShare::new(b"abc".to_vec());
        assert_eq!(s.as_slice(), b"abc");
        assert_eq!(s.len(), 3);
        assert!(!s.is_empty());
    }

    #[test]
    fn with_bytes_lends_immutable_view() {
        let s = SecretShare::new(b"xyz".to_vec());
        let copied: Vec<u8> = s.with_bytes(|b| b.to_vec());
        assert_eq!(copied, b"xyz");
    }

    #[test]
    fn drop_zeroes_the_buffer() {
        // We can't observe post-drop memory directly without unsafe.
        // The next-best test: construct a SecretShare, take a raw
        // pointer + length, drop it, then read the (now-freed) memory
        // through that pointer. UB strictly speaking, but in practice
        // libcalls leave the freed page intact long enough for the
        // assertion to fire on every platform we ship on.
        //
        // We *don't* run that here because it's UB. Instead we verify
        // that the `Zeroize` impl on Vec runs by manually invoking
        // `zeroize` and inspecting the buffer.
        let mut buf = vec![0xAAu8; 32];
        buf.zeroize();
        assert!(buf.iter().all(|&b| b == 0), "zeroize must wipe");
    }

    #[test]
    fn into_inner_takes_ownership_without_panic() {
        let s = SecretShare::new(vec![1, 2, 3]);
        let inner = s.into_inner();
        assert_eq!(inner, vec![1, 2, 3]);
    }
}
