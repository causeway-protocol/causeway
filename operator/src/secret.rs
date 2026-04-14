//! Zeroizing wrapper for cleartext share material.
//!
//! Stub: the real wrapper with explicit `Zeroize`/`Drop` impls and an
//! exhaustive test lands in commit #108. This stub is just enough to
//! type-check the share-db API; the security guarantee is wired up
//! before any signing path uses it.

#[derive(Debug)]
pub struct SecretShare(Vec<u8>);

impl SecretShare {
    pub fn new(bytes: Vec<u8>) -> Self {
        SecretShare(bytes)
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.0
    }
}
