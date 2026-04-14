//! Encrypted share storage on top of Postgres.
//!
//! Cleartext share material NEVER touches the database. The ChaCha20-Poly1305
//! envelope below is keyed off the operator's ed25519 identity secret via
//! HKDF — losing the identity secret is equivalent to losing every share.
//!
//! In-memory cleartext is held in a `SecretShare` wrapper that zeroizes
//! on drop (see `src/secret.rs`).

use anyhow::{anyhow, Context, Result};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use sqlx::Row;

use crate::db::DbPool;
use crate::secret::SecretShare;

/// 32-byte symmetric key for envelope encryption.
pub type EnvelopeKey = [u8; 32];

/// Derive the envelope key from the operator's identity secret.
/// HKDF-SHA256 with a fixed info string so different envelopes can be
/// derived in the future (per-vault keys, etc.) without re-issuing
/// identities.
pub fn derive_envelope_key(identity_secret: &[u8; 32]) -> EnvelopeKey {
    let hk = Hkdf::<Sha256>::new(Some(b"causeway:operator:share-envelope:v1"), identity_secret);
    let mut out = [0u8; 32];
    hk.expand(b"chacha20-poly1305", &mut out)
        .expect("32-byte expand from HKDF-SHA256 always succeeds");
    out
}

/// Composite key uniquely identifying a stored share.
#[derive(Debug, Clone)]
pub struct ShareKey<'a> {
    pub vault_pubkey: &'a [u8; 32],
    pub vault_epoch: i32,
    pub asset: &'a str,
    pub tenant: Option<&'a [u8; 32]>,
    pub derivation_path_hash: Option<&'a [u8; 32]>,
}

/// Pure encryption surface — exposed so unit tests can exercise the
/// round-trip without spinning up Postgres. Returns `(ciphertext, nonce)`.
pub fn encrypt_share(envelope_key: &EnvelopeKey, cleartext: &[u8]) -> Result<(Vec<u8>, [u8; 12])> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(envelope_key));
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), cleartext)
        .map_err(|_| anyhow!("chacha20-poly1305 encrypt failed"))?;
    Ok((ciphertext, nonce_bytes))
}

/// Pure decryption surface, mirroring `encrypt_share`. Wraps the result
/// in `SecretShare` so callers can't forget zeroization.
pub fn decrypt_share(
    envelope_key: &EnvelopeKey,
    ciphertext: &[u8],
    nonce_bytes: &[u8; 12],
) -> Result<SecretShare> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(envelope_key));
    let cleartext = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| anyhow!("chacha20-poly1305 decrypt failed (wrong identity key?)"))?;
    Ok(SecretShare::new(cleartext))
}

/// Encrypt-and-insert a share. Returns the row count inserted (1 on
/// success, 0 if a duplicate primary key existed and we left it intact).
pub async fn store_share(
    pool: &DbPool,
    envelope_key: &EnvelopeKey,
    key: &ShareKey<'_>,
    threshold_pubkey: &[u8; 33],
    cleartext_share: &[u8],
) -> Result<u64> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(envelope_key));
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), cleartext_share)
        .map_err(|_| anyhow!("chacha20-poly1305 encrypt failed"))?;

    let result = sqlx::query(
        r#"
        INSERT INTO shares
            (vault_pubkey, vault_epoch, asset, tenant, derivation_path_hash,
             threshold_pubkey, share_blob, nonce)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (vault_pubkey, vault_epoch, asset, tenant, derivation_path_hash)
        DO NOTHING
        "#,
    )
    .bind(&key.vault_pubkey[..])
    .bind(key.vault_epoch)
    .bind(key.asset)
    .bind(key.tenant.map(|t| &t[..]))
    .bind(key.derivation_path_hash.map(|p| &p[..]))
    .bind(&threshold_pubkey[..])
    .bind(ciphertext.as_slice())
    .bind(&nonce_bytes[..])
    .execute(pool)
    .await
    .context("store_share insert")?;
    Ok(result.rows_affected())
}

/// Fetch and decrypt a share. The cleartext is wrapped in `SecretShare`
/// which zeroes its buffer on drop — never clone the inner Vec without
/// the wrapper, or you defeat the zeroization guarantee.
pub async fn load_share(
    pool: &DbPool,
    envelope_key: &EnvelopeKey,
    key: &ShareKey<'_>,
) -> Result<Option<SecretShare>> {
    let row = sqlx::query(
        r#"
        SELECT share_blob, nonce
        FROM shares
        WHERE vault_pubkey = $1
          AND vault_epoch = $2
          AND asset = $3
          AND tenant IS NOT DISTINCT FROM $4
          AND derivation_path_hash IS NOT DISTINCT FROM $5
        LIMIT 1
        "#,
    )
    .bind(&key.vault_pubkey[..])
    .bind(key.vault_epoch)
    .bind(key.asset)
    .bind(key.tenant.map(|t| &t[..]))
    .bind(key.derivation_path_hash.map(|p| &p[..]))
    .fetch_optional(pool)
    .await
    .context("load_share select")?;
    let Some(row) = row else { return Ok(None) };

    let ciphertext: Vec<u8> = row.get(0);
    let nonce_bytes: Vec<u8> = row.get(1);
    if nonce_bytes.len() != 12 {
        return Err(anyhow!(
            "stored nonce has wrong length: {}",
            nonce_bytes.len()
        ));
    }

    let cipher = ChaCha20Poly1305::new(Key::from_slice(envelope_key));
    let cleartext = cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
        .map_err(|_| anyhow!("chacha20-poly1305 decrypt failed (wrong identity key?)"))?;
    Ok(Some(SecretShare::new(cleartext)))
}
