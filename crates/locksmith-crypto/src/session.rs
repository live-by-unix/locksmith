//! AES-256-GCM session encryption (Layer 1) and content encryption (Layer 2).
//!
//! Both layers use HKDF-SHA-256 for key derivation, random 96-bit nonces,
//! and authenticated associated data (AAD) binding context.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use hkdf::Hkdf;
use rand::RngCore;
use zeroize::Zeroize;

use crate::{CryptoError, Result};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;

/// Derive a 32-byte key via HKDF-SHA-256.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; KEY_LEN] {
    let hk = Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; KEY_LEN];
    hk.expand(info, &mut okm)
        .expect("HKDF expand to 32 bytes cannot fail");
    okm
}

/// Derive two independent keys (e.g. send/recv or session/content) from one
/// master secret using distinct info strings.
pub fn derive_key_pair(
    master: &[u8],
    salt: &[u8],
    info_a: &[u8],
    info_b: &[u8],
) -> ([u8; 32], [u8; 32]) {
    (
        hkdf_sha256(master, salt, info_a),
        hkdf_sha256(master, salt, info_b),
    )
}

/// Encrypt `plaintext` with AES-256-GCM. Returns `nonce || ciphertext||tag`.
pub fn aes_gcm_encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(nonce);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a blob produced by `aes_gcm_encrypt` (`nonce || ct||tag`).
pub fn aes_gcm_decrypt(key: &[u8; KEY_LEN], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(CryptoError::DecryptionFailed);
    }
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Generate a random nonce.
pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut n);
    n
}

/// ---- Layer 1: session encryption ----
/// A unidirectional session cipher with a monotonically increasing nonce
/// counter (96-bit: 4-byte random prefix + 8-byte counter, never reused within
/// a session; sessions are ephemeral so nonces are not persisted).
pub struct SessionCipher {
    key: [u8; KEY_LEN],
    nonce_prefix: [u8; 4],
    counter: u64,
    aad_context: Vec<u8>,
}

impl SessionCipher {
    /// Create from a session key and an AAD context string (e.g. swarm id +
    /// direction). The key must come from `derive_session_keys`.
    pub fn new(key: [u8; KEY_LEN], aad_context: &[u8]) -> Self {
        let mut prefix = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut prefix);
        Self {
            key,
            nonce_prefix: prefix,
            counter: 0,
            aad_context: aad_context.to_vec(),
        }
    }

    fn next_nonce(&mut self) -> [u8; NONCE_LEN] {
        let mut n = [0u8; NONCE_LEN];
        n[..4].copy_from_slice(&self.nonce_prefix);
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter += 1;
        n
    }

    /// Encrypt a session frame. AAD binds the frame to swarm/session context.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.next_nonce();
        // aes_gcm_encrypt already prepends the nonce: output is nonce||ct||tag.
        aes_gcm_encrypt(&self.key, &nonce, &self.aad_context, plaintext)
    }

    /// Decrypt a session frame produced by the peer's `encrypt`.
    /// `blob` is `nonce || ciphertext || tag`.
    pub fn decrypt(&self, blob: &[u8]) -> Result<Vec<u8>> {
        aes_gcm_decrypt(&self.key, &self.aad_context, blob)
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }
}

impl Drop for SessionCipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Derive independent session keys for two directions from a shared secret
/// and the swarm identifier.
pub fn derive_session_keys(shared_secret: &[u8], swarm_id: &[u8]) -> ([u8; 32], [u8; 32]) {
    let salt = sha2_labeled(swarm_id, b"session-salt");
    derive_key_pair(
        shared_secret,
        &salt,
        b"locksmith/session/send/v1",
        b"locksmith/session/recv/v1",
    )
}

fn sha2_labeled(context: &[u8], label: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(label);
    h.update(b"\x00");
    h.update(context);
    h.finalize().into()
}

/// ---- Layer 2: content encryption ----
/// Encrypt a single piece's plaintext for swarm content protection.
/// AAD binds: swarm_id || file_index || piece_index || piece_size.
/// Output: nonce(12) || ciphertext||tag.
pub fn encrypt_piece(
    content_key: &[u8; KEY_LEN],
    swarm_id: &[u8],
    file_index: u32,
    piece_index: u64,
    piece_size: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let nonce = random_nonce();
    let aad = piece_aad(swarm_id, file_index, piece_index, piece_size);
    aes_gcm_encrypt(content_key, &nonce, &aad, plaintext)
}

/// Decrypt a piece produced by `encrypt_piece`.
pub fn decrypt_piece(
    content_key: &[u8; KEY_LEN],
    swarm_id: &[u8],
    file_index: u32,
    piece_index: u64,
    piece_size: u64,
    blob: &[u8],
) -> Result<Vec<u8>> {
    let aad = piece_aad(swarm_id, file_index, piece_index, piece_size);
    aes_gcm_decrypt(content_key, &aad, blob)
}

fn piece_aad(swarm_id: &[u8], file_index: u32, piece_index: u64, piece_size: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(swarm_id.len() + 20);
    aad.extend_from_slice(swarm_id);
    aad.extend_from_slice(&file_index.to_be_bytes());
    aad.extend_from_slice(&piece_index.to_be_bytes());
    aad.extend_from_slice(&piece_size.to_be_bytes());
    aad
}

/// Derive the swarm content key from a password-independent secret or
/// password-derived KEK.
pub fn derive_content_key(master: &[u8], swarm_id: &[u8]) -> [u8; KEY_LEN] {
    hkdf_sha256(master, swarm_id, b"locksmith/content/v1")
}

/// Convenience: generate a fresh random 32-byte content key.
pub fn generate_content_key() -> Result<[u8; KEY_LEN]> {
    let mut k = [0u8; KEY_LEN];
    rand::thread_rng().fill_bytes(&mut k);
    Ok(k)
}
