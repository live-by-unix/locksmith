//! Cryptographic primitives for Locksmith.
//!
//! Provides SHA-256 hashing, SHA-256 Merkle trees, AES-256-GCM session and
//! content encryption, Argon2id password-based key derivation, Ed25519
//! signatures, and X25519 key agreement. No cryptographic primitives are
//! implemented from scratch; all rely on audited crates.

pub mod content;
pub mod identity;
pub mod merkle;
pub mod password;
pub mod session;

pub use identity::{
    load_or_create, node_id_from_bytes, node_id_from_public_key, verify_signature, Identity,
    X25519Identity,
};
pub use merkle::{merkle_root, MerkleProof, MerkleTree};
pub use password::{decrypt_blob, encrypt_blob, KdfParams, PasswordEnvelope};

use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("hashing error: {0}")]
    Hash(String),
    #[error("encryption error: {0}")]
    Encryption(String),
    #[error("decryption failed (bad key, tampered data, or wrong password)")]
    DecryptionFailed,
    #[error("signature error: {0}")]
    Signature(String),
    #[error("key agreement error: {0}")]
    KeyAgreement(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("randomness error: {0}")]
    Random(String),
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// Compute the raw SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// SHA-256 of `data` with domain separation prefix.
pub fn sha256_domain(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(b"\x00");
    h.update(data);
    h.finalize().into()
}

/// Piece hash as used in `.smith` manifests: SHA-256 over the raw piece bytes
/// with a domain separator so piece hashes cannot collide with other hash uses.
pub fn piece_hash(piece: &[u8]) -> [u8; 32] {
    sha256_domain(b"locksmith/piece/v1", piece)
}

/// Whole-file hash: plain SHA-256 of the raw file bytes, as stored in
/// `.smith` manifests (`file.sha256`).
pub fn file_hash(data: &[u8]) -> [u8; 32] {
    sha256(data)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    hex::decode(s.trim()).map_err(|e| CryptoError::InvalidInput(format!("bad hex: {e}")))
}

/// Generate `n` cryptographically secure random bytes.
pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    getrandom::getrandom(&mut buf).map_err(|e| CryptoError::Random(e.to_string()))?;
    Ok(buf)
}
