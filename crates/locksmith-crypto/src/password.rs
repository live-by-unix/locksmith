//! Password-protected manifest envelopes (Argon2id + AES-256-GCM).
//!
//! A protected `.smith` stores an envelope:
//! `{ kdf: {algo, salt, params}, wrapped: nonce||ct||tag }`
//! where the plaintext is the manifest JSON (canonical form). The KEK is
//! derived from the user password via Argon2id; the password never leaves
//! the local machine and is never logged.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::{random_bytes, CryptoError, Result};

pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    /// Argon2 variant; always "argon2id".
    pub algo: String,
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Iterations.
    pub iterations: u32,
    /// Parallelism.
    pub parallelism: u32,
    /// base64 salt.
    pub salt_b64: String,
}

impl Default for KdfParams {
    fn default() -> Self {
        // OWASP-recommended minimums for Argon2id.
        Self {
            algo: "argon2id".into(),
            memory_kib: 64 * 1024, // 64 MiB
            iterations: 3,
            parallelism: 1,
            salt_b64: String::new(),
        }
    }
}

/// The encrypted envelope stored inside a password-protected `.smith`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordEnvelope {
    pub kdf: KdfParams,
    /// base64(nonce || ciphertext || tag)
    pub wrapped_b64: String,
}

/// Derive a 32-byte KEK from `password` using the given KDF params.
pub fn derive_kek(password: &str, params: &KdfParams) -> Result<[u8; KEY_LEN]> {
    use base64::Engine;
    let salt_bytes = base64::engine::general_purpose::STANDARD
        .decode(params.salt_b64.trim())
        .map_err(|e| CryptoError::InvalidInput(format!("bad kdf salt: {e}")))?;
    if salt_bytes.len() < 16 {
        return Err(CryptoError::InvalidInput("kdf salt too short".into()));
    }
    let argon2 = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(
            params.memory_kib,
            params.iterations,
            params.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|e| CryptoError::InvalidInput(format!("bad kdf params: {e}")))?,
    );
    let mut out = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), &salt_bytes, &mut out)
        .map_err(|e| CryptoError::Hash(format!("argon2: {e}")))?;
    Ok(out)
}

/// Encrypt `plaintext` under a password, producing a `PasswordEnvelope`.
pub fn encrypt_blob(password: &str, plaintext: &[u8]) -> Result<PasswordEnvelope> {
    let mut params = KdfParams::default();
    let salt_bytes = random_bytes(16)?;
    use base64::Engine;
    params.salt_b64 = base64::engine::general_purpose::STANDARD.encode(&salt_bytes);

    let kek = derive_kek(password, &params)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&kek));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = b"locksmith/manifest-envelope/v1";
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;
    let mut blob = Vec::with_capacity(NONCE_LEN + ct.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);
    Ok(PasswordEnvelope {
        kdf: params,
        wrapped_b64: base64::engine::general_purpose::STANDARD.encode(&blob),
    })
}

/// Decrypt a `PasswordEnvelope` with `password`.
pub fn decrypt_blob(envelope: &PasswordEnvelope, password: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(envelope.wrapped_b64.trim())
        .map_err(|e| CryptoError::InvalidInput(format!("bad envelope: {e}")))?;
    if blob.len() < NONCE_LEN + 16 {
        return Err(CryptoError::DecryptionFailed);
    }
    let kek = derive_kek(password, &envelope.kdf)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&kek));
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let aad = b"locksmith/manifest-envelope/v1";
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ct, aad })
        .map_err(|_| CryptoError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip() {
        let secret = br#"{"hello":"world"}"#;
        let env = encrypt_blob("correct horse battery staple", secret).unwrap();
        let pt = decrypt_blob(&env, "correct horse battery staple").unwrap();
        assert_eq!(pt, secret);
        assert!(decrypt_blob(&env, "wrong").is_err());
    }
}
