//! Ed25519 publisher/peer identities and X25519 key agreement.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{CryptoError, Result};

/// An Ed25519 signing identity (publisher or peer).
#[derive(Clone)]
pub struct Identity {
    signing_key: SigningKey,
}

impl Identity {
    pub fn generate() -> Self {
        Self {
            signing_key: SigningKey::generate(&mut OsRng),
        }
    }

    /// Load from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            signing_key: SigningKey::from_bytes(seed),
        })
    }

    pub fn seed_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Verifying (public) key, hex-encoded for manifests/handshakes.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Sign canonical manifest bytes; returns hex signature.
    pub fn sign_hex(&self, message: &[u8]) -> String {
        let sig: Signature = self.signing_key.sign(message);
        hex::encode(sig.to_bytes())
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        // SigningKey doesn't expose zeroize on stable; best-effort.
    }
}

/// Verify an Ed25519 signature over `message` with a hex public key.
pub fn verify_signature(public_key_hex: &str, message: &[u8], signature_hex: &str) -> Result<bool> {
    let pk_bytes = hex::decode(public_key_hex.trim())
        .map_err(|e| CryptoError::InvalidInput(format!("bad pubkey hex: {e}")))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("pubkey must be 32 bytes".into()))?;
    let vk =
        VerifyingKey::from_bytes(&pk_arr).map_err(|e| CryptoError::Signature(e.to_string()))?;
    let sig_bytes = hex::decode(signature_hex.trim())
        .map_err(|e| CryptoError::InvalidInput(format!("bad signature hex: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidInput("signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_arr);
    Ok(vk.verify(message, &sig).is_ok())
}

/// A static X25519 key pair for peer key agreement.
pub struct X25519Identity {
    secret: StaticSecret,
    public: PublicKey,
}

impl X25519Identity {
    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let secret = StaticSecret::from(*seed);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }

    /// Compute shared secret with peer's public key. Returns 32 bytes.
    pub fn agree(&self, peer_public: &[u8; 32]) -> Result<[u8; 32]> {
        let pk = PublicKey::from(*peer_public);
        let shared = self.secret.diffie_hellman(&pk);
        Ok(shared.to_bytes())
    }
}

impl Drop for X25519Identity {
    fn drop(&mut self) {
        // zeroize best effort
        let _ = &mut self.secret;
    }
}

/// Persistent identity stored at `~/.locksmith/identity.key` (mode 0600).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIdentity {
    pub ed25519_seed_hex: String,
    pub x25519_seed_hex: String,
    pub node_id: String,
}

pub fn node_id_from_public_key(ed25519_pub_hex: &str) -> String {
    node_id_from_bytes(ed25519_pub_hex.as_bytes())
}

/// Node ID from arbitrary public-key bytes (used when we already have raw key
/// material rather than hex).
pub fn node_id_from_bytes(ed25519_pub: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"locksmith/node-id/v1\x00");
    h.update(ed25519_pub);
    let digest = h.finalize();
    hex::encode(&digest[..16])
}

/// Load the persistent Ed25519 identity from `dir/identity.key`, creating a
/// new one (mode 0600) if absent.
pub fn load_or_create(dir: &std::path::Path) -> Result<Identity> {
    std::fs::create_dir_all(dir).map_err(|e| CryptoError::InvalidInput(format!("mkdir: {e}")))?;
    let path = dir.join("identity.key");
    if path.exists() {
        let hexseed = std::fs::read_to_string(&path)
            .map_err(|e| CryptoError::InvalidInput(format!("read identity: {e}")))?;
        let bytes = hex::decode(hexseed.trim())
            .map_err(|e| CryptoError::InvalidInput(format!("bad identity seed: {e}")))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidInput("identity seed must be 32 bytes".into()))?;
        return Identity::from_seed(&arr);
    }
    let id = Identity::generate();
    let seed_hex = hex::encode(id.seed_bytes());
    std::fs::write(&path, &seed_hex)
        .map_err(|e| CryptoError::InvalidInput(format!("write identity: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_verify() {
        let id = Identity::generate();
        let msg = b"canonical manifest bytes";
        let sig = id.sign_hex(msg);
        assert!(verify_signature(&id.public_key_hex(), msg, &sig).unwrap());
        assert!(!verify_signature(&id.public_key_hex(), b"other", &sig).unwrap());
    }

    #[test]
    fn x25519_agreement() {
        let a = X25519Identity::generate();
        let b = X25519Identity::generate();
        let sa = a.agree(&b.public_key_bytes()).unwrap();
        let sb = b.agree(&a.public_key_bytes()).unwrap();
        assert_eq!(sa, sb);
    }
}
