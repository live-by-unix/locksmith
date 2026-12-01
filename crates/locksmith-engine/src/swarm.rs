//! `FileSwarmService`: serves a swarm from local files (seeder / core node).

use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use locksmith_crypto::password::derive_kek;
use locksmith_crypto::session::aes_gcm_decrypt;
use locksmith_crypto::verify_signature;
use locksmith_manifest::{AccessModeInfo, Manifest};
use locksmith_peer::{Auth, AuthResult, PexPeerInfo, Result as PeerResult, SwarmService};
use locksmith_protocol::{bitfield_bytes, bitfield_set, AccessMode};
use sha2::{Digest, Sha256};
use tokio::fs;

/// Authorization policy captured from the manifest + seed-time secrets.
pub struct FileSwarmService {
    manifest: Manifest,
    base_dir: PathBuf,
    /// Swarm password (for password-mode auth and content-key unwrap).
    password: Option<String>,
    /// Unwrapped AES-256-GCM content key when content encryption is on.
    content_key: Option<[u8; 32]>,
    /// Our Ed25519 identity (for restricted-mode server sig, future use).
    #[allow(dead_code)]
    identity: Arc<locksmith_crypto::Identity>,
    piece_counts: Vec<u64>,
    /// Upload bandwidth limiter (set by engine after construction).
    rate: parking_lot::RwLock<Option<Arc<crate::RateLimiter>>>,
}

impl FileSwarmService {
    pub fn new(
        manifest: Manifest,
        base_dir: PathBuf,
        password: Option<String>,
        identity: Arc<locksmith_crypto::Identity>,
    ) -> PeerResult<Arc<Self>> {
        let piece_counts: Vec<u64> = manifest
            .files
            .iter()
            .map(|f| {
                if f.size == 0 {
                    0
                } else {
                    f.size.div_ceil(manifest.piece_size)
                }
            })
            .collect();

        // Unwrap content key if content encryption enabled.
        let mut content_key = None;
        if manifest.encryption.enabled {
            if let (Some(wrapped), Some(kdf)) = (
                &manifest.encryption.wrapped_key_b64,
                &manifest.encryption.kdf,
            ) {
                let pw = password.clone().ok_or_else(|| {
                    locksmith_peer::PeerError::AuthRejected(
                        "content-encrypted swarm requires password to seed".into(),
                    )
                })?;
                let kek = derive_kek(&pw, kdf)
                    .map_err(|e| locksmith_peer::PeerError::AuthRejected(e.to_string()))?;
                let blob = base64_decode(wrapped).map_err(|_| {
                    locksmith_peer::PeerError::AuthRejected("bad wrapped key".into())
                })?;
                let key_bytes =
                    aes_gcm_decrypt(&kek, b"locksmith/content-key/v1", &blob).map_err(|_| {
                        locksmith_peer::PeerError::AuthRejected("content key unwrap failed".into())
                    })?;
                if key_bytes.len() == 32 {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&key_bytes);
                    content_key = Some(k);
                }
            }
        }

        Ok(Arc::new(Self {
            manifest,
            base_dir,
            password,
            content_key,
            identity,
            piece_counts,
            rate: parking_lot::RwLock::new(None),
        }))
    }

    /// Attach the engine-wide upload bandwidth limiter.
    pub fn set_rate_limiter(&self, rate: Arc<crate::RateLimiter>) {
        *self.rate.write() = Some(rate);
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Build the per-file bitfields (we have every piece of every file).
    fn full_bitfields(&self) -> Vec<Vec<u8>> {
        self.piece_counts
            .iter()
            .map(|&n| {
                let mut bf = bitfield_bytes(n);
                for i in 0..n as usize {
                    bitfield_set(&mut bf, i);
                }
                bf
            })
            .collect()
    }

    fn file_path(&self, file_index: u32) -> Option<PathBuf> {
        self.manifest
            .files
            .get(file_index as usize)
            .map(|f| self.base_dir.join(&f.path))
    }

    /// Read a piece from disk (plaintext).
    async fn read_piece_plain(&self, file_index: u32, piece_index: u64) -> PeerResult<Bytes> {
        let file = self
            .manifest
            .files
            .get(file_index as usize)
            .ok_or_else(|| locksmith_peer::PeerError::Handshake("bad file index".into()))?;
        let count = self.piece_counts[file_index as usize];
        if piece_index >= count {
            return Err(locksmith_peer::PeerError::Handshake(
                "bad piece index".into(),
            ));
        }
        let path = self.file_path(file_index).unwrap();
        let start = piece_index * self.manifest.piece_size;
        let end = (start + self.manifest.piece_size).min(file.size);
        let f = fs::File::open(&path).await?;
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let mut f = f;
        f.seek(std::io::SeekFrom::Start(start)).await?;
        let len = (end - start) as usize;
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf).await?;
        Ok(Bytes::from(buf))
    }
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| e.to_string())
}

/// Password-mode proof: SHA-256("locksmith/auth/v1" || swarm_id || nonce || password)
fn password_proof(swarm_id: &str, nonce: &str, password: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"locksmith/auth/v1\x00");
    h.update(swarm_id.as_bytes());
    h.update(b"\x00");
    h.update(nonce.as_bytes());
    h.update(b"\x00");
    h.update(password.as_bytes());
    locksmith_crypto::hex_encode(&h.finalize())
}

/// Restricted-mode signed preimage: "locksmith/auth/v1" || swarm_id || nonce
fn restricted_preimage(swarm_id: &str, nonce: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"locksmith/auth/v1\x00");
    v.extend_from_slice(swarm_id.as_bytes());
    v.push(0);
    v.extend_from_slice(nonce.as_bytes());
    v
}

/// Build an `Auth` message for joining `manifest.swarm_id`.
pub fn build_auth(
    manifest: &Manifest,
    password: Option<&str>,
    identity: &locksmith_crypto::Identity,
) -> Auth {
    let nonce =
        locksmith_crypto::hex_encode(&locksmith_crypto::random_bytes(16).unwrap_or_default());
    let swarm_id = manifest.swarm_id.clone();
    match manifest.access.mode {
        AccessModeInfo::Public => Auth {
            swarm_id,
            mode: AccessMode::Public,
            nonce,
            proof: String::new(),
            peer_ed25519_pub: Some(identity.public_key_hex()),
        },
        AccessModeInfo::Password => {
            let proof = password
                .map(|p| password_proof(&swarm_id, &nonce, p))
                .unwrap_or_default();
            Auth {
                swarm_id,
                mode: AccessMode::Password,
                nonce,
                proof,
                peer_ed25519_pub: Some(identity.public_key_hex()),
            }
        }
        AccessModeInfo::Restricted => {
            let msg = restricted_preimage(&swarm_id, &nonce);
            Auth {
                swarm_id,
                mode: AccessMode::Restricted,
                nonce,
                proof: identity.sign_hex(&msg),
                peer_ed25519_pub: Some(identity.public_key_hex()),
            }
        }
    }
}

#[async_trait::async_trait]
impl SwarmService for FileSwarmService {
    fn swarm_id(&self) -> &str {
        &self.manifest.swarm_id
    }

    fn bitfields(&self) -> Vec<Vec<u8>> {
        self.full_bitfields()
    }

    fn authorize(&self, auth: &Auth) -> std::result::Result<AuthResult, String> {
        let ok = match self.manifest.access.mode {
            AccessModeInfo::Public => {
                auth.mode == AccessMode::Public || auth.mode == AccessMode::Password
            }
            AccessModeInfo::Password => {
                if auth.mode != AccessMode::Password {
                    false
                } else if let Some(pw) = &self.password {
                    auth.proof == password_proof(&self.manifest.swarm_id, &auth.nonce, pw)
                } else {
                    false
                }
            }
            AccessModeInfo::Restricted => {
                if auth.mode != AccessMode::Restricted {
                    false
                } else {
                    let Some(peer_pub) = &auth.peer_ed25519_pub else {
                        return Ok(AuthResult {
                            ok: false,
                            reason: Some("missing peer key".into()),
                            server_nonce: None,
                            server_sig: None,
                        });
                    };
                    if !self.manifest.access.allowed_keys.contains(peer_pub) {
                        false
                    } else {
                        let msg = restricted_preimage(&self.manifest.swarm_id, &auth.nonce);
                        verify_signature(peer_pub, &msg, &auth.proof).unwrap_or(false)
                    }
                }
            }
        };
        Ok(AuthResult {
            ok,
            reason: if ok {
                None
            } else {
                Some("unauthorized".into())
            },
            server_nonce: None,
            server_sig: None,
        })
    }

    async fn fetch_piece_wire(&self, file_index: u32, piece_index: u64) -> PeerResult<Bytes> {
        let plain = self.read_piece_plain(file_index, piece_index).await?;
        let out = if let Some(key) = &self.content_key {
            let encrypted = locksmith_crypto::session::encrypt_piece(
                key,
                self.manifest.swarm_id.as_bytes(),
                file_index,
                piece_index,
                self.manifest.piece_size,
                &plain,
            )
            .map_err(|e| locksmith_peer::PeerError::Handshake(e.to_string()))?;
            Bytes::from(encrypted)
        } else {
            plain
        };
        let rate = self.rate.read().clone();
        if let Some(rate) = rate {
            rate.throttle_upload(out.len() as u64).await;
        }
        Ok(out)
    }

    fn pex_peers(&self) -> Vec<PexPeerInfo> {
        vec![]
    }
}
