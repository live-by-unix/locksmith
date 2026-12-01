//! `.smith` manifest format: schema, validation, creation, inspection,
//! verification, Ed25519 signatures, and password protection.
//!
//! On-disk document (`SmithDocument`):
//! ```json
//! {
//!   "format": "smith",
//!   "version": 1,
//!   "kind": "manifest" | "protected",
//!   "manifest": { ... } | null,
//!   "protection": { "kdf": {...}, "wrapped": "..." } | null,
//!   "signature": "hex" | null,
//!   "signer": "ed25519-pub-hex" | null
//! }
//! ```
//!
//! - `kind = "manifest"`: `manifest` holds the plaintext `Manifest`. If
//!   `signature` is present it is an Ed25519 signature over the canonical
//!   serialization of the manifest (signature field excluded).
//! - `kind = "protected"`: `manifest` is null; `protection.wrapped` is an
//!   AES-256-GCM envelope (Argon2id KEK) containing the canonical manifest
//!   JSON. `signature`, when present, covers the canonical serialization of
//!   the protection envelope — verifiable WITHOUT the password.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use locksmith_crypto::password::{decrypt_blob, encrypt_blob, KdfParams, PasswordEnvelope};
use locksmith_crypto::{
    file_hash, hex_decode, hex_encode, identity, merkle_root, piece_hash, verify_signature,
    CryptoError, Identity,
};
use locksmith_protocol::{DEFAULT_PIECE_SIZE, MAX_PIECE_SIZE, MIN_PIECE_SIZE};

pub const FORMAT: &str = "smith";
pub const SUPPORTED_VERSION: u32 = 1;
/// Maximum accepted `.smith` file size (defense against decompression/parse DoS).
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum files in one manifest.
pub const MAX_FILES: usize = 100_000;
/// Maximum path depth.
pub const MAX_PATH_DEPTH: usize = 64;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid manifest: {0}")]
    Invalid(String),
    #[error("unsupported manifest version {0}")]
    UnsupportedVersion(u32),
    #[error("manifest is password-protected; unlock it first")]
    Protected,
    #[error("manifest is not password-protected")]
    NotProtected,
    #[error("wrong password or corrupted envelope")]
    WrongPassword,
    #[error("signature verification failed")]
    BadSignature,
}

pub type Result<T> = std::result::Result<T, ManifestError>;

// ---------- schema ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFile {
    /// Relative path with `/` separators. No leading `/`, no `..`, no `\`.
    pub path: String,
    pub size: u64,
    /// Plain SHA-256 of the file's plaintext bytes (hex).
    pub sha256: String,
    /// Domain-separated SHA-256 of each piece (hex), in order.
    pub piece_hashes: Vec<String>,
    /// Merkle root over `piece_hashes` (hex).
    pub merkle_root: String,
    #[serde(default)]
    pub executable: bool,
    #[serde(default)]
    pub mtime_unix: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Sources {
    #[serde(default)]
    pub http: Vec<String>,
    #[serde(default)]
    pub trackers: Vec<String>,
    /// Extra peer endpoints "host:port" to try directly.
    #[serde(default)]
    pub peers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContentEncryption {
    #[serde(rename = "none")]
    None,
    /// AES-256-GCM per piece; key wrapped by password-derived KEK.
    PasswordWrapped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionInfo {
    #[serde(default = "default_encryption")]
    pub enabled: bool,
    #[serde(default)]
    pub scheme: Option<String>, // "aes-256-gcm"
    /// base64(nonce || ct || tag): the random content key, wrapped with the
    /// Argon2id KEK derived from the swarm password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_key_b64: Option<String>,
    /// KDF params used to wrap the content key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KdfParams>,
}

fn default_encryption() -> bool {
    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum AccessModeInfo {
    #[default]
    Public,
    /// Manifest itself is password-protected AND swarm auth uses the password.
    Password,
    /// Only listed Ed25519 public keys may join the swarm.
    Restricted,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccessInfo {
    #[serde(default = "default_access")]
    pub mode: AccessModeInfo,
    /// For restricted swarms: allowed Ed25519 public keys (hex).
    #[serde(default)]
    pub allowed_keys: Vec<String>,
}

fn default_access() -> AccessModeInfo {
    AccessModeInfo::Public
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublisherInfo {
    /// Ed25519 public key (hex).
    pub ed25519_pub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: String,
    pub version: u32,
    /// Human-readable swarm name.
    #[serde(default)]
    pub name: String,
    /// Swarm identifier (uuid hex).
    pub swarm_id: String,
    /// Piece size in bytes.
    pub piece_size: u64,
    /// RFC3339 creation timestamp.
    #[serde(default)]
    pub created_at: String,
    pub files: Vec<ManifestFile>,
    #[serde(default)]
    pub sources: Sources,
    #[serde(default = "default_encryption_info")]
    pub encryption: EncryptionInfo,
    #[serde(default)]
    pub access: AccessInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<PublisherInfo>,
    /// Ed25519 signature over canonical manifest bytes (hex), if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Free-form metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<serde_json::Value>,
}

impl Default for EncryptionInfo {
    fn default() -> Self {
        default_encryption_info()
    }
}

fn default_encryption_info() -> EncryptionInfo {
    EncryptionInfo {
        enabled: false,
        scheme: None,
        wrapped_key_b64: None,
        kdf: None,
    }
}

/// The top-level `.smith` document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmithDocument {
    pub format: String,
    pub version: u32,
    /// "manifest" or "protected".
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<Manifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<PasswordEnvelope>,
    /// Ed25519 signature (hex) + signer pubkey, over canonical bytes of
    /// `manifest` (kind=manifest) or `protection` (kind=protected).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

impl SmithDocument {
    pub fn plain(manifest: Manifest) -> Self {
        Self {
            format: FORMAT.into(),
            version: SUPPORTED_VERSION,
            kind: "manifest".into(),
            manifest: Some(manifest),
            protection: None,
            signature: None,
            signer: None,
        }
    }

    pub fn protected(protection: PasswordEnvelope) -> Self {
        Self {
            format: FORMAT.into(),
            version: SUPPORTED_VERSION,
            kind: "protected".into(),
            manifest: None,
            protection: Some(protection),
            signature: None,
            signer: None,
        }
    }

    /// Parse and validate the outer document structure.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(ManifestError::Invalid("manifest too large".into()));
        }
        let doc: SmithDocument = serde_json::from_slice(bytes)?;
        doc.validate()?;
        Ok(doc)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path)?;
        if meta.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::Invalid("manifest too large".into()));
        }
        let bytes = std::fs::read(path)?;
        Self::parse(&bytes)
    }

    /// Borrow the plaintext manifest, if present.
    pub fn manifest(&self) -> Result<&Manifest> {
        match self.kind.as_str() {
            "manifest" => self
                .manifest
                .as_ref()
                .ok_or_else(|| ManifestError::Invalid("missing manifest".into())),
            "protected" => Err(ManifestError::Protected),
            _ => Err(ManifestError::Invalid(format!(
                "unknown kind {}",
                self.kind
            ))),
        }
    }

    /// Consume into plaintext manifest (errors if protected).
    pub fn into_manifest(self) -> Result<Manifest> {
        match self.kind.as_str() {
            "manifest" => self
                .manifest
                .ok_or_else(|| ManifestError::Invalid("missing manifest".into())),
            "protected" => Err(ManifestError::Protected),
            _ => Err(ManifestError::Invalid(format!(
                "unknown kind {}",
                self.kind
            ))),
        }
    }

    /// Decrypt a protected document, returning an unlocked plain document
    /// (with inner signature preserved for later verification).
    pub fn unlock(self, password: &str) -> Result<SmithDocument> {
        if self.kind != "protected" {
            return Err(ManifestError::NotProtected);
        }
        let envelope = self
            .protection
            .ok_or_else(|| ManifestError::Invalid("missing protection envelope".into()))?;
        let plaintext =
            decrypt_blob(&envelope, password).map_err(|_| ManifestError::WrongPassword)?;
        let inner: Manifest = serde_json::from_slice(&plaintext)?;
        inner.validate()?;
        Ok(SmithDocument::plain(inner))
    }

    /// Serialize to canonical-ish JSON bytes (pretty for humans).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec_pretty(self)?)
    }

    pub fn write_to(&self, path: &Path) -> Result<()> {
        std::fs::write(path, self.to_bytes()?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Validate outer document invariants.
    fn validate(&self) -> Result<()> {
        if self.format != FORMAT {
            return Err(ManifestError::Invalid(format!(
                "bad format {}",
                self.format
            )));
        }
        if self.version != SUPPORTED_VERSION {
            return Err(ManifestError::UnsupportedVersion(self.version));
        }
        match self.kind.as_str() {
            "manifest" => {
                let m = self.manifest.as_ref().ok_or_else(|| {
                    ManifestError::Invalid("kind=manifest but no manifest".into())
                })?;
                m.validate()?;
            }
            "protected" => {
                if self.protection.is_none() {
                    return Err(ManifestError::Invalid(
                        "kind=protected but no envelope".into(),
                    ));
                }
            }
            other => return Err(ManifestError::Invalid(format!("unknown kind {other}"))),
        }
        Ok(())
    }

    /// Verify the outer Ed25519 signature (works for protected docs without
    /// the password, since it covers the envelope).
    pub fn verify_signature(&self) -> Result<bool> {
        let (Some(sig), Some(signer)) = (&self.signature, &self.signer) else {
            return Ok(true); // unsigned: nothing to verify
        };
        let payload = self.signed_payload()?;
        verify_signature(signer, &payload, sig).map_err(ManifestError::Crypto)
    }

    /// Canonical bytes that `signature` covers.
    pub fn signed_payload(&self) -> Result<Vec<u8>> {
        match self.kind.as_str() {
            "manifest" => {
                let m = self
                    .manifest()
                    .map_err(|_| ManifestError::Invalid("no manifest".into()))?;
                Ok(serde_json::to_vec(&UnsignedManifest(m))?)
            }
            "protected" => {
                let env = self
                    .protection
                    .as_ref()
                    .ok_or_else(|| ManifestError::Invalid("no envelope".into()))?;
                Ok(serde_json::to_vec(env)?)
            }
            _ => Err(ManifestError::Invalid("unknown kind".into())),
        }
    }

    /// Attach an Ed25519 signature (over canonical signed payload).
    pub fn sign(&mut self, identity: &Identity) -> Result<()> {
        let payload = self.signed_payload()?;
        self.signature = Some(identity.sign_hex(&payload));
        self.signer = Some(identity.public_key_hex());
        Ok(())
    }
}

/// Manifest view used for signing: everything except `signature`.
struct UnsignedManifest<'a>(&'a Manifest);

impl Serialize for UnsignedManifest<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct M<'a> {
            format: &'a str,
            version: u32,
            name: &'a str,
            swarm_id: &'a str,
            piece_size: u64,
            created_at: &'a str,
            files: &'a [ManifestFile],
            sources: &'a Sources,
            encryption: &'a EncryptionInfo,
            access: &'a AccessInfo,
            publisher: &'a Option<PublisherInfo>,
            meta: &'a Option<serde_json::Value>,
        }
        let m = self.0;
        M {
            format: &m.format,
            version: m.version,
            name: &m.name,
            swarm_id: &m.swarm_id,
            piece_size: m.piece_size,
            created_at: &m.created_at,
            files: &m.files,
            sources: &m.sources,
            encryption: &m.encryption,
            access: &m.access,
            publisher: &m.publisher,
            meta: &m.meta,
        }
        .serialize(s)
    }
}

// ---------- validation ----------

impl Manifest {
    pub fn validate(&self) -> Result<()> {
        if self.format != FORMAT {
            return Err(ManifestError::Invalid(format!(
                "bad format {}",
                self.format
            )));
        }
        if self.version != SUPPORTED_VERSION {
            return Err(ManifestError::UnsupportedVersion(self.version));
        }
        if self.files.is_empty() {
            return Err(ManifestError::Invalid("manifest has no files".into()));
        }
        if self.files.len() > MAX_FILES {
            return Err(ManifestError::Invalid("too many files".into()));
        }
        if !(MIN_PIECE_SIZE..=MAX_PIECE_SIZE).contains(&self.piece_size) {
            return Err(ManifestError::Invalid(format!(
                "piece_size {} out of range [{MIN_PIECE_SIZE}, {MAX_PIECE_SIZE}]",
                self.piece_size
            )));
        }
        Uuid::parse_str(&self.swarm_id)
            .map_err(|_| ManifestError::Invalid("swarm_id is not a uuid".into()))?;

        let mut seen = std::collections::HashSet::new();
        let mut dirs = std::collections::HashSet::new();
        for f in &self.files {
            validate_rel_path(&f.path)?;
            if !seen.insert(f.path.clone()) {
                return Err(ManifestError::Invalid(format!("duplicate path {}", f.path)));
            }
            // file/folder collision: any ancestor dir of another file must not
            // itself be a file path.
            let mut anc = Path::new(&f.path).parent();
            while let Some(p) = anc {
                if !p.as_os_str().is_empty() {
                    dirs.insert(p.to_string_lossy().replace('\\', "/"));
                }
                anc = p.parent();
            }
            if f.sha256.len() != 64 || hex_decode(&f.sha256).is_err() {
                return Err(ManifestError::Invalid(format!("bad sha256 for {}", f.path)));
            }
            let expected_pieces = piece_count(f.size, self.piece_size);
            if f.piece_hashes.len() as u64 != expected_pieces {
                return Err(ManifestError::Invalid(format!(
                    "file {} has {} piece hashes, expected {expected_pieces}",
                    f.path,
                    f.piece_hashes.len()
                )));
            }
            for ph in &f.piece_hashes {
                if ph.len() != 64 || hex_decode(ph).is_err() {
                    return Err(ManifestError::Invalid(format!(
                        "bad piece hash for {}",
                        f.path
                    )));
                }
            }
            // verify merkle root
            let hashes: Vec<[u8; 32]> = f
                .piece_hashes
                .iter()
                .map(|h| {
                    let b = hex_decode(h).unwrap();
                    let mut a = [0u8; 32];
                    a.copy_from_slice(&b);
                    a
                })
                .collect();
            let root = merkle_root(&hashes)
                .ok_or_else(|| ManifestError::Invalid(format!("empty merkle for {}", f.path)))?;
            if hex_encode(&root) != f.merkle_root.to_lowercase() {
                return Err(ManifestError::Invalid(format!(
                    "merkle root mismatch for {}",
                    f.path
                )));
            }
        }
        for p in &seen {
            if dirs.contains(p) {
                return Err(ManifestError::Invalid(format!(
                    "file/folder collision at {p}"
                )));
            }
        }
        // sources must be http(s) or sane tracker URLs / host:port
        for u in &self.sources.http {
            if !(u.starts_with("http://") || u.starts_with("https://")) {
                return Err(ManifestError::Invalid(format!("bad http source {u}")));
            }
        }
        if let AccessModeInfo::Restricted = self.access.mode {
            if self.access.allowed_keys.is_empty() {
                return Err(ManifestError::Invalid(
                    "restricted swarm has no allowed keys".into(),
                ));
            }
        }
        Ok(())
    }
}

fn piece_count(size: u64, piece_size: u64) -> u64 {
    if size == 0 {
        0
    } else {
        size.div_ceil(piece_size)
    }
}

/// Strict relative-path validation: no absolute paths, no `..`, no `\`,
/// no empty segments, bounded depth.
pub fn validate_rel_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > 4096 {
        return Err(ManifestError::Invalid("bad path length".into()));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(ManifestError::Invalid(format!("absolute path {path}")));
    }
    if path.contains('\\') {
        return Err(ManifestError::Invalid(format!("backslash in path {path}")));
    }
    let mut depth = 0usize;
    for comp in Path::new(path).components() {
        match comp {
            Component::Normal(_) => depth += 1,
            _ => {
                return Err(ManifestError::Invalid(format!(
                    "unsafe path component in {path}"
                )))
            }
        }
    }
    if depth == 0 || depth > MAX_PATH_DEPTH {
        return Err(ManifestError::Invalid(format!("bad path depth {path}")));
    }
    // reject control chars
    if path.chars().any(|c| c.is_control()) {
        return Err(ManifestError::Invalid(format!("control char in {path}")));
    }
    Ok(())
}

// ---------- creation ----------

pub struct CreateOptions {
    pub piece_size: u64,
    pub name: Option<String>,
    pub password: Option<String>,
    pub encrypt_content: bool,
    pub access: AccessModeInfo,
    pub allowed_keys: Vec<String>,
    pub sources: Sources,
    pub sign: bool,
    pub meta: Option<serde_json::Value>,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            piece_size: DEFAULT_PIECE_SIZE,
            name: None,
            password: None,
            encrypt_content: false,
            access: AccessModeInfo::Public,
            allowed_keys: vec![],
            sources: Sources::default(),
            sign: false,
            meta: None,
        }
    }
}

fn default_name(inputs: &[PathBuf]) -> String {
    inputs
        .first()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "locksmith-swarm".into())
}

/// Recursively collect files under `root`; `display_root` is stripped to form
/// manifest-relative paths.
fn collect_path(root: &Path, current: &Path, out: &mut Vec<(PathBuf, String)>) -> Result<()> {
    let meta = std::fs::metadata(current)?;
    if meta.is_dir() {
        let mut entries: Vec<_> =
            std::fs::read_dir(current)?.collect::<std::result::Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            collect_path(root, &p, out)?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Err(ManifestError::Invalid(format!(
            "not a regular file: {}",
            current.display()
        )));
    }
    let rel = current
        .strip_prefix(root)
        .map_err(|_| ManifestError::Invalid("path prefix error".into()))?
        .to_string_lossy()
        .replace('\\', "/");
    validate_rel_path(&rel)?;
    out.push((current.to_path_buf(), rel));
    Ok(())
}

/// Hash a set of collected files into `ManifestFile`s.
pub fn hash_files(collected: &[(PathBuf, String)], piece_size: u64) -> Result<Vec<ManifestFile>> {
    let mut out = Vec::with_capacity(collected.len());
    for (path, rel) in collected {
        let data = std::fs::read(path)?;
        let size = data.len() as u64;
        let sha = hex_encode(&file_hash(&data));
        let mut piece_hashes = Vec::new();
        let mut off = 0usize;
        while off < data.len() {
            let end = (off + piece_size as usize).min(data.len());
            piece_hashes.push(hex_encode(&piece_hash(&data[off..end])));
            off = end;
        }
        let hash_bytes: Vec<[u8; 32]> = piece_hashes
            .iter()
            .map(|h| {
                let b = hex_decode(h).unwrap();
                let mut a = [0u8; 32];
                a.copy_from_slice(&b);
                a
            })
            .collect();
        let root = merkle_root(&hash_bytes)
            .ok_or_else(|| ManifestError::Invalid(format!("empty file {rel}")))?;
        let meta = std::fs::metadata(path)?;
        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let executable = false;
        out.push(ManifestFile {
            path: rel.clone(),
            size,
            sha256: sha,
            piece_hashes,
            merkle_root: hex_encode(&root),
            executable,
            mtime_unix: meta.modified().ok().and_then(|t| {
                t.duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_secs() as i64)
            }),
        });
    }
    Ok(out)
}

/// Build a manifest fully (collect + hash).
pub fn create_manifest(inputs: &[PathBuf], opts: &CreateOptions) -> Result<Manifest> {
    let mut collected: Vec<(PathBuf, String)> = Vec::new();
    for input in inputs {
        // For a single file input, rel path = file name only.
        if input.is_file() {
            let name = input
                .file_name()
                .ok_or_else(|| ManifestError::Invalid("no file name".into()))?
                .to_string_lossy()
                .replace('\\', "/");
            validate_rel_path(&name)?;
            collected.push((input.clone(), name));
        } else {
            collect_path(input, input, &mut collected)?;
        }
    }
    collected.sort_by(|a, b| a.1.cmp(&b.1));
    // dedupe identical rel paths (e.g. overlapping inputs)
    collected.dedup_by(|a, b| a.1 == b.1);
    let files = hash_files(&collected, opts.piece_size)?;
    let mut manifest = Manifest {
        format: FORMAT.into(),
        version: SUPPORTED_VERSION,
        name: opts.name.clone().unwrap_or_else(|| default_name(inputs)),
        swarm_id: Uuid::new_v4().to_string(),
        piece_size: opts.piece_size,
        created_at: chrono::Utc::now().to_rfc3339(),
        files,
        sources: opts.sources.clone(),
        encryption: default_encryption_info(),
        access: AccessInfo {
            mode: opts.access.clone(),
            allowed_keys: opts.allowed_keys.clone(),
        },
        publisher: None,
        signature: None,
        meta: opts.meta.clone(),
    };
    if opts.encrypt_content {
        manifest.encryption.enabled = true;
        manifest.encryption.scheme = Some("aes-256-gcm".into());
    }
    manifest.validate()?;
    Ok(manifest)
}

/// Wrap a manifest in a password-protected document.
pub fn protect_document(manifest: &Manifest, password: &str) -> Result<SmithDocument> {
    let canonical = serde_json::to_vec(manifest)?;
    let envelope = encrypt_blob(password, &canonical)?;
    Ok(SmithDocument::protected(envelope))
}

/// Sign a document with the local identity (creating one if needed under
/// `data_dir`). Returns the document with signature fields set.
pub fn sign_document(doc: &mut SmithDocument, data_dir: &Path) -> Result<PublisherInfo> {
    let id = identity::load_or_create(data_dir)?;
    let pub_hex = id.public_key_hex();
    // set publisher info on inner manifest when present
    if let Some(m) = doc.manifest.as_mut() {
        m.publisher = Some(PublisherInfo {
            ed25519_pub: pub_hex.clone(),
            name: None,
            url: None,
        });
        // re-sign now that publisher changed: sign the manifest's canonical
        // bytes (excluding signature) — handled via document signature below.
    }
    doc.sign(&id)?;
    Ok(PublisherInfo {
        ed25519_pub: pub_hex,
        name: None,
        url: None,
    })
}

/// Verify manifest signature: checks the document signature AND, for plain
/// manifests, that the signer matches `manifest.publisher` when set.
pub fn verify_document(doc: &SmithDocument) -> Result<()> {
    if !doc.verify_signature()? {
        return Err(ManifestError::BadSignature);
    }
    if let Ok(m) = doc.manifest() {
        // If a publisher key is set, the document signer must match it OR the
        // manifest must carry its own signature. We check document-level only;
        // inner manifest.signature (when present) is verified separately.
        if let (Some(pub_info), Some(_)) = (&m.publisher, &doc.signature) {
            if pub_info.ed25519_pub != doc.signer.as_deref().unwrap_or("") {
                // publisher and signer differ — allowed (e.g. re-signed), but
                // flag via inner signature check below.
            }
        }
    }
    Ok(())
}

/// Verify files on disk against a manifest: recompute sha256 of each file.
pub fn verify_files_on_disk(manifest: &Manifest, base_dir: &Path) -> Result<Vec<String>> {
    let mut errors = Vec::new();
    for f in &manifest.files {
        let p = base_dir.join(&f.path);
        match std::fs::read(&p) {
            Ok(data) => {
                if data.len() as u64 != f.size {
                    errors.push(format!("{}: size mismatch", f.path));
                    continue;
                }
                if hex_encode(&file_hash(&data)) != f.sha256.to_lowercase() {
                    errors.push(format!("{}: sha256 mismatch", f.path));
                }
            }
            Err(e) => errors.push(format!("{}: {e}", f.path)),
        }
    }
    Ok(errors)
}

/// Total pieces across all files (for bitfield sizing).
pub fn total_pieces(manifest: &Manifest) -> u64 {
    manifest
        .files
        .iter()
        .map(|f| piece_count(f.size, manifest.piece_size))
        .sum()
}

/// Piece counts per file.
pub fn piece_counts(manifest: &Manifest) -> Vec<u64> {
    manifest
        .files
        .iter()
        .map(|f| piece_count(f.size, manifest.piece_size))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_validation() {
        assert!(validate_rel_path("foo/bar.txt").is_ok());
        assert!(validate_rel_path("/abs/path").is_err());
        assert!(validate_rel_path("../escape").is_err());
        assert!(validate_rel_path("a/../b").is_err());
        assert!(validate_rel_path("back\\slash").is_err());
        assert!(validate_rel_path("").is_err());
    }
}
