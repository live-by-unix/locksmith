//! Locksmith peer wire protocol (v1).
//!
//! Framing: every message is `[u32 BE payload_len][u8 msg_type][payload]`.
//! Control messages carry a JSON payload; `Piece` carries a binary payload of
//! `[u32 file_index][u64 piece_index][piece bytes]`.
//!
//! After the plaintext `Hello` exchange, both sides derive session keys via
//! X25519 (see locksmith-crypto) and all subsequent frames are AES-256-GCM
//! encrypted payloads produced by `SessionCipher`. The `msg_type` byte remains
//! visible for dispatch; it carries no secrets.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_FRAME_LEN: usize = 64 * 1024 * 1024; // hard cap; pieces are <= 16 MiB
pub const MAX_CONTROL_LEN: usize = 1024 * 1024;
pub const DEFAULT_PIECE_SIZE: u64 = 1024 * 1024; // 1 MiB
pub const MIN_PIECE_SIZE: u64 = 256 * 1024;
pub const MAX_PIECE_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("invalid frame: {0}")]
    InvalidFrame(String),
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("connection closed")]
    Closed,
}

pub type Result<T> = std::result::Result<T, ProtocolError>;

/// Message type discriminants on the wire.
pub mod msg {
    pub const HELLO: u8 = 0x01;
    pub const AUTH: u8 = 0x02;
    pub const AUTH_RESULT: u8 = 0x03;
    pub const BITFIELD: u8 = 0x04;
    pub const HAVE: u8 = 0x05;
    pub const REQUEST: u8 = 0x06;
    pub const PIECE: u8 = 0x07;
    pub const CANCEL: u8 = 0x08;
    pub const KEEPALIVE: u8 = 0x09;
    pub const ERROR: u8 = 0x0A;
    pub const GOODBYE: u8 = 0x0B;
    pub const PEX: u8 = 0x0C;
    pub const CHOKE: u8 = 0x0D;
    pub const UNCHOKE: u8 = 0x0E;
    pub const EXTENSION: u8 = 0x0F;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerKind {
    Client,
    Core,
    Tracker,
}

/// Initial handshake. Sent in plaintext; carries ephemeral X25519 public key
/// and Ed25519 identity public key for authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub protocol_version: u16,
    /// Stable node id (hex, derived from Ed25519 pubkey).
    pub node_id: String,
    /// Ed25519 public key (hex) — peer identity.
    pub ed25519_pub: String,
    /// Ephemeral X25519 public key (hex) for this connection.
    pub x25519_pub: String,
    /// Swarm this peer intends to join, if known (informational pre-auth).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
    pub kind: PeerKind,
    /// Bitmask of capabilities.
    #[serde(default)]
    pub caps: u32,
}

pub const CAP_SESSION_ENCRYPTION: u32 = 1 << 0;
pub const CAP_CONTENT_ENCRYPTION: u32 = 1 << 1;
pub const CAP_PEX: u32 = 1 << 2;
pub const CAP_LAN: u32 = 1 << 3;
pub const CAP_V2: u32 = 1 << 4;

/// Access modes for swarm authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    /// Anyone may join.
    Public,
    /// Shared password required.
    Password,
    /// Only listed Ed25519 identities.
    Restricted,
}

/// Authentication request sent after Hello (inside session encryption when
/// both peers support it; otherwise plaintext — see docs for downgrade rules).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Auth {
    pub swarm_id: String,
    pub mode: AccessMode,
    /// Random client nonce (hex) — prevents replay of proofs.
    pub nonce: String,
    /// Proof:
    /// - Public: empty
    /// - Password: hex(SHA-256("locksmith/auth/v1" || swarm_id || nonce || password))
    /// - Restricted: hex(Ed25519 signature over "locksmith/auth/v1" || swarm_id || nonce by peer key)
    pub proof: String,
    /// Ed25519 public key of the joining peer (for restricted mode and
    /// optional peer authentication in public mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_ed25519_pub: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResult {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Server nonce echo for mutual verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_nonce: Option<String>,
    /// Server Ed25519 signature over (swarm_id || client_nonce || server_nonce)
    /// proving the responder controls the swarm-side identity, when the swarm
    /// has a publisher key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_sig: Option<String>,
}

/// Bitfield: one byte-string per file; bit i set = piece i available.
/// Bit order: LSB-first within each byte.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bitfield {
    /// Per-file bit vectors, in manifest file order.
    pub files: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Have {
    pub file_index: u32,
    pub piece_index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub file_index: u32,
    pub piece_index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cancel {
    pub file_index: u32,
    pub piece_index: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PexPeer {
    /// "host:port" of the peer's P2P listener.
    pub addr: String,
    pub node_id: String,
    /// Pieces this peer claims to have, encoded as bitfield hex per file.
    /// Kept small: only sent for swarms the introducer shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitfield: Option<Vec<Vec<u8>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pex {
    pub swarm_id: String,
    pub peers: Vec<PexPeer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorMsg {
    pub code: u16,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Goodbye {
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Choke {
    pub file_index: u32,
    pub piece_index: u64,
}

/// All JSON-encoded control messages. `Piece` is handled separately because
/// its payload is binary.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    Hello(Hello),
    Auth(Auth),
    AuthResult(AuthResult),
    Bitfield(Bitfield),
    Have(Have),
    Request(Request),
    Cancel(Cancel),
    Keepalive,
    Error(ErrorMsg),
    Goodbye(Goodbye),
    Pex(Pex),
    Choke(Choke),
    Unchoke(Choke),
}

impl ControlMessage {
    pub fn msg_type(&self) -> u8 {
        match self {
            Self::Hello(_) => msg::HELLO,
            Self::Auth(_) => msg::AUTH,
            Self::AuthResult(_) => msg::AUTH_RESULT,
            Self::Bitfield(_) => msg::BITFIELD,
            Self::Have(_) => msg::HAVE,
            Self::Request(_) => msg::REQUEST,
            Self::Cancel(_) => msg::CANCEL,
            Self::Keepalive => msg::KEEPALIVE,
            Self::Error(_) => msg::ERROR,
            Self::Goodbye(_) => msg::GOODBYE,
            Self::Pex(_) => msg::PEX,
            Self::Choke(_) => msg::CHOKE,
            Self::Unchoke(_) => msg::UNCHOKE,
        }
    }
}

/// Encode a control message to frame payload bytes (JSON).
pub fn encode_control(msg: &ControlMessage) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_CONTROL_LEN {
        return Err(ProtocolError::FrameTooLarge(bytes.len()));
    }
    Ok(bytes)
}

/// Decode a control message from JSON payload bytes.
pub fn decode_control(payload: &[u8]) -> Result<ControlMessage> {
    Ok(serde_json::from_slice(payload)?)
}

/// Encode a Piece frame payload: `[u32 file][u64 piece][data]`.
pub fn encode_piece_payload(file_index: u32, piece_index: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&file_index.to_be_bytes());
    out.extend_from_slice(&piece_index.to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Decode a Piece frame payload.
pub fn decode_piece_payload(payload: &[u8]) -> Result<(u32, u64, &[u8])> {
    if payload.len() < 12 {
        return Err(ProtocolError::InvalidFrame(
            "piece payload too short".into(),
        ));
    }
    let file_index = u32::from_be_bytes(payload[0..4].try_into().unwrap());
    let piece_index = u64::from_be_bytes(payload[4..12].try_into().unwrap());
    Ok((file_index, piece_index, &payload[12..]))
}

/// Bitfield helpers.
pub fn bitfield_set(bitfield: &mut [u8], index: usize) {
    let byte = index / 8;
    let bit = index % 8;
    if byte < bitfield.len() {
        bitfield[byte] |= 1 << bit;
    }
}

pub fn bitfield_get(bitfield: &[u8], index: usize) -> bool {
    let byte = index / 8;
    let bit = index % 8;
    byte < bitfield.len() && (bitfield[byte] & (1 << bit)) != 0
}

/// Number of bytes needed for a bitfield covering `num_pieces` pieces.
pub fn bitfield_len(num_pieces: u64) -> usize {
    (num_pieces as usize).div_ceil(8)
}

/// Allocate a zeroed bitfield covering `num_pieces` pieces.
pub fn bitfield_bytes(num_pieces: u64) -> Vec<u8> {
    vec![0u8; bitfield_len(num_pieces)]
}

/// Frame a message: returns `[len][type][payload]` without copying payload.
pub fn frame(msg_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge(payload.len()));
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.push(msg_type);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Read exactly one frame: `[u32 len][u8 type][len payload bytes]`.
/// `len` covers only the payload, not the type byte.
pub async fn read_frame<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> Result<(u8, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(ProtocolError::Closed)
        }
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge(len));
    }
    let mut ty = [0u8; 1];
    reader.read_exact(&mut ty).await?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok((ty[0], payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitfield_roundtrip() {
        let mut bf = bitfield_bytes(20);
        bitfield_set(&mut bf, 0);
        bitfield_set(&mut bf, 9);
        bitfield_set(&mut bf, 19);
        assert!(bitfield_get(&bf, 0));
        assert!(!bitfield_get(&bf, 1));
        assert!(bitfield_get(&bf, 9));
        assert!(bitfield_get(&bf, 19));
    }

    #[test]
    fn control_roundtrip() {
        let m = ControlMessage::Have(Have {
            file_index: 2,
            piece_index: 42,
        });
        let bytes = encode_control(&m).unwrap();
        let back = decode_control(&bytes).unwrap();
        match back {
            ControlMessage::Have(h) => {
                assert_eq!(h.file_index, 2);
                assert_eq!(h.piece_index, 42);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[tokio::test]
    async fn frame_roundtrip() {
        let framed = frame(
            msg::HAVE,
            br#"{"type":"have","file_index":1,"piece_index":2}"#,
        )
        .unwrap();
        let mut cursor = std::io::Cursor::new(framed);
        let (ty, payload) = read_frame(&mut cursor).await.unwrap();
        assert_eq!(ty, msg::HAVE);
        let m = decode_control(&payload).unwrap();
        assert!(matches!(m, ControlMessage::Have(_)));
    }
}
