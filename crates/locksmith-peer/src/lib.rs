//! Locksmith peer transport and session protocol.
//!
//! Transport: TCP with TLS 1.3 (ephemeral self-signed cert, TOFU — peer
//! authentication is provided by the Ed25519 identity + X25519 session keys,
//! not the TLS cert). QUIN/QUIC support is tracked as a follow-up; the
//! session layer is transport-agnostic.
//!
//! Handshake:
//!   1. TCP connect / accept.
//!   2. Plaintext `Hello` exchange (node id, Ed25519 pub, ephemeral X25519 pub).
//!   3. Both sides derive session keys via X25519 + HKDF; all further frames
//!      carry AES-256-GCM-encrypted payloads (Layer 1 session encryption).
//!   4. `Auth` / `AuthResult` swarm authorization.
//!   5. `Bitfield` exchange, then `Request`/`Piece`/`Have`/`Cancel`/`Pex`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use locksmith_crypto::session::SessionCipher;
use locksmith_crypto::{hex_decode, hex_encode, node_id_from_bytes, Identity, X25519Identity};
use locksmith_protocol::{
    self as proto, Bitfield, ControlMessage, Hello, PeerKind, Pex, CAP_PEX, CAP_SESSION_ENCRYPTION,
    PROTOCOL_VERSION,
};
pub use locksmith_protocol::{Auth, AuthResult};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::TlsConnector;

#[derive(Debug, Error)]
pub enum PeerError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol: {0}")]
    Protocol(#[from] proto::ProtocolError),
    #[error("crypto: {0}")]
    Crypto(#[from] locksmith_crypto::CryptoError),
    #[error("tls: {0}")]
    Tls(String),
    #[error("handshake failed: {0}")]
    Handshake(String),
    #[error("auth rejected: {0}")]
    AuthRejected(String),
    #[error("connection closed")]
    Closed,
    #[error("timeout")]
    Timeout,
    #[error("too many connections")]
    Overloaded,
}

pub type Result<T> = std::result::Result<T, PeerError>;

// ---------- TLS (self-signed, TOFU) ----------

/// Generate an ephemeral self-signed cert for TLS. Returns (cert_der, key_der)
/// usable by rustls. Uses rcgen.
/// Build a server config from a full PEM cert chain file + key file.
pub fn build_server_config_pem(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<Arc<rustls::ServerConfig>> {
    ensure_crypto_provider();
    let cert_pem = std::fs::read(cert_path)
        .map_err(|e| PeerError::Tls(format!("read cert {}: {e}", cert_path.display())))?;
    let key_pem = std::fs::read(key_path)
        .map_err(|e| PeerError::Tls(format!("read key {}: {e}", key_path.display())))?;
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut &cert_pem[..])
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| PeerError::Tls(format!("parse cert: {e}")))?;
    if certs.is_empty() {
        return Err(PeerError::Tls("no certificates in PEM file".into()));
    }
    let key = rustls_pemfile::private_key(&mut &key_pem[..])
        .map_err(|e| PeerError::Tls(format!("parse key: {e}")))?
        .ok_or_else(|| PeerError::Tls("no private key in PEM file".into()))?;
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| PeerError::Tls(e.to_string()))?;
    config.alpn_protocols = vec![crate::quic::QUIC_ALPN.to_vec()];
    Ok(Arc::new(config))
}

pub fn generate_self_signed_cert(cn: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let cert = rcgen::generate_simple_self_signed(vec![cn.to_string()])
        .map_err(|e| PeerError::Tls(e.to_string()))?;
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();
    Ok((cert_der, key_der))
}

pub fn build_server_config(cert_der: &[u8], key_der: &[u8]) -> Result<Arc<rustls::ServerConfig>> {
    ensure_crypto_provider();
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let certs = vec![CertificateDer::from(cert_der.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| PeerError::Tls(e.to_string()))?;
    config.alpn_protocols = vec![crate::quic::QUIC_ALPN.to_vec()];
    Ok(Arc::new(config))
}

pub fn ensure_crypto_provider() {
    // reqwest may pull aws-lc-rs while we use ring; install ring explicitly
    // so rustls never has to auto-detect (which panics when both exist).
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn build_client_config() -> Result<Arc<rustls::ClientConfig>> {
    ensure_crypto_provider();
    // Accept any cert: authentication happens at the protocol layer
    // (Ed25519 identity + session encryption). TLS here protects against
    // passive eavesdropping on the wire.
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![crate::quic::QUIC_ALPN.to_vec()];
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct NoVerifier;
impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

// ---------- swarm service trait (implemented by engine/core) ----------

/// What the engine provides for each swarm this node seeds.
#[async_trait::async_trait]
pub trait SwarmService: Send + Sync {
    fn swarm_id(&self) -> &str;
    /// Per-file bitfields (LSB-first) of pieces we have.
    fn bitfields(&self) -> Vec<Vec<u8>>;
    /// Authorize an Auth message. Return Err(reason) to reject.
    fn authorize(&self, auth: &Auth) -> std::result::Result<AuthResult, String>;
    /// Fetch raw piece bytes to send on the wire (already content-encrypted
    /// if the swarm uses content encryption).
    async fn fetch_piece_wire(&self, file_index: u32, piece_index: u64) -> Result<Bytes>;
    /// Optional PEX peers to share.
    fn pex_peers(&self) -> Vec<PexPeerInfo> {
        vec![]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PexPeerInfo {
    pub addr: String,
    pub node_id: String,
}

// ---------- events ----------

#[derive(Debug)]
pub enum PeerEvent {
    /// Peer sent HAVE for a piece.
    Have { file_index: u32, piece_index: u64 },
    /// Peer sent a PEX list.
    Pex {
        swarm_id: String,
        peers: Vec<PexPeerInfo>,
    },
    /// Peer disconnected or errored.
    Closed { reason: String },
    /// Auth completed; swarm_id now known.
    Authed { swarm_id: String },
}

// ---------- session ----------

/// Pending piece-request waiters keyed by (file_index, piece_index).
type PendingMap = Arc<Mutex<HashMap<(u32, u64), Vec<oneshot::Sender<Result<Bytes>>>>>>;

/// An established, authenticated peer session. One per connection.
pub struct PeerSession {
    peer_node_id: String,
    peer_ed25519: String,
    peer_addr: SocketAddr,
    swarm_id: Option<String>,
    /// events to the engine
    event_tx: mpsc::UnboundedSender<PeerEvent>,
    /// outbound frames
    out_tx: mpsc::UnboundedSender<Outbound>,
    /// pending piece requests: (file,piece) -> sender
    pending: PendingMap,
    encrypted: bool,
    /// our bitfield for this swarm (set after auth)
    our_bitfield: Arc<Mutex<Vec<Vec<u8>>>>,
    /// peer's claimed bitfield
    peer_bitfield: Arc<Mutex<Vec<Vec<u8>>>>,
    alive: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Debug)]
enum Outbound {
    #[allow(dead_code)] // reserved for raw frame passthrough
    Control(ControlMessage),
    Piece {
        file_index: u32,
        piece_index: u64,
        data: Bytes,
    },
    #[allow(dead_code)]
    Raw(u8, Vec<u8>),
}

impl PeerSession {
    /// Peer's Ed25519 public key (hex) from the handshake.
    pub fn peer_ed25519(&self) -> &str {
        &self.peer_ed25519
    }

    /// Whether the session channel is encrypted.
    pub fn encrypted(&self) -> bool {
        self.encrypted
    }

    pub fn peer_node_id(&self) -> &str {
        &self.peer_node_id
    }
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }
    pub fn swarm_id(&self) -> Option<&str> {
        self.swarm_id.as_deref()
    }
    pub fn peer_bitfield(&self) -> Vec<Vec<u8>> {
        self.peer_bitfield.lock().clone()
    }
    pub fn set_bitfield(&self, bf: Vec<Vec<u8>>) {
        *self.our_bitfield.lock() = bf;
    }
    pub fn is_alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn send_out(&self, msg: Outbound) -> Result<()> {
        self.out_tx.send(msg).map_err(|_| PeerError::Closed)
    }

    pub async fn send_control(&self, msg: ControlMessage) -> Result<()> {
        self.send_out(Outbound::Control(msg))
    }

    pub async fn send_goodbye(&self, reason: &str) -> Result<()> {
        self.send_out(Outbound::Control(ControlMessage::Goodbye(proto::Goodbye {
            reason: reason.into(),
        })))
    }

    /// Request a piece; resolves when the peer's Piece frame arrives.
    pub async fn request_piece(&self, file_index: u32, piece_index: u64) -> Result<Bytes> {
        let key = (file_index, piece_index);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().entry(key).or_default().push(tx);
        self.send_out(Outbound::Control(ControlMessage::Request(proto::Request {
            file_index,
            piece_index,
        })))?;
        match tokio::time::timeout(Duration::from_secs(120), rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(PeerError::Closed),
            Err(_) => {
                // remove stale pending
                self.pending.lock().remove(&key);
                Err(PeerError::Timeout)
            }
        }
    }

    /// Announce we have a piece.
    pub async fn send_have(&self, file_index: u32, piece_index: u64) -> Result<()> {
        self.send_out(Outbound::Control(ControlMessage::Have(proto::Have {
            file_index,
            piece_index,
        })))
    }

    /// Send PEX peer list.
    pub async fn send_pex(&self, swarm_id: &str, peers: Vec<PexPeerInfo>) -> Result<()> {
        self.send_out(Outbound::Control(ControlMessage::Pex(Pex {
            swarm_id: swarm_id.into(),
            peers: peers
                .into_iter()
                .map(|p| proto::PexPeer {
                    addr: p.addr,
                    node_id: p.node_id,
                    bitfield: None,
                })
                .collect(),
        })))
    }
}

// ---------- handshake ----------

struct SessionKeys {
    send: SessionCipher,
    recv: SessionCipher,
    encrypted: bool,
}

fn session_context(node_a: &str, node_b: &str) -> Vec<u8> {
    let (lo, hi) = if node_a <= node_b {
        (node_a, node_b)
    } else {
        (node_b, node_a)
    };
    format!("locksmith/session/v1:{lo}:{hi}").into_bytes()
}

fn derive_pair(shared: &[u8; 32], our_node: &str, peer_node: &str) -> ([u8; 32], [u8; 32]) {
    // deterministic: smaller node id is "a"
    let (a, b) = if our_node <= peer_node {
        (our_node, peer_node)
    } else {
        (peer_node, our_node)
    };
    let ctx = session_context(a, b);
    let salt = sha256_ctx(&ctx);
    locksmith_crypto::session::derive_key_pair(
        shared,
        &salt,
        b"locksmith/session/a2b/v1",
        b"locksmith/session/b2a/v1",
    )
}

fn sha256_ctx(ctx: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ctx);
    h.finalize().into()
}

/// Perform the plaintext Hello exchange and derive session keys.
/// `stream` must be connected; both sides call this symmetrically.
async fn handshake<S>(
    stream: &mut S,
    identity: &Identity,
    kind: PeerKind,
    swarm_hint: Option<String>,
    local_caps: u32,
) -> Result<(Hello, SessionKeys, X25519Identity)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let x25519 = X25519Identity::generate();
    let node_id = node_id_from_bytes(&hex_decode(&identity.public_key_hex())?);
    let hello = Hello {
        protocol_version: PROTOCOL_VERSION,
        node_id: node_id.clone(),
        ed25519_pub: identity.public_key_hex(),
        x25519_pub: hex_encode(&x25519.public_key_bytes()),
        swarm_id: swarm_hint,
        kind,
        caps: local_caps | CAP_SESSION_ENCRYPTION | CAP_PEX,
    };
    // send our hello
    let payload = proto::encode_control(&ControlMessage::Hello(hello.clone()))?;
    write_frame(stream, proto::msg::HELLO, &payload).await?;
    // read peer hello
    let (ty, payload) = proto::read_frame(stream).await?;
    if ty != proto::msg::HELLO {
        return Err(PeerError::Handshake("expected HELLO".into()));
    }
    let peer_msg = proto::decode_control(&payload)?;
    let ControlMessage::Hello(peer_hello) = peer_msg else {
        return Err(PeerError::Handshake("expected HELLO".into()));
    };
    if peer_hello.protocol_version != PROTOCOL_VERSION {
        // negotiate: accept if major compatible (v1 only for now)
        return Err(PeerError::Handshake(format!(
            "unsupported protocol version {}",
            peer_hello.protocol_version
        )));
    }

    // derive session keys if both support it
    let encrypted = (hello.caps & peer_hello.caps & CAP_SESSION_ENCRYPTION) != 0;
    let keys = if encrypted {
        let peer_pub_bytes = hex_decode(&peer_hello.x25519_pub)?;
        let peer_pub: [u8; 32] = peer_pub_bytes
            .try_into()
            .map_err(|_| PeerError::Handshake("bad x25519 pub".into()))?;
        let shared = x25519.agree(&peer_pub)?;
        let (k_ab, k_ba) = derive_pair(&shared, &node_id, &peer_hello.node_id);
        // if our node id is the "a" (smaller), we send with k_ab
        let (send_key, recv_key) = if node_id <= peer_hello.node_id {
            (k_ab, k_ba)
        } else {
            (k_ba, k_ab)
        };
        let ctx = session_context(&node_id, &peer_hello.node_id);
        SessionKeys {
            send: SessionCipher::new(send_key, &ctx),
            recv: SessionCipher::new(recv_key, &ctx),
            encrypted: true,
        }
    } else {
        SessionKeys {
            send: SessionCipher::new([0u8; 32], b"none"),
            recv: SessionCipher::new([0u8; 32], b"none"),
            encrypted: false,
        }
    };
    Ok((peer_hello, keys, x25519))
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, ty: u8, payload: &[u8]) -> Result<()> {
    let frame = proto::frame(ty, payload)?;
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

async fn write_encrypted_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    cipher: &mut SessionCipher,
    ty: u8,
    plaintext: &[u8],
) -> Result<()> {
    let enc = cipher.encrypt(plaintext)?;
    write_frame(w, ty, &enc).await
}

// ---------- inbound (seeder/core side) ----------

/// Handle an accepted TCP connection: handshake, optional TLS already
/// terminated by caller, auth via `service`, then run session.
pub async fn serve_connection<S, FAuth>(
    mut stream: S,
    identity: Arc<Identity>,
    service: Arc<dyn SwarmService>,
    event_tx: mpsc::UnboundedSender<PeerEvent>,
    local_addr: SocketAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (peer_hello, mut keys, _x) = handshake(
        &mut stream,
        &identity,
        PeerKind::Core,
        Some(service.swarm_id().to_string()),
        CAP_SESSION_ENCRYPTION | CAP_PEX,
    )
    .await?;

    let node_id = node_id_from_bytes(&hex_decode(&peer_hello.ed25519_pub)?);
    let peer_addr = local_addr; // approximate; real addr passed by listener

    // read Auth (encrypted if negotiated)
    let auth =
        read_control_maybe_encrypted(&mut stream, &mut keys.recv, &mut keys.send, true).await?;
    let ControlMessage::Auth(auth) = auth else {
        return Err(PeerError::Handshake("expected AUTH".into()));
    };
    if auth.swarm_id != service.swarm_id() {
        let res = AuthResult {
            ok: false,
            reason: Some("wrong swarm".into()),
            server_nonce: None,
            server_sig: None,
        };
        send_control_maybe_encrypted(
            &mut stream,
            &mut keys.send,
            &mut keys.recv,
            true,
            ControlMessage::AuthResult(res),
        )
        .await?;
        return Err(PeerError::AuthRejected("wrong swarm".into()));
    }
    let auth_res = match service.authorize(&auth) {
        Ok(r) => r,
        Err(reason) => AuthResult {
            ok: false,
            reason: Some(reason),
            server_nonce: None,
            server_sig: None,
        },
    };
    send_control_maybe_encrypted(
        &mut stream,
        &mut keys.send,
        &mut keys.recv,
        true,
        ControlMessage::AuthResult(auth_res.clone()),
    )
    .await?;
    if !auth_res.ok {
        return Err(PeerError::AuthRejected(auth_res.reason.unwrap_or_default()));
    }

    // send our bitfield
    let bf = service.bitfields();
    send_control_maybe_encrypted(
        &mut stream,
        &mut keys.send,
        &mut keys.recv,
        true,
        ControlMessage::Bitfield(Bitfield { files: bf.clone() }),
    )
    .await?;

    run_session(
        stream,
        keys,
        peer_hello,
        node_id,
        peer_addr,
        Some(service.swarm_id().to_string()),
        event_tx,
        SessionRole::Seeder(service),
    )
    .await
}

enum SessionRole {
    /// We serve pieces (seeder/core).
    Seeder(Arc<dyn SwarmService>),
    /// We download (client); piece requests go through pending map.
    Downloader,
}

/// Shared session loop after auth: reads frames, dispatches.
#[allow(clippy::too_many_arguments)]
async fn run_session<S>(
    stream: S,
    keys: SessionKeys,
    peer_hello: Hello,
    node_id: String,
    peer_addr: SocketAddr,
    swarm_id: Option<String>,
    event_tx: mpsc::UnboundedSender<PeerEvent>,
    role: SessionRole,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Outbound>();
    let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
    let our_bitfield = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let peer_bitfield = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));

    // Split stream for concurrent read/write.
    let (mut rd, mut wr) = tokio::io::split(stream);

    // Writer task: owns send cipher.
    let writer = tokio::spawn(async move {
        let mut cipher = keys.send;
        while let Some(out) = out_rx.recv().await {
            let res = match out {
                Outbound::Control(m) => {
                    let payload = match proto::encode_control(&m) {
                        Ok(p) => p,
                        Err(_) => break,
                    };
                    write_encrypted_frame(&mut wr, &mut cipher, m.msg_type(), &payload).await
                }
                Outbound::Piece {
                    file_index,
                    piece_index,
                    data,
                } => {
                    let payload = proto::encode_piece_payload(file_index, piece_index, &data);
                    write_encrypted_frame(&mut wr, &mut cipher, proto::msg::PIECE, &payload).await
                }
                Outbound::Raw(ty, payload) => {
                    write_encrypted_frame(&mut wr, &mut cipher, ty, &payload).await
                }
            };
            if res.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    // expose a PeerSession handle for the engine
    let session = PeerSession {
        peer_node_id: node_id.clone(),
        peer_ed25519: peer_hello.ed25519_pub.clone(),
        peer_addr,
        swarm_id: swarm_id.clone(),
        event_tx: event_tx.clone(),
        out_tx,
        pending: pending.clone(),
        encrypted: keys.encrypted,
        our_bitfield: our_bitfield.clone(),
        peer_bitfield: peer_bitfield.clone(),
        alive: alive.clone(),
    };
    // hand session to caller via event channel hack: we return it? run_session
    // is called by serve_connection which doesn't return session. Instead we
    // send a Connected event carrying the session? PeerSession isn't cloneable
    // cheaply (contains senders — it is cloneable if we derive Clone). We'll
    // wrap in Arc at call sites instead: see PeerListener.
    let _ = &session;

    // Reader loop
    let mut recv_cipher = keys.recv;
    let result = reader_loop(
        &mut rd,
        &mut recv_cipher,
        keys.encrypted,
        &pending,
        &peer_bitfield,
        &our_bitfield,
        &event_tx,
        &role,
        &session.out_tx,
    )
    .await;

    alive.store(false, std::sync::atomic::Ordering::Relaxed);
    let _ = event_tx.send(PeerEvent::Closed {
        reason: result
            .as_ref()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "closed".into()),
    });
    drop(session.out_tx);
    let _ = writer.await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn reader_loop<S>(
    rd: &mut S,
    recv_cipher: &mut SessionCipher,
    encrypted: bool,
    pending: &PendingMap,
    peer_bitfield: &Arc<Mutex<Vec<Vec<u8>>>>,
    _our_bitfield: &Arc<Mutex<Vec<Vec<u8>>>>,
    event_tx: &mpsc::UnboundedSender<PeerEvent>,
    role: &SessionRole,
    out_tx: &mpsc::UnboundedSender<Outbound>,
) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    loop {
        let (ty, payload) = match proto::read_frame(rd).await {
            Ok(f) => f,
            Err(proto::ProtocolError::Closed) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        // decrypt payload if session encryption active (all frames after HELLO)
        let plain = if encrypted {
            match recv_cipher.decrypt(&payload) {
                Ok(p) => p,
                Err(_) => {
                    return Err(PeerError::Handshake("session decrypt failed".into()));
                }
            }
        } else {
            payload
        };

        match ty {
            proto::msg::PIECE => {
                let (fi, pi, data) = proto::decode_piece_payload(&plain)?;
                // if we're a seeder we never receive Piece; if downloader, deliver
                let sender = {
                    let mut p = pending.lock();
                    p.get_mut(&(fi, pi)).and_then(|v| {
                        if v.is_empty() {
                            None
                        } else {
                            Some(v.remove(0))
                        }
                    })
                };
                if let Some(tx) = sender {
                    let _ = tx.send(Ok(Bytes::copy_from_slice(data)));
                }
            }
            proto::msg::REQUEST => {
                if let SessionRole::Seeder(service) = role {
                    let m = proto::decode_control(&plain)?;
                    if let ControlMessage::Request(req) = m {
                        let svc = service.clone();
                        let out = out_tx.clone();
                        tokio::spawn(async move {
                            match svc.fetch_piece_wire(req.file_index, req.piece_index).await {
                                Ok(bytes) => {
                                    let _ = out.send(Outbound::Piece {
                                        file_index: req.file_index,
                                        piece_index: req.piece_index,
                                        data: bytes,
                                    });
                                }
                                Err(e) => {
                                    tracing::debug!(error=%e,"piece fetch failed");
                                }
                            }
                        });
                    }
                }
            }
            proto::msg::HAVE => {
                if let Ok(ControlMessage::Have(h)) = proto::decode_control(&plain) {
                    let _ = event_tx.send(PeerEvent::Have {
                        file_index: h.file_index,
                        piece_index: h.piece_index,
                    });
                }
            }
            proto::msg::BITFIELD => {
                if let Ok(ControlMessage::Bitfield(bf)) = proto::decode_control(&plain) {
                    *peer_bitfield.lock() = bf.files;
                }
            }
            proto::msg::PEX => {
                if let Ok(ControlMessage::Pex(p)) = proto::decode_control(&plain) {
                    let peers = p
                        .peers
                        .into_iter()
                        .map(|x| PexPeerInfo {
                            addr: x.addr,
                            node_id: x.node_id,
                        })
                        .collect();
                    let _ = event_tx.send(PeerEvent::Pex {
                        swarm_id: p.swarm_id,
                        peers,
                    });
                }
            }
            proto::msg::KEEPALIVE => {}
            proto::msg::CANCEL => {
                if let Ok(ControlMessage::Cancel(c)) = proto::decode_control(&plain) {
                    let key = (c.file_index, c.piece_index);
                    let mut p = pending.lock();
                    if let Some(v) = p.get_mut(&key) {
                        // fail all waiters for this piece
                        let waiters = std::mem::take(v);
                        drop(p);
                        for tx in waiters {
                            let _ = tx.send(Err(PeerError::Closed));
                        }
                    }
                }
            }
            proto::msg::GOODBYE => {
                if let Ok(ControlMessage::Goodbye(g)) = proto::decode_control(&plain) {
                    tracing::info!(reason=%g.reason,"peer goodbye");
                }
                return Ok(());
            }
            proto::msg::ERROR => {
                if let Ok(ControlMessage::Error(e)) = proto::decode_control(&plain) {
                    tracing::warn!(code=e.code,msg=%e.message,"peer error");
                }
            }
            _ => {
                // unknown or unexpected type: ignore control-ish, error on piece
                if ty != proto::msg::CHOKE && ty != proto::msg::UNCHOKE {
                    tracing::trace!(ty, "ignoring frame type");
                }
            }
        }
    }
}

// helpers for auth-phase messages (encrypted if negotiated)
async fn read_control_maybe_encrypted<R>(
    rd: &mut R,
    recv_cipher: &mut SessionCipher,
    _send_cipher: &mut SessionCipher,
    encrypted: bool,
) -> Result<ControlMessage>
where
    R: AsyncRead + Unpin,
{
    let (ty, payload) = proto::read_frame(rd).await?;
    let plain = if encrypted {
        recv_cipher.decrypt(&payload)?
    } else {
        payload
    };
    let _ = ty;
    Ok(proto::decode_control(&plain)?)
}

async fn send_control_maybe_encrypted<W>(
    wr: &mut W,
    send_cipher: &mut SessionCipher,
    _recv_cipher: &mut SessionCipher,
    encrypted: bool,
    msg: ControlMessage,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let payload = proto::encode_control(&msg)?;
    if encrypted {
        write_encrypted_frame(wr, send_cipher, msg.msg_type(), &payload).await
    } else {
        write_frame(wr, msg.msg_type(), &payload).await
    }
}

// ---------- listener ----------

pub struct PeerListener {
    pub local_addr: SocketAddr,
    identity: Arc<Identity>,
    tls_acceptor: Option<TlsAcceptor>,
    services: Arc<Mutex<HashMap<String, Arc<dyn SwarmService>>>>,
    sem: Arc<Semaphore>,
    /// callback to deliver established sessions to the engine
    session_tx: mpsc::UnboundedSender<Arc<PeerSession>>,
    event_tx: mpsc::UnboundedSender<PeerEvent>,
}

impl PeerListener {
    #[allow(clippy::too_many_arguments)]
    pub async fn bind(
        addr: SocketAddr,
        identity: Arc<Identity>,
        use_tls: bool,
        max_connections: usize,
        session_tx: mpsc::UnboundedSender<Arc<PeerSession>>,
        event_tx: mpsc::UnboundedSender<PeerEvent>,
        tls_cert_file: Option<std::path::PathBuf>,
        tls_key_file: Option<std::path::PathBuf>,
    ) -> Result<Self> {
        let tls_acceptor = if use_tls {
            let cfg = match (&tls_cert_file, &tls_key_file) {
                (Some(c), Some(k)) => build_server_config_pem(c, k)?,
                _ => {
                    let (cert, key) = generate_self_signed_cert("locksmith.local")?;
                    build_server_config(&cert, &key)?
                }
            };
            Some(TlsAcceptor::from(cfg))
        } else {
            None
        };
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let services: Arc<Mutex<HashMap<String, Arc<dyn SwarmService>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let sem = Arc::new(Semaphore::new(max_connections));
        let this = Self {
            local_addr,
            identity,
            tls_acceptor,
            services,
            sem,
            session_tx,
            event_tx,
        };
        // spawn accept loop
        let listener = Arc::new(listener);
        let this_ref = Arc::new(Mutex::new(())); // placeholder to satisfy borrow; real loop below
        let _ = this_ref;
        tokio::spawn(accept_loop(
            listener,
            this.tls_acceptor.clone(),
            this.identity.clone(),
            this.services.clone(),
            this.sem.clone(),
            this.session_tx.clone(),
            this.event_tx.clone(),
        ));
        Ok(this)
    }

    /// Register a swarm we seed.
    pub fn add_swarm(&self, service: Arc<dyn SwarmService>) {
        self.services
            .lock()
            .insert(service.swarm_id().to_string(), service);
    }

    pub fn remove_swarm(&self, swarm_id: &str) {
        self.services.lock().remove(swarm_id);
    }

    /// Start a QUIC (UDP) listener sharing this listener's swarm services,
    /// session/event channels, and connection semaphore. Binds the same
    /// address/port as the TCP listener (UDP port space is independent).
    pub async fn start_quic(
        &self,
        cert_file: Option<std::path::PathBuf>,
        key_file: Option<std::path::PathBuf>,
    ) -> Result<SocketAddr> {
        quic::spawn_listener(
            self.local_addr,
            self.identity.clone(),
            self.services.clone(),
            self.sem.clone(),
            self.session_tx.clone(),
            self.event_tx.clone(),
            cert_file,
            key_file,
        )
        .await
    }

    pub fn services(&self) -> Arc<Mutex<HashMap<String, Arc<dyn SwarmService>>>> {
        self.services.clone()
    }
}

async fn accept_loop(
    listener: Arc<TcpListener>,
    tls_acceptor: Option<TlsAcceptor>,
    identity: Arc<Identity>,
    services: Arc<Mutex<HashMap<String, Arc<dyn SwarmService>>>>,
    sem: Arc<Semaphore>,
    session_tx: mpsc::UnboundedSender<Arc<PeerSession>>,
    event_tx: mpsc::UnboundedSender<PeerEvent>,
) {
    loop {
        let (stream, addr) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error=%e,"accept failed");
                continue;
            }
        };
        let permit = match sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tracing::warn!(%addr,"too many connections, dropping");
                continue;
            }
        };
        let tls = tls_acceptor.clone();
        let id = identity.clone();
        let svcs = services.clone();
        let stx = session_tx.clone();
        let etx = event_tx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let result = handle_inbound(stream, addr, tls, id, svcs, stx, etx).await;
            if let Err(e) = result {
                tracing::debug!(%addr,error=%e,"inbound connection ended");
            }
        });
    }
}

async fn handle_inbound(
    stream: TcpStream,
    addr: SocketAddr,
    tls_acceptor: Option<TlsAcceptor>,
    identity: Arc<Identity>,
    services: Arc<Mutex<HashMap<String, Arc<dyn SwarmService>>>>,
    session_tx: mpsc::UnboundedSender<Arc<PeerSession>>,
    event_tx: mpsc::UnboundedSender<PeerEvent>,
) -> Result<()> {
    // Peek at Hello to learn swarm? We must handshake first. Problem: service
    // lookup needs swarm_id which arrives in Auth. Our serve_connection takes a
    // single service. Solution: do handshake here, read Auth, then pick service.
    // To keep it simpler: handshake inside a two-phase flow.
    let io: Box<dyn AsyncReadWrite> = if let Some(acc) = tls_acceptor {
        let tls = acc
            .accept(stream)
            .await
            .map_err(|e| PeerError::Tls(e.to_string()))?;
        Box::new(tls)
    } else {
        Box::new(stream)
    };

    handle_inbound_io(io, addr, identity, services, session_tx, event_tx).await
}

/// Post-transport session setup shared by TCP/TLS and QUIC inbound streams:
/// handshake, swarm auth, bitfield exchange, then the session loop.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_inbound_io(
    mut io: Box<dyn AsyncReadWrite>,
    addr: SocketAddr,
    identity: Arc<Identity>,
    services: Arc<Mutex<HashMap<String, Arc<dyn SwarmService>>>>,
    session_tx: mpsc::UnboundedSender<Arc<PeerSession>>,
    event_tx: mpsc::UnboundedSender<PeerEvent>,
) -> Result<()> {
    // Phase 1: plaintext hello exchange
    let (peer_hello, mut keys, _x) = handshake(
        &mut io,
        &identity,
        PeerKind::Core,
        None,
        CAP_SESSION_ENCRYPTION | CAP_PEX,
    )
    .await?;
    let node_id = node_id_from_bytes(&hex_decode(&peer_hello.ed25519_pub)?);

    // Phase 2: read Auth (encrypted)
    let auth =
        read_control_maybe_encrypted(&mut io, &mut keys.recv, &mut keys.send, keys.encrypted)
            .await?;
    let ControlMessage::Auth(auth) = auth else {
        return Err(PeerError::Handshake("expected AUTH".into()));
    };
    // find service for swarm
    let service = {
        let svcs = services.lock();
        svcs.get(&auth.swarm_id).cloned()
    };
    let Some(service) = service else {
        let res = AuthResult {
            ok: false,
            reason: Some("unknown swarm".into()),
            server_nonce: None,
            server_sig: None,
        };
        send_control_maybe_encrypted(
            &mut io,
            &mut keys.send,
            &mut keys.recv,
            keys.encrypted,
            ControlMessage::AuthResult(res),
        )
        .await?;
        return Err(PeerError::AuthRejected("unknown swarm".into()));
    };
    let auth_res = match service.authorize(&auth) {
        Ok(r) => r,
        Err(reason) => AuthResult {
            ok: false,
            reason: Some(reason),
            server_nonce: None,
            server_sig: None,
        },
    };
    send_control_maybe_encrypted(
        &mut io,
        &mut keys.send,
        &mut keys.recv,
        keys.encrypted,
        ControlMessage::AuthResult(auth_res.clone()),
    )
    .await?;
    if !auth_res.ok {
        return Err(PeerError::AuthRejected(auth_res.reason.unwrap_or_default()));
    }
    // send bitfield
    send_control_maybe_encrypted(
        &mut io,
        &mut keys.send,
        &mut keys.recv,
        keys.encrypted,
        ControlMessage::Bitfield(Bitfield {
            files: service.bitfields(),
        }),
    )
    .await?;

    // Phase 3: run session — but run_session owns stream; our `io` is a Box.
    // We need concrete type for split. Box<dyn AsyncReadWrite> supports split? tokio::io::split needs AsyncRead+AsyncWrite — Box<dyn> implements both if trait object does. Define trait.
    run_session_boxed(
        io,
        keys,
        peer_hello,
        node_id,
        addr,
        Some(service.swarm_id().to_string()),
        event_tx,
        SessionRole::Seeder(service),
        session_tx,
    )
    .await
}

/// Trait alias so Box<dyn> works with split.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

#[allow(clippy::too_many_arguments)]
async fn run_session_boxed(
    stream: Box<dyn AsyncReadWrite>,
    keys: SessionKeys,
    peer_hello: Hello,
    node_id: String,
    peer_addr: SocketAddr,
    swarm_id: Option<String>,
    event_tx: mpsc::UnboundedSender<PeerEvent>,
    role: SessionRole,
    session_tx: mpsc::UnboundedSender<Arc<PeerSession>>,
) -> Result<()> {
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Outbound>();
    let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
    let our_bitfield = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let peer_bitfield = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let (mut rd, mut wr) = tokio::io::split(stream);

    let writer = tokio::spawn(async move {
        let mut cipher = keys.send;
        while let Some(out) = out_rx.recv().await {
            let res = match out {
                Outbound::Control(m) => {
                    let payload = match proto::encode_control(&m) {
                        Ok(p) => p,
                        Err(_) => break,
                    };
                    write_encrypted_frame(&mut wr, &mut cipher, m.msg_type(), &payload).await
                }
                Outbound::Piece {
                    file_index,
                    piece_index,
                    data,
                } => {
                    let payload = proto::encode_piece_payload(file_index, piece_index, &data);
                    write_encrypted_frame(&mut wr, &mut cipher, proto::msg::PIECE, &payload).await
                }
                Outbound::Raw(ty, payload) => {
                    write_encrypted_frame(&mut wr, &mut cipher, ty, &payload).await
                }
            };
            if res.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    let session = Arc::new(PeerSession {
        peer_node_id: node_id.clone(),
        peer_ed25519: peer_hello.ed25519_pub.clone(),
        peer_addr,
        swarm_id: swarm_id.clone(),
        event_tx: event_tx.clone(),
        out_tx,
        pending: pending.clone(),
        encrypted: keys.encrypted,
        our_bitfield: our_bitfield.clone(),
        peer_bitfield: peer_bitfield.clone(),
        alive: alive.clone(),
    });
    let _ = session_tx.send(session.clone());
    let _ = event_tx.send(PeerEvent::Authed {
        swarm_id: swarm_id.clone().unwrap_or_default(),
    });

    let mut recv_cipher = keys.recv;
    let out_tx2 = session.out_tx.clone();
    let result = reader_loop(
        &mut rd,
        &mut recv_cipher,
        keys.encrypted,
        &pending,
        &peer_bitfield,
        &our_bitfield,
        &event_tx,
        &role,
        &out_tx2,
    )
    .await;

    alive.store(false, std::sync::atomic::Ordering::Relaxed);
    let _ = event_tx.send(PeerEvent::Closed {
        reason: result
            .as_ref()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "closed".into()),
    });
    drop(session.out_tx.clone());
    let _ = writer.await;
    result
}

pub mod quic;
pub use quic::connect_as_quic;

// ---------- client (downloader side) ----------

/// Connect to a peer as a downloader.
pub async fn connect_as_downloader(
    addr: SocketAddr,
    identity: Arc<Identity>,
    swarm_id: &str,
    auth: Auth,
    local_caps: u32,
) -> Result<(Arc<PeerSession>, mpsc::UnboundedReceiver<PeerEvent>)> {
    let stream = TcpStream::connect(addr).await?;
    let tls_cfg = build_client_config()?;
    let tls = TlsConnector::from(tls_cfg)
        .connect(
            rustls::pki_types::ServerName::try_from("locksmith.local").unwrap(),
            stream,
        )
        .await
        .map_err(|e| PeerError::Tls(e.to_string()))?;

    let mut keys_stream = tls;
    let (peer_hello, mut keys, _x) = handshake(
        &mut keys_stream,
        &identity,
        PeerKind::Client,
        Some(swarm_id.to_string()),
        local_caps | CAP_SESSION_ENCRYPTION | CAP_PEX,
    )
    .await?;
    let node_id = node_id_from_bytes(&hex_decode(&peer_hello.ed25519_pub)?);

    // send auth
    let payload = proto::encode_control(&ControlMessage::Auth(auth))?;
    if keys.encrypted {
        write_encrypted_frame(&mut keys_stream, &mut keys.send, proto::msg::AUTH, &payload).await?;
    } else {
        write_frame(&mut keys_stream, proto::msg::AUTH, &payload).await?;
    }
    // read auth result
    let ar = read_control_maybe_encrypted(
        &mut keys_stream,
        &mut keys.recv,
        &mut keys.send,
        keys.encrypted,
    )
    .await?;
    let ControlMessage::AuthResult(res) = ar else {
        return Err(PeerError::Handshake("expected AUTH_RESULT".into()));
    };
    if !res.ok {
        return Err(PeerError::AuthRejected(res.reason.unwrap_or_default()));
    }
    // read peer bitfield
    let bf_msg = read_control_maybe_encrypted(
        &mut keys_stream,
        &mut keys.recv,
        &mut keys.send,
        keys.encrypted,
    )
    .await?;
    let ControlMessage::Bitfield(bf) = bf_msg else {
        return Err(PeerError::Handshake("expected BITFIELD".into()));
    };

    let (event_tx, event_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Outbound>();
    let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
    let our_bitfield = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let peer_bitfield = Arc::new(Mutex::new(bf.files.clone()));
    let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let (mut rd, mut wr) = tokio::io::split(keys_stream);
    let writer = tokio::spawn(async move {
        let mut cipher = keys.send;
        while let Some(out) = out_rx.recv().await {
            let res = match out {
                Outbound::Control(m) => {
                    let payload = match proto::encode_control(&m) {
                        Ok(p) => p,
                        Err(_) => break,
                    };
                    write_encrypted_frame(&mut wr, &mut cipher, m.msg_type(), &payload).await
                }
                Outbound::Piece {
                    file_index,
                    piece_index,
                    data,
                } => {
                    let payload = proto::encode_piece_payload(file_index, piece_index, &data);
                    write_encrypted_frame(&mut wr, &mut cipher, proto::msg::PIECE, &payload).await
                }
                Outbound::Raw(ty, payload) => {
                    write_encrypted_frame(&mut wr, &mut cipher, ty, &payload).await
                }
            };
            if res.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    let session = Arc::new(PeerSession {
        peer_node_id: node_id,
        peer_ed25519: peer_hello.ed25519_pub,
        peer_addr: addr,
        swarm_id: Some(swarm_id.to_string()),
        event_tx,
        out_tx,
        pending: pending.clone(),
        encrypted: keys.encrypted,
        our_bitfield,
        peer_bitfield: peer_bitfield.clone(),
        alive: alive.clone(),
    });

    // reader task
    let mut recv_cipher = keys.recv;
    let etx = session.event_tx.clone();
    let out2 = session.out_tx.clone();
    let p2 = pending.clone();
    let pb2 = peer_bitfield.clone();
    let ob2 = session.our_bitfield.clone();
    let al = alive.clone();
    tokio::spawn(async move {
        let role = SessionRole::Downloader;
        let r = reader_loop(
            &mut rd,
            &mut recv_cipher,
            keys.encrypted,
            &p2,
            &pb2,
            &ob2,
            &etx,
            &role,
            &out2,
        )
        .await;
        al.store(false, std::sync::atomic::Ordering::Relaxed);
        let _ = etx.send(PeerEvent::Closed {
            reason: r
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "closed".into()),
        });
        drop(out2);
        let _ = writer.await;
    });

    Ok((session, event_rx))
}

// re-export for engine convenience
pub use proto::Auth as PeerAuth;
pub type PeerAddr = SocketAddr;
