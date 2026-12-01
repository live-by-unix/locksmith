//! QUIC transport via quinn (UDP + TLS 1.3). Runs alongside TCP/TLS:
//! `PeerListener::start_quic` accepts QUIC connections and `connect_as_quic`
//! dials them. Streams are adapted to `AsyncReadWrite` so the entire
//! handshake/auth/session machinery is shared with TCP.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Semaphore};
use tracing::{debug, warn};

use crate::*;

/// ALPN protocol id used for QUIC (and advertised on TLS configs).
pub const QUIC_ALPN: &[u8] = b"lsmq";

/// A bidirectional QUIC stream exposed as a single AsyncRead+AsyncWrite.
pub struct QuicIo {
    rd: quinn::RecvStream,
    wr: quinn::SendStream,
}

impl AsyncRead for QuicIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        <quinn::RecvStream as AsyncRead>::poll_read(Pin::new(&mut self.rd), cx, buf)
    }
}

impl AsyncWrite for QuicIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        <quinn::SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.wr), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.wr), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.wr), cx)
    }
}

fn quic_server_config(
    cert_file: Option<std::path::PathBuf>,
    key_file: Option<std::path::PathBuf>,
) -> Result<quinn::ServerConfig> {
    let tls = match (&cert_file, &key_file) {
        (Some(c), Some(k)) => build_server_config_pem(c, k)?,
        _ => {
            let (cert, key) = generate_self_signed_cert("locksmith.local")?;
            build_server_config(&cert, &key)?
        }
    };
    let qsc = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| PeerError::Tls(format!("quic server config: {e:?}")))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(qsc));
    // Reasonable transport params for piece transfers.
    let mut tp = quinn::TransportConfig::default();
    tp.stream_receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024))
        .send_window(16 * 1024 * 1024);
    cfg.transport_config(Arc::new(tp));
    Ok(cfg)
}

fn quic_client_config() -> Result<quinn::ClientConfig> {
    let tls = build_client_config()?;
    let qcc = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| PeerError::Tls(format!("quic client config: {e:?}")))?;
    Ok(quinn::ClientConfig::new(Arc::new(qcc)))
}

/// Handle one accepted QUIC bidirectional stream as a peer session.
async fn handle_quic_stream(
    io: QuicIo,
    remote: SocketAddr,
    identity: Arc<Identity>,
    services: Arc<Mutex<HashMap<String, Arc<dyn SwarmService>>>>,
    session_tx: mpsc::UnboundedSender<Arc<PeerSession>>,
    event_tx: mpsc::UnboundedSender<PeerEvent>,
) -> Result<()> {
    handle_inbound_io(
        Box::new(io),
        remote,
        identity,
        services,
        session_tx,
        event_tx,
    )
    .await
}

/// Spawn the QUIC accept loop. `port` is the UDP port to bind (typically the
/// same port number as the TCP listener).
#[allow(clippy::too_many_arguments)]
pub async fn spawn_listener(
    bind: SocketAddr,
    identity: Arc<Identity>,
    services: Arc<Mutex<HashMap<String, Arc<dyn SwarmService>>>>,
    sem: Arc<Semaphore>,
    session_tx: mpsc::UnboundedSender<Arc<PeerSession>>,
    event_tx: mpsc::UnboundedSender<PeerEvent>,
    cert_file: Option<std::path::PathBuf>,
    key_file: Option<std::path::PathBuf>,
) -> Result<SocketAddr> {
    let cfg = quic_server_config(cert_file, key_file)?;
    let endpoint = quinn::Endpoint::server(cfg, bind)?;
    let local = endpoint.local_addr()?;
    debug!(%local, "quic listener up");
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    debug!(error=%e, "quic incoming failed");
                    continue;
                }
            };
            let remote = conn.remote_address();
            let permit = match sem.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    warn!(%remote, "quic: too many connections, dropping");
                    continue;
                }
            };
            let id = identity.clone();
            let svcs = services.clone();
            let stx = session_tx.clone();
            let etx = event_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                // Each bidirectional stream carries one peer session.
                loop {
                    match conn.accept_bi().await {
                        Ok((send, recv)) => {
                            let io = QuicIo { rd: recv, wr: send };
                            let id2 = id.clone();
                            let sv = svcs.clone();
                            let st = stx.clone();
                            let et = etx.clone();
                            tokio::spawn(async move {
                                if let Err(e) =
                                    handle_quic_stream(io, remote, id2, sv, st, et).await
                                {
                                    debug!(%remote, error=%e, "quic session ended");
                                }
                            });
                        }
                        Err(e) => {
                            debug!(%remote, error=%e, "quic accept_bi ended");
                            break;
                        }
                    }
                }
            });
        }
    });
    Ok(local)
}

/// Connect to a peer over QUIC as a downloader. Mirrors
/// `connect_as_downloader` but uses a QUIC bidirectional stream.
pub async fn connect_as_quic(
    addr: SocketAddr,
    identity: Arc<Identity>,
    swarm_id: &str,
    auth: Auth,
    local_caps: u32,
) -> Result<(Arc<PeerSession>, mpsc::UnboundedReceiver<PeerEvent>)> {
    let mut endpoint = quinn::Endpoint::client(
        "0.0.0.0:0"
            .parse::<SocketAddr>()
            .map_err(|e| PeerError::Tls(e.to_string()))?,
    )
    .map_err(|e| PeerError::Tls(e.to_string()))?;
    endpoint.set_default_client_config(quic_client_config()?);
    let conn = endpoint
        .connect(addr, "locksmith.local")
        .map_err(|e| PeerError::Tls(e.to_string()))?
        .await
        .map_err(|e| PeerError::Tls(e.to_string()))?;
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| PeerError::Handshake(format!("quic open_bi: {e}")))?;
    let mut io = QuicIo { rd: recv, wr: send };

    let (peer_hello, mut keys, _x) = handshake(
        &mut io,
        &identity,
        PeerKind::Client,
        Some(swarm_id.to_string()),
        local_caps | CAP_SESSION_ENCRYPTION | CAP_PEX,
    )
    .await?;
    let node_id = node_id_from_bytes(&hex_decode(&peer_hello.ed25519_pub)?);

    let payload = proto::encode_control(&ControlMessage::Auth(auth))?;
    if keys.encrypted {
        write_encrypted_frame(&mut io, &mut keys.send, proto::msg::AUTH, &payload).await?;
    } else {
        write_frame(&mut io, proto::msg::AUTH, &payload).await?;
    }
    let ar = read_control_maybe_encrypted(&mut io, &mut keys.recv, &mut keys.send, keys.encrypted)
        .await?;
    let ControlMessage::AuthResult(res) = ar else {
        return Err(PeerError::Handshake("expected AUTH_RESULT".into()));
    };
    if !res.ok {
        return Err(PeerError::AuthRejected(res.reason.unwrap_or_default()));
    }
    let bf_msg =
        read_control_maybe_encrypted(&mut io, &mut keys.recv, &mut keys.send, keys.encrypted)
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

    let (mut rd, mut wr) = tokio::io::split(io);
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
