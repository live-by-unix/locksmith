//! HTTP/HTTPS piece source: multi-mirror range downloader.
//!
//! Each mirror is an `HttpMirror`. A "file" on a mirror is addressed by URL;
//! pieces are fetched with HTTP Range requests. Every fetched piece is
//! SHA-256 verified against the expected piece hash before being returned —
//! incorrect content is never silently accepted.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT_ENCODING, RANGE};
use reqwest::Client;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Semaphore;

use locksmith_crypto::piece_hash;

#[derive(Debug, Error)]
pub enum HttpError {
    #[error("http error: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("piece {piece} verification failed from {url}")]
    VerifyFailed { piece: u64, url: String },
    #[error("server does not support range requests (got status {0})")]
    RangeUnsupported(reqwest::StatusCode),
    #[error("invalid content-length")]
    BadContentLength,
    #[error("timeout fetching piece {0}")]
    Timeout(u64),
    #[error("too many redirects")]
    RedirectLoop,
    #[error("mirror {0} unhealthy")]
    Unhealthy(String),
}

pub type Result<T> = std::result::Result<T, HttpError>;

#[derive(Debug, Clone)]
pub struct MirrorHealth {
    pub url: String,
    pub ok: bool,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub total_bytes: u64,
    pub avg_latency_ms: u64,
}

/// A single HTTP(S) mirror serving one swarm file (or whole-file payload).
pub struct HttpMirror {
    pub url: String,
    client: Client,
    /// Expected piece hashes (domain-separated SHA-256 hex) for verification.
    piece_hashes: Arc<Vec<[u8; 32]>>,
    piece_size: u64,
    total_size: u64,
    sem: Arc<Semaphore>,
    health: parking_lot::Mutex<MirrorHealth>,
    bytes_served: AtomicU64,
}

impl HttpMirror {
    /// Create a mirror. `piece_hashes_hex` are hex-encoded domain-separated
    /// piece hashes; `total_size` is the plaintext file size.
    pub fn new(
        url: impl Into<String>,
        piece_hashes_hex: &[String],
        piece_size: u64,
        total_size: u64,
        max_concurrency: usize,
    ) -> Result<Self> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::limited(5))
            .timeout(Duration::from_secs(60))
            .user_agent(concat!("locksmith/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let url = url.into();
        let piece_hashes: Vec<[u8; 32]> = piece_hashes_hex
            .iter()
            .map(|h| {
                let b = hex::decode(h).map_err(|_| HttpError::BadContentLength)?;
                let mut a = [0u8; 32];
                if b.len() == 32 {
                    a.copy_from_slice(&b);
                    Ok(a)
                } else {
                    Err(HttpError::BadContentLength)
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let expected = total_size.div_ceil(piece_size) as usize;
        if piece_hashes.len() != expected.max(1) && total_size > 0 {
            // tolerate empty-file edge: zero pieces allowed
            if !(total_size == 0 && piece_hashes.is_empty()) {
                tracing::warn!(
                    url = %url,
                    "piece hash count {} != expected {expected}",
                    piece_hashes.len()
                );
            }
        }
        Ok(Self {
            url,
            client,
            piece_hashes: Arc::new(piece_hashes),
            piece_size,
            total_size,
            sem: Arc::new(Semaphore::new(max_concurrency)),
            health: parking_lot::Mutex::new(MirrorHealth {
                url: String::new(),
                ok: true,
                consecutive_failures: 0,
                last_error: None,
                total_bytes: 0,
                avg_latency_ms: 0,
            }),
            bytes_served: AtomicU64::new(0),
        })
    }

    /// Convenience: build mirrors for every URL in `urls`, all serving the
    /// same file described by `piece_hashes_hex`/`piece_size`/`total_size`.
    pub fn from_urls(
        urls: &[String],
        piece_hashes_hex: &[String],
        piece_size: u64,
        total_size: u64,
        concurrency_per_mirror: usize,
    ) -> Vec<Self> {
        urls.iter()
            .filter_map(|u| {
                Self::new(
                    u.clone(),
                    piece_hashes_hex,
                    piece_size,
                    total_size,
                    concurrency_per_mirror,
                )
                .ok()
            })
            .collect()
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn piece_count(&self) -> u64 {
        self.piece_hashes.len() as u64
    }

    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    pub fn health(&self) -> MirrorHealth {
        let mut h = self.health.lock().clone();
        h.url = self.url.clone();
        h.total_bytes = self.bytes_served.load(Ordering::Relaxed);
        h
    }

    fn record_success(&self, bytes: u64, latency: Duration) {
        let mut h = self.health.lock();
        h.ok = true;
        h.consecutive_failures = 0;
        h.last_error = None;
        let ms = latency.as_millis() as u64;
        h.avg_latency_ms = if h.avg_latency_ms == 0 {
            ms
        } else {
            h.avg_latency_ms / 2 + ms / 2
        };
        drop(h);
        self.bytes_served.fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_failure(&self, err: &str) {
        let mut h = self.health.lock();
        h.consecutive_failures += 1;
        h.last_error = Some(err.to_string());
        if h.consecutive_failures >= 5 {
            h.ok = false;
        }
    }

    /// Byte range for piece `index` within the file.
    pub fn piece_range(&self, index: u64) -> (u64, u64) {
        let start = index * self.piece_size;
        let end = (start + self.piece_size)
            .min(self.total_size)
            .saturating_sub(1);
        (start, end)
    }

    /// Fetch and verify a single piece. Returns plaintext piece bytes.
    pub async fn fetch_piece(&self, index: u64) -> Result<Bytes> {
        if index >= self.piece_hashes.len() as u64 {
            return Err(HttpError::VerifyFailed {
                piece: index,
                url: self.url.clone(),
            });
        }
        let expected = self.piece_hashes[index as usize];
        let (start, end) = self.piece_range(index);
        let expected_len = (end - start + 1) as usize;

        let _permit = self
            .sem
            .acquire()
            .await
            .map_err(|_| HttpError::Unhealthy(self.url.clone()))?;

        let t0 = Instant::now();
        let result = self
            .fetch_range_verified(start, end, expected, expected_len, index)
            .await;
        match &result {
            Ok(b) => self.record_success(b.len() as u64, t0.elapsed()),
            Err(e) => self.record_failure(&e.to_string()),
        }
        result
    }

    async fn fetch_range_verified(
        &self,
        start: u64,
        end: u64,
        expected_hash: [u8; 32],
        expected_len: usize,
        piece_index: u64,
    ) -> Result<Bytes> {
        let range = format!("bytes={start}-{end}");
        let mut headers = HeaderMap::new();
        headers.insert(RANGE, HeaderValue::from_str(&range).unwrap());
        // Never let the server transcode: ranges must be on identity bytes.
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

        let resp = self.client.get(&self.url).headers(headers).send().await?;

        let status = resp.status();
        if status == reqwest::StatusCode::PARTIAL_CONTENT {
            // good
        } else if status == reqwest::StatusCode::OK {
            // Server ignored Range. Only acceptable if requesting the whole
            // file (single-piece file) — slice and verify.
            if start != 0 || end + 1 != self.total_size {
                return Err(HttpError::RangeUnsupported(status));
            }
        } else if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            return Err(HttpError::VerifyFailed {
                piece: piece_index,
                url: self.url.clone(),
            });
        } else {
            return Err(HttpError::Reqwest(resp.error_for_status().unwrap_err()));
        }

        // Validate Content-Range offset if present.
        if let Some(cr) = resp.headers().get(reqwest::header::CONTENT_RANGE) {
            let cr_str = cr.to_str().map_err(|_| HttpError::BadContentLength)?;
            // format: bytes start-end/total
            let range_part = cr_str
                .split_whitespace()
                .nth(1)
                .ok_or(HttpError::BadContentLength)?;
            let mut it = range_part.split('-');
            let s: u64 = it
                .next()
                .and_then(|v| v.parse().ok())
                .ok_or(HttpError::BadContentLength)?;
            if s != start {
                return Err(HttpError::VerifyFailed {
                    piece: piece_index,
                    url: self.url.clone(),
                });
            }
        }

        let body = resp.bytes().await?;
        if body.len() != expected_len {
            return Err(HttpError::VerifyFailed {
                piece: piece_index,
                url: self.url.clone(),
            });
        }
        // Verify piece hash (domain-separated, same as manifest).
        let mut h = Sha256::new();
        h.update(b"locksmith/piece/v1\x00");
        h.update(&body);
        let digest: [u8; 32] = h.finalize().into();
        if digest != expected_hash {
            return Err(HttpError::VerifyFailed {
                piece: piece_index,
                url: self.url.clone(),
            });
        }
        // sanity: piece_hash() equivalence
        debug_assert_eq!(digest, piece_hash(&body));
        Ok(body)
    }

    /// Probe whether the mirror serves the expected size (HEAD request).
    pub async fn probe(&self) -> Result<u64> {
        let resp = self.client.head(&self.url).send().await?;
        if !resp.status().is_success() {
            return Err(HttpError::Unhealthy(self.url.clone()));
        }
        let len = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(HttpError::BadContentLength)?;
        if len != self.total_size {
            tracing::warn!(url = %self.url, "mirror size {len} != expected {}", self.total_size);
        }
        Ok(len)
    }
}

/// Multi-mirror source: fetches pieces from whichever healthy mirror is
/// fastest / least loaded. All mirrors must serve identical content — piece
/// hashes guarantee this.
pub struct HttpSource {
    pub name: String,
    mirrors: Vec<HttpMirror>,
    rr: AtomicU64,
}

impl HttpSource {
    pub fn new(name: impl Into<String>, mirrors: Vec<HttpMirror>) -> Self {
        Self {
            name: name.into(),
            mirrors,
            rr: AtomicU64::new(0),
        }
    }

    pub fn mirror_count(&self) -> usize {
        self.mirrors.len()
    }

    pub fn mirrors(&self) -> &[HttpMirror] {
        &self.mirrors
    }

    /// All pieces this source can serve (HTTP mirrors serve everything).
    pub fn availability(&self) -> Vec<bool> {
        let n = self
            .mirrors
            .first()
            .map(|m| m.piece_count() as usize)
            .unwrap_or(0);
        vec![true; n]
    }

    /// Fetch a piece, trying mirrors round-robin until one verifies.
    pub async fn fetch_piece(&self, index: u64) -> Result<Bytes> {
        if self.mirrors.is_empty() {
            return Err(HttpError::Unhealthy(self.name.clone()));
        }
        let start = self.rr.fetch_add(1, Ordering::Relaxed) as usize;
        let mut last_err = None;
        for i in 0..self.mirrors.len() {
            let m = &self.mirrors[(start + i) % self.mirrors.len()];
            if !m.health().ok {
                continue;
            }
            match m.fetch_piece(index).await {
                Ok(b) => return Ok(b),
                Err(e) => {
                    tracing::debug!(mirror = %m.url(), piece = index, error = %e, "mirror fetch failed");
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| HttpError::Unhealthy(self.name.clone())))
    }

    pub fn stats(&self) -> Vec<MirrorHealth> {
        self.mirrors.iter().map(|m| m.health()).collect()
    }
}
