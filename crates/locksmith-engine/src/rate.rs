//! Token-bucket bandwidth limiter enforcing `bandwidth.download_limit` /
//! `upload_limit` (bytes/sec; 0 = unlimited). One limiter is shared engine-wide
//! so the caps apply across all downloads and all seeding sessions.

use std::sync::Arc;
use std::time::Instant;

use tokio::sync::Mutex;

#[derive(Debug)]
struct Bucket {
    /// Current token balance in bytes.
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new() -> Self {
        Self {
            tokens: 0.0,
            last: Instant::now(),
        }
    }
}

/// Shared rate limiter. Clone-cheap via Arc at call sites.
pub struct RateLimiter {
    download_bps: u64,
    upload_bps: u64,
    down: Mutex<Bucket>,
    up: Mutex<Bucket>,
}

impl RateLimiter {
    /// `download_bps`/`upload_bps` of 0 mean unlimited.
    pub fn new(download_bps: u64, upload_bps: u64) -> Arc<Self> {
        Arc::new(Self {
            download_bps,
            upload_bps,
            down: Mutex::new(Bucket::new()),
            up: Mutex::new(Bucket::new()),
        })
    }

    /// Account for `bytes` received; sleeps as needed to stay under the cap.
    pub async fn throttle_download(&self, bytes: u64) {
        self.take(&self.down, self.download_bps, bytes).await;
    }

    /// Account for `bytes` sent; sleeps as needed to stay under the cap.
    pub async fn throttle_upload(&self, bytes: u64) {
        self.take(&self.up, self.upload_bps, bytes).await;
    }

    async fn take(&self, bucket: &Mutex<Bucket>, bps: u64, bytes: u64) {
        if bps == 0 || bytes == 0 {
            return;
        }
        let mut b = bucket.lock().await;
        let now = Instant::now();
        let elapsed = now.duration_since(b.last).as_secs_f64();
        b.last = now;
        b.tokens = (b.tokens + elapsed * bps as f64).min(bps as f64);
        let need = bytes as f64;
        if b.tokens >= need {
            b.tokens -= need;
            return;
        }
        let deficit = need - b.tokens;
        b.tokens = 0.0;
        let wait = deficit / bps as f64;
        drop(b);
        tokio::time::sleep(std::time::Duration::from_secs_f64(wait)).await;
    }
}
