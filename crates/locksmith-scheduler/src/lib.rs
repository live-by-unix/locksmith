//! Global piece scheduler: availability tracking, rarest-first selection,
//! lease-based assignment, duplicate-request prevention, and endgame mode.
//!
//! One `PieceScheduler` instance manages one download. Sources register their
//! piece availability; the scheduler hands out `(file, piece, source)`
//! assignments respecting per-source concurrency limits. When few pieces
//! remain (`endgame_threshold`), duplicate assignments are permitted so a slow
//! source doesn't stall completion.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PieceKey {
    pub file_index: u32,
    pub piece_index: u64,
}

impl PieceKey {
    pub fn new(file_index: u32, piece_index: u64) -> Self {
        Self {
            file_index,
            piece_index,
        }
    }
}

/// Identifies a source within a download.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SourceId {
    /// HTTP source group (may contain several mirrors).
    Http(String),
    /// P2P peer by node id.
    Peer(String),
    /// Locksmith Core node.
    Core(String),
}

impl SourceId {
    pub fn label(&self) -> String {
        match self {
            Self::Http(n) => format!("http:{n}"),
            Self::Peer(n) => format!("peer:{n}"),
            Self::Core(n) => format!("core:{n}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SourceStats {
    pub bytes_downloaded: u64,
    pub bytes_uploaded: u64,
    pub requests_ok: u64,
    pub requests_failed: u64,
    pub avg_latency_ms: f64,
    pub score: f64,
}

impl Default for SourceStats {
    fn default() -> Self {
        Self {
            bytes_downloaded: 0,
            bytes_uploaded: 0,
            requests_ok: 0,
            requests_failed: 0,
            avg_latency_ms: 0.0,
            score: 1.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    /// Max concurrent piece requests per source.
    pub max_requests_per_source: usize,
    /// Remaining pieces at/below which endgame duplicate requests start.
    pub endgame_threshold: usize,
    /// Lease duration for assignments (seconds); expired leases recycle.
    pub lease_secs: i64,
    /// Prefer rarest pieces first.
    pub rarest_first: bool,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            max_requests_per_source: 4,
            endgame_threshold: 8,
            lease_secs: 120,
            rarest_first: true,
        }
    }
}

#[derive(Debug)]
struct Assignment {
    source: SourceId,
    lease_deadline: i64,
}

#[derive(Debug)]
struct SourceState {
    /// availability[file][piece] = true if source claims to have it
    availability: Vec<Vec<bool>>,
    in_flight: usize,
    stats: SourceStats,
    /// exponential moving average latency (ms)
    latency_ema: f64,
}

/// The scheduler. All mutating ops take the internal lock; async callers
/// should not hold it across awaits.
pub struct PieceScheduler {
    inner: Mutex<SchedulerInner>,
    config: SchedulerConfig,
    /// piece counts per file
    piece_counts: Vec<u64>,
    total_pieces: u64,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

struct SchedulerInner {
    /// piece -> set of sources that have it (and haven't completed)
    availability: HashMap<PieceKey, HashSet<SourceId>>,
    /// piece -> current assignment (single, non-endgame)
    assignments: HashMap<PieceKey, Assignment>,
    completed: HashSet<PieceKey>,
    sources: HashMap<SourceId, SourceState>,
    next_seq: u64,
}

impl PieceScheduler {
    pub fn new(piece_counts: Vec<u64>, config: SchedulerConfig) -> Self {
        let total = piece_counts.iter().sum();
        let mut availability = HashMap::new();
        for (fi, &count) in piece_counts.iter().enumerate() {
            for pi in 0..count {
                availability.insert(PieceKey::new(fi as u32, pi), HashSet::new());
            }
        }
        Self {
            inner: Mutex::new(SchedulerInner {
                availability,
                assignments: HashMap::new(),
                completed: HashSet::new(),
                sources: HashMap::new(),
                next_seq: 0,
            }),
            piece_counts,
            total_pieces: total,
            config,
            clock: Arc::new(|| chrono::Utc::now().timestamp()),
        }
    }

    /// Test hook: inject a clock.
    #[cfg(test)]
    pub fn with_clock<F>(piece_counts: Vec<u64>, config: SchedulerConfig, clock: F) -> Self
    where
        F: Fn() -> i64 + Send + Sync + 'static,
    {
        let mut s = Self::new(piece_counts, config);
        s.clock = Arc::new(clock);
        s
    }

    /// Register or update a source's availability. `bitfields[file]` is a
    /// byte vector (LSB-first bits) covering that file's pieces.
    pub fn set_source_availability(&self, source: SourceId, bitfields: &[Vec<u8>]) {
        let mut inner = self.inner.lock();
        let SchedulerInner {
            availability,
            sources,
            ..
        } = &mut *inner;
        // remove this source from all availability sets first
        for set in availability.values_mut() {
            set.remove(&source);
        }
        let state = sources
            .entry(source.clone())
            .or_insert_with(|| SourceState {
                availability: vec![Vec::new(); self.piece_counts.len()],
                in_flight: 0,
                stats: SourceStats::default(),
                latency_ema: 0.0,
            });
        for (fi, bf) in bitfields.iter().enumerate() {
            if fi >= self.piece_counts.len() {
                break;
            }
            let mut avail = vec![false; self.piece_counts[fi] as usize];
            for (pi, slot) in avail.iter_mut().enumerate() {
                let byte = pi / 8;
                let bit = pi % 8;
                if byte < bf.len() && (bf[byte] & (1 << bit)) != 0 {
                    *slot = true;
                }
            }
            state.availability[fi] = avail.clone();
            for (pi, has) in avail.iter().enumerate() {
                if *has {
                    availability
                        .entry(PieceKey::new(fi as u32, pi as u64))
                        .or_default()
                        .insert(source.clone());
                }
            }
        }
    }

    /// Mark a single piece as had by a source (HAVE message).
    pub fn add_have(&self, source: &SourceId, file_index: u32, piece_index: u64) {
        let key = PieceKey::new(file_index, piece_index);
        let mut inner = self.inner.lock();
        if let Some(set) = inner.availability.get_mut(&key) {
            set.insert(source.clone());
        }
        if let Some(state) = inner.sources.get_mut(source) {
            if (file_index as usize) < state.availability.len()
                && (piece_index as usize) < state.availability[file_index as usize].len()
            {
                state.availability[file_index as usize][piece_index as usize] = true;
            }
        }
    }

    /// Remove a source entirely (disconnect).
    pub fn remove_source(&self, source: &SourceId) {
        let mut inner = self.inner.lock();
        inner.sources.remove(source);
        for set in inner.availability.values_mut() {
            set.remove(source);
        }
        // recycle its assignments
        let recycled: Vec<PieceKey> = inner
            .assignments
            .iter()
            .filter(|(_, a)| &a.source == source)
            .map(|(k, _)| *k)
            .collect();
        for k in recycled {
            inner.assignments.remove(&k);
            if let Some(s) = inner.sources.get_mut(source) {
                s.in_flight = s.in_flight.saturating_sub(1);
            }
        }
    }

    /// Number of incomplete pieces.
    pub fn remaining(&self) -> u64 {
        let inner = self.inner.lock();
        self.total_pieces - inner.completed.len() as u64
    }

    pub fn completed_count(&self) -> usize {
        self.inner.lock().completed.len()
    }

    pub fn is_complete(&self) -> bool {
        self.remaining() == 0
    }

    pub fn endgame(&self) -> bool {
        (self.remaining() as usize) <= self.config.endgame_threshold && self.remaining() > 0
    }

    /// Pick the next piece to fetch and the best source for it.
    /// Returns None when nothing is assignable right now.
    pub fn next_assignment(&self) -> Option<(PieceKey, SourceId)> {
        let now = (self.clock)();
        let mut inner = self.inner.lock();

        // expire leases
        let expired: Vec<PieceKey> = inner
            .assignments
            .iter()
            .filter(|(_, a)| a.lease_deadline < now)
            .map(|(k, _)| *k)
            .collect();
        for k in expired {
            if let Some(a) = inner.assignments.remove(&k) {
                if let Some(s) = inner.sources.get_mut(&a.source) {
                    s.in_flight = s.in_flight.saturating_sub(1);
                }
            }
        }

        // candidate pieces: incomplete, not currently assigned (unless endgame)
        // NB: compute endgame from `inner` directly — calling self.endgame()
        // here would re-lock the non-reentrant mutex and deadlock.
        let remaining = self.total_pieces - inner.completed.len() as u64;
        let endgame = (remaining as usize) <= self.config.endgame_threshold && remaining > 0;
        let mut best: Option<(PieceKey, usize, f64)> = None; // key, availability count, score
        for (key, sources) in inner.availability.iter() {
            if inner.completed.contains(key) {
                continue;
            }
            if !endgame && inner.assignments.contains_key(key) {
                continue;
            }
            // count sources with capacity
            let capable: Vec<&SourceId> = sources
                .iter()
                .filter(|s| {
                    inner
                        .sources
                        .get(*s)
                        .map(|st| {
                            st.in_flight < self.config.max_requests_per_source
                                && st.stats.requests_failed < 100 // circuit breaker-ish
                        })
                        .unwrap_or(false)
                })
                .collect();
            if capable.is_empty() {
                continue;
            }
            let avail_count = capable.len();
            // rarest-first: lowest availability wins; tie-break by lowest key
            let better = match &best {
                None => true,
                Some((bk, ba, _)) => avail_count < *ba || (avail_count == *ba && key < bk),
            };
            if better {
                best = Some((*key, avail_count, 0.0));
            }
        }

        let (key, _, _) = best?;

        // choose source for this key
        let sources = inner.availability.get(&key)?;
        let mut best_src: Option<(SourceId, f64)> = None;
        for s in sources.iter() {
            let Some(st) = inner.sources.get(s) else {
                continue;
            };
            if st.in_flight >= self.config.max_requests_per_source {
                continue;
            }
            if st.stats.requests_failed >= 100 {
                continue;
            }
            let score = st.stats.score - st.latency_ema / 10_000.0 - st.in_flight as f64 * 0.01;
            if best_src.as_ref().map(|(_, bs)| score > *bs).unwrap_or(true) {
                best_src = Some((s.clone(), score));
            }
        }
        let (src, _) = best_src?;

        inner.next_seq += 1;
        let seq = inner.next_seq;
        let _ = seq;
        inner.assignments.insert(
            key,
            Assignment {
                source: src.clone(),
                lease_deadline: now + self.config.lease_secs,
            },
        );
        if let Some(st) = inner.sources.get_mut(&src) {
            st.in_flight += 1;
        }
        Some((key, src))
    }

    /// Report successful completion of an assigned piece.
    pub fn complete(&self, key: PieceKey, source: &SourceId, bytes: u64, latency_ms: f64) {
        let mut inner = self.inner.lock();
        inner.completed.insert(key);
        inner.assignments.remove(&key);
        if let Some(st) = inner.sources.get_mut(source) {
            st.in_flight = st.in_flight.saturating_sub(1);
            st.stats.bytes_downloaded += bytes;
            st.stats.requests_ok += 1;
            st.latency_ema = if st.latency_ema == 0.0 {
                latency_ms
            } else {
                st.latency_ema * 0.8 + latency_ms * 0.2
            };
            st.stats.avg_latency_ms = st.latency_ema;
            // score: throughput-ish reward, failures penalize
            st.stats.score = (st.stats.requests_ok as f64 + 1.0)
                / (st.stats.requests_failed as f64 + 1.0)
                * 100.0
                / (1.0 + st.latency_ema / 1000.0);
        }
    }

    /// Report failure; frees the assignment for retry by another source.
    pub fn fail(&self, key: PieceKey, source: &SourceId) {
        let mut inner = self.inner.lock();
        inner.assignments.remove(&key);
        if let Some(st) = inner.sources.get_mut(source) {
            st.in_flight = st.in_flight.saturating_sub(1);
            st.stats.requests_failed += 1;
            st.stats.score *= 0.5;
        }
    }

    /// Cancel an in-flight assignment (e.g. duplicate finished first).
    pub fn cancel_assignment(&self, key: PieceKey) {
        let mut inner = self.inner.lock();
        if let Some(a) = inner.assignments.remove(&key) {
            if let Some(st) = inner.sources.get_mut(&a.source) {
                st.in_flight = st.in_flight.saturating_sub(1);
            }
        }
    }

    /// Snapshot of per-source stats for metrics/UI.
    pub fn source_stats(&self) -> HashMap<SourceId, SourceStats> {
        self.inner
            .lock()
            .sources
            .iter()
            .map(|(k, v)| (k.clone(), v.stats.clone()))
            .collect()
    }

    /// Pieces currently assigned (for "in-flight" display).
    pub fn in_flight_pieces(&self) -> Vec<(PieceKey, SourceId)> {
        self.inner
            .lock()
            .assignments
            .iter()
            .map(|(k, a)| (*k, a.source.clone()))
            .collect()
    }

    /// Mark piece complete without a specific source (e.g. already on disk).
    pub fn mark_complete(&self, key: PieceKey) {
        let mut inner = self.inner.lock();
        inner.completed.insert(key);
        inner.assignments.remove(&key);
    }

    /// Number of sources currently registered.
    pub fn source_count(&self) -> usize {
        self.inner.lock().sources.len()
    }
}

/// Global registry of schedulers keyed by download id (engine use).
pub struct SchedulerRegistry {
    schedulers: Mutex<HashMap<String, Arc<PieceScheduler>>>,
    seq: AtomicU64,
}

impl SchedulerRegistry {
    pub fn new() -> Self {
        Self {
            schedulers: Mutex::new(HashMap::new()),
            seq: AtomicU64::new(0),
        }
    }

    pub fn create(
        &self,
        piece_counts: Vec<u64>,
        config: SchedulerConfig,
    ) -> (String, Arc<PieceScheduler>) {
        let id = format!("sched-{}", self.seq.fetch_add(1, Ordering::Relaxed));
        let s = Arc::new(PieceScheduler::new(piece_counts, config));
        self.schedulers.lock().insert(id.clone(), s.clone());
        (id, s)
    }

    pub fn get(&self, id: &str) -> Option<Arc<PieceScheduler>> {
        self.schedulers.lock().get(id).cloned()
    }

    pub fn remove(&self, id: &str) {
        self.schedulers.lock().remove(id);
    }
}

impl Default for SchedulerRegistry {
    fn default() -> Self {
        Self::new()
    }
}
