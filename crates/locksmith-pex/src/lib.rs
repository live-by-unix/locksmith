//! locksmith-pex: peer-exchange (PEX) bookkeeping.
//!
//! Tracks peers learned via PEX messages per swarm, deduplicates, rate-limits
//! re-announcements, and produces candidates worth connecting to. Wire-level
//! PEX messages are handled by locksmith-protocol/locksmith-peer; this crate
//! owns the cache/selection policy.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

/// A peer candidate learned via PEX.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PexCandidate {
    pub node_id: String,
    pub addr: String,
    pub swarm_id: String,
}

struct Entry {
    candidate: PexCandidate,
    first_seen: Instant,
    last_seen: Instant,
    /// How many times we've been offered this peer.
    offers: u32,
}

/// Per-swarm PEX cache with TTL eviction.
pub struct PexManager {
    /// swarm_id -> node_id -> entry
    inner: RwLock<HashMap<String, HashMap<String, Entry>>>,
    ttl: Duration,
    /// Max candidates returned per query.
    max_per_swarm: usize,
}

impl Default for PexManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PexManager {
    pub fn new() -> Self {
        PexManager {
            inner: RwLock::new(HashMap::new()),
            ttl: Duration::from_secs(30 * 60),
            max_per_swarm: 200,
        }
    }

    pub fn with_ttl(ttl: Duration) -> Self {
        let mut m = Self::new();
        m.ttl = ttl;
        m
    }

    /// Record peers learned from a PEX message for `swarm_id`.
    /// `peers` are (node_id, addr) pairs. Returns newly-learned candidates.
    pub fn ingest(&self, swarm_id: &str, peers: &[(String, String)]) -> Vec<PexCandidate> {
        let mut fresh = Vec::new();
        {
            let mut inner = self.inner.write();
            let swarm = inner.entry(swarm_id.to_string()).or_default();
            for (nid, addr) in peers {
                if nid.is_empty() || addr.is_empty() {
                    continue;
                }
                match swarm.get_mut(nid) {
                    Some(e) => {
                        e.last_seen = Instant::now();
                        e.offers += 1;
                    }
                    None => {
                        swarm.insert(
                            nid.clone(),
                            Entry {
                                candidate: PexCandidate {
                                    node_id: nid.clone(),
                                    addr: addr.clone(),
                                    swarm_id: swarm_id.to_string(),
                                },
                                first_seen: Instant::now(),
                                last_seen: Instant::now(),
                                offers: 1,
                            },
                        );
                        fresh.push(PexCandidate {
                            node_id: nid.clone(),
                            addr: addr.clone(),
                            swarm_id: swarm_id.to_string(),
                        });
                    }
                }
            }
            // opportunistic eviction
            swarm.retain(|_, e| e.last_seen.elapsed() < self.ttl);
        }
        fresh
    }

    /// Candidates for a swarm, excluding `exclude` node ids (e.g. already
    /// connected). Sorted by fewest offers first (prefer fresher peers),
    /// capped at `max_per_swarm`.
    pub fn candidates(&self, swarm_id: &str, exclude: &HashSet<String>, limit: usize) -> Vec<PexCandidate> {
        let inner = self.inner.read();
        let Some(swarm) = inner.get(swarm_id) else {
            return Vec::new();
        };
        let mut v: Vec<&Entry> = swarm
            .values()
            .filter(|e| !exclude.contains(&e.candidate.node_id))
            .collect();
        v.sort_by_key(|e| e.offers);
        v.into_iter()
            .take(limit.min(self.max_per_swarm))
            .map(|e| e.candidate.clone())
            .collect()
    }

    /// All candidates across swarms (for status display).
    pub fn all(&self) -> Vec<PexCandidate> {
        let inner = self.inner.read();
        inner
            .values()
            .flat_map(|m| m.values().map(|e| e.candidate.clone()))
            .collect()
    }

    pub fn remove_swarm(&self, swarm_id: &str) {
        self.inner.write().remove(swarm_id);
    }

    pub fn len(&self) -> usize {
        self.inner.read().values().map(|m| m.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
