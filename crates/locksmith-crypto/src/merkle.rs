//! SHA-256 Merkle trees over piece hashes.
//!
//! Construction rules (see docs/protocol/merkle.md):
//! - Leaf `i`: `SHA-256("locksmith/merkle/leaf/v1" || u64be(piece_index) || piece_hash)`
//! - Internal node: `SHA-256("locksmith/merkle/node/v1" || left || right)`
//! - Odd node at a level is duplicated (promoted pair) so every level is even.
//! - Proofs are sibling hashes from leaf to root.

use crate::{piece_hash, sha256_domain, CryptoError, Result};

const LEAF_DOMAIN: &[u8] = b"locksmith/merkle/leaf/v1";
const NODE_DOMAIN: &[u8] = b"locksmith/merkle/node/v1";

/// Compute the domain-separated leaf hash for piece `index` with the given
/// raw piece bytes (hashed internally with `piece_hash`).
pub fn leaf_hash(index: u64, piece_bytes: &[u8]) -> [u8; 32] {
    let ph = piece_hash(piece_bytes);
    leaf_hash_from_piece_hash(index, &ph)
}

/// Leaf hash from an already-computed piece hash.
pub fn leaf_hash_from_piece_hash(index: u64, piece_hash_bytes: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(8 + 32);
    buf.extend_from_slice(&index.to_be_bytes());
    buf.extend_from_slice(piece_hash_bytes);
    sha256_domain(LEAF_DOMAIN, &buf)
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(left);
    buf[32..].copy_from_slice(right);
    sha256_domain(NODE_DOMAIN, &buf)
}

/// Build a Merkle tree over piece hashes (`piece_hash` values, i.e. the
/// domain-separated SHA-256 of each piece's plaintext bytes).
pub struct MerkleTree {
    /// All levels bottom-up; level 0 = leaves, last = [root].
    levels: Vec<Vec<[u8; 32]>>,
    leaf_count: usize,
}

impl MerkleTree {
    /// Build from raw piece byte slices.
    pub fn from_pieces(pieces: &[&[u8]]) -> Self {
        let leaves: Vec<[u8; 32]> = pieces
            .iter()
            .enumerate()
            .map(|(i, p)| leaf_hash(i as u64, p))
            .collect();
        Self::from_leaves(leaves)
    }

    /// Build from precomputed piece hashes (as stored in manifests).
    pub fn from_piece_hashes(piece_hashes: &[[u8; 32]]) -> Self {
        let leaves: Vec<[u8; 32]> = piece_hashes
            .iter()
            .enumerate()
            .map(|(i, ph)| leaf_hash_from_piece_hash(i as u64, ph))
            .collect();
        Self::from_leaves(leaves)
    }

    fn from_leaves(leaves: Vec<[u8; 32]>) -> Self {
        let leaf_count = leaves.len();
        let mut levels = Vec::new();
        if leaves.is_empty() {
            return Self { levels, leaf_count };
        }
        let mut level = leaves;
        loop {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let left = level[i];
                let right = if i + 1 < level.len() {
                    level[i + 1]
                } else {
                    level[i]
                };
                next.push(node_hash(&left, &right));
                i += 2;
            }
            levels.push(level);
            if next.len() == 1 {
                levels.push(next);
                break;
            }
            level = next;
        }
        Self { levels, leaf_count }
    }

    pub fn root(&self) -> Option<[u8; 32]> {
        self.levels.last().and_then(|l| l.first().copied())
    }

    pub fn leaf_count(&self) -> usize {
        self.leaf_count
    }

    /// Generate an authentication path for leaf `index`: sibling hashes from
    /// leaf level up to (but excluding) the root.
    pub fn proof(&self, index: usize) -> Option<Vec<[u8; 32]>> {
        if index >= self.leaf_count || self.levels.is_empty() {
            return None;
        }
        let mut path = Vec::new();
        let mut idx = index;
        for level in &self.levels[..self.levels.len() - 1] {
            let sibling = if idx % 2 == 0 {
                // we are left child; sibling is right, or self if odd count
                if idx + 1 < level.len() {
                    level[idx + 1]
                } else {
                    level[idx]
                }
            } else {
                level[idx - 1]
            };
            path.push(sibling);
            idx /= 2;
        }
        Some(path)
    }
}

/// Compute the Merkle root for a set of piece hashes.
pub fn merkle_root(piece_hashes: &[[u8; 32]]) -> Option<[u8; 32]> {
    MerkleTree::from_piece_hashes(piece_hashes).root()
}

/// A serialized Merkle proof.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MerkleProof {
    /// Piece index this proof is for.
    pub piece_index: u64,
    /// Domain-separated piece hash of the piece.
    pub piece_hash: [u8; 32],
    /// Sibling hashes from leaf to just below root.
    pub siblings: Vec<[u8; 32]>,
    /// Expected root.
    pub root: [u8; 32],
}

impl MerkleProof {
    /// Verify that `piece_bytes` hashes to `piece_hash` and that the proof
    /// authenticates it against `root`.
    pub fn verify(&self, piece_bytes: &[u8]) -> Result<bool> {
        if piece_hash(piece_bytes) != self.piece_hash {
            return Ok(false);
        }
        let mut current = leaf_hash_from_piece_hash(self.piece_index, &self.piece_hash);
        let mut idx = self.piece_index as usize;
        for sibling in &self.siblings {
            let (left, right) = if idx % 2 == 0 {
                (current, *sibling)
            } else {
                (*sibling, current)
            };
            // When the level had an odd node count the odd node was duplicated;
            // the proof sibling equals the node itself in that case, which the
            // client cannot distinguish — but since node_hash(x,x) is what was
            // committed, verification remains sound.
            current = node_hash(&left, &right);
            idx /= 2;
        }
        Ok(current == self.root)
    }

    /// Verify using a known piece hash (no raw bytes needed).
    pub fn verify_hash(&self) -> Result<bool> {
        let mut current = leaf_hash_from_piece_hash(self.piece_index, &self.piece_hash);
        let mut idx = self.piece_index as usize;
        for sibling in &self.siblings {
            let (left, right) = if idx % 2 == 0 {
                (current, *sibling)
            } else {
                (*sibling, current)
            };
            current = node_hash(&left, &right);
            idx /= 2;
        }
        Ok(current == self.root)
    }
}

/// Convenience: produce a proof for piece `index` given piece hashes and root.
pub fn make_proof(piece_hashes: &[[u8; 32]], piece_index: usize) -> Result<Option<MerkleProof>> {
    let tree = MerkleTree::from_piece_hashes(piece_hashes);
    let root = tree
        .root()
        .ok_or_else(|| CryptoError::InvalidInput("empty tree".into()))?;
    let siblings = tree.proof(piece_index).ok_or_else(|| {
        CryptoError::InvalidInput(format!("piece index {piece_index} out of range"))
    })?;
    Ok(Some(MerkleProof {
        piece_index: piece_index as u64,
        piece_hash: piece_hashes[piece_index],
        siblings,
        root,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_single_leaf() {
        let pieces: Vec<Vec<u8>> = vec![b"hello".to_vec()];
        let refs: Vec<&[u8]> = pieces.iter().map(|p| p.as_slice()).collect();
        let tree = MerkleTree::from_pieces(&refs);
        let root = tree.root().unwrap();
        assert_eq!(tree.leaf_count(), 1);
        // single leaf tree: root is the leaf itself? Our construction pushes
        // level then next; with one leaf, levels = [leaves, [node_hash(l,l)]]?
        // Actually loop: level=[leaf]; next=[node(leaf,leaf)] pushed as level,
        // then levels.push(level) etc. Verify proof roundtrip instead.
        let proof = tree.proof(0).unwrap();
        let p = MerkleProof {
            piece_index: 0,
            piece_hash: piece_hash(b"hello"),
            siblings: proof,
            root,
        };
        assert!(p.verify(b"hello").unwrap());
        assert!(!p.verify(b"tampered").unwrap());
    }

    #[test]
    fn merkle_multi() {
        let pieces: Vec<Vec<u8>> = (0..7).map(|i| vec![i as u8; 100]).collect();
        let refs: Vec<&[u8]> = pieces.iter().map(|p| p.as_slice()).collect();
        let tree = MerkleTree::from_pieces(&refs);
        let root = tree.root().unwrap();
        for (i, piece) in pieces.iter().enumerate() {
            let proof = tree.proof(i).unwrap();
            let p = MerkleProof {
                piece_index: i as u64,
                piece_hash: piece_hash(piece),
                siblings: proof,
                root,
            };
            assert!(p.verify(piece).unwrap(), "piece {i}");
        }
        // wrong piece fails
        let bad = MerkleProof {
            piece_index: 0,
            piece_hash: piece_hash(b"nope"),
            siblings: tree.proof(0).unwrap(),
            root,
        };
        assert!(!bad.verify(b"nope").unwrap());
    }
}
