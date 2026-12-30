// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/vid/src/avidm_gf2.rs`.
//
// Kept: the Merkle tree types, `AvidmGf2Param` and its validation, `AvidmGf2Commit`, and
// the commitment path (`shard_bytes`, `payload_shard_bytes`, `chunk_and_pad`,
// `merkle_tree`, `raw_commit`, `VidScheme::commit`).
// Removed: `AvidmGf2Param::new`, `AvidmGf2Share`, `setup`, `encode_recovery`, dispersal,
// share verification, recovery, and the tests. `p3_maybe_rayon`'s `par_iter` is `iter`.

use std::{borrow::Cow, vec};

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use jf_merkle_tree::{append_only::MerkleTree as JfMerkleTree, MerkleTreeScheme};
use reed_solomon_simd::ReedSolomonEncoder;
use serde::{Deserialize, Serialize};
use tagged_base64::tagged;

use crate::vendor::vid::{
    utils::blake3::{Blake3DigestAlgorithm, Blake3Node},
    VidError, VidResult, VidScheme,
};

/// Namespaced AvidmGf2 scheme
pub mod namespaced;
/// Namespace proofs for AvidmGf2 scheme
pub mod proofs;

/// Merkle tree scheme used in the VID. Uses BLAKE3 directly via
/// [`Blake3DigestAlgorithm`] rather than going through the
/// `jf_merkle_tree::hasher::HasherDigest` blanket impl, which would pin
/// `blake3` to a `digest 0.10`-compatible release line.
pub(crate) type MerkleTree = JfMerkleTree<Blake3Node, Blake3DigestAlgorithm, u64, 4, Blake3Node>;
/// Membership proof of the VID Merkle tree, one per shard of a share.
pub type MerkleProof = <MerkleTree as MerkleTreeScheme>::MembershipProof;
type MerkleCommit = <MerkleTree as MerkleTreeScheme>::Commitment;

/// Dummy struct for AVID-M scheme over GF2
pub struct AvidmGf2Scheme;

// reed_solomon_simd's shard limit. Node weights total at most
// `VID_TARGET_TOTAL_STAKE` (1000) plus one per validator.
const MAX_TOTAL_WEIGHTS: usize = 1 << 16;

// Nodes expand 3x, so 4 is headroom.
const MAX_EXPANSION: usize = 4;

/// VID Parameters
///
/// Valid when `0 < recovery_threshold <= total_weights <= 2^16` and
/// `total_weights <= 4 * recovery_threshold`. The fields are public and
/// deserialized unchecked, so every [`AvidmGf2Scheme`] entry point returns
/// [`VidError::InvalidParam`] for an invalid param.
#[derive(Clone, Debug, Hash, Serialize, Deserialize, PartialEq, Eq)]
pub struct AvidmGf2Param {
    /// Total weights of all storage nodes
    pub total_weights: usize,
    /// Minimum collective weights required to recover the original payload.
    pub recovery_threshold: usize,
}

impl AvidmGf2Param {
    fn validate(&self) -> VidResult<()> {
        if self.recovery_threshold == 0
            || self.total_weights < self.recovery_threshold
            || self.total_weights > MAX_TOTAL_WEIGHTS
            || self.total_weights > self.recovery_threshold * MAX_EXPANSION
        {
            return Err(VidError::InvalidParam);
        }
        Ok(())
    }
}

/// VID Commitment type
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    Hash,
    CanonicalSerialize,
    CanonicalDeserialize,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
)]
#[tagged("AvidmGf2Commit")]
#[repr(C)]
pub struct AvidmGf2Commit {
    /// VID commitment is the Merkle tree root
    pub commit: MerkleCommit,
}

impl AsRef<[u8]> for AvidmGf2Commit {
    fn as_ref(&self) -> &[u8] {
        self.commit.as_ref()
    }
}

impl AsRef<[u8; 32]> for AvidmGf2Commit {
    fn as_ref(&self) -> &[u8; 32] {
        <Self as AsRef<[u8]>>::as_ref(self)
            .try_into()
            .expect("AvidmGf2Commit is always 32 bytes")
    }
}

impl AvidmGf2Scheme {
    /// Size in bytes of every shard of a `payload_byte_len`-byte payload
    /// dispersed into `original_count` original shards: the fewest bytes that
    /// hold the payload plus its pad byte, rounded up to the even size
    /// `reed_solomon_simd` requires.
    ///
    /// `None` if `original_count` is zero or the size overflows, so a verifier
    /// can evaluate it on an untrusted length without panicking.
    pub fn shard_bytes(payload_byte_len: usize, original_count: usize) -> Option<usize> {
        if original_count == 0 {
            return None;
        }
        payload_byte_len
            .checked_add(1)?
            .div_ceil(original_count)
            .checked_next_multiple_of(2)
    }

    fn payload_shard_bytes(param: &AvidmGf2Param, payload_len: usize) -> VidResult<usize> {
        Self::shard_bytes(payload_len, param.recovery_threshold).ok_or_else(|| {
            VidError::Argument("Payload length is too large to disperse".to_string())
        })
    }

    /// Build the `original_count` original shards from `payload`, applying
    /// the AvidM-GF2 bit padding (one `0x01` byte at `payload.len()` followed
    /// by zeros to fill the final shard).
    ///
    /// Full shards borrow from `payload`; only shards touching the padding are allocated.
    fn chunk_and_pad(
        payload: &[u8],
        shard_bytes: usize,
        original_count: usize,
    ) -> VidResult<Vec<Cow<'_, [u8]>>> {
        let padded_len = shard_bytes * original_count;
        if padded_len < payload.len() + 1 {
            return Err(VidError::Argument(
                "Payload length is too large to fit in the given payload length".to_string(),
            ));
        }
        let mut original: Vec<Cow<[u8]>> = Vec::with_capacity(original_count);
        for i in 0..original_count {
            let start = i * shard_bytes;
            let end = start + shard_bytes;
            if end <= payload.len() {
                original.push(Cow::Borrowed(&payload[start..end]));
                continue;
            }
            let mut chunk = vec![0u8; shard_bytes];
            if start < payload.len() {
                let take = payload.len() - start;
                chunk[..take].copy_from_slice(&payload[start..]);
                // Pad byte falls inside this chunk.
                chunk[take] = 1u8;
            } else if start == payload.len() {
                // Payload ended exactly on a chunk boundary, pad byte is the
                // first byte of this all-zero chunk.
                chunk[0] = 1u8;
            }
            original.push(Cow::Owned(chunk));
        }
        Ok(original)
    }

    fn merkle_tree<T: AsRef<[u8]> + Sync>(shards: &[T]) -> VidResult<MerkleTree> {
        let share_digests: Vec<Blake3Node> = shards
            .iter()
            .map(|share| Blake3Node::from(blake3::hash(share.as_ref())))
            .collect();
        Ok(MerkleTree::from_elems(None, &share_digests)?)
    }

    /// Merkle tree over all shards of `payload`, hashing recovery shards in place in the encoder.
    fn raw_commit(param: &AvidmGf2Param, payload: &[u8]) -> VidResult<MerkleTree> {
        let original_count = param.recovery_threshold;
        let recovery_count = param.total_weights - original_count;
        let shard_bytes = Self::payload_shard_bytes(param, payload.len())?;
        let original = Self::chunk_and_pad(payload, shard_bytes, original_count)?;
        if recovery_count == 0 {
            return Self::merkle_tree(&original);
        }
        let mut encoder = ReedSolomonEncoder::new(original_count, recovery_count, shard_bytes)?;
        for shard in &original {
            encoder.add_original_shard(shard)?;
        }
        let result = encoder.encode()?;
        let shards: Vec<&[u8]> = original
            .iter()
            .map(AsRef::as_ref)
            .chain(result.recovery_iter())
            .collect();
        Self::merkle_tree(&shards)
    }
}

impl VidScheme for AvidmGf2Scheme {
    type Param = AvidmGf2Param;
    type Commit = AvidmGf2Commit;

    fn commit(param: &Self::Param, payload: &[u8]) -> VidResult<Self::Commit> {
        param.validate()?;
        let mt = Self::raw_commit(param, payload)?;
        Ok(Self::Commit {
            commit: mt.commitment(),
        })
    }
}
