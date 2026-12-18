// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/reward_mt/mod.rs`.
//
// Kept: `RewardMerkleCommitmentV2`.
// Removed: the reward Merkle tree itself, its storage, proofs and the tests.

use jf_merkle_tree_compat::MerkleTreeCommitment;

use crate::vendor::espresso_types::v0::sparse_mt::KeccakNode;

/// Merkle tree commitment (root hash).
///
/// Contains the Keccak256 digest of the tree root along with metadata
/// about tree height and number of leaves. Used for efficient verification.
pub type RewardMerkleCommitmentV2 = MerkleTreeCommitment<KeccakNode>;
