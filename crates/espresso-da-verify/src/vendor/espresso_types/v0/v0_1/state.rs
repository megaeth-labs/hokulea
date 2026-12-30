// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_1/state.rs`.
//
// Kept: `BlockMerkleTree`, `BlockMerkleCommitment` and `FeeMerkleCommitment`.
// Removed: `BLOCK_MERKLE_TREE_HEIGHT` (the commitment carries the height),
// `FEE_MERKLE_TREE_HEIGHT`, `FEE_MERKLE_TREE_ARITY` and `FeeMerkleTree`.
// `FeeMerkleCommitment` is spelled as the type it resolves to,
// `MerkleTreeCommitment<Sha3Node>`, because the fee tree type would need the fee ledger
// traits on `FeeAmount` and `FeeAccount`.

use committable::Commitment;
use jf_merkle_tree_compat::{
    prelude::{LightWeightSHA3MerkleTree, Sha3Node},
    MerkleTreeCommitment, MerkleTreeScheme,
};

use crate::vendor::espresso_types::Header;

// The block merkle tree accumulates header commitments. However, since the underlying
// representation of the commitment type remains the same even while the header itself changes,
// using the underlying type `[u8; 32]` allows us to use the same state type across minor versions.
pub type BlockMerkleTree = LightWeightSHA3MerkleTree<Commitment<Header>>;
pub type BlockMerkleCommitment = <BlockMerkleTree as MerkleTreeScheme>::Commitment;

pub type FeeMerkleCommitment = MerkleTreeCommitment<Sha3Node>;
