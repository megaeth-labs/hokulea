// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_5/mod.rs`.
//
// Kept: `LeaderCounts`, the header and the re-exports the header uses.
// Removed: `VERSION` and the other re-exports.

pub use super::v0_4::{
    BlockMerkleCommitment, BuilderSignature, FeeInfo, FeeMerkleCommitment, L1BlockInfo,
    ResolvableChainConfig, RewardMerkleCommitmentV2, MAX_VALIDATORS,
};

pub type LeaderCounts = [u16; MAX_VALIDATORS];

mod header;
pub(crate) use header::leader_counts_serde;
pub use header::*;
