// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_3/state.rs`.
//
// Kept: `RewardAmount`.
// Removed: the reward accounts, the V1 reward Merkle tree, the reward constants, and the
// derives that verification does not use (`Default`, ordering, arithmetic,
// `From`/`Into`).

use alloy_primitives::U256;
use derive_more::Display;

// New Type for `U256` in order to implement `CanonicalSerialize` and
// `CanonicalDeserialize`
#[derive(Hash, Copy, Clone, Debug, Display, PartialEq, Eq)]
#[display("{_0}")]
pub struct RewardAmount(pub U256);
