// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_1/chain_config.rs`.
//
// Kept: `ChainId` and `BlockSize`.
// Removed: the v0.1 `ChainConfig` and `ResolvableChainConfig` (v0.1 headers are not
// supported), the network chain-id constants, the `rlp` derives, and the `Default`,
// `From` and `Into` derives that verification does not use.

use alloy_primitives::U256;
use derive_more::{Deref, Display, From};

#[derive(Hash, Copy, Clone, Debug, Display, PartialEq, Eq)]
#[display("{_0}")]
pub struct ChainId(pub U256);

#[derive(Hash, Copy, Clone, Debug, Display, PartialEq, Eq, From, Deref)]
#[display("{_0}")]
pub struct BlockSize(pub(crate) u64);
