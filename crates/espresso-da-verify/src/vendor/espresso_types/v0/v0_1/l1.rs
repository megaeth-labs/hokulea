// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_1/l1.rs`.
//
// Kept: `L1BlockInfo`.
// Removed: the L1 client, its options, state and snapshot types, and the `Default`
// derive.

use alloy_primitives::{B256, U256};
use serde::{Deserialize, Serialize};

use crate::vendor::alloy_compat::ethers_serde;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Hash, PartialEq, Eq)]
pub struct L1BlockInfo {
    pub number: u64,
    #[serde(with = "ethers_serde::u256")]
    pub timestamp: U256,
    #[serde(with = "ethers_serde::b256")]
    pub hash: B256,
}
