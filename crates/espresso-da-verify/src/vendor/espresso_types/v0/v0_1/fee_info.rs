// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_1/fee_info.rs`.
//
// Kept: `FeeAmount`, `FeeAccount` and `FeeInfo`.
// Removed: `FeeAccountProof`, `AccountQueryData`, `IterableFeeInfo`, the
// `CanonicalSerialize`/`CanonicalDeserialize` derive on `FeeInfo`, and the derives that
// verification does not use (`Default`, ordering, arithmetic, `From`/`Into`, and
// `Display` on `FeeAccount`).

use alloy_primitives::{Address, U256};
use derive_more::Display;
use serde::{Deserialize, Serialize};

use crate::vendor::alloy_compat::ethers_serde;

// New Type for `U256` in order to implement `CanonicalSerialize` and
// `CanonicalDeserialize`
#[derive(Hash, Copy, Clone, Debug, Display, PartialEq, Eq)]
#[display("{_0}")]
pub struct FeeAmount(pub U256);

// New Type for `Address` in order to implement `CanonicalSerialize` and
// `CanonicalDeserialize`
#[derive(Hash, Copy, Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct FeeAccount(#[serde(with = "ethers_serde::address")] pub Address);

#[derive(Hash, Copy, Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
/// `FeeInfo` holds data related to builder fees.
pub struct FeeInfo {
    pub account: FeeAccount,
    pub amount: FeeAmount,
}
