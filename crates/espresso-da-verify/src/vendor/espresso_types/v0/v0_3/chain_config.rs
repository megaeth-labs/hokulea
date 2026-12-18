// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_3/chain_config.rs`.
//
// Kept: `ChainConfig`, `ResolvableChainConfig` and their commitments.
// Removed: `ResolvableChainConfig::resolve`, the conversions from and to the v0.1 types,
// `Default` and the tests. `itertools::Either` is `either::Either` (the type `itertools`
// re-exports).

use alloy_primitives::Address;
use committable::{Commitment, Committable};
use either::Either;
use serde::{Deserialize, Serialize};

use crate::vendor::{
    alloy_compat::ethers_serde,
    espresso_types::{BlockSize, ChainId, FeeAccount, FeeAmount},
};

/// Global variables for an Espresso blockchain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChainConfig {
    /// Espresso chain ID
    pub chain_id: ChainId,

    /// Maximum size in bytes of a block
    pub max_block_size: BlockSize,

    /// Minimum fee in WEI per byte of payload
    pub base_fee: FeeAmount,

    /// Fee contract address on L1.
    ///
    /// This is optional so that fees can easily be toggled on/off, with no need to deploy a
    /// contract when they are off. In a future release, after fees are switched on and thoroughly
    /// tested, this may be made mandatory.
    #[serde(with = "ethers_serde::option_address")]
    #[serde(default)]
    pub fee_contract: Option<Address>,

    /// Account that receives sequencing fees.
    ///
    /// This account in the Espresso fee ledger will always receive every fee paid in Espresso,
    /// regardless of whether or not their is a `fee_contract` deployed. Once deployed, the fee
    /// contract can decide what to do with tokens locked in this account in Espresso.
    pub fee_recipient: FeeAccount,

    /// `StakeTable `(proxy) contract address on L1.
    ///
    /// This is optional so that stake can easily be toggled on/off, with no need to deploy a
    /// contract when they are off. In a future release, after PoS is switched on and thoroughly
    /// tested, this may be made mandatory.
    #[serde(with = "ethers_serde::option_address")]
    #[serde(default)]
    pub stake_table_contract: Option<Address>,
}

#[derive(Clone, Debug, Copy, PartialEq, Deserialize, Serialize, Eq, Hash)]
pub struct ResolvableChainConfig {
    pub(crate) chain_config: Either<ChainConfig, Commitment<ChainConfig>>,
}

impl Committable for ChainConfig {
    fn tag() -> String {
        "CHAIN_CONFIG".to_string()
    }

    fn commit(&self) -> Commitment<Self> {
        let comm = committable::RawCommitmentBuilder::new(&Self::tag())
            .fixed_size_field("chain_id", &self.chain_id.to_fixed_bytes())
            .u64_field("max_block_size", *self.max_block_size)
            .fixed_size_field("base_fee", &self.base_fee.to_fixed_bytes())
            .fixed_size_field("fee_recipient", &self.fee_recipient.to_fixed_bytes());
        let comm = if let Some(addr) = self.fee_contract {
            comm.u64_field("fee_contract", 1).fixed_size_bytes(&addr.0)
        } else {
            comm.u64_field("fee_contract", 0)
        };
        // With `ChainConfig` upgrades we want commitments w/out
        // fields added >= v0_3 to have the same commitment as <= v0_3
        // commitment. Therefore `None` values are simply ignored.
        let comm = if let Some(addr) = self.stake_table_contract {
            comm.u64_field("stake_table_contract", 1)
                .fixed_size_bytes(&addr.0)
        } else {
            comm
        };

        comm.finalize()
    }
}

impl ResolvableChainConfig {
    pub fn commit(&self) -> Commitment<ChainConfig> {
        match self.chain_config {
            Either::Left(config) => config.commit(),
            Either::Right(commitment) => commitment,
        }
    }
}
