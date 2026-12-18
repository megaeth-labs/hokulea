// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/impls/chain_config.rs`.
//
// Kept: the serde and `to_fixed_bytes` impls of `ChainId` and `BlockSize`.
// Removed: the tests. `ethers_core::types::U256` is `primitive_types::U256` (the type
// `ethers-core` re-exports).

use alloy_primitives::U256;

use crate::vendor::{
    espresso_types::{v0::utils::parse_size, BlockSize, ChainId},
    espresso_utils::{impl_serde_from_string_or_integer, impl_to_fixed_bytes, FromStringOrInteger},
};

impl_serde_from_string_or_integer!(ChainId);
impl_to_fixed_bytes!(ChainId, U256);

impl FromStringOrInteger for ChainId {
    type Binary = primitive_types::U256;
    type Integer = u64;

    fn from_binary(b: Self::Binary) -> anyhow::Result<Self> {
        Ok(Self(U256::from_limbs(b.0)))
    }

    fn from_integer(i: Self::Integer) -> anyhow::Result<Self> {
        Ok(i.into())
    }

    fn from_string(s: String) -> anyhow::Result<Self> {
        if let Some(stripped) = s.strip_prefix("0x") {
            Ok(Self(U256::from_str_radix(stripped, 16)?))
        } else {
            Ok(Self(U256::from_str_radix(&s, 10)?))
        }
    }

    fn to_binary(&self) -> anyhow::Result<Self::Binary> {
        Ok(primitive_types::U256(self.0.into_limbs()))
    }

    fn to_string(&self) -> anyhow::Result<String> {
        Ok(format!("{self}"))
    }
}

impl From<u64> for ChainId {
    fn from(id: u64) -> Self {
        Self(U256::from(id))
    }
}

impl_serde_from_string_or_integer!(BlockSize);

impl FromStringOrInteger for BlockSize {
    type Binary = u64;
    type Integer = u64;

    fn from_binary(b: Self::Binary) -> anyhow::Result<Self> {
        Ok(Self(b))
    }

    fn from_integer(i: Self::Integer) -> anyhow::Result<Self> {
        Ok(Self(i))
    }

    fn from_string(s: String) -> anyhow::Result<Self> {
        Ok(parse_size(&s)?.into())
    }

    fn to_binary(&self) -> anyhow::Result<Self::Binary> {
        Ok(self.0)
    }

    fn to_string(&self) -> anyhow::Result<String> {
        Ok(format!("{self}"))
    }
}
