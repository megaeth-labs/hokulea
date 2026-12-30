// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/impls/fee_info.rs`.
//
// Kept: `Committable for FeeInfo`, the `FeeAmount` serde impls, `From<u64> for
// FeeAmount`, and `FeeAccount::to_fixed_bytes`.
// Removed: `FeeError`, the `FeeInfo` constructors, the fee ledger and Merkle proof code,
// the `CanonicalSerialize`/`CanonicalDeserialize` impls, the other conversions and the
// tests. `ethers_core::types::U256` is `primitive_types::U256` (the type `ethers-core`
// re-exports).

use alloy_primitives::{
    utils::{parse_units, ParseUnits},
    U256,
};
use anyhow::bail;
use committable::{Commitment, Committable, RawCommitmentBuilder};

use crate::vendor::{
    espresso_types::{FeeAccount, FeeAmount, FeeInfo},
    espresso_utils::{impl_serde_from_string_or_integer, impl_to_fixed_bytes, FromStringOrInteger},
};

impl Committable for FeeInfo {
    fn commit(&self) -> Commitment<Self> {
        RawCommitmentBuilder::new(&Self::tag())
            .fixed_size_field("account", &self.account.to_fixed_bytes())
            .fixed_size_field("amount", &self.amount.to_fixed_bytes())
            .finalize()
    }
    fn tag() -> String {
        "FEE_INFO".into()
    }
}

impl_serde_from_string_or_integer!(FeeAmount);
impl_to_fixed_bytes!(FeeAmount, U256);

impl From<u64> for FeeAmount {
    fn from(amt: u64) -> Self {
        Self(U256::from(amt))
    }
}

impl FromStringOrInteger for FeeAmount {
    type Binary = primitive_types::U256;
    type Integer = u64;

    fn from_binary(b: Self::Binary) -> anyhow::Result<Self> {
        Ok(Self(U256::from_limbs(b.0)))
    }

    fn from_integer(i: Self::Integer) -> anyhow::Result<Self> {
        Ok(i.into())
    }

    fn from_string(s: String) -> anyhow::Result<Self> {
        // For backwards compatibility, we have an ad hoc parser for WEI amounts represented as hex
        // strings.
        if let Some(s) = s.strip_prefix("0x") {
            return Ok(Self(U256::from_str_radix(s, 16)?));
        }

        // Strip an optional non-numeric suffix, which will be interpreted as a unit.
        let (base, unit) = s
            .split_once(char::is_whitespace)
            .unwrap_or((s.as_str(), "wei"));
        match parse_units(base, unit)? {
            ParseUnits::U256(n) => Ok(Self(n)),
            ParseUnits::I256(_) => bail!("amount cannot be negative"),
        }
    }

    fn to_binary(&self) -> anyhow::Result<Self::Binary> {
        Ok(primitive_types::U256(self.0.into_limbs()))
    }

    fn to_string(&self) -> anyhow::Result<String> {
        Ok(format!("{self}"))
    }
}

impl FeeAccount {
    /// Return array containing underlying bytes of inner `Address` type
    pub fn to_fixed_bytes(self) -> [u8; 20] {
        self.0.into_array()
    }
}
