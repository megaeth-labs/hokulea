// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/alloy-compat/src/lib.rs`.
//
// Kept: the `ethers_serde::{u256, b256, address, option_address, signature}` modules.
// Removed: the `u512` module and the tests. `ethers_core::types::{U256, H160, H256}` are
// replaced by `primitive_types::{U256, H160, H256}`, which `ethers-core` re-exports (via
// `ethereum-types`), so the serde representation is the same. `alloy::primitives` is
// `alloy_primitives`.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub mod ethers_serde {
    use super::*;

    pub mod u256 {
        use alloy_primitives::U256;
        use primitive_types::U256 as EthersU256;

        use super::*;

        pub fn serialize<S: Serializer>(v: &U256, serializer: S) -> Result<S::Ok, S::Error> {
            let v_ethers = EthersU256(v.into_limbs());
            v_ethers.serialize(serializer)
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<U256, D::Error> {
            let v_ethers = EthersU256::deserialize(deserializer)?;
            Ok(U256::from_limbs(v_ethers.0))
        }
    }

    /// for Address
    pub mod address {
        use alloy_primitives::Address;
        use primitive_types::{H160 as EthersAddress, H160};

        use super::*;

        pub fn serialize<S: Serializer>(v: &Address, serializer: S) -> Result<S::Ok, S::Error> {
            let v_ethers = H160(v.0 .0);
            v_ethers.serialize(serializer)
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Address, D::Error> {
            let v_ethers = EthersAddress::deserialize(deserializer)?;
            Ok(Address::new(v_ethers.0))
        }
    }

    /// for Option<Address>
    pub mod option_address {
        use alloy_primitives::Address;
        use primitive_types::{H160 as EthersAddress, H160};

        use super::*;

        pub fn serialize<S: Serializer>(
            v: &Option<Address>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            if let Some(v) = v {
                let v_ethers = H160(v.0 .0);
                Some(v_ethers).serialize(serializer)
            } else {
                v.serialize(serializer)
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Address>, D::Error> {
            let v_ethers = Option::<EthersAddress>::deserialize(deserializer)?;
            Ok(v_ethers.map(|v| Address::new(v.0)))
        }
    }

    use alloy_primitives::{Signature, U256};
    /// the compatible representation of the old ethers' signature
    /// especially the `v` parity field.
    #[derive(Serialize, Deserialize)]
    #[serde(rename = "Signature")]
    struct CompatRepr {
        #[serde(with = "u256")]
        r: U256,
        #[serde(with = "u256")]
        s: U256,
        v: u64,
    }

    impl From<CompatRepr> for Signature {
        fn from(repr: CompatRepr) -> Self {
            Signature::new(repr.r, repr.s, repr.v == 28)
        }
    }
    impl From<&Signature> for CompatRepr {
        fn from(sig: &Signature) -> Self {
            CompatRepr {
                r: sig.r(),
                s: sig.s(),
                v: if sig.v() { 28u64 } else { 27u64 },
            }
        }
    }

    /// Signature
    pub mod signature {
        use alloy_primitives::Signature;

        use super::*;

        pub fn serialize<S: Serializer>(sig: &Signature, serializer: S) -> Result<S::Ok, S::Error> {
            let repr: CompatRepr = sig.into();
            repr.serialize(serializer)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Signature, D::Error> {
            let repr = CompatRepr::deserialize(deserializer)?;
            if repr.v != 27 && repr.v != 28 {
                return Err(serde::de::Error::custom("wrong v, only 27 or 28"));
            }
            Ok(repr.into())
        }
    }

    pub mod b256 {
        use alloy_primitives::B256;
        use primitive_types::H256;

        use super::*;

        pub fn serialize<S: Serializer>(v: &B256, serializer: S) -> Result<S::Ok, S::Error> {
            H256(v.0).serialize(serializer)
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<B256, D::Error> {
            let v_ethers = H256::deserialize(deserializer)?;
            Ok(B256::new(v_ethers.0))
        }
    }
}
