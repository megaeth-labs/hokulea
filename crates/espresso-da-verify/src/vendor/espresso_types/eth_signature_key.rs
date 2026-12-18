// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/eth_signature_key.rs`.
//
// Kept: `BuilderSignature`.
// Removed: the key pair, signing and builder-signature validation, and the `Deref`,
// `From` and `Into` derives.

use alloy_primitives::Signature;
use serde::{Deserialize, Serialize};

use crate::vendor::alloy_compat::ethers_serde;

/// signature type for the builder
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BuilderSignature(#[serde(with = "ethers_serde::signature")] pub Signature);
