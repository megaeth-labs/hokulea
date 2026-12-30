// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_1/transaction.rs`.
//
// Kept: `Transaction` and `NamespaceId`.
// Removed: the `CanonicalSerialize` and `CanonicalDeserialize` derives.

use derive_more::{Display, From, Into};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq, Hash)]
pub struct Transaction {
    pub namespace: NamespaceId,
    #[serde(with = "base64_bytes")]
    pub payload: Vec<u8>,
}

#[derive(
    Clone,
    Copy,
    Serialize,
    Debug,
    Display,
    PartialEq,
    Eq,
    Hash,
    Into,
    From,
    Default,
    PartialOrd,
    Ord,
)]
#[display("{_0}")]
pub struct NamespaceId(pub u64);
