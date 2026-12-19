// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/nsproof.rs`.
//
// Kept: `NsProof` and `NsProof::verify`, for the V2 (AvidmGf2) proof only.
// Removed: the query-data types, the constructors, `export_all_txs`, the verification
// arms of the V0 (ADVZ) and V1 (AvidM) proofs, and the `tracing` call. The V0, V1 and
// V1IncorrectEncoding variants hold `Unsupported` placeholders, which keeps the binary
// variant index of V2 and lets `verify` reject them through its catch-all arm.

use serde::{Deserialize, Serialize};

use crate::vendor::{
    espresso_types::{v0_6::AvidmGf2NsProof, NamespaceId, NsTable, Transaction},
    hotshot_types::data::{VidCommitment, VidCommon},
    Unsupported,
};

/// Each variant represents a specific version of a namespace proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NsProof {
    /// V0 proof for ADVZ
    V0(Unsupported),
    /// V1 proof for AvidM, contains only correct encoding proof
    V1(Unsupported),
    /// Incorrect encoding proof for AvidM (only supported after API version 1.1)
    V1IncorrectEncoding(Unsupported),
    /// V2 proof for AvidmGf2
    V2(AvidmGf2NsProof),
}

impl NsProof {
    pub fn verify(
        &self,
        ns_table: &NsTable,
        commit: &VidCommitment,
        common: &VidCommon,
    ) -> Option<(Vec<Transaction>, NamespaceId)> {
        match (self, common) {
            (Self::V2(proof), VidCommon::V2(_)) => proof.verify(ns_table, commit, common),
            _ => None,
        }
    }
}
