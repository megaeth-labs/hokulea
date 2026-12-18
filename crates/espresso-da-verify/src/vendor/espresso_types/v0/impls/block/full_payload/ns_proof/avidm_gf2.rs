// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/impls/block/full_payload/ns_proof/avidm_gf2.rs`.
//
// Kept: `AvidmGf2NsProof::verify`.
// Removed: `AvidmGf2NsProof::new`, the `tracing` call and the tests.

use crate::vendor::{
    espresso_types::{
        v0_6::AvidmGf2NsProof, NamespaceId, NsIndex, NsPayload, NsTable, Transaction,
    },
    hotshot_types::data::{VidCommitment, VidCommon},
    vid::avidm_gf2::namespaced::NsAvidmGf2Scheme,
};

impl AvidmGf2NsProof {
    /// Unlike the ADVZ scheme, this function won't fail with a wrong `ns_table`.
    /// It only uses `ns_table` to get the namespace id.
    pub fn verify(
        &self,
        ns_table: &NsTable,
        commit: &VidCommitment,
        common: &VidCommon,
    ) -> Option<(Vec<Transaction>, NamespaceId)> {
        match (commit, common) {
            (VidCommitment::V2(commit), VidCommon::V2(common)) => {
                match NsAvidmGf2Scheme::verify_namespace_proof(commit, common, &self.0) {
                    Ok(Ok(_)) => {
                        let ns_id = ns_table.read_ns_id(&NsIndex(self.0.ns_index))?;
                        let ns_payload = NsPayload::from_bytes_slice(&self.0.ns_payload);
                        Some((ns_payload.export_all_txs(&ns_id), ns_id))
                    }
                    Ok(Err(_)) => None,
                    Err(_) => None,
                }
            }
            _ => None,
        }
    }
}
