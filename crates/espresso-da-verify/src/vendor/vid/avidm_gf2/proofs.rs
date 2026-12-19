// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/vid/src/avidm_gf2/proofs.rs`.
//
// Kept: `NsProof` and `NsAvidmGf2Scheme::verify_namespace_proof`.
// Removed: `NsAvidmGf2Scheme::namespace_proof` and the tests.
// Changed: `ns_proof` deserializes through `crate::ark_lengths`, which checks its
// ark-serialize lengths first.

use jf_merkle_tree::MerkleTreeScheme;
use serde::{Deserialize, Serialize};

use crate::vendor::vid::{
    avidm_gf2::{
        namespaced::{NsAvidmGf2Commit, NsAvidmGf2Common, NsAvidmGf2Scheme},
        AvidmGf2Scheme, MerkleProof, MerkleTree,
    },
    VerificationResult, VidResult, VidScheme,
};

/// A proof of a namespace payload.
/// It consists of the index of the namespace, the namespace payload, and a merkle proof
/// of the namespace payload against the namespaced VID commitment.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct NsProof {
    /// The index of the namespace.
    pub ns_index: usize,
    /// The namespace payload.
    #[serde(with = "base64_bytes")]
    pub ns_payload: Vec<u8>,
    /// The merkle proof of the namespace payload against the namespaced VID commitment.
    #[serde(deserialize_with = "crate::ark_lengths::deserialize_merkle_proof")]
    pub ns_proof: MerkleProof,
}

impl NsAvidmGf2Scheme {
    /// Verify a namespace proof against a namespaced VID commitment.
    pub fn verify_namespace_proof(
        commit: &NsAvidmGf2Commit,
        common: &NsAvidmGf2Common,
        proof: &NsProof,
    ) -> VidResult<VerificationResult> {
        let ns_commit = AvidmGf2Scheme::commit(&common.param, &proof.ns_payload)?;
        Ok(MerkleTree::verify(
            &commit.commit,
            proof.ns_index as u64,
            &ns_commit.commit,
            &proof.ns_proof,
        )?)
    }
}
