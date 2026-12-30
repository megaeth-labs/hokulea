// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/light-client/src/consensus/namespace.rs`.
//
// Kept: `NamespaceProof` with `new`, `not_present`, `contents` and `verify`.
// Removed: the tests.

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::vendor::{
    espresso_types::{Header, NamespaceId, NsProof, Transaction},
    hotshot_types::data::VidCommon,
};

/// Information required to verify a payload.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]

pub struct NamespaceProof {
    proof: Option<NonEmptyNamespaceProof>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct NonEmptyNamespaceProof {
    proof: NsProof,
    common: VidCommon,
}

impl NamespaceProof {
    /// Construct a [`NamespaceProof`].
    ///
    /// Takes the underlying [`NsProof`], plus corresponding [`VidCommon`] data to allow a client to
    /// verify the proof.
    pub fn new(proof: NsProof, common: VidCommon) -> Self {
        Self {
            proof: Some(NonEmptyNamespaceProof { proof, common }),
        }
    }

    /// Create a trivial proof for a namespace which is not present in a given block.
    pub fn not_present() -> Self {
        Self { proof: None }
    }

    /// Inspect the namespace proof and the VID common data it is checked against, without
    /// verifying them.
    ///
    /// [`None`] for a trivial proof, which claims the namespace is not present in the block.
    pub fn contents(&self) -> Option<(&NsProof, &VidCommon)> {
        self.proof
            .as_ref()
            .map(|proof| (&proof.proof, &proof.common))
    }

    /// Verify a [`NamespaceProof`].
    ///
    /// If the data in this proof matches the expected `header` and belongs to `namespace`, the list
    /// of transactions from the namespace is returned.
    pub fn verify(&self, header: &Header, namespace: NamespaceId) -> Result<Vec<Transaction>> {
        let Some(proof) = &self.proof else {
            // A trivial proof is a claim that the requested namespace is not present in the
            // namespace table. We need to verify this claim.
            if let Some(ix) = header.ns_table().find_ns_id(&namespace) {
                bail!(
                    "received trivial proof for missing namespace, but requested namespace \
                     {namespace} is present at position {ix:?}"
                );
            }
            return Ok(vec![]);
        };

        let (txs, ns) = proof
            .proof
            .verify(
                header.ns_table(),
                &header.payload_commitment(),
                &proof.common,
            )
            .context("invalid namespace proof")?;
        ensure!(
            ns == namespace,
            "proof is for wrong namespace {ns}, expected namespace {namespace}"
        );
        Ok(txs)
    }
}
