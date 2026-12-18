//! The witness for Espresso DA commitments and the verifier the integrator injects.
//!
//! Proof verification depends on the Espresso VID crates, which cannot share this workspace,
//! so the proofs stay opaque bytes here and the integrator decodes and checks them in an
//! [EspressoProofVerifier] built on `hokulea-espresso-da-verify`.

use alloc::{string::String, vec::Vec};
use hokulea_espresso_da::{Anchor, EspressoDaCommitment, NewState};
use serde::{Deserialize, Serialize};

/// The evidence for one Espresso commitment that reached the namespace lookup, recorded on the
/// host in derivation order and replayed in the zkVM by
/// [PreloadedEspressoInclusionProvider](crate::preloaded_espresso_provider::PreloadedEspressoInclusionProvider).
///
/// Nothing here is trusted: hokulea reads the `coverage` log from L1 itself, and the verifier
/// checks the proofs against that log's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspressoInclusionWitness {
    /// The commitment body (after the generic commitment type byte) the evidence is for.
    pub commitment: Vec<u8>,
    /// The light-client `NewState` log whose state covers the commitment's Espresso block.
    pub coverage: Anchor,
    /// The block Merkle tree root the header proof opens, as committed by the covering state.
    pub lc_bmt_root: Vec<u8>,
    /// Proof of the Espresso header at `espresso_block` against `lc_bmt_root`.
    pub header_proof: Vec<u8>,
    /// Proof of the namespace's transactions against that header.
    pub namespace_proof: Vec<u8>,
}

/// Verifies an [EspressoInclusionWitness]; implemented by the integrator.
pub trait EspressoProofVerifier {
    /// Returns the transactions of `c.namespace` in Espresso block `c.espresso_block`, in
    /// namespace order, only if `witness` proves them against `coverage`: `lc_bmt_root` must
    /// be the root `coverage.block_comm_root` commits to at `coverage.block_height`, the header
    /// proof must open block `c.espresso_block` under it, and the namespace proof must match
    /// that header. A namespace absent from the block is an empty `Vec`. Any failure is `Err`;
    /// it halts derivation.
    fn verify(
        witness: &EspressoInclusionWitness,
        c: &EspressoDaCommitment,
        coverage: &NewState,
    ) -> Result<Vec<Vec<u8>>, String>;
}
