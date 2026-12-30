//! Evidence verification for Espresso DA commitments, on top of a vendored subset of
//! the espresso-network crates at rev `026fe70683e5a38baf07840f23d5b6a07bfc7dde`.
//!
//! The validity rules live in `hokulea-espresso-da`; this crate verifies the evidence
//! those rules consume. For the L1-anchored path, [`verify_anchored_inclusion`] walks
//! the chain of trust:
//!
//! 1. [`root_binds`]: the light-client `blockCommRoot` binds a block Merkle tree root.
//! 2. [`verify_header_at`]: the committed Espresso header is a leaf under that root, at
//!    the committed height.
//! 3. [`namespace_transactions`]: the namespace's transactions belong to that header.
//!
//! Every failure here is an [`EvidenceError`] or `false`, never an
//! [`Invalid`](hokulea_espresso_da::Invalid) verdict: the server retries and the guest
//! aborts.
//!
//! # Untrusted lengths
//!
//! Deserializing the evidence types checks the ark-serialize `Vec` lengths inside them
//! first, so a corrupted length is a deserialization error rather than a process abort
//! on a failed allocation. [`check_ark_lengths`] runs the same check on query-service
//! JSON, for callers that deserialize it with the upstream types.
//!
//! # Vendored subset
//!
//! `espresso-types`, `hotshot-types` and `light-client` cannot link into a zkVM guest:
//! they pull in tokio, alloy 2, a 32 MiB SRS and rayon. [`vendor`] holds the subset that
//! verification needs, so the normal dependencies are the EspressoSystems primitives
//! (commit, jellyfish, reed-solomon-simd) only. `VENDORED.md` maps every vendored file
//! to its upstream path and lists the deviations; the differential tests check the
//! subset against upstream, which is a dev-dependency only.
//!
//! # Why a separate workspace
//!
//! The upstream dev-dependencies require `p3-maybe-rayon ^0.2`, which cannot coexist
//! with the `=0.2.3-succinct` that the hokulea workspace locks through its SP1
//! dependencies. This crate is therefore excluded from the hokulea workspace and
//! carries its own `Cargo.lock`. It depends on `hokulea-espresso-da` by path, so
//! downstream crates can depend on both by the same git revision.

use alloy_primitives::U256;
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalSerialize;
use hokulea_espresso_da::EspressoDaCommitment;
use vendor::espresso_types::{v0_6::AvidmGf2NsProof, NsIndex, NsProof};
use vendor::hotshot_types::light_client::{hash_bytes_to_field, CircuitField};

mod ark_lengths;
#[cfg(test)]
mod namespace_length_tests;
pub mod vendor;

pub use ark_lengths::{check_ark_lengths, ArkLengthError};
pub use vendor::{
    espresso_types::{BlockMerkleCommitment, Header, NamespaceId},
    light_client::consensus::{header::HeaderProof, namespace::NamespaceProof},
};

/// Evidence that failed to verify. Never a reason to skip a commitment.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceError {
    /// The light-client state does not cover the committed block yet: its block Merkle
    /// tree only commits blocks below `lc_block_height`. Retry with a newer state.
    #[error(
        "light client at height {lc_block_height} does not cover Espresso block {espresso_block}"
    )]
    LightClientBehind {
        /// The committed Espresso block.
        espresso_block: u64,
        /// Block height of the light-client state.
        lc_block_height: u64,
    },
    /// The block Merkle tree root is not the one the light client committed to.
    #[error("block Merkle tree root does not bind the light-client blockCommRoot")]
    RootMismatch,
    /// The header is not a leaf of the given root at the expected height.
    #[error("header proof does not verify: {0:#}")]
    HeaderProof(anyhow::Error),
    /// The namespace proof does not match the header or the namespace.
    #[error("namespace proof does not verify: {0:#}")]
    NamespaceProof(anyhow::Error),
    /// The namespace proof is for another entry of the namespace table than the first one
    /// holding the namespace.
    #[error("namespace proof is for table entry {proven}, the namespace is first at {first:?}")]
    NamespaceIndex {
        /// The table entry the proof is for.
        proven: usize,
        /// The first table entry holding the namespace, if any.
        first: Option<usize>,
    },
    /// The proven payload is not as long as the namespace's range in the namespace table.
    #[error("namespace payload is {proven} bytes, its range in the table is {start}..{end}")]
    NamespaceLength {
        /// The length of the proven payload.
        proven: usize,
        /// Where the namespace's range starts in the block payload.
        start: usize,
        /// Where it ends.
        end: usize,
    },
}

/// Returns whether `block_comm_root`, from a light-client `NewState` event, is the
/// digest of `bmt_root`.
///
/// Computes the digest the same way espresso-types derives the light-client state
/// from a header: `hash_bytes_to_field` over the compressed serialization of the root,
/// read as a canonical integer.
pub fn root_binds(block_comm_root: U256, bmt_root: &BlockMerkleCommitment) -> bool {
    let mut bytes = Vec::new();
    if bmt_root.serialize_compressed(&mut bytes).is_err() {
        return false;
    }
    let Ok(digest) = hash_bytes_to_field::<CircuitField>(&bytes) else {
        return false;
    };
    U256::from_le_slice(&digest.into_bigint().to_bytes_le()) == block_comm_root
}

/// Verifies that the header in `proof` is the leaf at `height` under `root`, and
/// returns it.
pub fn verify_header_at(
    proof: HeaderProof,
    root: BlockMerkleCommitment,
    height: u64,
) -> Result<Header, EvidenceError> {
    proof
        .verify_at_height(root, height)
        .map_err(EvidenceError::HeaderProof)
}

/// Verifies `proof` against `header` and returns the payloads of `namespace`, in
/// namespace order. A verified proof of absence yields no transactions.
///
/// A proof names the namespace table entry it is for, and upstream verification only
/// checks that this entry holds `namespace`. The proof must be for the first such entry,
/// so that a table holding the namespace twice cannot be proven from either one;
/// otherwise [`EvidenceError::NamespaceIndex`].
///
/// The proven payload must also be as long as that entry's range in the table; otherwise
/// [`EvidenceError::NamespaceLength`]. The prover supplies the Reed-Solomon parameters,
/// and the commitment binds neither them nor the length, so without this rule one header
/// proves several payloads.
pub fn namespace_transactions(
    proof: &NamespaceProof,
    header: &Header,
    namespace: u32,
) -> Result<Vec<Vec<u8>>, EvidenceError> {
    let namespace = NamespaceId::from(namespace);
    // A trivial proof names no entry, and verification rejects the unsupported versions.
    if let Some((NsProof::V2(AvidmGf2NsProof(ns_proof)), _)) = proof.contents() {
        let table = header.ns_table();
        let first = table.find_ns_id(&namespace).map(|ix| ix.0);
        if first != Some(ns_proof.ns_index) {
            return Err(EvidenceError::NamespaceIndex {
                proven: ns_proof.ns_index,
                first,
            });
        }

        let offset = |ix| table.read_ns_offset_unchecked(&NsIndex(ix));
        let start = ns_proof.ns_index.checked_sub(1).map_or(0, offset);
        let end = offset(ns_proof.ns_index);
        let proven = ns_proof.ns_payload.len();
        if end.checked_sub(start) != Some(proven) {
            return Err(EvidenceError::NamespaceLength { proven, start, end });
        }
    }
    let txs = proof
        .verify(header, namespace)
        .map_err(EvidenceError::NamespaceProof)?;
    Ok(txs.into_iter().map(|tx| tx.into_payload()).collect())
}

/// Verifies the evidence for commitment `c` against an L1 light-client state and
/// returns the namespace's transactions, ready for
/// [`select_frame`](hokulea_espresso_da::select_frame).
///
/// `lc_block_comm_root` and `lc_block_height` come from the anchored `NewState`.
/// `bmt_root` is the block Merkle tree root of the Espresso header at
/// `lc_block_height`; it need not be trusted, since it must bind `lc_block_comm_root`.
///
/// Checks, in order:
/// 1. `c.espresso_block < lc_block_height`, since the tree at height `h` commits
///    blocks `0..h`; otherwise [`EvidenceError::LightClientBehind`].
/// 2. `bmt_root` binds `lc_block_comm_root`.
/// 3. `header_proof` is the header at `c.espresso_block` under `bmt_root`.
/// 4. `ns_proof` gives the transactions of `c.namespace` in that header.
pub fn verify_anchored_inclusion(
    lc_block_comm_root: U256,
    lc_block_height: u64,
    bmt_root: &BlockMerkleCommitment,
    header_proof: HeaderProof,
    ns_proof: &NamespaceProof,
    c: &EspressoDaCommitment,
) -> Result<Vec<Vec<u8>>, EvidenceError> {
    if c.espresso_block >= lc_block_height {
        return Err(EvidenceError::LightClientBehind {
            espresso_block: c.espresso_block,
            lc_block_height,
        });
    }
    if !root_binds(lc_block_comm_root, bmt_root) {
        return Err(EvidenceError::RootMismatch);
    }
    let header = verify_header_at(header_proof, *bmt_root, c.espresso_block)?;
    namespace_transactions(ns_proof, &header, c.namespace)
}
