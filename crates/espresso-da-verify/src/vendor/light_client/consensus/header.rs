// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/light-client/src/consensus/header.rs`.
//
// Kept: `HeaderProof` with `new`, `header`, `verify`, `verify_at_height` and the proof
// check.
// Removed: `proof`, `verify_ref` and the tests.

use anyhow::{anyhow, ensure, Context, Result};
use committable::Committable;
use jf_merkle_tree_compat::MerkleTreeScheme;
use serde::{Deserialize, Serialize};

use crate::vendor::espresso_types::{BlockMerkleTree, Header};

/// A proof that a header is finalized, relative to some known-finalized leaf.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct HeaderProof {
    header: Header,
    proof: <BlockMerkleTree as MerkleTreeScheme>::MembershipProof,
}

impl HeaderProof {
    /// Construct a [`HeaderProof`] from the header itself and a Merkle inclusion proof.
    pub fn new(
        header: Header,
        proof: <BlockMerkleTree as MerkleTreeScheme>::MembershipProof,
    ) -> Self {
        Self { header, proof }
    }

    /// Inspect the header without verifying it.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Verify a [`HeaderProof`] and get the verified header if valid.
    pub fn verify(self, root: <BlockMerkleTree as MerkleTreeScheme>::Commitment) -> Result<Header> {
        self.verify_proof(root)?;
        Ok(self.header)
    }

    /// Like [`verify`](Self::verify), and also checks that the header is at `expected_height`.
    pub fn verify_at_height(
        self,
        root: <BlockMerkleTree as MerkleTreeScheme>::Commitment,
        expected_height: u64,
    ) -> Result<Header> {
        let header = self.verify(root)?;
        ensure!(
            header.height() == expected_height,
            "header proof is for height {}, expected {expected_height}",
            header.height()
        );
        Ok(header)
    }

    fn verify_proof(&self, root: <BlockMerkleTree as MerkleTreeScheme>::Commitment) -> Result<()> {
        // Check that the proof is actually for the correct header, before verifying the proof
        // (which is slightly more expensive).
        ensure!(
            self.proof.elem() == Some(&self.header.commit()),
            "proof is not for the correct header"
        );
        ensure!(
            self.proof.index() == &self.header.height(),
            "proof is not for the correct height"
        );

        BlockMerkleTree::verify(root, self.header.height(), &self.proof)
            .context("malformed proof")?
            .map_err(|()| {
                anyhow!(
                    "incorrect proof for element {} relative to {root}",
                    self.header.height()
                )
            })?;
        Ok(())
    }
}
