// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/vid/src/lib.rs`.
//
// Kept: `VidError` (the variants the AvidmGf2 commitment path returns), `VidResult`,
// `VerificationResult`, and `VidScheme` reduced to `Param`, `Commit` and `commit`.
// Removed: the `avidm` (V1) module, the `Share` type and the dispersal and recovery
// methods of `VidScheme`, the `jf_poseidon2` error conversion, `#![deny(missing_docs)]`.
//
// Why vendored rather than a dependency on `vid`: `vid` takes `jf-merkle-tree` with its
// default features, whose `parallel` feature pulls in `rayon` (and `jf-relation`) with
// no way to turn it off from a dependent. Building the Merkle tree of a namespace
// commitment then runs on `rayon`, which traps in a zkVM guest. This copy uses
// `jf-merkle-tree` with `default-features = false` and serial iterators.

use displaydoc::Display;
use jf_merkle_tree::MerkleTreeError;
use serde::{Deserialize, Serialize};

pub mod avidm_gf2;
pub mod utils;

type VerificationResult = Result<(), ()>;

/// The error type for `VidScheme` methods.
#[derive(Display, Debug)]
pub enum VidError {
    /// invalid args: {0}
    Argument(String),
    /// internal error: {0}
    Internal(anyhow::Error),
    /// Invalid parameter
    InvalidParam,
}

impl From<MerkleTreeError> for VidError {
    fn from(err: MerkleTreeError) -> Self {
        VidError::Internal(err.into())
    }
}

impl From<reed_solomon_simd::Error> for VidError {
    fn from(err: reed_solomon_simd::Error) -> Self {
        VidError::Internal(err.into())
    }
}

/// Alias
type VidResult<T> = Result<T, VidError>;

/// Trait definition for a Verifiable Information Dispersal (VID) scheme.
pub trait VidScheme {
    /// VID Parameters
    type Param: Send + Sync + Serialize + for<'a> Deserialize<'a>;

    /// VID commitment type
    type Commit: Eq + PartialEq + Send + Sync + Serialize + for<'a> Deserialize<'a>;

    /// Commit to a `payload` without generating shares.
    fn commit(param: &Self::Param, payload: &[u8]) -> VidResult<Self::Commit>;
}
