// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_6/mod.rs`.
//
// Kept: the `Header` re-export (v0.6 reuses the v0.5 header), the AvidmGf2 namespace
// proof and the re-exports the v0.7 module takes from here.
// Removed: `VERSION`, the transaction proof and the other re-exports.

pub use super::v0_5::{
    BlockMerkleCommitment, BuilderSignature, FeeInfo, FeeMerkleCommitment, Header, L1BlockInfo,
    ResolvableChainConfig,
};

mod nsproof;
pub use nsproof::*;
