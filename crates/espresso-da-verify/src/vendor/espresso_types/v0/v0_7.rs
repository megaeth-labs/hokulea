// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_7/mod.rs`.
//
// Kept: the header and the re-exports it uses.
// Removed: `VERSION` and the other re-exports.

pub use super::v0_6::{
    BlockMerkleCommitment, BuilderSignature, FeeInfo, FeeMerkleCommitment, L1BlockInfo,
    ResolvableChainConfig,
};

mod header;
pub use header::Header;
