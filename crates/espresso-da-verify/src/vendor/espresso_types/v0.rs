// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/mod.rs`.
//
// Kept: the modules below and the re-exports that verification uses.
// Removed: the `with_minor_versions!` and `reexport_unchanged_types!` macros (the
// unchanged types are re-exported from `v0_1` directly), the v0.2 module, `SeqTypes`,
// the HotShot type aliases and the node-only modules.

mod header;
mod impls;
mod nsproof;
pub mod reward_mt;
pub mod sparse_mt;
pub mod traits;
mod utils;

pub mod v0_1;
pub mod v0_3;
pub mod v0_4;
pub mod v0_5;
pub mod v0_6;
pub mod v0_7;

pub use header::Header;
pub use nsproof::*;
pub use utils::*;
pub use v0_1::{
    BlockMerkleCommitment, BlockMerkleTree, BlockSize, BuilderSignature, ChainId, FeeAccount,
    FeeAmount, FeeInfo, FeeMerkleCommitment, L1BlockInfo, NamespaceId, NsIndex, NsIter, NsPayload,
    NsPayloadByteLen, NsTable, NsTableBuilder, NsTableValidationError, NumNss, NumTxs, NumTxsRange,
    NumTxsUnchecked, Transaction, TxIndex, TxIter, TxPayload, TxPayloadRange, TxTableEntries,
    TxTableEntriesRange, NS_ID_BYTE_LEN, NS_OFFSET_BYTE_LEN, NUM_NSS_BYTE_LEN, NUM_TXS_BYTE_LEN,
    TX_OFFSET_BYTE_LEN,
};
pub use v0_3::ChainConfig;
