// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/impls/mod.rs`.
//
// Kept: the modules below and the `StakeTableHash` re-export.
// Removed: the committee, instance state, light-client contract and validated state
// modules, and their re-exports.

mod block;
mod chain_config;
mod fee_info;
mod header;
mod l1;
mod reward;
mod stake_table;
mod transaction;

pub use stake_table::StakeTableHash;
