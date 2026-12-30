// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_3/mod.rs`.
//
// Kept: `MAX_VALIDATORS`, the `chain_config` and `state` modules.
// Removed: `VERSION`, the re-exports of the v0.1 types, the v0.3 header, the namespace
// and transaction proofs, the stake table and the state certificates.

/// Maximum number of active validators in the stake table.
///
/// `select_active_validator_set()` picks the top `MAX_VALIDATORS` validators
/// by stake. Only these validators participate in consensus and can be elected
/// leader.
pub const MAX_VALIDATORS: usize = 100;

mod chain_config;
mod state;

pub use chain_config::*;
pub use state::*;
