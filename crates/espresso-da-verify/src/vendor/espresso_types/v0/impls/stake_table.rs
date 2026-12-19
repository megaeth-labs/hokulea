// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/impls/stake_table.rs`.
//
// Kept: `StakeTableHash` and the tag of `Committable for StakeTableState`.
// Removed: everything else. A header only carries the stake table hash, whose encoding
// depends on the tag alone, so `StakeTableState` is an uninhabited stand-in rather than
// the stake table.

use committable::{Commitment, Committable};

pub enum StakeTableState {}

pub type StakeTableHash = Commitment<StakeTableState>;

impl Committable for StakeTableState {
    fn commit(&self) -> committable::Commitment<Self> {
        match *self {}
    }

    fn tag() -> String {
        "STAKE_TABLE".to_string()
    }
}
