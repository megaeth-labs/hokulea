// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/utils.rs`.
//
// Kept: `TimestampMillis` (with only its `u64` accessor), `ParseSizeError` and
// `parse_size`.
// Removed: everything else (upgrades, durations, backoff, `Ratio`, ...) and the tests.

use bytesize::ByteSize;
use derive_more::From;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(
    Hash,
    Copy,
    Clone,
    Debug,
    derive_more::Display,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
)]
#[display("{}", _0)]
pub struct TimestampMillis(u64);

impl TimestampMillis {
    pub fn u64(&self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, From, Error)]
#[error("failed to parse ByteSize. {msg}")]
pub struct ParseSizeError {
    msg: String,
}

pub fn parse_size(s: &str) -> Result<u64, ParseSizeError> {
    Ok(s.parse::<ByteSize>()?.0)
}
