// Vendored from vbs 0.1.7 (crates.io), `src/version.rs`, the version of the
// espresso-network lockfile at rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde.
//
// Kept: `Version`. Removed: its `Display` derive, `StaticVersion` and the rest of the
// crate (versioned binary serialization).

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
/// Type for protocol version number
pub struct Version {
    /// major version number
    pub major: u16,
    /// minor version number
    pub minor: u16,
}
