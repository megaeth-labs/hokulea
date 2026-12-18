// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/vid/src/avidm_gf2/namespaced.rs`.
//
// Kept: `NsAvidmGf2Scheme`, `NsAvidmGf2Commit`, `NsAvidmGf2Param`, `NsAvidmGf2Common`.
// Removed: `NsAvidmGf2Common::payload_byte_len`, `NsAvidmGf2Share`, `NsDispersal`, every
// `NsAvidmGf2Scheme` method (setup, commit, dispersal, verification, recovery), and the
// tests.

use serde::{Deserialize, Serialize};

use super::AvidmGf2Commit;

/// Dummy struct for namespaced AvidmGf2 scheme
pub struct NsAvidmGf2Scheme;

/// Namespaced commitment type
pub type NsAvidmGf2Commit = super::AvidmGf2Commit;
/// Namespaced parameter type
pub type NsAvidmGf2Param = super::AvidmGf2Param;

/// VID Common data that needs to be broadcasted to all storage nodes
#[derive(Clone, Debug, Hash, Serialize, Deserialize, Eq, PartialEq)]
pub struct NsAvidmGf2Common {
    /// The AvidmGf2 parameters
    pub param: NsAvidmGf2Param,
    /// The list of all namespace commitments
    pub ns_commits: Vec<AvidmGf2Commit>,
    /// The size of each namespace
    pub ns_lens: Vec<usize>,
}
