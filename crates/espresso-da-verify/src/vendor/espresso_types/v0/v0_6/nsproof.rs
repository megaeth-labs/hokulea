// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_6/nsproof.rs`.
//
// Unchanged except that `vid` is the vendored `crate::vendor::vid`.

use serde::{Deserialize, Serialize};

/// Re-export the AvidmGf2 namespace proof.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct AvidmGf2NsProof(pub crate::vendor::vid::avidm_gf2::proofs::NsProof);
