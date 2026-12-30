// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/hotshot/types/src/utils.rs`.
//
// Kept: `BuilderCommitment` and its `AsRef`.
// Removed: everything else, including the `BuilderCommitment` constructors.
// `Sha256Digest` is spelled `[u8; 32]` instead of through `sha2`/`typenum`; it is the
// same type.

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use tagged_base64::tagged;

/// Type alias for byte array of SHA256 digest length
type Sha256Digest = [u8; 32];

#[tagged("BUILDER_COMMITMENT")]
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
/// Commitment that builders use to sign block options.
/// A thin wrapper around a Sha256 digest.
pub struct BuilderCommitment(Sha256Digest);

impl AsRef<Sha256Digest> for BuilderCommitment {
    fn as_ref(&self) -> &Sha256Digest {
        &self.0
    }
}
