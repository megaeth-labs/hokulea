// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/sparse_mt.rs`.
//
// Kept: `KeccakNode` and its trait impls, which make it a Merkle `NodeValue`.
// Removed: `From<KeccakNode> for B256`, `Keccak256Hasher` and the tests.

use std::fmt;

use alloy_primitives::hex;
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, Read, SerializationError, Valid, Validate,
};

/// Custom Keccak256 node for our merkle tree
#[derive(Default, Eq, PartialEq, Clone, Copy, Ord, PartialOrd, Hash)]
pub struct KeccakNode(pub [u8; 32]);

impl fmt::Debug for KeccakNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KeccakNode")
            .field(&hex::encode(self.0))
            .finish()
    }
}

impl AsRef<[u8]> for KeccakNode {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl CanonicalSerialize for KeccakNode {
    fn serialize_with_mode<W: ark_serialize::Write>(
        &self,
        mut writer: W,
        _compress: Compress,
    ) -> Result<(), SerializationError> {
        writer.write_all(&self.0)?;
        Ok(())
    }

    fn serialized_size(&self, _compress: Compress) -> usize {
        32
    }
}

impl CanonicalDeserialize for KeccakNode {
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        _compress: Compress,
        _validate: Validate,
    ) -> Result<Self, SerializationError> {
        let mut ret = [0u8; 32];
        reader.read_exact(&mut ret)?;
        Ok(Self(ret))
    }
}

impl Valid for KeccakNode {
    fn check(&self) -> Result<(), SerializationError> {
        Ok(())
    }
}
