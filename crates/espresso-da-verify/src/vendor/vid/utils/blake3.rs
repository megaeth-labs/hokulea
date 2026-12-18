// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/vid/src/utils/blake3.rs`.
//
// BLAKE3-native plumbing for the `jf_merkle_tree::MerkleTree` of the AvidmGf2 scheme.
// Removed: `Blake3Node::new` and the tests.

use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Valid, Validate,
};
use ark_std::io::{Read, Write};
use jf_merkle_tree::{errors::MerkleTreeError, DigestAlgorithm};
use tagged_base64::tagged;

/// Domain separators copied from `jf_merkle_tree::prelude` (which keeps them
/// `pub(crate)`).
const LEAF_HASH_DOM_SEP: &[u8; 1] = b"1";
const INTERNAL_HASH_DOM_SEP: &[u8; 1] = b"0";

/// 32-byte BLAKE3 hash, suitable as a `jf_merkle_tree` `NodeValue`.
#[derive(Clone, Copy, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
#[tagged("HASH")]
#[repr(transparent)]
pub struct Blake3Node([u8; 32]);

impl From<blake3::Hash> for Blake3Node {
    fn from(h: blake3::Hash) -> Self {
        Self(*h.as_bytes())
    }
}

impl AsRef<[u8]> for Blake3Node {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; 32]> for Blake3Node {
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl CanonicalSerialize for Blake3Node {
    fn serialize_with_mode<W: Write>(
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

impl CanonicalDeserialize for Blake3Node {
    fn deserialize_with_mode<R: Read>(
        mut reader: R,
        _compress: Compress,
        _validate: Validate,
    ) -> Result<Self, SerializationError> {
        let mut buf = [0u8; 32];
        reader.read_exact(&mut buf)?;
        Ok(Self(buf))
    }
}

impl Valid for Blake3Node {
    fn check(&self) -> Result<(), SerializationError> {
        Ok(())
    }
}

/// `DigestAlgorithm` for [`Blake3Node`] using `blake3`'s native API.
pub struct Blake3DigestAlgorithm;

impl<E, I> DigestAlgorithm<E, I, Blake3Node> for Blake3DigestAlgorithm
where
    E: jf_merkle_tree::Element + CanonicalSerialize,
    I: jf_merkle_tree::Index + CanonicalSerialize,
{
    fn digest(data: &[Blake3Node]) -> Result<Blake3Node, MerkleTreeError> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(INTERNAL_HASH_DOM_SEP);
        for v in data {
            hasher.update(&v.0);
        }
        Ok(Blake3Node::from(hasher.finalize()))
    }

    fn digest_leaf(pos: &I, elem: &E) -> Result<Blake3Node, MerkleTreeError> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(LEAF_HASH_DOM_SEP);
        let mut adapter = HasherWriter(&mut hasher);
        pos.serialize_uncompressed(&mut adapter)
            .map_err(|_| MerkleTreeError::DigestError("Failed serializing pos".into()))?;
        elem.serialize_uncompressed(&mut adapter)
            .map_err(|_| MerkleTreeError::DigestError("Failed serializing elem".into()))?;
        Ok(Blake3Node::from(hasher.finalize()))
    }
}

/// `ark_std::io::Write` adapter that forwards writes into a `blake3::Hasher`.
///
/// Used for `digest_leaf`, which serializes via `CanonicalSerialize` — that
/// trait writes through `ark_std::io::Write`, which `blake3::Hasher` does
/// not implement directly.
struct HasherWriter<'a>(&'a mut blake3::Hasher);

impl Write for HasherWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> ark_std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> ark_std::io::Result<()> {
        Ok(())
    }
}
