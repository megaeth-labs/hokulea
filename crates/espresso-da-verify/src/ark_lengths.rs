//! Bounds the ark-serialize `Vec` lengths in untrusted evidence before ark-serialize
//! reads them.
//!
//! ark-serialize reads a `Vec` length and passes it to `Vec::with_capacity` before it
//! reads any element, so a corrupted length aborts the process on the failed allocation
//! instead of returning an error. Of the evidence this crate reads, one ark-serialized
//! value holds a `Vec`: the Merkle path of a V2 namespace proof ([`MerkleProof`], tagged
//! base64 with tag `MERKLE_PROOF`). The other tagged-base64 values, in headers and in
//! block Merkle tree proofs, have a fixed size.
//!
//! A length passes when its elements, each at its smallest encoding, fit in the bytes
//! after it. The check therefore rejects only encodings that ark-serialize rejects too,
//! for running out of bytes, and never changes a verdict; a length it passes allocates
//! at most a small multiple of the input size.

use ark_serialize::CanonicalDeserialize;
use serde::{de::Error as _, Deserialize, Deserializer};
use serde_json::Value;
use tagged_base64::{Tagged, TaggedBase64};

use crate::vendor::vid::avidm_gf2::MerkleProof;

/// An ark-serialize `Vec` length is a little-endian `u64`.
const LEN_BYTES: usize = 8;

/// A Merkle tree node (`Blake3Node`) is 32 bytes, with no length prefix.
const NODE_BYTES: usize = 32;

/// An ark-serialize length in untrusted evidence that ark-serialize would fail on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArkLengthError {
    /// The bytes end inside the length at `offset`.
    #[error("ark-serialize length at byte {offset} is truncated")]
    Truncated {
        /// Offset of the length in the ark-serialized bytes.
        offset: usize,
    },
    /// The `len` elements of the `Vec` whose length is at `offset` cannot fit in the
    /// `remaining` bytes after the length.
    #[error("ark-serialize length {len} at byte {offset} does not fit in the {remaining} bytes after it")]
    TooLong {
        /// Offset of the length in the ark-serialized bytes.
        offset: usize,
        /// The length.
        len: u64,
        /// Bytes after the length.
        remaining: usize,
    },
}

/// Checks the ark-serialize lengths in `json`, untrusted evidence as an Espresso query
/// service serves it, for example a namespace proof.
///
/// Run it before deserializing `json` with the upstream espresso-network types, which
/// abort the process on a corrupted length; the types of this crate run the same check
/// as they deserialize. It checks every tagged-base64 string tagged `MERKLE_PROOF` and
/// ignores everything else, so it accepts any JSON this crate's types read. Payloads of
/// the variants this crate does not read (V0 and V1 namespace proofs and VID common
/// data, headers before v0.6) are not checked: reject those before handing them to
/// upstream types.
pub fn check_ark_lengths(json: &Value) -> Result<(), ArkLengthError> {
    match json {
        Value::String(s) => match TaggedBase64::parse(s) {
            Ok(tb64) if tb64.tag() == MerkleProof::tag() => check_merkle_proof(tb64.as_ref()),
            _ => Ok(()),
        },
        Value::Array(items) => items.iter().try_for_each(check_ark_lengths),
        Value::Object(map) => map.values().try_for_each(check_ark_lengths),
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

/// `deserialize_with` for a [`MerkleProof`]: what its derived `Deserialize` reads, with
/// the lengths checked before ark-serialize reads them.
pub(crate) fn deserialize_merkle_proof<'de, D>(deserializer: D) -> Result<MerkleProof, D::Error>
where
    D: Deserializer<'de>,
{
    let tb64 = if deserializer.is_human_readable() {
        TaggedBase64::deserialize(deserializer)?
    } else {
        // Binary formats carry the tagged base64 itself ark-serialized, with untrusted
        // tag and value lengths.
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        check_tagged_base64(&bytes).map_err(D::Error::custom)?;
        TaggedBase64::deserialize_compressed_unchecked(bytes.as_slice())
            .map_err(D::Error::custom)?
    };
    check_merkle_proof(tb64.as_ref()).map_err(D::Error::custom)?;
    MerkleProof::try_from(&tb64).map_err(D::Error::custom)
}

/// Checks an ark-serialized [`MerkleProof`]: a `Vec` of tree levels, each a `Vec` of
/// nodes.
fn check_merkle_proof(bytes: &[u8]) -> Result<(), ArkLengthError> {
    let mut reader = LengthReader { bytes, offset: 0 };
    // A level takes at least its own length.
    for _ in 0..reader.vec_len(LEN_BYTES)? {
        let nodes = reader.vec_len(NODE_BYTES)?;
        reader.offset += nodes * NODE_BYTES;
    }
    Ok(())
}

/// Checks an ark-serialized [`TaggedBase64`]: the tag and the value as byte `Vec`s,
/// then a checksum byte.
fn check_tagged_base64(bytes: &[u8]) -> Result<(), ArkLengthError> {
    let mut reader = LengthReader { bytes, offset: 0 };
    let tag_len = reader.vec_len(1)?;
    reader.offset += tag_len;
    reader.vec_len(1)?;
    Ok(())
}

/// Reads ark-serialize `Vec` lengths from `bytes`, starting at `offset`.
struct LengthReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl LengthReader<'_> {
    /// Reads the length of a `Vec` whose elements take at least `min_element_bytes`
    /// each, and checks that they fit in the bytes after it. The caller advances past
    /// the elements, which the check keeps within `bytes`.
    fn vec_len(&mut self, min_element_bytes: usize) -> Result<usize, ArkLengthError> {
        let offset = self.offset;
        let Some(len) = self
            .bytes
            .get(offset..)
            .and_then(<[u8]>::first_chunk::<LEN_BYTES>)
        else {
            return Err(ArkLengthError::Truncated { offset });
        };
        let len = u64::from_le_bytes(*len);
        self.offset += LEN_BYTES;
        let remaining = self.bytes.len() - self.offset;
        match usize::try_from(len) {
            Ok(n) if n <= remaining / min_element_bytes => Ok(n),
            _ => Err(ArkLengthError::TooLong {
                offset,
                len,
                remaining,
            }),
        }
    }
}
