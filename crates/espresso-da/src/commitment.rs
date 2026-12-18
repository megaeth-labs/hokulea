//! The Espresso DA commitment and its fixed-width wire encoding.

/// The alt-DA generic commitment type byte, prefixed by op-batcher.
pub const GENERIC_COMMITMENT_TYPE: u8 = 0x01;

/// The DA layer byte that identifies an Espresso DA commitment body.
pub const LAYER_BYTE: u8 = 0x45;

/// The only commitment body version defined so far.
pub const VERSION_V1: u8 = 0x01;

/// Length of an encoded commitment body, without the generic commitment type byte.
pub const BODY_LEN: usize = 30;

// Body layout, all integers big-endian:
// layer u8 | version u8 | espresso_block u64 | namespace u32 | position u32
// | anchor_l1_block u64 | anchor_log_index u32
const ESPRESSO_BLOCK_AT: usize = 2;
const NAMESPACE_AT: usize = 10;
const POSITION_AT: usize = 14;
const ANCHOR_L1_BLOCK_AT: usize = 18;
const ANCHOR_LOG_INDEX_AT: usize = 26;

/// Returns whether a generic commitment body (after the [`GENERIC_COMMITMENT_TYPE`]
/// byte) belongs to Espresso DA. This is the routing decision; everything it accepts
/// gets an Espresso verdict.
pub fn is_espresso_body(body: &[u8]) -> bool {
    body.first() == Some(&LAYER_BYTE)
}

/// The L1 log a commitment is anchored to: a light-client `NewState` event, named by
/// L1 block number and block-level log index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Anchor {
    /// L1 block number that contains the log.
    pub l1_block: u64,
    /// Index of the log among all logs of that L1 block.
    pub log_index: u32,
}

/// A commitment to one transaction in an Espresso block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EspressoDaCommitment {
    /// Height of the Espresso block that carries the frame.
    pub espresso_block: u64,
    /// Espresso namespace id of the rollup.
    pub namespace: u32,
    /// Index of the transaction within the namespace in that block.
    pub position: u32,
    /// The light-client state the commitment is checked against.
    pub anchor: Anchor,
}

/// Why a commitment body could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The first byte is not [`LAYER_BYTE`].
    #[error("wrong DA layer byte {0:#04x}")]
    WrongLayer(u8),
    /// The version byte is not a known version.
    #[error("unknown commitment version {0:#04x}")]
    UnknownVersion(u8),
    /// The body is shorter than [`BODY_LEN`]; holds the actual length.
    #[error("commitment body has {0} bytes, expected {BODY_LEN}")]
    WrongLength(usize),
    /// The body is longer than [`BODY_LEN`]; holds the number of extra bytes.
    #[error("commitment body has {0} trailing bytes")]
    TrailingBytes(usize),
}

impl EspressoDaCommitment {
    /// Encodes the commitment body (without the generic commitment type byte).
    pub fn encode(&self) -> [u8; BODY_LEN] {
        let mut body = [0u8; BODY_LEN];
        body[0] = LAYER_BYTE;
        body[1] = VERSION_V1;
        body[ESPRESSO_BLOCK_AT..NAMESPACE_AT].copy_from_slice(&self.espresso_block.to_be_bytes());
        body[NAMESPACE_AT..POSITION_AT].copy_from_slice(&self.namespace.to_be_bytes());
        body[POSITION_AT..ANCHOR_L1_BLOCK_AT].copy_from_slice(&self.position.to_be_bytes());
        body[ANCHOR_L1_BLOCK_AT..ANCHOR_LOG_INDEX_AT]
            .copy_from_slice(&self.anchor.l1_block.to_be_bytes());
        body[ANCHOR_LOG_INDEX_AT..].copy_from_slice(&self.anchor.log_index.to_be_bytes());
        body
    }

    /// Encodes the full alt-DA generic commitment, as posted by op-batcher: the
    /// [`GENERIC_COMMITMENT_TYPE`] byte followed by the body.
    pub fn generic(&self) -> [u8; BODY_LEN + 1] {
        let mut generic = [0u8; BODY_LEN + 1];
        generic[0] = GENERIC_COMMITMENT_TYPE;
        generic[1..].copy_from_slice(&self.encode());
        generic
    }

    /// Decodes a commitment body (without the generic commitment type byte).
    ///
    /// The layer byte is checked first, so a body for another DA layer is reported
    /// as [`DecodeError::WrongLayer`] whatever its length.
    pub fn decode(body: &[u8]) -> Result<Self, DecodeError> {
        if let Some(&layer) = body.first() {
            if layer != LAYER_BYTE {
                return Err(DecodeError::WrongLayer(layer));
            }
        }
        if let Some(&version) = body.get(1) {
            if version != VERSION_V1 {
                return Err(DecodeError::UnknownVersion(version));
            }
        }
        let body: &[u8; BODY_LEN] = body.try_into().map_err(|_| match body.len() {
            len if len > BODY_LEN => DecodeError::TrailingBytes(len - BODY_LEN),
            len => DecodeError::WrongLength(len),
        })?;

        Ok(Self {
            espresso_block: u64::from_be_bytes(field(body, ESPRESSO_BLOCK_AT)),
            namespace: u32::from_be_bytes(field(body, NAMESPACE_AT)),
            position: u32::from_be_bytes(field(body, POSITION_AT)),
            anchor: Anchor {
                l1_block: u64::from_be_bytes(field(body, ANCHOR_L1_BLOCK_AT)),
                log_index: u32::from_be_bytes(field(body, ANCHOR_LOG_INDEX_AT)),
            },
        })
    }
}

/// Copies the `N`-byte field at `at` out of a fixed-width body. Offsets are the
/// layout constants above, so indexing stays in bounds.
fn field<const N: usize>(body: &[u8; BODY_LEN], at: usize) -> [u8; N] {
    core::array::from_fn(|i| body[at + i])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::hex;

    const FIXED: EspressoDaCommitment = EspressoDaCommitment {
        espresso_block: 0x0102_0304_0506_0708,
        namespace: 0x090a_0b0c,
        position: 0x0d0e_0f10,
        anchor: Anchor {
            l1_block: 0x1112_1314_1516_1718,
            log_index: 0x191a_1b1c,
        },
    };

    // Every field has distinct bytes, so a swapped offset or endianness shows up.
    const FIXED_BODY: [u8; BODY_LEN] =
        hex!("4501" "0102030405060708" "090a0b0c" "0d0e0f10" "1112131415161718" "191a1b1c");

    #[test]
    fn encode_matches_fixed_vector() {
        assert_eq!(FIXED.encode(), FIXED_BODY);
    }

    #[test]
    fn generic_prefixes_type_byte() {
        let generic = FIXED.generic();
        assert_eq!(generic[0], 0x01);
        assert_eq!(generic[1..], FIXED_BODY);
    }

    #[test]
    fn decode_matches_fixed_vector() {
        assert_eq!(EspressoDaCommitment::decode(&FIXED_BODY), Ok(FIXED));
    }

    #[test]
    fn round_trip_extremes() {
        for c in [
            EspressoDaCommitment {
                espresso_block: 0,
                namespace: 0,
                position: 0,
                anchor: Anchor {
                    l1_block: 0,
                    log_index: 0,
                },
            },
            EspressoDaCommitment {
                espresso_block: u64::MAX,
                namespace: u32::MAX,
                position: u32::MAX,
                anchor: Anchor {
                    l1_block: u64::MAX,
                    log_index: u32::MAX,
                },
            },
            EspressoDaCommitment {
                espresso_block: 38_050_417,
                namespace: 33_139,
                position: 2,
                anchor: Anchor {
                    l1_block: 26_649_171,
                    log_index: 117,
                },
            },
        ] {
            assert_eq!(EspressoDaCommitment::decode(&c.encode()), Ok(c));
        }
    }

    #[test]
    fn decode_rejects_wrong_layer() {
        let mut body = FIXED_BODY;
        body[0] = 0x00;
        assert_eq!(
            EspressoDaCommitment::decode(&body),
            Err(DecodeError::WrongLayer(0x00))
        );
        assert_eq!(
            EspressoDaCommitment::decode(&[0x44]),
            Err(DecodeError::WrongLayer(0x44))
        );
    }

    #[test]
    fn decode_rejects_unknown_version() {
        let mut body = FIXED_BODY;
        body[1] = 0x02;
        assert_eq!(
            EspressoDaCommitment::decode(&body),
            Err(DecodeError::UnknownVersion(0x02))
        );
        body[1] = 0x00;
        assert_eq!(
            EspressoDaCommitment::decode(&body),
            Err(DecodeError::UnknownVersion(0x00))
        );
    }

    #[test]
    fn decode_rejects_wrong_length() {
        assert_eq!(
            EspressoDaCommitment::decode(&FIXED_BODY[..BODY_LEN - 1]),
            Err(DecodeError::WrongLength(BODY_LEN - 1))
        );
        assert_eq!(
            EspressoDaCommitment::decode(&FIXED_BODY[..2]),
            Err(DecodeError::WrongLength(2))
        );
        assert_eq!(
            EspressoDaCommitment::decode(&[LAYER_BYTE]),
            Err(DecodeError::WrongLength(1))
        );
        assert_eq!(
            EspressoDaCommitment::decode(&[]),
            Err(DecodeError::WrongLength(0))
        );
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut long = [0u8; BODY_LEN + 3];
        long[..BODY_LEN].copy_from_slice(&FIXED_BODY);
        assert_eq!(
            EspressoDaCommitment::decode(&long[..BODY_LEN + 1]),
            Err(DecodeError::TrailingBytes(1))
        );
        assert_eq!(
            EspressoDaCommitment::decode(&long),
            Err(DecodeError::TrailingBytes(3))
        );
    }

    #[test]
    fn decode_rejects_generic_form() {
        // The generic type byte must be stripped by the caller.
        assert_eq!(
            EspressoDaCommitment::decode(&FIXED.generic()),
            Err(DecodeError::WrongLayer(GENERIC_COMMITMENT_TYPE))
        );
    }
}
