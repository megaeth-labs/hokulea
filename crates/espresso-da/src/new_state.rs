//! The light-client `NewState` event a commitment is anchored to.

use alloy_primitives::{b256, Address, Log, B256, U256};
use core::num::NonZeroU64;

/// `keccak256("NewState(uint64,uint64,uint256)")`.
pub const NEW_STATE_TOPIC: B256 =
    b256!("a04a773924505a418564363725f56832f5772e6b8d0dbd6efce724dfe803dae6");

/// A light-client state finalized on L1:
/// `NewState(uint64 indexed viewNum, uint64 indexed blockHeight, uint256 blockCommRoot)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NewState {
    /// HotShot view number.
    pub view: u64,
    /// Espresso block height of the state.
    pub block_height: u64,
    /// Field-element digest of the block Merkle tree root at `block_height`.
    pub block_comm_root: U256,
}

impl NewState {
    /// Parses a `NewState` event emitted by `light_client`.
    ///
    /// Returns `None` unless the log is exactly the canonical ABI encoding: emitted by
    /// `light_client`, topic0 is [`NEW_STATE_TOPIC`], exactly three topics, exactly 32
    /// bytes of data, and both indexed `uint64` topics have zero high bytes.
    pub fn from_log(log: &Log, light_client: Address) -> Option<Self> {
        if log.address != light_client {
            return None;
        }
        let [topic0, view, block_height] = log.data.topics() else {
            return None;
        };
        if *topic0 != NEW_STATE_TOPIC {
            return None;
        }
        let block_comm_root: [u8; 32] = log.data.data.as_ref().try_into().ok()?;

        Some(Self {
            view: topic_u64(view)?,
            block_height: topic_u64(block_height)?,
            block_comm_root: U256::from_be_bytes(block_comm_root),
        })
    }

    /// Returns whether this is the state of an epoch root, five blocks before the end of
    /// an epoch.
    ///
    /// Espresso validators sign an epoch-root state before its block is final, so such a
    /// state proves nothing about the blocks below it.
    pub fn is_epoch_root(&self, epoch_height: NonZeroU64) -> bool {
        (u128::from(self.block_height) + 5) % u128::from(epoch_height.get()) == 0
    }
}

/// Decodes an indexed `uint64` topic, rejecting non-zero high bytes.
fn topic_u64(topic: &B256) -> Option<u64> {
    let (high, low) = topic.0.split_at(32 - 8);
    if high.iter().any(|&b| b != 0) {
        return None;
    }
    Some(u64::from_be_bytes(low.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Params;
    use alloc::vec;
    use alloc::vec::Vec;
    use alloy_primitives::{keccak256, Bytes, LogData};

    const LC: Address = Params::MAINNET.light_client;

    fn topic(v: u64) -> B256 {
        B256::left_padding_from(&v.to_be_bytes())
    }

    fn log_with(address: Address, topics: Vec<B256>, data: Vec<u8>) -> Log {
        Log {
            address,
            data: LogData::new_unchecked(topics, Bytes::from(data)),
        }
    }

    fn valid_log() -> Log {
        log_with(
            LC,
            vec![NEW_STATE_TOPIC, topic(7), topic(37_992_819)],
            U256::from(0xabcdu64).to_be_bytes::<32>().to_vec(),
        )
    }

    #[test]
    fn topic_is_event_signature_hash() {
        assert_eq!(
            keccak256("NewState(uint64,uint64,uint256)"),
            NEW_STATE_TOPIC
        );
    }

    #[test]
    fn parses_canonical_log() {
        assert_eq!(
            NewState::from_log(&valid_log(), LC),
            Some(NewState {
                view: 7,
                block_height: 37_992_819,
                block_comm_root: U256::from(0xabcdu64),
            })
        );
    }

    #[test]
    fn epoch_root_is_five_blocks_before_the_epoch_end() {
        let is_root = |block_height, epoch_height| {
            NewState {
                view: 0,
                block_height,
                block_comm_root: U256::ZERO,
            }
            .is_epoch_root(NonZeroU64::new(epoch_height).unwrap())
        };
        assert!(is_root(39_995, 40_000));
        assert!(is_root(38_039_995, 40_000));
        for height in [0, 39_994, 39_996, 40_000, 37_992_819] {
            assert!(!is_root(height, 40_000), "{height}");
        }
        // u64::MAX - 4 plus 5 is 2^64, which a wrapping addition would take for 0.
        assert!(!is_root(u64::MAX - 4, 40_000));
    }

    #[test]
    fn parses_u64_max_topics() {
        let log = log_with(
            LC,
            vec![NEW_STATE_TOPIC, topic(u64::MAX), topic(u64::MAX)],
            vec![0xff; 32],
        );
        assert_eq!(
            NewState::from_log(&log, LC),
            Some(NewState {
                view: u64::MAX,
                block_height: u64::MAX,
                block_comm_root: U256::MAX,
            })
        );
    }

    #[test]
    fn rejects_other_emitter() {
        assert_eq!(
            NewState::from_log(&valid_log(), Params::DECAF.light_client),
            None
        );
    }

    #[test]
    fn rejects_other_topic0() {
        let mut log = valid_log();
        let mut topics = log.data.topics().to_vec();
        topics[0] = keccak256("NewState(uint64,uint64,uint256,uint256)");
        log.data = LogData::new_unchecked(topics, log.data.data.clone());
        assert_eq!(NewState::from_log(&log, LC), None);
    }

    #[test]
    fn rejects_wrong_topic_count() {
        let data = valid_log().data.data.to_vec();
        let two = vec![NEW_STATE_TOPIC, topic(7)];
        let four = vec![NEW_STATE_TOPIC, topic(7), topic(8), topic(9)];
        assert_eq!(
            NewState::from_log(&log_with(LC, two, data.clone()), LC),
            None
        );
        assert_eq!(
            NewState::from_log(&log_with(LC, four, data.clone()), LC),
            None
        );
        assert_eq!(NewState::from_log(&log_with(LC, vec![], data), LC), None);
    }

    #[test]
    fn rejects_wrong_data_length() {
        let topics = valid_log().data.topics().to_vec();
        for len in [0, 31, 33, 64] {
            let log = log_with(LC, topics.clone(), vec![0; len]);
            assert_eq!(NewState::from_log(&log, LC), None, "data length {len}");
        }
    }

    #[test]
    fn rejects_non_canonical_u64_topics() {
        let mut dirty = topic(7);
        dirty.0[23] = 1;
        let data = valid_log().data.data.to_vec();

        let dirty_view = vec![NEW_STATE_TOPIC, dirty, topic(37_992_819)];
        assert_eq!(
            NewState::from_log(&log_with(LC, dirty_view, data.clone()), LC),
            None
        );

        let mut dirty_top = topic(37_992_819);
        dirty_top.0[0] = 0x80;
        let dirty_height = vec![NEW_STATE_TOPIC, topic(7), dirty_top];
        assert_eq!(
            NewState::from_log(&log_with(LC, dirty_height, data), LC),
            None
        );
    }
}
