//! Validity rules for Espresso DA commitments.
//!
//! The rules run in this order; the first failure is the verdict:
//!
//! | # | Rule                               | Function             |
//! |---|------------------------------------|----------------------|
//! | 0 | [`Invalid::Malformed`]             | [`parse`]            |
//! | 1 | [`Invalid::AnchorAfterInclusion`]  | [`check_commitment`] |
//! | 2 | [`Invalid::AnchorTooOld`]          | [`check_commitment`] |
//! | 3 | [`Invalid::BlockBeforeActivation`] | [`check_commitment`] |
//! | 4 | [`Invalid::AnchorNotNewState`]     | [`check_anchor`]     |
//! | 5 | [`Invalid::BlockTooFarAhead`]      | [`check_anchor`]     |
//! | 6 | [`Invalid::NoSuchTransaction`]     | [`select_frame`]     |
//!
//! Callers do the I/O between the steps and must run them in that order.
//!
//! # Safety contract
//!
//! [`Invalid`] means "skip this commitment" (op-node HTTP 418, hokulea Discard). It is
//! only ever derived from the commitment and from evidence the caller has already
//! verified. Evidence that fails to verify is NEVER [`Invalid`]: it is a retry on the
//! server and a critical error in the guest. Treating an unverified absence (a fetch
//! that failed, a proof that did not check) as [`Invalid`] lets an untrusted provider
//! censor a valid commitment.

use crate::{is_espresso_body, DecodeError, EspressoDaCommitment, NewState, Params};
use alloy_primitives::Log;

/// Why a commitment must be skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Invalid {
    /// The body carries the Espresso layer byte but does not decode: unknown version,
    /// too short, or trailing bytes.
    #[error("malformed Espresso DA commitment body")]
    Malformed,
    /// The anchor's L1 block is after the L1 block that includes the commitment.
    #[error("anchor L1 block is after the inclusion block")]
    AnchorAfterInclusion,
    /// The anchor is more than `max_anchor_age` L1 blocks older than the inclusion
    /// block.
    #[error("anchor is older than the maximum anchor age")]
    AnchorTooOld,
    /// The Espresso block is below the network's `first_block`.
    #[error("Espresso block is before activation")]
    BlockBeforeActivation,
    /// The anchor does not name a `NewState` log of the light client.
    #[error("anchor is not a light-client NewState log")]
    AnchorNotNewState,
    /// The Espresso block is more than `max_lead` blocks above the anchored state.
    #[error("Espresso block is too far ahead of the anchored light-client state")]
    BlockTooFarAhead,
    /// The namespace has no transaction at the commitment's position.
    #[error("no transaction at the committed position")]
    NoSuchTransaction,
}

/// Decodes a commitment body posted by the batcher (rule 0).
///
/// Anyone can post bytes to the batcher inbox, so a body that does not decode must
/// be skipped, not retried: every [`DecodeError`] becomes [`Invalid::Malformed`].
/// Use [`EspressoDaCommitment::decode`] where the precise reason matters.
///
/// Contract: the caller routes with [`is_espresso_body`] first and calls `parse` only
/// on bodies it accepts. A body of another DA layer is not ours to judge, so it must
/// never get an Espresso verdict. Debug builds assert the contract; release builds
/// report such a body as [`Invalid::Malformed`] rather than panicking in the caller.
pub fn parse(body: &[u8]) -> Result<EspressoDaCommitment, Invalid> {
    debug_assert!(
        is_espresso_body(body),
        "parse called on a body of another DA layer"
    );
    EspressoDaCommitment::decode(body).map_err(|e| match e {
        DecodeError::WrongLayer(_)
        | DecodeError::UnknownVersion(_)
        | DecodeError::WrongLength(_)
        | DecodeError::TrailingBytes(_) => Invalid::Malformed,
    })
}

/// Checks the rules that need only the commitment and the L1 block that included it
/// (rules 1 to 3).
///
/// `l1_inclusion` is the number of the L1 block whose batcher transaction carried the
/// commitment.
pub fn check_commitment(
    c: &EspressoDaCommitment,
    l1_inclusion: u64,
    params: &Params,
) -> Result<(), Invalid> {
    let Some(anchor_age) = l1_inclusion.checked_sub(c.anchor.l1_block) else {
        return Err(Invalid::AnchorAfterInclusion);
    };
    if anchor_age > params.max_anchor_age {
        return Err(Invalid::AnchorTooOld);
    }
    if c.espresso_block < params.first_block {
        return Err(Invalid::BlockBeforeActivation);
    }
    Ok(())
}

/// Checks the rules that need the anchor log (rules 4 and 5) and returns the anchored
/// light-client state.
///
/// `anchor_log` is the log at `c.anchor` (L1 block `anchor.l1_block`, block-level log
/// index `anchor.log_index`), taken from an L1 block the caller has verified. Pass
/// `None` only when that verified block has no log at that index; a log that could
/// not be fetched is not `None` (see the module safety contract).
///
/// `new_state.block_height + max_lead` saturates at `u64::MAX`: when the sum
/// overflows, no `u64` block can exceed it, so the rule passes.
pub fn check_anchor(
    c: &EspressoDaCommitment,
    anchor_log: Option<&Log>,
    params: &Params,
) -> Result<NewState, Invalid> {
    let new_state = anchor_log
        .and_then(|log| NewState::from_log(log, params.light_client))
        .ok_or(Invalid::AnchorNotNewState)?;

    let too_far_ahead = new_state
        .block_height
        .checked_add(params.max_lead)
        .is_some_and(|limit| c.espresso_block > limit);
    if too_far_ahead {
        return Err(Invalid::BlockTooFarAhead);
    }
    Ok(new_state)
}

/// Selects the committed frame from the namespace's transactions (rule 6).
///
/// `namespace_txs` are the verified transactions of namespace `c.namespace` in
/// Espresso block `c.espresso_block`, in namespace order. A namespace absent from the
/// block has no transactions: pass an empty slice.
pub fn select_frame<'a, T: AsRef<[u8]>>(
    c: &EspressoDaCommitment,
    namespace_txs: &'a [T],
) -> Result<&'a [u8], Invalid> {
    usize::try_from(c.position)
        .ok()
        .and_then(|position| namespace_txs.get(position))
        .map(AsRef::as_ref)
        .ok_or(Invalid::NoSuchTransaction)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Anchor, BODY_LEN, LAYER_BYTE, NEW_STATE_TOPIC};
    use alloc::vec;
    use alloc::vec::Vec;
    use alloy_primitives::{Address, Bytes, LogData, B256, U256};
    use core::num::NonZeroU64;

    const PARAMS: Params = Params {
        light_client: Address::repeat_byte(0x11),
        max_lead: 1_000,
        max_anchor_age: 100,
        first_block: 5_000,
        epoch_height: NonZeroU64::new(3_000).unwrap(),
    };

    fn commitment(espresso_block: u64, l1_block: u64) -> EspressoDaCommitment {
        EspressoDaCommitment {
            espresso_block,
            namespace: 33_139,
            position: 0,
            anchor: Anchor {
                l1_block,
                log_index: 3,
            },
        }
    }

    fn new_state_log(emitter: Address, block_height: u64) -> Log {
        Log {
            address: emitter,
            data: LogData::new_unchecked(
                vec![
                    NEW_STATE_TOPIC,
                    B256::left_padding_from(&9u64.to_be_bytes()),
                    B256::left_padding_from(&block_height.to_be_bytes()),
                ],
                Bytes::from(U256::from(42u64).to_be_bytes::<32>().to_vec()),
            ),
        }
    }

    // Rule 0.

    #[test]
    fn parse_accepts_valid_body() {
        let c = commitment(PARAMS.first_block, 1_000);
        assert_eq!(parse(&c.encode()), Ok(c));
    }

    #[test]
    fn malformed_unknown_version() {
        let mut body = commitment(PARAMS.first_block, 1_000).encode();
        body[1] = 0x02;
        assert_eq!(parse(&body), Err(Invalid::Malformed));
    }

    #[test]
    fn malformed_short_body() {
        let body = commitment(PARAMS.first_block, 1_000).encode();
        assert_eq!(parse(&body[..BODY_LEN - 1]), Err(Invalid::Malformed));
        assert_eq!(parse(&[LAYER_BYTE]), Err(Invalid::Malformed));
    }

    #[test]
    fn malformed_long_body() {
        let mut long = [0u8; BODY_LEN + 1];
        long[..BODY_LEN].copy_from_slice(&commitment(PARAMS.first_block, 1_000).encode());
        assert_eq!(parse(&long), Err(Invalid::Malformed));
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "another DA layer")]
    fn parse_asserts_routing_contract() {
        let mut body = commitment(PARAMS.first_block, 1_000).encode();
        body[0] = 0x00;
        let _ = parse(&body);
    }

    #[test]
    fn routes_on_layer_byte() {
        let body = commitment(PARAMS.first_block, 1_000).encode();
        assert!(is_espresso_body(&body));
        assert!(is_espresso_body(&[LAYER_BYTE]));
        assert!(!is_espresso_body(&[0x00]));
        assert!(!is_espresso_body(&[]));
    }

    // Rule 1.

    #[test]
    fn anchor_after_inclusion() {
        let c = commitment(PARAMS.first_block, 1_001);
        assert_eq!(
            check_commitment(&c, 1_000, &PARAMS),
            Err(Invalid::AnchorAfterInclusion)
        );
        assert_eq!(check_commitment(&c, 1_001, &PARAMS), Ok(()));

        let c = commitment(PARAMS.first_block, u64::MAX);
        assert_eq!(
            check_commitment(&c, u64::MAX - 1, &PARAMS),
            Err(Invalid::AnchorAfterInclusion)
        );
        assert_eq!(check_commitment(&c, u64::MAX, &PARAMS), Ok(()));
    }

    // Rule 2.

    #[test]
    fn anchor_too_old() {
        let c = commitment(PARAMS.first_block, 1_000);
        assert_eq!(
            check_commitment(&c, 1_000 + PARAMS.max_anchor_age, &PARAMS),
            Ok(())
        );
        assert_eq!(
            check_commitment(&c, 1_000 + PARAMS.max_anchor_age + 1, &PARAMS),
            Err(Invalid::AnchorTooOld)
        );
    }

    #[test]
    fn anchor_too_old_near_u64_max() {
        let c = commitment(PARAMS.first_block, 0);
        let wide = Params {
            max_anchor_age: u64::MAX,
            ..PARAMS
        };
        assert_eq!(check_commitment(&c, u64::MAX, &wide), Ok(()));
        let narrow = Params {
            max_anchor_age: u64::MAX - 1,
            ..PARAMS
        };
        assert_eq!(
            check_commitment(&c, u64::MAX, &narrow),
            Err(Invalid::AnchorTooOld)
        );
    }

    // Rule 3.

    #[test]
    fn block_before_activation() {
        let at = commitment(PARAMS.first_block, 1_000);
        assert_eq!(check_commitment(&at, 1_000, &PARAMS), Ok(()));
        let below = commitment(PARAMS.first_block - 1, 1_000);
        assert_eq!(
            check_commitment(&below, 1_000, &PARAMS),
            Err(Invalid::BlockBeforeActivation)
        );
    }

    #[test]
    fn commitment_rules_run_in_order() {
        // Violates rules 1 and 3: rule 1 wins.
        let c = commitment(0, 2_000);
        assert_eq!(
            check_commitment(&c, 1_000, &PARAMS),
            Err(Invalid::AnchorAfterInclusion)
        );
        // Violates rules 2 and 3: rule 2 wins.
        let c = commitment(0, 1_000);
        assert_eq!(
            check_commitment(&c, 2_000, &PARAMS),
            Err(Invalid::AnchorTooOld)
        );
    }

    // Rule 4.

    #[test]
    fn anchor_not_new_state() {
        let c = commitment(PARAMS.first_block, 1_000);
        assert_eq!(
            check_anchor(&c, None, &PARAMS),
            Err(Invalid::AnchorNotNewState)
        );
        let foreign = new_state_log(Address::repeat_byte(0x22), PARAMS.first_block);
        assert_eq!(
            check_anchor(&c, Some(&foreign), &PARAMS),
            Err(Invalid::AnchorNotNewState)
        );
        let own = new_state_log(PARAMS.light_client, PARAMS.first_block);
        assert_eq!(
            check_anchor(&c, Some(&own), &PARAMS),
            Ok(NewState {
                view: 9,
                block_height: PARAMS.first_block,
                block_comm_root: U256::from(42u64),
            })
        );
    }

    #[test]
    fn anchor_rules_run_in_order() {
        // A foreign log is rule 4 even when the block would also be too far ahead.
        let c = commitment(u64::MAX, 1_000);
        let foreign = new_state_log(Address::repeat_byte(0x22), 0);
        assert_eq!(
            check_anchor(&c, Some(&foreign), &PARAMS),
            Err(Invalid::AnchorNotNewState)
        );
    }

    // Rule 5.

    #[test]
    fn block_too_far_ahead() {
        let log = new_state_log(PARAMS.light_client, 10_000);
        let at_limit = commitment(10_000 + PARAMS.max_lead, 1_000);
        assert_eq!(
            check_anchor(&at_limit, Some(&log), &PARAMS).map(|s| s.block_height),
            Ok(10_000)
        );
        let over = commitment(10_000 + PARAMS.max_lead + 1, 1_000);
        assert_eq!(
            check_anchor(&over, Some(&log), &PARAMS),
            Err(Invalid::BlockTooFarAhead)
        );
        // Blocks below the anchored height are fine.
        let behind = commitment(0, 1_000);
        assert!(check_anchor(&behind, Some(&log), &PARAMS).is_ok());
    }

    #[test]
    fn block_too_far_ahead_saturates_near_u64_max() {
        let c = commitment(u64::MAX, 1_000);

        // block_height + K overflows: the limit saturates and nothing exceeds it.
        let log = new_state_log(PARAMS.light_client, u64::MAX - 1);
        assert!(check_anchor(&c, Some(&log), &PARAMS).is_ok());

        // block_height + K == u64::MAX exactly: still not exceeded.
        let log = new_state_log(PARAMS.light_client, u64::MAX - PARAMS.max_lead);
        assert!(check_anchor(&c, Some(&log), &PARAMS).is_ok());

        // block_height + K == u64::MAX - 1: u64::MAX is one over.
        let log = new_state_log(PARAMS.light_client, u64::MAX - PARAMS.max_lead - 1);
        assert_eq!(
            check_anchor(&c, Some(&log), &PARAMS),
            Err(Invalid::BlockTooFarAhead)
        );
    }

    // Rule 6.

    #[test]
    fn no_such_transaction() {
        let txs: Vec<Vec<u8>> = vec![vec![0xa0], vec![0xa1, 0xa1], vec![0xa2]];
        let mut c = commitment(PARAMS.first_block, 1_000);

        c.position = 2;
        assert_eq!(select_frame(&c, &txs), Ok(&[0xa2][..]));
        c.position = 1;
        assert_eq!(select_frame(&c, &txs), Ok(&[0xa1, 0xa1][..]));
        c.position = 3;
        assert_eq!(select_frame(&c, &txs), Err(Invalid::NoSuchTransaction));
        c.position = u32::MAX;
        assert_eq!(select_frame(&c, &txs), Err(Invalid::NoSuchTransaction));
    }

    #[test]
    fn absent_namespace_has_no_transactions() {
        let none: [&[u8]; 0] = [];
        let c = commitment(PARAMS.first_block, 1_000);
        assert_eq!(select_frame(&c, &none), Err(Invalid::NoSuchTransaction));
    }
}
