//! [`resolve`]: the single entry point that runs every rule, in order, around the
//! evidence fetches.

use crate::{
    check_anchor, check_commitment, parse, select_frame, Anchor, EspressoDaCommitment, Invalid,
    NewState, Params,
};
use alloc::boxed::Box;
use alloc::vec::Vec;
use alloy_primitives::Log;
use async_trait::async_trait;

/// The outcome of [`resolve`] for one commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The commitment is valid; the committed frame.
    Frame(Vec<u8>),
    /// The commitment must be skipped (op-node HTTP 418, hokulea Discard).
    Skip(Invalid),
}

/// Verified evidence for [`resolve`]: the server fetches it over the network, the
/// guest reads it from its witness.
///
/// Every method returns verified data or `Err`. An `Err` is a retry on the server and a
/// critical error in the guest; [`resolve`] never turns it into [`Verdict::Skip`].
#[async_trait]
pub trait Evidence {
    /// Why evidence could not be produced.
    type Error;

    /// The log at `anchor` in a canonical, FINAL L1 block. `Ok(None)` only when that
    /// verified block has no log at that block-level index. Fetch failures are `Err`.
    async fn anchor_log(&mut self, anchor: Anchor) -> Result<Option<Log>, Self::Error>;

    /// Verified transactions of `c.namespace` in Espresso block `c.espresso_block`, in
    /// namespace order. An absent namespace is an empty `Vec`. Called only after rules
    /// 0-5 passed. `anchored` is the `NewState` the anchor named.
    async fn namespace_transactions(
        &mut self,
        c: &EspressoDaCommitment,
        anchored: &NewState,
    ) -> Result<Vec<Vec<u8>>, Self::Error>;
}

/// Resolves a commitment body to a [`Verdict`], running the rules in their one
/// canonical order; the first failing step decides:
///
/// 1. [`parse`]: rule 0.
/// 2. [`check_commitment`]: rules 1 to 3.
/// 3. [`Evidence::anchor_log`], then [`check_anchor`]: rules 4 and 5.
/// 4. [`Evidence::namespace_transactions`], then [`select_frame`]: rule 6.
///
/// Evidence is only requested once the preceding rules pass, so a commitment that
/// fails a cheap rule costs no I/O.
///
/// Precondition: `body` is a generic commitment body (after the type byte) with
/// `body[0] == LAYER_BYTE`; route with [`is_espresso_body`](crate::is_espresso_body).
/// A body of another layer gets [`parse`]'s handling: a debug assertion fails, and
/// release builds return `Skip(Invalid::Malformed)`.
///
/// An `Err` from `evidence` is returned unchanged, never as [`Verdict::Skip`].
pub async fn resolve<E: Evidence + ?Sized>(
    body: &[u8],
    l1_inclusion: u64,
    params: &Params,
    evidence: &mut E,
) -> Result<Verdict, E::Error> {
    let c = match parse(body) {
        Ok(c) => c,
        Err(invalid) => return Ok(Verdict::Skip(invalid)),
    };
    if let Err(invalid) = check_commitment(&c, l1_inclusion, params) {
        return Ok(Verdict::Skip(invalid));
    }

    let anchor_log = evidence.anchor_log(c.anchor).await?;
    let anchored = match check_anchor(&c, anchor_log.as_ref(), params) {
        Ok(anchored) => anchored,
        Err(invalid) => return Ok(Verdict::Skip(invalid)),
    };

    let txs = evidence.namespace_transactions(&c, &anchored).await?;
    Ok(match select_frame(&c, &txs) {
        Ok(frame) => Verdict::Frame(frame.to_vec()),
        Err(invalid) => Verdict::Skip(invalid),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BODY_LEN, NEW_STATE_TOPIC};
    use alloc::vec;
    use alloy_primitives::{Address, Bytes, LogData, B256, U256};
    use core::num::NonZeroU64;

    const PARAMS: Params = Params {
        light_client: Address::repeat_byte(0x11),
        max_lead: 1_000,
        max_anchor_age: 100,
        first_block: 5_000,
        epoch_height: NonZeroU64::new(3_000).unwrap(),
    };
    const ANCHORED_HEIGHT: u64 = 10_000;
    const L1_INCLUSION: u64 = 2_050;

    const COMMITMENT: EspressoDaCommitment = EspressoDaCommitment {
        espresso_block: 9_000,
        namespace: 33_139,
        position: 1,
        anchor: Anchor {
            l1_block: 2_000,
            log_index: 3,
        },
    };

    const ANCHORED: NewState = NewState {
        view: 9,
        block_height: ANCHORED_HEIGHT,
        block_comm_root: U256::from_limbs([42, 0, 0, 0]),
    };

    #[derive(Debug, PartialEq, Eq)]
    struct MockError(&'static str);

    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        AnchorLog(Anchor),
        NamespaceTransactions(EspressoDaCommitment, NewState),
    }

    /// Serves canned evidence and records every call.
    struct MockEvidence {
        anchor_log: Result<Option<Log>, MockError>,
        txs: Result<Vec<Vec<u8>>, MockError>,
        calls: Vec<Call>,
    }

    #[async_trait]
    impl Evidence for MockEvidence {
        type Error = MockError;

        async fn anchor_log(&mut self, anchor: Anchor) -> Result<Option<Log>, MockError> {
            self.calls.push(Call::AnchorLog(anchor));
            core::mem::replace(
                &mut self.anchor_log,
                Err(MockError("anchor_log called twice")),
            )
        }

        async fn namespace_transactions(
            &mut self,
            c: &EspressoDaCommitment,
            anchored: &NewState,
        ) -> Result<Vec<Vec<u8>>, MockError> {
            self.calls.push(Call::NamespaceTransactions(*c, *anchored));
            core::mem::replace(&mut self.txs, Err(MockError("txs called twice")))
        }
    }

    fn new_state_log(state: &NewState) -> Log {
        Log {
            address: PARAMS.light_client,
            data: LogData::new_unchecked(
                vec![
                    NEW_STATE_TOPIC,
                    B256::left_padding_from(&state.view.to_be_bytes()),
                    B256::left_padding_from(&state.block_height.to_be_bytes()),
                ],
                Bytes::from(state.block_comm_root.to_be_bytes::<32>().to_vec()),
            ),
        }
    }

    fn txs() -> Vec<Vec<u8>> {
        vec![vec![0xa0], vec![0xb1, 0xb2, 0xb3], vec![0xc0]]
    }

    fn honest() -> MockEvidence {
        MockEvidence {
            anchor_log: Ok(Some(new_state_log(&ANCHORED))),
            txs: Ok(txs()),
            calls: Vec::new(),
        }
    }

    const ANCHOR_CALL: Call = Call::AnchorLog(COMMITMENT.anchor);
    const NAMESPACE_CALL: Call = Call::NamespaceTransactions(COMMITMENT, ANCHORED);

    async fn run(
        c: &EspressoDaCommitment,
        l1_inclusion: u64,
        evidence: &mut MockEvidence,
    ) -> Result<Verdict, MockError> {
        resolve(&c.encode(), l1_inclusion, &PARAMS, evidence).await
    }

    #[tokio::test]
    async fn frame_is_tx_at_position() {
        for position in 0..3u32 {
            let c = EspressoDaCommitment {
                position,
                ..COMMITMENT
            };
            let mut evidence = honest();
            let verdict = run(&c, L1_INCLUSION, &mut evidence).await;
            assert_eq!(
                verdict,
                Ok(Verdict::Frame(txs()[position as usize].clone()))
            );
            assert_eq!(
                evidence.calls,
                vec![
                    Call::AnchorLog(c.anchor),
                    Call::NamespaceTransactions(c, ANCHORED)
                ]
            );
        }
    }

    #[tokio::test]
    async fn happy_path_frame() {
        let mut evidence = honest();
        let verdict = run(&COMMITMENT, L1_INCLUSION, &mut evidence).await;
        assert_eq!(verdict, Ok(Verdict::Frame(vec![0xb1, 0xb2, 0xb3])));
        assert_eq!(evidence.calls, vec![ANCHOR_CALL, NAMESPACE_CALL]);
    }

    #[tokio::test]
    async fn malformed_makes_no_evidence_calls() {
        let mut body = COMMITMENT.encode();
        body[1] = 0x02;
        let mut long = [0u8; BODY_LEN + 1];
        long[..BODY_LEN].copy_from_slice(&COMMITMENT.encode());

        for bad in [&body[..], &body[..BODY_LEN - 1], &long[..]] {
            let mut evidence = honest();
            let verdict = resolve(bad, L1_INCLUSION, &PARAMS, &mut evidence).await;
            assert_eq!(verdict, Ok(Verdict::Skip(Invalid::Malformed)));
            assert!(evidence.calls.is_empty());
        }
    }

    #[tokio::test]
    async fn commitment_rules_make_no_evidence_calls() {
        let cases = [
            (
                COMMITMENT,
                COMMITMENT.anchor.l1_block - 1,
                Invalid::AnchorAfterInclusion,
            ),
            (
                COMMITMENT,
                COMMITMENT.anchor.l1_block + PARAMS.max_anchor_age + 1,
                Invalid::AnchorTooOld,
            ),
            (
                EspressoDaCommitment {
                    espresso_block: PARAMS.first_block - 1,
                    ..COMMITMENT
                },
                L1_INCLUSION,
                Invalid::BlockBeforeActivation,
            ),
        ];
        for (c, l1_inclusion, invalid) in cases {
            let mut evidence = honest();
            let verdict = run(&c, l1_inclusion, &mut evidence).await;
            assert_eq!(verdict, Ok(Verdict::Skip(invalid)));
            assert!(evidence.calls.is_empty());
        }
    }

    #[tokio::test]
    async fn anchor_not_new_state_makes_no_namespace_call() {
        let mut foreign = new_state_log(&ANCHORED);
        foreign.address = Address::repeat_byte(0x22);
        for anchor_log in [None, Some(foreign)] {
            let mut evidence = MockEvidence {
                anchor_log: Ok(anchor_log),
                ..honest()
            };
            let verdict = run(&COMMITMENT, L1_INCLUSION, &mut evidence).await;
            assert_eq!(verdict, Ok(Verdict::Skip(Invalid::AnchorNotNewState)));
            assert_eq!(evidence.calls, vec![ANCHOR_CALL]);
        }
    }

    #[tokio::test]
    async fn block_too_far_ahead_makes_no_namespace_call() {
        let c = EspressoDaCommitment {
            espresso_block: ANCHORED_HEIGHT + PARAMS.max_lead + 1,
            ..COMMITMENT
        };
        let mut evidence = honest();
        let verdict = run(&c, L1_INCLUSION, &mut evidence).await;
        assert_eq!(verdict, Ok(Verdict::Skip(Invalid::BlockTooFarAhead)));
        assert_eq!(evidence.calls, vec![Call::AnchorLog(c.anchor)]);
    }

    #[tokio::test]
    async fn no_such_transaction_after_both_calls() {
        for txs in [vec![], txs()[..1].to_vec()] {
            let mut evidence = MockEvidence {
                txs: Ok(txs),
                ..honest()
            };
            let verdict = run(&COMMITMENT, L1_INCLUSION, &mut evidence).await;
            assert_eq!(verdict, Ok(Verdict::Skip(Invalid::NoSuchTransaction)));
            assert_eq!(evidence.calls, vec![ANCHOR_CALL, NAMESPACE_CALL]);
        }
    }

    #[tokio::test]
    async fn anchor_log_error_propagates() {
        let mut evidence = MockEvidence {
            anchor_log: Err(MockError("l1 down")),
            ..honest()
        };
        let verdict = run(&COMMITMENT, L1_INCLUSION, &mut evidence).await;
        assert_eq!(verdict, Err(MockError("l1 down")));
        assert_eq!(evidence.calls, vec![ANCHOR_CALL]);
    }

    #[tokio::test]
    async fn namespace_transactions_error_propagates() {
        let mut evidence = MockEvidence {
            txs: Err(MockError("espresso down")),
            ..honest()
        };
        let verdict = run(&COMMITMENT, L1_INCLUSION, &mut evidence).await;
        assert_eq!(verdict, Err(MockError("espresso down")));
        assert_eq!(evidence.calls, vec![ANCHOR_CALL, NAMESPACE_CALL]);
    }

    #[test]
    fn resolve_future_is_send() {
        fn assert_send<T: Send>(_: T) {}
        let mut evidence = honest();
        assert_send(resolve(&[], 0, &PARAMS, &mut evidence));
    }
}
