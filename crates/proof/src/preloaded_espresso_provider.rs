//! Replays recorded [EspressoInclusionWitness]es in the zkVM.

use crate::espresso_witness::{EspressoInclusionWitness, EspressoProofVerifier};
use alloc::{boxed::Box, string::String, string::ToString, vec::Vec};
use alloy_primitives::Bytes;
use async_trait::async_trait;
use core::marker::PhantomData;
use hokulea_eigenda::{EspressoInclusionProvider, HokuleaErrorKind};
use hokulea_espresso_da::{Anchor, EspressoDaCommitment, NewState};

/// Why the recorded witnesses cannot serve the evidence derivation asks for. The witnesses are
/// fixed, so no variant can be retried.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PreloadedEspressoError {
    /// Derivation asked for more evidence than was recorded.
    #[error("no recorded Espresso witness left for {0:?}")]
    Exhausted(EspressoDaCommitment),
    /// The next recorded witness belongs to another commitment.
    #[error(
        "Espresso evidence requested for {requested:?}, but the next witness is for {recorded}"
    )]
    CommitmentMismatch {
        /// The commitment derivation resolves.
        requested: EspressoDaCommitment,
        /// The commitment body the next witness was recorded for.
        recorded: Bytes,
    },
    /// The verifier rejected the witness.
    #[error("Espresso witness does not verify: {0}")]
    Rejected(String),
}

impl From<PreloadedEspressoError> for HokuleaErrorKind {
    fn from(e: PreloadedEspressoError) -> Self {
        HokuleaErrorKind::Critical(e.to_string())
    }
}

/// An [EspressoInclusionProvider] over witnesses recorded in derivation order, each checked
/// against the commitment derivation resolves and verified by `V`.
///
/// `coverage` reads the next witness without consuming it and `transactions` consumes it, so a
/// temporary L1 error between the two retries against the same witness.
#[derive(Debug, Clone)]
pub struct PreloadedEspressoInclusionProvider<V> {
    /// Recorded witnesses, last recorded first, so `pop` yields them in recording order.
    entries: Vec<EspressoInclusionWitness>,
    _verifier: PhantomData<fn() -> V>,
}

impl<V> PreloadedEspressoInclusionProvider<V> {
    /// A provider replaying `witnesses` in order.
    pub fn new(mut witnesses: Vec<EspressoInclusionWitness>) -> Self {
        witnesses.reverse();
        Self {
            entries: witnesses,
            _verifier: PhantomData,
        }
    }

    /// The next witness, if it was recorded for `c`.
    fn next_for(
        &self,
        c: &EspressoDaCommitment,
    ) -> Result<&EspressoInclusionWitness, PreloadedEspressoError> {
        let witness = self
            .entries
            .last()
            .ok_or(PreloadedEspressoError::Exhausted(*c))?;
        if witness.commitment != c.encode() {
            return Err(PreloadedEspressoError::CommitmentMismatch {
                requested: *c,
                recorded: Bytes::copy_from_slice(&witness.commitment),
            });
        }
        Ok(witness)
    }
}

#[async_trait]
impl<V: EspressoProofVerifier> EspressoInclusionProvider for PreloadedEspressoInclusionProvider<V> {
    type Error = PreloadedEspressoError;

    async fn coverage(&mut self, c: &EspressoDaCommitment) -> Result<Anchor, Self::Error> {
        Ok(self.next_for(c)?.coverage)
    }

    async fn transactions(
        &mut self,
        c: &EspressoDaCommitment,
        coverage: &NewState,
    ) -> Result<Vec<Vec<u8>>, Self::Error> {
        self.next_for(c)?;
        let Some(witness) = self.entries.pop() else {
            return Err(PreloadedEspressoError::Exhausted(*c));
        };
        V::verify(&witness, c, coverage).map_err(PreloadedEspressoError::Rejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloy_primitives::U256;

    const COVERING: NewState = NewState {
        view: 12,
        block_height: 10_500,
        block_comm_root: U256::from_limbs([43, 0, 0, 0]),
    };

    /// Marks a witness the [StubVerifier] accepts.
    const ACCEPT: u8 = 0xac;

    /// A stub that verifies nothing: it accepts a witness whose header proof is the single
    /// byte [ACCEPT] and returns its namespace proof as the single transaction.
    #[derive(Debug, Clone)]
    struct StubVerifier;

    impl EspressoProofVerifier for StubVerifier {
        fn verify(
            witness: &EspressoInclusionWitness,
            _: &EspressoDaCommitment,
            _: &NewState,
        ) -> Result<Vec<Vec<u8>>, String> {
            if witness.header_proof != [ACCEPT] {
                return Err("witness is not marked as accepted".to_string());
            }
            Ok(vec![witness.namespace_proof.clone()])
        }
    }

    fn commitment(espresso_block: u64) -> EspressoDaCommitment {
        EspressoDaCommitment {
            espresso_block,
            namespace: 33_139,
            position: 0,
            anchor: Anchor {
                l1_block: 2_000,
                log_index: 3,
            },
        }
    }

    fn witness(c: &EspressoDaCommitment, tx: &[u8]) -> EspressoInclusionWitness {
        EspressoInclusionWitness {
            commitment: c.encode().to_vec(),
            coverage: Anchor {
                l1_block: 2_010,
                log_index: 1,
            },
            lc_bmt_root: vec![0xbb],
            header_proof: vec![ACCEPT],
            namespace_proof: tx.to_vec(),
        }
    }

    #[tokio::test]
    async fn replays_witnesses_in_order_then_runs_out() {
        let (first, second) = (commitment(10_200), commitment(10_201));
        let mut provider = PreloadedEspressoInclusionProvider::<StubVerifier>::new(vec![
            witness(&first, b"first"),
            witness(&second, b"second"),
        ]);

        for (c, tx) in [(first, b"first".as_slice()), (second, b"second")] {
            // Coverage does not consume the witness: a retry reads it again.
            assert_eq!(provider.coverage(&c).await, Ok(witness(&c, tx).coverage));
            assert_eq!(provider.coverage(&c).await, Ok(witness(&c, tx).coverage));
            assert_eq!(
                provider.transactions(&c, &COVERING).await,
                Ok(vec![tx.to_vec()])
            );
        }
        assert_eq!(
            provider.coverage(&second).await,
            Err(PreloadedEspressoError::Exhausted(second))
        );
    }

    #[tokio::test]
    async fn refuses_witnesses_out_of_order() {
        let (first, second) = (commitment(10_200), commitment(10_201));
        let mut provider = PreloadedEspressoInclusionProvider::<StubVerifier>::new(vec![
            witness(&first, b"first"),
            witness(&second, b"second"),
        ]);
        let mismatch = PreloadedEspressoError::CommitmentMismatch {
            requested: second,
            recorded: Bytes::copy_from_slice(&first.encode()),
        };

        assert_eq!(provider.coverage(&second).await, Err(mismatch.clone()));
        let err = provider.transactions(&second, &COVERING).await.unwrap_err();
        assert_eq!(err, mismatch);
        assert!(matches!(
            HokuleaErrorKind::from(err),
            HokuleaErrorKind::Critical(_)
        ));
    }

    #[tokio::test]
    async fn verifier_rejection_is_critical() {
        let c = commitment(10_200);
        let rejected = EspressoInclusionWitness {
            header_proof: vec![!ACCEPT],
            ..witness(&c, b"tx")
        };
        let mut provider = PreloadedEspressoInclusionProvider::<StubVerifier>::new(vec![rejected]);

        let err = provider.transactions(&c, &COVERING).await.unwrap_err();
        assert_eq!(
            err,
            PreloadedEspressoError::Rejected("witness is not marked as accepted".to_string())
        );
        assert!(matches!(
            HokuleaErrorKind::from(err),
            HokuleaErrorKind::Critical(_)
        ));
    }
}
