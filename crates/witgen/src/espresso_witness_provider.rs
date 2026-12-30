//! Host-side Espresso evidence: fetched, verified as the zkVM will verify it, and recorded in
//! derivation order for [PreloadedEspressoInclusionProvider].
//!
//! [PreloadedEspressoInclusionProvider]: hokulea_proof::preloaded_espresso_provider::PreloadedEspressoInclusionProvider

use async_trait::async_trait;
use core::fmt::Display;
use core::marker::PhantomData;
use hokulea_eigenda::{EspressoInclusionProvider, HokuleaErrorKind};
use hokulea_espresso_da::{Anchor, EspressoDaCommitment, NewState};
use hokulea_proof::espresso_witness::{EspressoInclusionWitness, EspressoProofVerifier};
use std::sync::{Arc, Mutex};

/// Fetches the evidence for an Espresso commitment from outside the zkVM, for example from an
/// Espresso query service and an L1 node. Implemented by the integrator.
#[async_trait]
pub trait EspressoWitnessFetcher {
    /// The error type for the [EspressoWitnessFetcher].
    type Error: Display + ToString + Into<HokuleaErrorKind>;

    /// The evidence for `c`: a covering light-client state as in
    /// [EspressoInclusionProvider::coverage], with the proofs of `c`'s namespace against it.
    async fn fetch(
        &mut self,
        c: &EspressoDaCommitment,
    ) -> Result<EspressoInclusionWitness, Self::Error>;
}

/// The default for how many witnesses in a row may fail verification for one commitment
/// before [RecordingEspressoInclusionProvider] gives up on it; see
/// [with_max_rejections](RecordingEspressoInclusionProvider::with_max_rejections).
pub const MAX_CONSECUTIVE_REJECTIONS: u32 = 3;

/// Why [RecordingEspressoInclusionProvider] cannot serve evidence.
#[derive(Debug, thiserror::Error)]
pub enum RecordingEspressoError<E> {
    /// The fetcher failed.
    #[error("Espresso witness fetch failed: {0}")]
    Fetch(E),
    /// The fetched witness does not verify. The source is untrusted, so the commitment is
    /// retried, as the alt-DA server retries it, until [RejectedRepeatedly](Self::RejectedRepeatedly).
    #[error("fetched Espresso witness does not verify: {0}")]
    Rejected(String),
    /// The last `count` witnesses fetched for the commitment did not verify. The L1 head is
    /// fixed, so retrying would loop forever.
    #[error("{count} fetched Espresso witnesses in a row do not verify, the last: {reason}")]
    RejectedRepeatedly {
        /// How many witnesses in a row failed.
        count: u32,
        /// Why the last one failed.
        reason: String,
    },
    /// Transactions were requested without a coverage request for the same commitment.
    #[error("Espresso transactions requested for {0:?} without its coverage")]
    NoCoverage(EspressoDaCommitment),
}

impl<E: Display + Into<HokuleaErrorKind>> From<RecordingEspressoError<E>> for HokuleaErrorKind {
    fn from(e: RecordingEspressoError<E>) -> Self {
        match e {
            RecordingEspressoError::Fetch(e) => e.into(),
            RecordingEspressoError::Rejected(_) => HokuleaErrorKind::Temporary(e.to_string()),
            RecordingEspressoError::RejectedRepeatedly { .. }
            | RecordingEspressoError::NoCoverage(_) => HokuleaErrorKind::Critical(e.to_string()),
        }
    }
}

/// An [EspressoInclusionProvider] for the host: `coverage` fetches a witness, `transactions`
/// verifies it with `V`, the verifier the zkVM runs, and records it in
/// [witnesses](Self::witnesses). Only witnesses that verified are recorded, in the order
/// derivation consumed them. Like
/// [OracleEigenDAPreimageProviderWithPreimage](crate::witness_provider::OracleEigenDAPreimageProviderWithPreimage),
/// it is only intended to be used outside FPVM or ZKVM.
#[derive(Debug, Clone)]
pub struct RecordingEspressoInclusionProvider<F, V> {
    /// Fetches the evidence.
    pub fetcher: F,
    /// The recorded witnesses, in derivation order.
    pub witnesses: Arc<Mutex<Vec<EspressoInclusionWitness>>>,
    /// The witness the last `coverage` call fetched.
    pending: Option<EspressoInclusionWitness>,
    /// The commitment whose last witnesses failed verification, and how many in a row.
    rejections: Option<(EspressoDaCommitment, u32)>,
    /// How many witnesses in a row may fail verification before the commitment is critical.
    max_rejections: u32,
    _verifier: PhantomData<fn() -> V>,
}

impl<F, V> RecordingEspressoInclusionProvider<F, V> {
    /// A provider recording into `witnesses`.
    pub fn new(fetcher: F, witnesses: Arc<Mutex<Vec<EspressoInclusionWitness>>>) -> Self {
        Self {
            fetcher,
            witnesses,
            pending: None,
            rejections: None,
            max_rejections: MAX_CONSECUTIVE_REJECTIONS,
            _verifier: PhantomData,
        }
    }

    /// Gives up on a commitment after `max` witnesses in a row fail verification instead of
    /// [MAX_CONSECUTIVE_REJECTIONS]. `0` is treated as `1`.
    pub fn with_max_rejections(mut self, max: u32) -> Self {
        self.max_rejections = max.max(1);
        self
    }
}

#[async_trait]
impl<F, V> EspressoInclusionProvider for RecordingEspressoInclusionProvider<F, V>
where
    F: EspressoWitnessFetcher + Send,
    F::Error: Send,
    V: EspressoProofVerifier,
{
    type Error = RecordingEspressoError<F::Error>;

    async fn coverage(&mut self, c: &EspressoDaCommitment) -> Result<Anchor, Self::Error> {
        let witness = self
            .fetcher
            .fetch(c)
            .await
            .map_err(RecordingEspressoError::Fetch)?;
        let coverage = witness.coverage;
        self.pending = Some(witness);
        Ok(coverage)
    }

    async fn transactions(
        &mut self,
        c: &EspressoDaCommitment,
        coverage: &NewState,
    ) -> Result<Vec<Vec<u8>>, Self::Error> {
        let Some(witness) = self
            .pending
            .take()
            .filter(|witness| witness.commitment == c.encode())
        else {
            return Err(RecordingEspressoError::NoCoverage(*c));
        };
        match V::verify(&witness, c, coverage) {
            Ok(txs) => {
                self.rejections = None;
                self.witnesses.lock().unwrap().push(witness);
                Ok(txs)
            }
            Err(reason) => {
                let count = match self.rejections {
                    Some((rejected, count)) if rejected == *c => count + 1,
                    _ => 1,
                };
                self.rejections = Some((*c, count));
                if count >= self.max_rejections {
                    return Err(RecordingEspressoError::RejectedRepeatedly { count, reason });
                }
                Err(RecordingEspressoError::Rejected(reason))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;
    use hokulea_proof::preloaded_espresso_provider::PreloadedEspressoInclusionProvider;

    const COVERING: NewState = NewState {
        view: 12,
        block_height: 10_500,
        block_comm_root: U256::from_limbs([43, 0, 0, 0]),
    };
    const COVERAGE: Anchor = Anchor {
        l1_block: 2_010,
        log_index: 1,
    };

    /// Accepts a witness whose header proof is non-empty and returns its namespace proof as the
    /// single transaction.
    #[derive(Debug, Clone)]
    struct ProofVerifier;

    impl EspressoProofVerifier for ProofVerifier {
        fn verify(
            witness: &EspressoInclusionWitness,
            _: &EspressoDaCommitment,
            _: &NewState,
        ) -> Result<Vec<Vec<u8>>, String> {
            if witness.header_proof.is_empty() {
                return Err("empty header proof".to_string());
            }
            Ok(vec![witness.namespace_proof.clone()])
        }
    }

    /// Serves one witness per commitment; the first `bad` fetches carry no header proof.
    #[derive(Debug, Clone)]
    struct Fetcher {
        bad: usize,
    }

    #[async_trait]
    impl EspressoWitnessFetcher for Fetcher {
        type Error = HokuleaErrorKind;

        async fn fetch(
            &mut self,
            c: &EspressoDaCommitment,
        ) -> Result<EspressoInclusionWitness, HokuleaErrorKind> {
            let header_proof = if self.bad > 0 {
                self.bad -= 1;
                vec![]
            } else {
                vec![0xee]
            };
            Ok(EspressoInclusionWitness {
                commitment: c.encode().to_vec(),
                coverage: COVERAGE,
                lc_bmt_root: vec![0x01],
                header_proof,
                namespace_proof: c.espresso_block.to_be_bytes().to_vec(),
            })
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

    /// The recorded witnesses replay in the zkVM to the transactions the host derived.
    #[tokio::test]
    async fn records_verified_witnesses_that_replay() {
        let witnesses = Arc::new(Mutex::new(Vec::new()));
        let mut host = RecordingEspressoInclusionProvider::<_, ProofVerifier>::new(
            Fetcher { bad: 1 },
            witnesses.clone(),
        );
        let (first, second) = (commitment(10_200), commitment(10_201));

        // A witness that does not verify is retried, not recorded.
        assert_eq!(host.coverage(&first).await.unwrap(), COVERAGE);
        let err = host.transactions(&first, &COVERING).await.unwrap_err();
        assert!(matches!(
            HokuleaErrorKind::from(err),
            HokuleaErrorKind::Temporary(_)
        ));
        assert!(witnesses.lock().unwrap().is_empty());

        let mut derived = Vec::new();
        for c in [first, second] {
            host.coverage(&c).await.unwrap();
            derived.push(host.transactions(&c, &COVERING).await.unwrap());
        }
        // Transactions without a coverage request are a caller bug.
        let err = host.transactions(&second, &COVERING).await.unwrap_err();
        assert!(matches!(
            HokuleaErrorKind::from(err),
            HokuleaErrorKind::Critical(_)
        ));

        let recorded = witnesses.lock().unwrap().clone();
        let mut guest = PreloadedEspressoInclusionProvider::<ProofVerifier>::new(recorded);
        for (c, txs) in [first, second].iter().zip(derived) {
            assert_eq!(guest.coverage(c).await.unwrap(), COVERAGE);
            assert_eq!(guest.transactions(c, &COVERING).await.unwrap(), txs);
        }
    }

    type Host = RecordingEspressoInclusionProvider<Fetcher, ProofVerifier>;

    /// Fetches a witness for `c` and verifies it, returning the error kind on failure.
    async fn derive(host: &mut Host, c: &EspressoDaCommitment) -> Result<(), HokuleaErrorKind> {
        host.coverage(c).await.unwrap();
        host.transactions(c, &COVERING)
            .await
            .map(drop)
            .map_err(HokuleaErrorKind::from)
    }

    fn is_temporary(result: Result<(), HokuleaErrorKind>) -> bool {
        matches!(result, Err(HokuleaErrorKind::Temporary(_)))
    }

    fn is_critical(result: Result<(), HokuleaErrorKind>) -> bool {
        matches!(result, Err(HokuleaErrorKind::Critical(_)))
    }

    /// A commitment whose witnesses keep failing is retried up to the bound, then halts
    /// derivation instead of retrying forever.
    #[tokio::test]
    async fn repeated_rejections_become_critical() {
        let mut host = Host::new(Fetcher { bad: usize::MAX }, Default::default());
        let c = commitment(10_200);
        for _ in 1..MAX_CONSECUTIVE_REJECTIONS {
            assert!(is_temporary(derive(&mut host, &c).await));
        }
        assert!(is_critical(derive(&mut host, &c).await));
    }

    /// The bound is configurable; `0` behaves as `1`.
    #[tokio::test]
    async fn rejection_bound_is_configurable() {
        let c = commitment(10_200);
        let mut host =
            Host::new(Fetcher { bad: usize::MAX }, Default::default()).with_max_rejections(5);
        for _ in 1..5 {
            assert!(is_temporary(derive(&mut host, &c).await));
        }
        assert!(is_critical(derive(&mut host, &c).await));

        let mut host =
            Host::new(Fetcher { bad: usize::MAX }, Default::default()).with_max_rejections(0);
        assert!(is_critical(derive(&mut host, &c).await));
    }

    /// The count is per commitment and restarts after a witness verifies.
    #[tokio::test]
    async fn rejection_count_resets() {
        let mut host = Host::new(Fetcher { bad: usize::MAX }, Default::default());
        let (first, second) = (commitment(10_200), commitment(10_201));
        for _ in 1..MAX_CONSECUTIVE_REJECTIONS {
            assert!(is_temporary(derive(&mut host, &first).await));
        }
        // Another commitment in between restarts the count of both.
        assert!(is_temporary(derive(&mut host, &second).await));
        for _ in 1..MAX_CONSECUTIVE_REJECTIONS {
            assert!(is_temporary(derive(&mut host, &first).await));
        }

        // A verified witness restarts the count.
        host.fetcher.bad = 0;
        derive(&mut host, &first).await.unwrap();
        host.fetcher.bad = usize::MAX;
        for _ in 1..MAX_CONSECUTIVE_REJECTIONS {
            assert!(is_temporary(derive(&mut host, &first).await));
        }
        assert!(is_critical(derive(&mut host, &first).await));
    }
}
