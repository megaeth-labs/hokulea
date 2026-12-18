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

/// Why [RecordingEspressoInclusionProvider] cannot serve evidence.
#[derive(Debug, thiserror::Error)]
pub enum RecordingEspressoError<E> {
    /// The fetcher failed.
    #[error("Espresso witness fetch failed: {0}")]
    Fetch(E),
    /// The fetched witness does not verify. The source is untrusted, so the commitment is
    /// retried, as the alt-DA server retries it.
    #[error("fetched Espresso witness does not verify: {0}")]
    Rejected(String),
    /// Transactions were requested without a coverage request for the same commitment.
    #[error("Espresso transactions requested for {0:?} without its coverage")]
    NoCoverage(EspressoDaCommitment),
}

impl<E: Display + Into<HokuleaErrorKind>> From<RecordingEspressoError<E>> for HokuleaErrorKind {
    fn from(e: RecordingEspressoError<E>) -> Self {
        match e {
            RecordingEspressoError::Fetch(e) => e.into(),
            RecordingEspressoError::Rejected(_) => HokuleaErrorKind::Temporary(e.to_string()),
            RecordingEspressoError::NoCoverage(_) => HokuleaErrorKind::Critical(e.to_string()),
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
    _verifier: PhantomData<fn() -> V>,
}

impl<F, V> RecordingEspressoInclusionProvider<F, V> {
    /// A provider recording into `witnesses`.
    pub fn new(fetcher: F, witnesses: Arc<Mutex<Vec<EspressoInclusionWitness>>>) -> Self {
        Self {
            fetcher,
            witnesses,
            pending: None,
            _verifier: PhantomData,
        }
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
        let txs = V::verify(&witness, c, coverage).map_err(RecordingEspressoError::Rejected)?;
        self.witnesses.lock().unwrap().push(witness);
        Ok(txs)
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
}
