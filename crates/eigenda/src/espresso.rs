//! Espresso DA (alt-DA generic commitment, layer byte `0x45`) for [EigenDADataSource]:
//! the integrator's [EspressoInclusionProvider] and the evidence hokulea reads from L1.
//!
//! The verdict comes from [hokulea_espresso_da::resolve], the rules the alt-DA server also
//! runs, so derivation skips exactly the commitments op-node skips. Evidence that cannot be
//! produced or does not verify is never a skip: it is a retry when temporary and a halt
//! otherwise.
//!
//! [EigenDADataSource]: crate::EigenDADataSource

use crate::HokuleaErrorKind;
use alloc::{boxed::Box, format, string::ToString, vec::Vec};
use alloy_primitives::{Address, Log};
use async_trait::async_trait;
use core::fmt::Display;
use core::num::NonZeroU64;
use hokulea_espresso_da::{Anchor, EspressoDaCommitment, Evidence, NewState, Params};
use kona_derive::{ChainProvider, PipelineErrorKind};

/// Supplies the Espresso evidence hokulea cannot read from L1: where a light-client state
/// that covers a commitment's Espresso block is, and the namespace transactions proven
/// against it.
#[async_trait]
pub trait EspressoInclusionProvider {
    /// The error type for the [EspressoInclusionProvider]. A temporary error retries the
    /// same commitment; any other error halts derivation. No error ever skips a commitment.
    type Error: Display + ToString + Into<HokuleaErrorKind>;

    /// The location of a light-client `NewState` log, at or below the L1 head, whose
    /// `block_height` is greater than `c.espresso_block` and is not an epoch root
    /// ([`NewState::is_epoch_root`]). Hokulea reads the log from L1 and halts if it is not
    /// such a log, so an honest provider never returns one that is not.
    async fn coverage(&mut self, c: &EspressoDaCommitment) -> Result<Anchor, Self::Error>;

    /// The transactions of namespace `c.namespace` in Espresso block `c.espresso_block`, in
    /// namespace order, VERIFIED against `coverage`: the Espresso header is proven against
    /// `coverage.block_comm_root` at `coverage.block_height`, and the namespace transactions
    /// against that header. A namespace absent from the block is an empty `Vec`.
    ///
    /// Return `Err` for evidence that does not verify, never a partial or empty list:
    /// derivation skips the commitment when the position is out of range.
    async fn transactions(
        &mut self,
        c: &EspressoDaCommitment,
        coverage: &NewState,
    ) -> Result<Vec<Vec<u8>>, Self::Error>;
}

/// Espresso DA configuration of an [EigenDADataSource](crate::EigenDADataSource). Without
/// it, Espresso commitments are dropped.
#[derive(Debug, Clone)]
pub struct EspressoDa<P> {
    /// The network's validity-rule parameters.
    pub params: Params,
    /// The Unix timestamp in seconds from which Espresso commitments are resolved. One included
    /// in an L1 block with an earlier timestamp is dropped.
    pub activation_time: u64,
    /// Supplies the evidence hokulea cannot read from L1.
    pub inclusion: P,
}

/// The inclusion provider of a data source without Espresso DA. It has no values, so such a
/// source never holds an [EspressoDa].
#[derive(Debug, Clone, Copy)]
pub enum NoEspresso {}

#[async_trait]
impl EspressoInclusionProvider for NoEspresso {
    type Error = HokuleaErrorKind;

    async fn coverage(&mut self, _: &EspressoDaCommitment) -> Result<Anchor, Self::Error> {
        match *self {}
    }

    async fn transactions(
        &mut self,
        _: &EspressoDaCommitment,
        _: &NewState,
    ) -> Result<Vec<Vec<u8>>, Self::Error> {
        match *self {}
    }
}

/// [Evidence] for [hokulea_espresso_da::resolve]: logs read from the derivation's L1 chain
/// provider, and namespace transactions from the integrator.
pub(crate) struct L1Evidence<'a, C, P> {
    pub(crate) l1: &'a mut C,
    pub(crate) inclusion: &'a mut P,
    pub(crate) light_client: Address,
    pub(crate) epoch_height: NonZeroU64,
}

impl<C, P> L1Evidence<'_, C, P>
where
    C: ChainProvider + Send,
{
    /// The log at `at` in a block of the chain provider, which verifies the blocks it serves.
    /// `None` only when that block has no log at the block-level index.
    async fn log_at(&mut self, at: Anchor) -> Result<Option<Log>, HokuleaErrorKind> {
        let block = self
            .l1
            .block_info_by_number(at.l1_block)
            .await
            .map_err(l1_error)?;
        let receipts = self
            .l1
            .receipts_by_hash(block.hash)
            .await
            .map_err(l1_error)?;
        let Ok(log_index) = usize::try_from(at.log_index) else {
            return Ok(None);
        };
        Ok(receipts
            .into_iter()
            .flat_map(|receipt| receipt.logs)
            .nth(log_index))
    }
}

#[async_trait]
impl<C, P> Evidence for L1Evidence<'_, C, P>
where
    C: ChainProvider + Send,
    P: EspressoInclusionProvider + Send,
{
    type Error = HokuleaErrorKind;

    async fn anchor_log(&mut self, anchor: Anchor) -> Result<Option<Log>, HokuleaErrorKind> {
        self.log_at(anchor).await
    }

    async fn namespace_transactions(
        &mut self,
        c: &EspressoDaCommitment,
        _anchored: &NewState,
    ) -> Result<Vec<Vec<u8>>, HokuleaErrorKind> {
        // Step 1: the integrator names a light-client state that covers the block.
        let coverage = self.inclusion.coverage(c).await.map_err(Into::into)?;

        // Step 2: read that state from L1 ourselves, so the integrator's proofs are checked
        // against a root the chain committed to, not one it chose.
        let log = self.log_at(coverage).await?;
        let Some(state) = log
            .as_ref()
            .and_then(|log| NewState::from_log(log, self.light_client))
        else {
            return Err(HokuleaErrorKind::Critical(format!(
                "Espresso coverage {coverage:?} is not a light-client NewState log"
            )));
        };
        // The block Merkle tree at height h holds blocks 0..h.
        if state.block_height <= c.espresso_block {
            return Err(HokuleaErrorKind::Critical(format!(
                "Espresso coverage {coverage:?} at height {} does not cover block {}",
                state.block_height, c.espresso_block
            )));
        }
        // Espresso validators sign an epoch-root state before its block is final.
        if state.is_epoch_root(self.epoch_height) {
            return Err(HokuleaErrorKind::Critical(format!(
                "Espresso coverage {coverage:?} at height {} is an epoch root",
                state.block_height
            )));
        }

        // Step 3: the namespace transactions, verified against that state.
        self.inclusion
            .transactions(c, &state)
            .await
            .map_err(Into::into)
    }
}

/// Classifies an L1 chain provider error as kona does: temporary stays temporary. A reset is
/// not an evidence outcome, so it halts.
fn l1_error(e: impl Into<PipelineErrorKind>) -> HokuleaErrorKind {
    match e.into() {
        PipelineErrorKind::Temporary(e) => HokuleaErrorKind::Temporary(e.to_string()),
        PipelineErrorKind::Critical(e) => HokuleaErrorKind::Critical(e.to_string()),
        PipelineErrorKind::Reset(e) => HokuleaErrorKind::Critical(e.to_string()),
    }
}
