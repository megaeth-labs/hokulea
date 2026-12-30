//! Per-network parameters of the validity rules.

use alloy_primitives::{address, Address};
use core::num::NonZeroU64;

/// Parameters of the validity rules for one Espresso network.
///
/// Mainnet and Decaf have presets; devnets construct the struct directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Params {
    /// The Espresso light-client contract on L1 that emits `NewState`.
    pub light_client: Address,
    /// `K`: how many Espresso blocks a commitment may lead the anchored light-client
    /// state by.
    pub max_lead: u64,
    /// `W`: how many L1 blocks the anchor may precede the L1 block that includes the
    /// commitment.
    pub max_anchor_age: u64,
    /// The lowest Espresso block a commitment may name.
    pub first_block: u64,
    /// The number of Espresso blocks in an epoch, `blocksPerEpoch()` of the light client.
    pub epoch_height: NonZeroU64,
}

impl Params {
    /// Espresso mainnet.
    ///
    /// Both bounds are set loose: they only have to reject what an honest writer never
    /// produces, and a too-tight bound turns a light-client delay into a stalled batcher.
    ///
    /// - `max_lead` (K): the largest honest lead measured over 180 days was 73_260
    ///   Espresso blocks (one 8 h light-client cycle at up to 2.4 blocks/s); 300_000 is
    ///   about 4x that, or about 35 h of light-client stall at today's rate. It is also
    ///   how long a compromised batcher key can stall derivation.
    /// - `max_anchor_age` (W): 50_400 L1 blocks, 7 days at 12 s slots. A writer anchors
    ///   to the newest `NewState` it trusts as final and refuses one older than its own,
    ///   tighter, configured bound; the longest gap between mainnet light-client updates
    ///   measured was 2_395 L1 blocks (7.99 h). W bounds how far back the proof walks L1.
    /// - `first_block`: the first header committed with AvidmGf2 (VID V2).
    pub const MAINNET: Self = Self {
        light_client: address!("95Ca91Cea73239b15E5D2e5A74d02d6b5E0ae458"),
        max_lead: 300_000,
        max_anchor_age: 50_400,
        first_block: 22_949_746,
        epoch_height: NonZeroU64::new(40_000).unwrap(),
    };

    /// Espresso Decaf testnet.
    ///
    /// - `max_lead` (K): the largest honest lead measured over 180 days outside one 24 h
    ///   testnet light-client outage was 10_335 Espresso blocks (hourly cycles at up to
    ///   2.1 blocks/s); 40_000 is about 4x that. Riding out that outage (102_115) would
    ///   need a larger K; honest PUTs answer 503 while the light client is that far behind.
    /// - `max_anchor_age` (W): 50_400 L1 blocks, 7 days at 12 s slots, as on mainnet.
    /// - `first_block`: the first header committed with AvidmGf2 (VID V2).
    pub const DECAF: Self = Self {
        light_client: address!("303872BB82a191771321d4828888920100d0b3e4"),
        max_lead: 40_000,
        max_anchor_age: 50_400,
        first_block: 12_424_082,
        epoch_height: NonZeroU64::new(3_000).unwrap(),
    };
}
