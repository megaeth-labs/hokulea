//! Per-network parameters of the validity rules.

use alloy_primitives::{address, Address};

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
}

impl Params {
    /// Espresso mainnet.
    ///
    /// - `max_lead` (K): the worst light-client staleness measured on mainnet was
    ///   8.06 h at 2.33 Espresso blocks/s, about 67_600 blocks; 150_000 leaves more
    ///   than 2x headroom.
    /// - `max_anchor_age` (W): 7_200 L1 blocks, 24 h at 12 s slots. A writer anchors to
    ///   the newest `NewState` at L1 finality and refuses one older than `W / 2`; the
    ///   longest gap between mainnet light-client updates measured was 2_395 L1 blocks
    ///   (7.99 h), so `W / 2` covers that gap plus finality lag and leaves the other half
    ///   for the batcher to land the commitment.
    /// - `first_block`: the first header committed with AvidmGf2 (VID V2).
    pub const MAINNET: Self = Self {
        light_client: address!("95Ca91Cea73239b15E5D2e5A74d02d6b5E0ae458"),
        max_lead: 150_000,
        max_anchor_age: 7_200,
        first_block: 22_949_746,
    };

    /// Espresso Decaf testnet.
    ///
    /// - `max_lead` (K): light-client staleness measured on Decaf was about 1 h at
    ///   1.90 Espresso blocks/s, about 6_840 blocks; 20_000 leaves about 3x headroom.
    /// - `max_anchor_age` (W): 7_200 L1 blocks, 24 h at 12 s slots, as on mainnet; Decaf's
    ///   light client updates at least hourly.
    /// - `first_block`: the first header committed with AvidmGf2 (VID V2).
    pub const DECAF: Self = Self {
        light_client: address!("303872BB82a191771321d4828888920100d0b3e4"),
        max_lead: 20_000,
        max_anchor_age: 7_200,
        first_block: 12_424_082,
    };
}
