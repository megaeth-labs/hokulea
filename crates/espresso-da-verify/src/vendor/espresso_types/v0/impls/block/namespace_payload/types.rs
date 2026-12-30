// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/impls/block/namespace_payload/types.rs`.
//
// Kept: the range and parsing types that `NsPayload::export_all_txs` reads with.
// Removed: `NumTxs::in_bounds`, the serde impls and `to_payload_bytes` of
// `NumTxsUnchecked`, `TxTableEntries` and `TxIndex`, `NsPayloadBuilder`, the module docs
// (the binary format of a namespace payload) and the tests.

use std::ops::Range;

use crate::vendor::espresso_types::{
    v0::{
        impls::block::uint_bytes::usize_from_bytes,
        traits::{FromNsPayloadBytes, NsPayloadBytesRange},
    },
    NsPayloadByteLen, NumTxs, NumTxsRange, NumTxsUnchecked, TxIndex, TxIter, TxPayload,
    TxPayloadRange, TxTableEntries, TxTableEntriesRange, NUM_TXS_BYTE_LEN, TX_OFFSET_BYTE_LEN,
};

impl NumTxs {
    /// Returns the minimum of:
    /// - `num_txs`
    /// - The maximum number of tx table entries that could fit in a namespace
    ///   whose byte length is `byte_len`.
    pub fn new(num_txs: &NumTxsUnchecked, byte_len: &NsPayloadByteLen) -> Self {
        Self(std::cmp::min(
            // Number of txs declared in the tx table
            num_txs.0,
            // Max number of tx table entries that could fit in the namespace payload
            byte_len.0.saturating_sub(NUM_TXS_BYTE_LEN) / TX_OFFSET_BYTE_LEN,
        ))
    }
}

impl NsPayloadByteLen {
    // TODO restrict visibility?
    pub fn from_usize(n: usize) -> Self {
        Self(n)
    }
}

impl FromNsPayloadBytes<'_> for NumTxsUnchecked {
    fn from_payload_bytes(bytes: &[u8]) -> Self {
        Self(usize_from_bytes::<NUM_TXS_BYTE_LEN>(bytes))
    }
}

impl NumTxsRange {
    pub fn new(byte_len: &NsPayloadByteLen) -> Self {
        Self(0..NUM_TXS_BYTE_LEN.min(byte_len.0))
    }
}

impl NsPayloadBytesRange<'_> for NumTxsRange {
    type Output = NumTxsUnchecked;

    fn ns_payload_range(&self) -> Range<usize> {
        self.0.clone()
    }
}

impl TxTableEntries {
    const TWO_ENTRIES_BYTE_LEN: usize = 2 * TX_OFFSET_BYTE_LEN;

    fn try_from_payload_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            TX_OFFSET_BYTE_LEN => Some(Self {
                cur: usize_from_bytes::<TX_OFFSET_BYTE_LEN>(bytes),
                prev: None,
            }),
            Self::TWO_ENTRIES_BYTE_LEN => Some(Self {
                cur: usize_from_bytes::<TX_OFFSET_BYTE_LEN>(&bytes[TX_OFFSET_BYTE_LEN..]),
                prev: Some(usize_from_bytes::<TX_OFFSET_BYTE_LEN>(
                    &bytes[..TX_OFFSET_BYTE_LEN],
                )),
            }),
            _ => None,
        }
    }
}

impl FromNsPayloadBytes<'_> for TxTableEntries {
    fn from_payload_bytes(bytes: &[u8]) -> Self {
        Self::try_from_payload_bytes(bytes)
            .expect("TxTableEntriesRange only spans one or two tx table entries")
    }
}

impl TxTableEntriesRange {
    pub fn new(index: &TxIndex) -> Self {
        let start = if index.0 == 0 {
            // Special case: the desired range includes only one entry from
            // the tx table: the first entry. This entry starts immediately
            // following the bytes that encode the tx table length.
            NUM_TXS_BYTE_LEN
        } else {
            // The desired range starts at the beginning of the previous tx
            // table entry.
            (index.0 - 1)
                .saturating_mul(TX_OFFSET_BYTE_LEN)
                .saturating_add(NUM_TXS_BYTE_LEN)
        };
        // The desired range ends at the end of this transaction's tx table entry
        let end = index
            .0
            .saturating_add(1)
            .saturating_mul(TX_OFFSET_BYTE_LEN)
            .saturating_add(NUM_TXS_BYTE_LEN);
        Self(start..end)
    }
}

impl NsPayloadBytesRange<'_> for TxTableEntriesRange {
    type Output = TxTableEntries;

    fn ns_payload_range(&self) -> Range<usize> {
        self.0.clone()
    }
}

impl<'a> TxPayload<'a> {
    pub fn to_payload_bytes(&self) -> &'a [u8] {
        self.0
    }
}

impl<'a> FromNsPayloadBytes<'a> for TxPayload<'a> {
    fn from_payload_bytes(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

impl TxPayloadRange {
    pub fn new(
        num_txs: &NumTxsUnchecked,
        tx_table_entries: &TxTableEntries,
        byte_len: &NsPayloadByteLen,
    ) -> Self {
        let tx_table_byte_len = num_txs
            .0
            .saturating_mul(TX_OFFSET_BYTE_LEN)
            .saturating_add(NUM_TXS_BYTE_LEN);
        let end = tx_table_entries
            .cur
            .saturating_add(tx_table_byte_len)
            .min(byte_len.0);
        let start = tx_table_entries
            .prev
            .unwrap_or(0)
            .saturating_add(tx_table_byte_len)
            .min(end);
        Self(start..end)
    }
}

impl<'a> NsPayloadBytesRange<'a> for TxPayloadRange {
    type Output = TxPayload<'a>;

    fn ns_payload_range(&self) -> Range<usize> {
        self.0.clone()
    }
}

impl TxIter {
    pub fn new(num_txs: &NumTxs) -> Self {
        Self(0..num_txs.0)
    }
}

// Simple `impl Iterator` delegates to `Range`.
impl Iterator for TxIter {
    type Item = TxIndex;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(TxIndex)
    }
}
