// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/v0_1/block.rs`.
//
// Kept: the namespace table and namespace payload types that namespace proof
// verification reads.
// Removed: `ADVZNsProof`, `ADVZTxProof`, `Payload`, `PayloadByteLen`, `Index`, `Iter`,
// `NsPayloadRange`, `NsPayloadOwned`, `NsPayloadBuilder`, the `NsTableBuilder` fields,
// the `InvalidFinalOffset` and `ExpectNonemptyNsTable` variants (returned only by
// `NsTable::validate`, which is not vendored), the `thiserror::Error` derive on
// `NsTableValidationError`, and most doc comments.

use std::ops::Range;

use derive_more::Display;
use serde::{Deserialize, Serialize};

/// Byte lengths for the different items that could appear in a namespace table.
pub const NUM_NSS_BYTE_LEN: usize = 4;
pub const NS_OFFSET_BYTE_LEN: usize = 4;

// TODO prefer [`NS_ID_BYTE_LEN`] set to `8` because [`NamespaceId`] is a `u64`
// but we need to maintain serialization compatibility.
// https://github.com/EspressoSystems/espresso-network/issues/1574
pub const NS_ID_BYTE_LEN: usize = 4;

/// Raw binary data for a namespace table.
///
/// Any sequence of bytes is a valid [`NsTable`].
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
// Boilerplate: `#[serde(remote = "Self")]` needed to check invariants on
// deserialization. See
// https://github.com/serde-rs/serde/issues/1220#issuecomment-382589140
#[serde(remote = "Self")]
pub struct NsTable {
    #[serde(with = "base64_bytes")]
    pub(crate) bytes: Vec<u8>,
}

/// Return type for [`NsTable::validate`].
#[derive(Debug, Display, Eq, PartialEq)]
pub enum NsTableValidationError {
    InvalidByteLen,
    NonIncreasingEntries,
    DuplicateNamespaceId,
    InvalidHeader, // TODO this variant obsolete after https://github.com/EspressoSystems/espresso-network/issues/1604
}

pub struct NsTableBuilder;

/// Index for an entry in a ns table.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct NsIndex(pub(crate) usize);

/// Number of entries in a namespace table.
pub struct NumNss(pub(crate) usize);

/// Return type for [`Payload::ns_iter`].
pub struct NsIter(pub(crate) Range<usize>);

/// Raw binary data for a single namespace's payload.
///
/// Any sequence of bytes is a valid [`NsPayload`].
pub struct NsPayload(pub(crate) [u8]);

/// Byte lengths for the different items that could appear in a tx table.
pub const NUM_TXS_BYTE_LEN: usize = 4;
pub const TX_OFFSET_BYTE_LEN: usize = 4;

/// Number of txs in a namespace.
///
/// Like [`NumTxsUnchecked`] but checked against a [`NsPayloadByteLen`].
pub struct NumTxs(pub(crate) usize);

/// Byte length of a namespace payload.
pub struct NsPayloadByteLen(pub(crate) usize);

/// The part of a tx table that declares the number of txs in the payload.
///
/// "Unchecked" because this quantity might exceed the number of tx table
/// entries that could fit into the namespace that contains it.
///
/// Use [`NumTxs`] for the actual number of txs in this namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NumTxsUnchecked(pub(crate) usize);

/// Byte range for the part of a tx table that declares the number of txs in the
/// payload.
pub struct NumTxsRange(pub(crate) Range<usize>);

/// Entries from a tx table in a namespace for use in a transaction proof.
///
/// Contains either one or two entries according to whether it was derived from
/// the first transaction in the namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxTableEntries {
    pub(crate) cur: usize,
    pub(crate) prev: Option<usize>, // `None` if derived from the first transaction
}

/// As [`NumTxsRange`] but for [`TxTableEntries`].
///
/// This range covers either one or two entries from a tx table according to
/// whether it was derived from the first transaction in the namespace.
pub struct TxTableEntriesRange(pub(crate) Range<usize>);

/// A transaction's payload data.
pub struct TxPayload<'a>(pub(crate) &'a [u8]);

/// Byte range for a transaction's payload data.
pub struct TxPayloadRange(pub(crate) Range<usize>);

/// Index for an entry in a tx table.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct TxIndex(pub(crate) usize);

pub struct TxIter(pub(crate) Range<usize>);
