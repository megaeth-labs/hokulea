//! Espresso DA for OP Stack: the commitment codec, the network parameters and the
//! validity rules.
//!
//! The alt-DA server and the hokulea derivation both depend on this crate, so they
//! reach byte-identical verdicts on every commitment.
//!
//! # Verdicts
//!
//! Callers SHOULD use [`resolve`]: it is the single source of truth for the rule
//! order. It takes a commitment body routed with [`is_espresso_body`], requests
//! evidence through the [`Evidence`] trait only when the preceding rules pass, and
//! returns a [`Verdict`]: the frame, or [`Verdict::Skip`] (op-node gets HTTP 418 from
//! the server and hokulea discards the commitment).
//!
//! The steps `resolve` runs stay public for tests and diagnostics:
//!
//! 0. [`parse`]: decodes the body; a body that does not decode is skipped.
//! 1. [`check_commitment`]: rules that need only the commitment and the L1 block that
//!    included it.
//! 2. [`check_anchor`]: rules that need the L1 log the commitment's anchor names.
//! 3. [`select_frame`]: picks the frame out of the namespace's transactions.
//!
//! # Safety contract
//!
//! [`Invalid`] is a statement about the commitment, never about the evidence.
//! Evidence that fails to verify (a bad Merkle proof, a namespace proof for the wrong
//! header, a light-client root that does not bind) is NEVER [`Invalid`]: the server
//! retries, and the guest treats it as a critical error. Inputs passed to the rule
//! functions must therefore already be verified.
//!
//! The crate is `no_std` + `alloc` and depends only on `alloy-primitives` and
//! `async-trait` (plus `serde` behind the `serde` feature). Evidence verification (header and namespace proofs) lives in
//! `hokulea-espresso-da-verify`.

#![no_std]

extern crate alloc;

mod commitment;
mod new_state;
mod params;
mod rules;
mod verdict;

pub use commitment::{
    is_espresso_body, Anchor, DecodeError, EspressoDaCommitment, BODY_LEN, GENERIC_COMMITMENT_TYPE,
    LAYER_BYTE, VERSION_V1,
};
pub use new_state::{NewState, NEW_STATE_TOPIC};
pub use params::Params;
pub use rules::{check_anchor, check_commitment, parse, select_frame, Invalid};
pub use verdict::{resolve, Evidence, Verdict};
