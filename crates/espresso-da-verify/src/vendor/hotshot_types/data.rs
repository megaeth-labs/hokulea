// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/hotshot/types/src/data.rs`.
//
// Kept: `VidCommitment` and `VidCommon`, for the AvidmGf2 (V2) scheme only.
// Removed: everything else. `VidCommitment` lost its V0 (ADVZ, tag `HASH`) and V1
// (AvidM, tag `AvidMCommit`) variants: those tags fail to deserialize with
// `Tb64Error::InvalidTag`, as any unknown tag does upstream. Headers from version 0.6 on
// always carry a V2 commitment (`vid_commitment` picks AvidmGf2 from
// `NEW_PROTOCOL_VERSION`), and `VidCommitment` serializes as a tagged string, so this
// changes no encoding. `VidCommon` keeps its V0 and V1 variants as `Unsupported`
// placeholders, so the binary variant index of V2 is unchanged.

use std::fmt::{Debug, Display};

use serde::{Deserialize, Serialize};
use tagged_base64::{TaggedBase64, Tb64Error};

use crate::vendor::{hotshot_types::vid::avidm_gf2, Unsupported};

/// Type aliases for different versions of VID commitments
pub type VidCommitment2 = avidm_gf2::AvidmGf2Commitment;

/// VID Commitment type
#[derive(Clone, Copy, Eq, PartialEq, Hash, Serialize, Deserialize, Ord, PartialOrd)]
#[serde(
    try_from = "tagged_base64::TaggedBase64",
    into = "tagged_base64::TaggedBase64"
)]
pub enum VidCommitment {
    V2(VidCommitment2),
}

impl Display for VidCommitment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::write!(f, "{}", TaggedBase64::from(self))
    }
}

impl Debug for VidCommitment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl From<VidCommitment> for TaggedBase64 {
    fn from(val: VidCommitment) -> Self {
        match val {
            VidCommitment::V2(comm) => comm.into(),
        }
    }
}

impl From<&VidCommitment> for TaggedBase64 {
    fn from(val: &VidCommitment) -> Self {
        match val {
            VidCommitment::V2(comm) => comm.into(),
        }
    }
}

impl TryFrom<TaggedBase64> for VidCommitment {
    type Error = tagged_base64::Tb64Error;

    fn try_from(value: TaggedBase64) -> std::result::Result<Self, Self::Error> {
        match value.tag().as_str() {
            "AvidmGf2Commit" => VidCommitment2::try_from(value).map(Self::V2),
            _ => Err(Tb64Error::InvalidTag),
        }
    }
}

impl AsRef<[u8]> for VidCommitment {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::V2(comm) => comm.as_ref(),
        }
    }
}

impl AsRef<[u8; 32]> for VidCommitment {
    fn as_ref(&self) -> &[u8; 32] {
        match self {
            Self::V2(comm) => comm.as_ref(),
        }
    }
}

pub type VidCommon2 = avidm_gf2::AvidmGf2Common;

/// VID Common type to be shared among parties.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum VidCommon {
    V0(Unsupported),
    V1(Unsupported),
    V2(VidCommon2),
}
