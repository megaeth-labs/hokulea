//! The subset of espresso-network, at rev `026fe70683e5a38baf07840f23d5b6a07bfc7dde`, that
//! evidence verification needs. `VENDORED.md` at the crate root maps every file to its
//! upstream path and describes how to re-vendor.
//!
//! Upstream crate roots map to modules here: `alloy_compat`, `espresso_utils`, `vbs`,
//! `vid`, `hotshot_types`, `espresso_types` and `light_client`. Paths inside vendored
//! files are rewritten mechanically (`crate::` becomes `crate::vendor::<crate>::`).

// Upstream doc comments are kept verbatim, including links to items that were not
// vendored and unescaped generics such as `Option<Address>`.
#![allow(rustdoc::broken_intra_doc_links, rustdoc::invalid_html_tags)]

use serde::{de::IgnoredAny, Deserialize, Deserializer, Serialize, Serializer};

pub mod alloy_compat;
pub mod espresso_types;
pub mod espresso_utils;
pub mod hotshot_types;
pub mod light_client;
pub mod vbs;
pub mod vid;

/// Stands in for the payload of an enum variant that this subset does not support, such
/// as the V0 and V1 namespace proofs.
///
/// Keeping the variant, rather than deleting it, keeps the variant indices of the
/// upstream enum, so the binary encoding of the supported variants is unchanged. Human
/// readable input of an unsupported variant deserializes (its payload is skipped), and
/// verification then rejects it like upstream rejects mismatched versions. It never
/// serializes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsupported;

impl<'de> Deserialize<'de> for Unsupported {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(deserializer)?;
        Ok(Self)
    }
}

impl Serialize for Unsupported {
    fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom(
            "unsupported variant of a vendored espresso type",
        ))
    }
}
