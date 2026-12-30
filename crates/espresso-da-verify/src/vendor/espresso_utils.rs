// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/utils/src/ser.rs` and the `impl_to_fixed_bytes` macro of
// `crates/espresso/utils/src/lib.rs`.
//
// Kept: `FromStringOrInteger`, `string_or_integer`, `impl_serde_from_string_or_integer`
// and `impl_to_fixed_bytes`. The macros are crate-local (`pub(crate) use`) instead of
// `#[macro_export]`, and `$crate::ser::` is `$crate::vendor::espresso_utils::`.
// Removed: everything else in both files, and the tests.

use serde::{
    de::{DeserializeOwned, Deserializer, Error as _},
    ser::{Error as _, Serializer},
    Deserialize, Serialize,
};

/// Types which can be deserialized from either integers or strings.
///
/// These types are assumed to have an efficient representation as an integral type in Rust --
/// [`Self::Binary`] -- and will be serialized to and from this type when using a non-human-readable
/// encoding. With human readable encodings, serialization is always to a string.
pub trait FromStringOrInteger: Sized {
    type Binary: Serialize + DeserializeOwned;
    type Integer: Serialize + DeserializeOwned;

    fn from_binary(b: Self::Binary) -> anyhow::Result<Self>;
    fn from_string(s: String) -> anyhow::Result<Self>;
    fn from_integer(i: Self::Integer) -> anyhow::Result<Self>;

    fn to_binary(&self) -> anyhow::Result<Self::Binary>;
    fn to_string(&self) -> anyhow::Result<String>;
}

/// Deserialize a type from either a string or integer in human-readable encodings.
macro_rules! impl_serde_from_string_or_integer {
    ($t:ty) => {
        impl serde::Serialize for $t {
            fn serialize<S: serde::ser::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                $crate::vendor::espresso_utils::string_or_integer::serialize(self, s)
            }
        }

        impl<'de> serde::Deserialize<'de> for $t {
            fn deserialize<D: serde::de::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                $crate::vendor::espresso_utils::string_or_integer::deserialize(d)
            }
        }
    };
}
pub(crate) use impl_serde_from_string_or_integer;

/// Deserialize a type from either a string or integer in human-readable encodings.
pub mod string_or_integer {
    use super::*;

    #[derive(Debug, Deserialize)]
    #[serde(untagged)]
    enum StringOrInteger<I> {
        String(String),
        Integer(I),
    }

    pub fn serialize<T: FromStringOrInteger, S: Serializer>(
        t: &T,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            t.to_string().map_err(S::Error::custom)?.serialize(s)
        } else {
            t.to_binary().map_err(S::Error::custom)?.serialize(s)
        }
    }

    pub fn deserialize<'a, T: FromStringOrInteger, D: Deserializer<'a>>(
        d: D,
    ) -> Result<T, D::Error> {
        if d.is_human_readable() {
            match StringOrInteger::deserialize(d)? {
                StringOrInteger::String(s) => T::from_string(s).map_err(D::Error::custom),
                StringOrInteger::Integer(i) => T::from_integer(i).map_err(D::Error::custom),
            }
        } else {
            T::from_binary(T::Binary::deserialize(d)?).map_err(D::Error::custom)
        }
    }
}

/// Implement `to_fixed_bytes` for wrapped types
macro_rules! impl_to_fixed_bytes {
    ($struct_name:ident, $type:ty) => {
        impl $struct_name {
            pub(crate) fn to_fixed_bytes(self) -> [u8; core::mem::size_of::<$type>()] {
                let bytes: [u8; core::mem::size_of::<$type>()] = self.0.to_le_bytes();
                bytes
            }
        }
    };
}
pub(crate) use impl_to_fixed_bytes;
