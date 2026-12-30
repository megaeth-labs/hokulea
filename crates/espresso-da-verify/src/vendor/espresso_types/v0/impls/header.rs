// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/espresso/types/src/v0/impls/header.rs`.
//
// Kept: `Committable`, `Serialize` and `Deserialize` for `Header`, and the getters
// `version`, `height`, `payload_commitment`, `ns_table` and `block_merkle_tree_root`.
// Removed: the V1 to V5 arms, header construction and validation, the remaining getters
// and setters, the query-service and HotShot trait impls, and the tests. Deserializing a
// v0.1 header (a chain config in first position, or no "version" key in JSON) or any
// version other than 0.6 and 0.7 is an error.

use std::fmt;

use committable::{Commitment, Committable, RawCommitmentBuilder};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize, Serializer,
};
use serde_json::{Map, Value};

use crate::vendor::{
    espresso_types::{
        v0::header::{EitherOrVersion, VersionedHeader},
        BlockMerkleCommitment, Header, NsTable,
    },
    hotshot_types::data::VidCommitment,
    vbs::Version,
};

impl Committable for Header {
    fn commit(&self) -> Commitment<Self> {
        match self {
            Self::V6(fields) => RawCommitmentBuilder::new(&Self::tag())
                .u64_field("version_major", 0)
                .u64_field("version_minor", 6)
                .field("fields", fields.commit())
                .finalize(),
            Self::V7(fields) => RawCommitmentBuilder::new(&Self::tag())
                .u64_field("version_major", 0)
                .u64_field("version_minor", 7)
                .field("fields", fields.commit())
                .finalize(),
        }
    }

    fn tag() -> String {
        // We use the tag "BLOCK" since blocks are identified by the hash of their header. This will
        // thus be more intuitive to users than "HEADER".
        "BLOCK".into()
    }
}

impl Serialize for Header {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::V6(fields) => VersionedHeader {
                version: EitherOrVersion::Version(Version { major: 0, minor: 6 }),
                fields: fields.clone(),
            }
            .serialize(serializer),
            Self::V7(fields) => VersionedHeader {
                version: EitherOrVersion::Version(Version { major: 0, minor: 7 }),
                fields: fields.clone(),
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Header {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct HeaderVisitor;

        impl<'de> Visitor<'de> for HeaderVisitor {
            type Value = Header;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("Header")
            }

            fn visit_seq<V>(self, mut seq: V) -> Result<Self::Value, V::Error>
            where
                V: SeqAccess<'de>,
            {
                let chain_config_or_version: EitherOrVersion = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::missing_field("chain_config"))?;

                match chain_config_or_version {
                    // For all versions > 0.1, the first "field" is not actually part of the `Header` struct.
                    // We just delegate directly to the derived deserialization impl for the appropriate version.
                    EitherOrVersion::Version(Version { major: 0, minor: 6 }) => Ok(Header::V6(
                        seq.next_element()?
                            .ok_or_else(|| de::Error::missing_field("fields"))?,
                    )),
                    EitherOrVersion::Version(Version { major: 0, minor: 7 }) => Ok(Header::V7(
                        seq.next_element()?
                            .ok_or_else(|| de::Error::missing_field("fields"))?,
                    )),
                    EitherOrVersion::Version(v) => {
                        Err(serde::de::Error::custom(format!("invalid version {v:?}")))
                    }
                    EitherOrVersion::Left(_) | EitherOrVersion::Right(_) => {
                        Err(de::Error::custom("unsupported header version 0.1"))
                    }
                }
            }

            fn visit_map<V>(self, mut map: V) -> Result<Header, V::Error>
            where
                V: MapAccess<'de>,
            {
                // insert all the fields in the serde_map as the map may have out of order fields.
                let mut serde_map: Map<String, Value> = Map::new();

                while let Some(key) = map.next_key::<String>()? {
                    serde_map.insert(key.trim().to_owned(), map.next_value()?);
                }

                let Some(v) = serde_map.get("version") else {
                    return Err(de::Error::custom("unsupported header version 0.1"));
                };
                let fields = serde_map
                    .get("fields")
                    .ok_or_else(|| de::Error::missing_field("fields"))?;

                let version = serde_json::from_value::<EitherOrVersion>(v.clone())
                    .map_err(de::Error::custom)?;
                match version {
                    EitherOrVersion::Version(Version { major: 0, minor: 6 }) => Ok(Header::V6(
                        serde_json::from_value(fields.clone()).map_err(de::Error::custom)?,
                    )),
                    EitherOrVersion::Version(Version { major: 0, minor: 7 }) => Ok(Header::V7(
                        serde_json::from_value(fields.clone()).map_err(de::Error::custom)?,
                    )),
                    EitherOrVersion::Version(v) => {
                        Err(de::Error::custom(format!("invalid version {v:?}")))
                    }
                    chain_config => Err(de::Error::custom(format!(
                        "expected version, found chain_config {chain_config:?}"
                    ))),
                }
            }
        }

        // serde's `deserialize_struct` works by deserializing to a struct with a specific list of fields.
        // The length of the fields list we provide is always going to be greater than the length of the target struct.
        // In our case, we are deserializing to either a V1 Header or a VersionedHeader for versions > 0.1.
        // We use serde_json and bincode serialization in the sequencer.
        // Fortunately, serde_json ignores fields parameter and only cares about our Visitor implementation.
        // -  https://docs.rs/serde_json/1.0.120/serde_json/struct.Deserializer.html#method.deserialize_struct
        // Bincode uses the length of the fields list, but the bincode deserialization only cares that the length of the fields
        // is an upper bound of the target struct's fields length.
        // -  https://docs.rs/bincode/1.3.3/src/bincode/de/mod.rs.html#313
        // This works because the bincode deserializer only consumes the next field when `next_element` is called,
        // and our visitor calls it the correct number of times.
        // This would, however, break if the bincode deserializer implementation required an exact match of the field's length,
        // consuming one element for each field.
        let fields: &[&str] = &[
            "fields",
            "chain_config",
            "version",
            "height",
            "timestamp",
            "l1_head",
            "l1_finalized",
            "payload_commitment",
            "builder_commitment",
            "ns_table",
            "block_merkle_tree_root",
            "fee_merkle_tree_root",
            "fee_info",
            "builder_signature",
        ];

        deserializer.deserialize_struct("Header", fields, HeaderVisitor)
    }
}

// Getter for a field which is the same across all versions.
macro_rules! field {
    ($obj:ident.$name:ident) => {
        match $obj {
            Self::V6(data) => &data.$name,
            Self::V7(data) => &data.$name,
        }
    };
}

impl Header {
    pub fn version(&self) -> Version {
        match self {
            Self::V6(_) => Version { major: 0, minor: 6 },
            Self::V7(_) => Version { major: 0, minor: 7 },
        }
    }

    pub fn height(&self) -> u64 {
        *field!(self.height)
    }

    pub fn payload_commitment(&self) -> VidCommitment {
        *field!(self.payload_commitment)
    }

    pub fn ns_table(&self) -> &NsTable {
        field!(self.ns_table)
    }

    /// Root Commitment of Block Merkle Tree
    pub fn block_merkle_tree_root(&self) -> BlockMerkleCommitment {
        *field!(self.block_merkle_tree_root)
    }
}
