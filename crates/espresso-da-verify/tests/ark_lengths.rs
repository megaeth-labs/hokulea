//! Corrupted ark-serialize lengths inside untrusted evidence are errors, not process
//! aborts on a failed allocation.

// `fixture` is used by mainnet.rs only.
#[allow(dead_code)]
mod common;

use bincode::Options;
use hokulea_espresso_da_verify::{check_ark_lengths, ArkLengthError, NamespaceProof};
use serde_json::Value;
use tagged_base64::TaggedBase64;

use common::fixture_json;

const NS_PROOF_FIXTURES: [&str; 3] = [
    "light-client_namespace_37992818_33139.json",
    "light-client_namespace_38050417_33139.json",
    "light-client_namespace_27953759_3313939.json",
];
const OTHER_FIXTURES: [&str; 5] = [
    "availability_header_27953760.json",
    "availability_header_37992819.json",
    "availability_header_38050417.json",
    "light-client_header_27953760_27953759.json",
    "light-client_header_37992819_37992818.json",
];

/// Where the namespace proof keeps its Merkle path.
const MERKLE_PATH: &str = "/proof/proof/V2/ns_proof";

/// Far beyond any input here, yet small enough that `Vec::with_capacity` attempts the
/// allocation (and aborts on its failure) rather than panicking on a capacity overflow.
const HUGE: u64 = 1 << 40;

fn codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
}

/// The namespace proof fixture with its Merkle path replaced by the ark-serialize bytes
/// `path`.
fn with_merkle_path(fixture: &str, path: &[u8]) -> Value {
    let mut json = fixture_json(fixture);
    *json.pointer_mut(MERKLE_PATH).expect("V2 proof") = TaggedBase64::new("MERKLE_PROOF", path)
        .expect("tag")
        .to_string()
        .into();
    json
}

/// Merkle paths whose lengths cannot fit in the bytes after them.
fn oversized_paths() -> Vec<Vec<u8>> {
    let level = |nodes: u64| [&1u64.to_le_bytes()[..], &nodes.to_le_bytes()].concat();
    vec![
        HUGE.to_le_bytes().to_vec(),
        level(HUGE),
        // One node more than the bytes hold.
        [level(2), vec![0; 32]].concat(),
        // Truncated length prefix.
        vec![0; 7],
    ]
}

#[test]
fn oversized_merkle_path_is_a_parse_error() {
    for fixture in NS_PROOF_FIXTURES {
        for path in oversized_paths() {
            let json = with_merkle_path(fixture, &path);
            assert!(
                serde_json::from_value::<NamespaceProof>(json.clone()).is_err(),
                "{fixture} {path:?}"
            );
            assert!(check_ark_lengths(&json).is_err(), "{fixture} {path:?}");
        }
    }
}

/// The same proof in the binary witness encoding, where the tagged-base64 wrapper is
/// ark-serialized too and its tag and value lengths are untrusted as well.
#[test]
fn oversized_lengths_in_bincode_are_decode_errors() {
    let proof: NamespaceProof =
        serde_json::from_value(fixture_json(NS_PROOF_FIXTURES[0])).expect("fixture parses");
    let bytes = codec().serialize(&proof).expect("encodes");
    // The wrapper: tag length, tag, value length, value (the Merkle path), checksum.
    let tag = [&12u64.to_le_bytes()[..], b"MERKLE_PROOF"].concat();
    let at = bytes
        .windows(tag.len())
        .position(|w| w == tag)
        .expect("tagged Merkle path in the encoding");
    let value_len = at + tag.len();
    let path_len = value_len + 8;
    assert_eq!(
        bytes[value_len..path_len],
        8u64.to_le_bytes(),
        "one-u64 path"
    );

    for offset in [at, value_len, path_len] {
        let mut corrupted = bytes.clone();
        corrupted[offset..offset + 8].copy_from_slice(&HUGE.to_le_bytes());
        assert!(
            codec().deserialize::<NamespaceProof>(&corrupted).is_err(),
            "length at byte {offset}"
        );
    }
}

#[test]
fn fixtures_pass_the_check() {
    for fixture in NS_PROOF_FIXTURES.iter().chain(&OTHER_FIXTURES) {
        assert_eq!(
            check_ark_lengths(&fixture_json(fixture)),
            Ok(()),
            "{fixture}"
        );
    }
}

/// A path whose lengths fit is left to ark-serialize and the proof check, here with
/// two full 4-ary levels.
#[test]
fn fitting_merkle_path_parses() {
    let level = [&3u64.to_le_bytes()[..], &[7; 96]].concat();
    let path = [&2u64.to_le_bytes()[..], &level, &level].concat();
    let json = with_merkle_path(NS_PROOF_FIXTURES[0], &path);
    assert_eq!(check_ark_lengths(&json), Ok(()));
    serde_json::from_value::<NamespaceProof>(json).expect("parses");
}

#[test]
fn error_names_the_length() {
    let json = with_merkle_path(NS_PROOF_FIXTURES[0], &HUGE.to_le_bytes());
    assert_eq!(
        check_ark_lengths(&json),
        Err(ArkLengthError::TooLong {
            offset: 0,
            len: HUGE,
            remaining: 0,
        })
    );
}
