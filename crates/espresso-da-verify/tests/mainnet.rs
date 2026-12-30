//! Evidence verification against real Espresso mainnet data (see `fixtures/README.md`).

mod common;

use alloy_primitives::{Bytes, Log, LogData, B256, U256};
use bincode::Options;
use hokulea_espresso_da::{
    check_anchor, check_commitment, select_frame, Anchor, EspressoDaCommitment, Invalid, Params,
    NEW_STATE_TOPIC,
};
use hokulea_espresso_da_verify::{
    namespace_transactions, root_binds, verify_anchored_inclusion, verify_header_at,
    BlockMerkleCommitment, EvidenceError, Header, HeaderProof, NamespaceProof,
};

use common::{fixture, fixture_json};
use serde::{de::DeserializeOwned, Serialize};

/// Height and `blockCommRoot` of a mainnet light-client state.
const LC_HEIGHT: u64 = 37_992_819;
const LC_ROOT: &str =
    "9166313869103883535925706493264681099023153126450771453735229929228955208609";

/// A block below `LC_HEIGHT` whose namespace 33139 holds 2 transactions.
const BLOCK: u64 = 37_992_818;
const NAMESPACE: u32 = 33_139;

fn lc_root() -> U256 {
    U256::from_str_radix(LC_ROOT, 10).expect("decimal constant")
}

/// The block Merkle tree root at `LC_HEIGHT`.
fn bmt_root() -> BlockMerkleCommitment {
    let header: Header = fixture("availability_header_37992819.json");
    assert_eq!(header.height(), LC_HEIGHT);
    header.block_merkle_tree_root()
}

fn header_proof() -> HeaderProof {
    fixture("light-client_header_37992819_37992818.json")
}

fn ns_proof() -> NamespaceProof {
    fixture("light-client_namespace_37992818_33139.json")
}

fn commitment(espresso_block: u64, namespace: u32, position: u32) -> EspressoDaCommitment {
    EspressoDaCommitment {
        espresso_block,
        namespace,
        position,
        anchor: Anchor {
            l1_block: 24_000_000,
            log_index: 7,
        },
    }
}

fn anchored(c: &EspressoDaCommitment) -> Result<Vec<Vec<u8>>, EvidenceError> {
    verify_anchored_inclusion(
        lc_root(),
        LC_HEIGHT,
        &bmt_root(),
        header_proof(),
        &ns_proof(),
        c,
    )
}

// Root binding.

#[test]
fn root_binds_mainnet_header() {
    assert!(root_binds(lc_root(), &bmt_root()));
}

#[test]
fn root_of_neighbouring_header_does_not_bind() {
    let neighbour = header_proof().header().block_merkle_tree_root();
    assert_ne!(neighbour, bmt_root());
    assert!(!root_binds(lc_root(), &neighbour));
}

// Header proofs.

#[test]
fn header_verifies_at_height() {
    let header = verify_header_at(header_proof(), bmt_root(), BLOCK).expect("valid proof");
    assert_eq!(header.height(), BLOCK);
}

#[test]
fn header_rejected_at_wrong_height() {
    for height in [BLOCK - 1, BLOCK + 1] {
        let result = verify_header_at(header_proof(), bmt_root(), height);
        assert!(
            matches!(result, Err(EvidenceError::HeaderProof(_))),
            "{height}"
        );
    }
}

#[test]
fn header_rejected_under_neighbouring_root() {
    let proof = header_proof();
    let neighbour = proof.header().block_merkle_tree_root();
    let result = verify_header_at(proof, neighbour, BLOCK);
    assert!(matches!(result, Err(EvidenceError::HeaderProof(_))));
}

// Namespace proofs.

#[test]
fn namespace_transactions_verify() {
    let header: Header = fixture("availability_header_38050417.json");
    let proof: NamespaceProof = fixture("light-client_namespace_38050417_33139.json");
    let txs = namespace_transactions(&proof, &header, NAMESPACE).expect("valid proof");
    assert_eq!(txs.len(), 3);
    assert!(txs.iter().all(|tx| !tx.is_empty()));
}

#[test]
fn namespace_proof_rejected_for_wrong_namespace() {
    let header = header_proof().header().clone();
    let result = namespace_transactions(&ns_proof(), &header, NAMESPACE + 1);
    assert!(matches!(
        result,
        Err(EvidenceError::NamespaceIndex {
            proven: 0,
            first: None
        })
    ));
}

#[test]
fn namespace_proof_rejected_for_wrong_header() {
    // The namespace table stays, so that only the payload commitment is wrong.
    let proof: NamespaceProof = fixture("light-client_namespace_38050417_33139.json");
    let mut json = fixture_json("availability_header_38050417.json");
    let other = fixture_json("availability_header_37992819.json");
    let commitment = &mut json["fields"]["payload_commitment"];
    assert_ne!(*commitment, other["fields"]["payload_commitment"]);
    *commitment = other["fields"]["payload_commitment"].clone();
    let header: Header = serde_json::from_value(json).expect("still well-formed");

    let result = namespace_transactions(&proof, &header, NAMESPACE);
    assert!(
        matches!(result, Err(EvidenceError::NamespaceProof(_))),
        "{result:?}"
    );
}

#[test]
fn tampered_namespace_proof_rejected() {
    let mut json = fixture_json("light-client_namespace_37992818_33139.json");
    let payload = json
        .pointer_mut("/proof/proof/V2/ns_payload")
        .expect("V2 namespace proof");
    let mut b64: Vec<u8> = payload.as_str().expect("base64 string").into();
    let mid = b64.len() / 2;
    b64[mid] = if b64[mid] == b'A' { b'B' } else { b'A' };
    *payload = String::from_utf8(b64).expect("ascii").into();
    let tampered: NamespaceProof = serde_json::from_value(json).expect("still well-formed");

    let header = header_proof().header().clone();
    assert!(namespace_transactions(&ns_proof(), &header, NAMESPACE).is_ok());
    let result = namespace_transactions(&tampered, &header, NAMESPACE);
    assert!(matches!(result, Err(EvidenceError::NamespaceProof(_))));
}

#[test]
fn namespace_proof_rejected_for_another_payload_length() {
    let proof: NamespaceProof = fixture("light-client_namespace_38050417_33139.json");
    let mut json = fixture_json("availability_header_38050417.json");
    let table = json
        .pointer_mut("/fields/ns_table/bytes")
        .expect("namespace table");
    // One entry: namespace 33139, whose range ends at 2_599 in the fixture and at 2_600 here.
    assert_eq!(*table, "AQAAAHOBAAAnCgAA");
    *table = "AQAAAHOBAAAoCgAA".into();
    let header: Header = serde_json::from_value(json).expect("still well-formed");

    let result = namespace_transactions(&proof, &header, NAMESPACE);
    assert!(
        matches!(
            result,
            Err(EvidenceError::NamespaceLength {
                proven: 2_599,
                start: 0,
                end: 2_600
            })
        ),
        "{result:?}"
    );
}

#[test]
fn namespace_proof_rejected_for_another_table_entry() {
    // The fixture proves entry 0, the only entry of the block's namespace table.
    let header = header_proof().header().clone();
    assert!(namespace_transactions(&ns_proof(), &header, NAMESPACE).is_ok());
    for index in [1u64, 2, u64::from(u32::MAX)] {
        let mut json = fixture_json("light-client_namespace_37992818_33139.json");
        *json
            .pointer_mut("/proof/proof/V2/ns_index")
            .expect("V2 namespace proof") = index.into();
        let moved: NamespaceProof = serde_json::from_value(json).expect("still well-formed");

        let result = namespace_transactions(&moved, &header, NAMESPACE);
        assert!(
            matches!(
                result,
                Err(EvidenceError::NamespaceIndex { proven, first: Some(0) })
                    if proven as u64 == index
            ),
            "{index}: {result:?}"
        );
    }
}

#[test]
fn decaf_v07_evidence_verifies() {
    let root_header: Header = fixture("availability_header_27953760.json");
    let proof: HeaderProof = fixture("light-client_header_27953760_27953759.json");
    let ns_proof: NamespaceProof = fixture("light-client_namespace_27953759_3313939.json");

    let header = verify_header_at(proof, root_header.block_merkle_tree_root(), 27_953_759)
        .expect("valid proof");
    let txs = namespace_transactions(&ns_proof, &header, 3_313_939).expect("valid proof");
    assert_eq!(txs.iter().map(Vec::len).collect::<Vec<_>>(), [861]);
    let result = namespace_transactions(&ns_proof, &header, 3_313_940);
    assert!(matches!(
        result,
        Err(EvidenceError::NamespaceIndex { first: None, .. })
    ));
}

// Anchored inclusion.

#[test]
fn anchored_inclusion_verifies() {
    let txs = anchored(&commitment(BLOCK, NAMESPACE, 0)).expect("valid evidence");
    assert_eq!(txs.len(), 2);
}

#[test]
fn anchored_inclusion_rejects_light_client_behind() {
    for block in [LC_HEIGHT, LC_HEIGHT + 1, u64::MAX] {
        // Checked before the root, so an unbound root does not change the error.
        let result = verify_anchored_inclusion(
            lc_root() + U256::from(1u8),
            LC_HEIGHT,
            &bmt_root(),
            header_proof(),
            &ns_proof(),
            &commitment(block, NAMESPACE, 0),
        );
        assert!(
            matches!(
                result,
                Err(EvidenceError::LightClientBehind { espresso_block, lc_block_height })
                    if espresso_block == block && lc_block_height == LC_HEIGHT
            ),
            "{block}"
        );
    }
}

#[test]
fn anchored_inclusion_rejects_unbound_root() {
    let neighbour = header_proof().header().block_merkle_tree_root();
    let c = commitment(BLOCK, NAMESPACE, 0);
    let result = verify_anchored_inclusion(
        lc_root(),
        LC_HEIGHT,
        &neighbour,
        header_proof(),
        &ns_proof(),
        &c,
    );
    assert!(matches!(result, Err(EvidenceError::RootMismatch)));
}

#[test]
fn anchored_inclusion_rejects_wrong_height() {
    let result = anchored(&commitment(BLOCK - 1, NAMESPACE, 0));
    assert!(matches!(result, Err(EvidenceError::HeaderProof(_))));
}

#[test]
fn anchored_inclusion_rejects_wrong_namespace() {
    let result = anchored(&commitment(BLOCK, NAMESPACE + 1, 0));
    assert!(matches!(
        result,
        Err(EvidenceError::NamespaceIndex { first: None, .. })
    ));
}

// Witness transport: hosts carry the evidence to the guest as bincode 1 with fixed-width
// integers, rejecting trailing bytes.

fn witness_roundtrip<T: Serialize + DeserializeOwned>(value: &T) -> T {
    let codec = || {
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
    };
    let bytes = codec().serialize(value).expect("encodes");
    codec().deserialize(&bytes).expect("decodes")
}

#[test]
fn bincode_witness_roundtrip_verifies() {
    let c = commitment(BLOCK, NAMESPACE, 0);
    let decoded_ns_proof = witness_roundtrip(&ns_proof());
    assert_eq!(decoded_ns_proof, ns_proof());
    let txs = verify_anchored_inclusion(
        lc_root(),
        LC_HEIGHT,
        &witness_roundtrip(&bmt_root()),
        witness_roundtrip(&header_proof()),
        &decoded_ns_proof,
        &c,
    )
    .expect("decoded evidence verifies");
    assert_eq!(txs, anchored(&c).expect("valid evidence"));

    let root_header: Header = fixture("availability_header_27953760.json");
    let proof: HeaderProof = fixture("light-client_header_27953760_27953759.json");
    let ns_proof: NamespaceProof = fixture("light-client_namespace_27953759_3313939.json");
    let header = verify_header_at(
        witness_roundtrip(&proof),
        witness_roundtrip(&root_header).block_merkle_tree_root(),
        27_953_759,
    )
    .expect("decoded v0.7 header proof verifies");
    let txs = namespace_transactions(&witness_roundtrip(&ns_proof), &header, 3_313_939)
        .expect("decoded namespace proof verifies");
    assert_eq!(txs.iter().map(Vec::len).collect::<Vec<_>>(), [861]);
}

// End to end: the rules from hokulea-espresso-da around the verified evidence.

fn new_state_log(params: &Params, block_height: u64, block_comm_root: U256) -> Log {
    Log {
        address: params.light_client,
        data: LogData::new_unchecked(
            vec![
                NEW_STATE_TOPIC,
                B256::left_padding_from(&1_234_567u64.to_be_bytes()),
                B256::left_padding_from(&block_height.to_be_bytes()),
            ],
            Bytes::from(block_comm_root.to_be_bytes::<32>().to_vec()),
        ),
    }
}

#[test]
fn end_to_end_mainnet() {
    let params = Params::MAINNET;
    let anchor_log = new_state_log(&params, LC_HEIGHT, lc_root());

    let frame = |position: u32| -> Result<Vec<u8>, Invalid> {
        let c = commitment(BLOCK, NAMESPACE, position);
        check_commitment(&c, c.anchor.l1_block + params.max_anchor_age, &params)?;
        let state = check_anchor(&c, Some(&anchor_log), &params)?;
        let txs = verify_anchored_inclusion(
            state.block_comm_root,
            state.block_height,
            &bmt_root(),
            header_proof(),
            &ns_proof(),
            &c,
        )
        .expect("mainnet evidence verifies");
        select_frame(&c, &txs).map(<[u8]>::to_vec)
    };

    let first = frame(0).expect("first transaction");
    let second = frame(1).expect("second transaction");
    assert_eq!((first.len(), second.len()), (2_189, 865));
    assert_eq!(frame(2), Err(Invalid::NoSuchTransaction));
}
