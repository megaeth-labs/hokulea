//! A namespace commitment does not commit to its Reed-Solomon parameters, which the prover
//! supplies. Without the length rule, one header therefore proves two payloads: the honest
//! one, and all its shards concatenated, read as a payload that fills every shard.

use base64::{engine::general_purpose::STANDARD, Engine};
use jf_merkle_tree::MerkleTreeScheme;
use reed_solomon_simd::ReedSolomonEncoder;
use serde_json::{json, Value};

use crate::{
    namespace_transactions,
    vendor::vid::{
        avidm_gf2::{proofs::NsProof, AvidmGf2Commit, AvidmGf2Param, AvidmGf2Scheme, MerkleTree},
        VidScheme,
    },
    EvidenceError, Header, NamespaceProof,
};

const NAMESPACE: u32 = 33_139;

/// The first nonce whose honest payload has an encoding that reads as another payload: its
/// last nonzero byte is the padding marker 1, and the shard size stays the same.
const NONCE: u64 = 206;

fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// A payload of two transactions, the second of which holds `frame`. The end offset of the
/// second one is past the payload, so it also takes in whatever a longer payload adds.
fn honest_payload(frame: &[u8]) -> Vec<u8> {
    let mut payload = 2u32.to_le_bytes().to_vec();
    payload.extend(8u32.to_le_bytes());
    payload.extend(0x0fff_ffffu32.to_le_bytes());
    payload.extend(NONCE.to_le_bytes());
    payload.extend(frame);
    payload
}

/// The payload whose shards under `(n, n)` are those of `payload` under `param = (n, k)`.
fn forged_payload(payload: &[u8], param: &AvidmGf2Param) -> Vec<u8> {
    let k = param.recovery_threshold;
    let size = AvidmGf2Scheme::shard_bytes(payload.len(), k).unwrap();
    let mut forged = payload.to_vec();
    forged.push(1);
    forged.resize(size * k, 0);
    let mut encoder = ReedSolomonEncoder::new(k, param.total_weights - k, size).unwrap();
    for shard in forged.chunks(size) {
        encoder.add_original_shard(shard).unwrap();
    }
    let recovery: Vec<u8> = encoder
        .encode()
        .unwrap()
        .recovery_iter()
        .flatten()
        .copied()
        .collect();
    forged.extend(recovery);

    while forged.last() == Some(&0) {
        forged.pop();
    }
    assert_eq!(forged.pop(), Some(1), "NONCE no longer fits the encoding");
    forged
}

fn proof(payload: &[u8], param: &AvidmGf2Param, commit: &AvidmGf2Commit) -> NamespaceProof {
    let mut json = fixture("light-client_namespace_38050417_33139.json");
    json["proof"]["proof"]["V2"]["ns_payload"] = json!(STANDARD.encode(payload));
    json["proof"]["common"]["V2"] = json!({
        "param": param, "ns_commits": [commit], "ns_lens": [payload.len()],
    });
    serde_json::from_value(json).unwrap()
}

fn header(payload_commitment: AvidmGf2Commit, ends: &[(u32, usize)]) -> Header {
    let mut table = (ends.len() as u32).to_le_bytes().to_vec();
    for (namespace, end) in ends {
        table.extend(namespace.to_le_bytes());
        table.extend((*end as u32).to_le_bytes());
    }
    let mut json = fixture("availability_header_38050417.json");
    json["fields"]["payload_commitment"] = json!(payload_commitment);
    json["fields"]["ns_table"]["bytes"] = json!(STANDARD.encode(table));
    serde_json::from_value(json).unwrap()
}

/// The range of a later table entry starts where the one before it ends.
#[test]
fn a_second_namespace_is_held_to_its_own_range() {
    let mut json = fixture("light-client_namespace_38050417_33139.json");
    let param: AvidmGf2Param =
        serde_json::from_value(json["proof"]["common"]["V2"]["param"].clone()).unwrap();
    let payload = honest_payload(b"frame");
    let commits = [&[7u8; 10][..], &payload].map(|p| AvidmGf2Scheme::commit(&param, p).unwrap());
    let tree = MerkleTree::from_elems(None, commits.iter().map(|c| c.commit)).unwrap();
    let (_, path) = tree.lookup(1).expect_ok().unwrap();
    json["proof"]["proof"]["V2"] = json!(NsProof {
        ns_index: 1,
        ns_payload: payload.clone(),
        ns_proof: path,
    });
    json["proof"]["common"]["V2"] = json!({
        "param": param, "ns_commits": commits, "ns_lens": [10, payload.len()],
    });
    let proof: NamespaceProof = serde_json::from_value(json).unwrap();
    let root = AvidmGf2Commit {
        commit: tree.commitment(),
    };

    let len = payload.len();
    let listed = header(root, &[(1, 10), (NAMESPACE, 10 + len)]);
    assert_eq!(
        namespace_transactions(&proof, &listed, NAMESPACE)
            .unwrap()
            .len(),
        2
    );

    // A range that ends at the payload's length, and so is 10 bytes shorter.
    let shorter = header(root, &[(1, 10), (NAMESPACE, len)]);
    let result = namespace_transactions(&proof, &shorter, NAMESPACE);
    assert!(
        matches!(result, Err(EvidenceError::NamespaceLength { proven, start: 10, end }) if proven == len && end == len),
        "{result:?}"
    );
}

#[test]
fn one_header_proves_one_payload() {
    let json = fixture("light-client_namespace_38050417_33139.json");
    let param: AvidmGf2Param =
        serde_json::from_value(json["proof"]["common"]["V2"]["param"].clone()).unwrap();
    // Reed-Solomon encodes column by column, so the nonce has to reach every column.
    let mut frame = vec![0u8; 60_000];
    blake3::Hasher::new()
        .update(&NONCE.to_le_bytes())
        .finalize_xof()
        .fill(&mut frame);
    let honest = honest_payload(&frame);
    let forged = forged_payload(&honest, &param);
    let forged_param = AvidmGf2Param {
        total_weights: param.total_weights,
        recovery_threshold: param.total_weights,
    };

    // The two payloads have the same commitment, each under its own parameters.
    let commit = AvidmGf2Scheme::commit(&param, &honest).unwrap();
    assert_ne!(honest, forged);
    assert_eq!(
        AvidmGf2Scheme::commit(&forged_param, &forged).unwrap(),
        commit
    );

    let root = MerkleTree::from_elems(None, [commit.commit])
        .unwrap()
        .commitment();
    let header = header(
        AvidmGf2Commit { commit: root },
        &[(NAMESPACE, honest.len())],
    );

    let txs = namespace_transactions(&proof(&honest, &param, &commit), &header, NAMESPACE).unwrap();
    assert_eq!(txs[1], frame);

    let result =
        namespace_transactions(&proof(&forged, &forged_param, &commit), &header, NAMESPACE);
    assert!(
        matches!(
            result,
            Err(EvidenceError::NamespaceLength { proven, start: 0, end })
                if proven == forged.len() && end == honest.len()
        ),
        "{:?}",
        result.map(|txs| txs.iter().map(Vec::len).collect::<Vec<_>>())
    );
}
