//! Differential tests: the vendored subset against upstream espresso-network at the
//! vendored revision (a dev-dependency), on the fixtures and on seeded mutations of
//! them. See `VENDORED.md` for the deviations these tests allow.

// `fixture` is used by mainnet.rs only.
#[allow(dead_code)]
mod common;

use std::{
    collections::BTreeMap,
    panic::{catch_unwind, AssertUnwindSafe},
};

use alloy_primitives::U256;
use ark_ff::{BigInteger, PrimeField};
use ark_serialize::CanonicalSerialize;
use base64::{engine::general_purpose::STANDARD, Engine};
use committable::Committable;
use hokulea_espresso_da_verify as vendored;
use rand::{rngs::StdRng, Rng, SeedableRng};
use serde_json::Value;
use tagged_base64::TaggedBase64;

use common::fixture_json;

/// One chain of evidence: the header whose block Merkle tree root is trusted, an
/// optional proof of an older header under that root, and a namespace proof against
/// the proven header (or against the root header itself, without a header proof).
struct Scenario {
    name: &'static str,
    root_header: &'static str,
    header_proof: Option<&'static str>,
    ns_proof: &'static str,
    block: u64,
    namespace: u32,
    num_txs: usize,
}

const SCENARIOS: [Scenario; 3] = [
    Scenario {
        name: "mainnet-v0.6-anchored",
        root_header: "availability_header_37992819.json",
        header_proof: Some("light-client_header_37992819_37992818.json"),
        ns_proof: "light-client_namespace_37992818_33139.json",
        block: 37_992_818,
        namespace: 33_139,
        num_txs: 2,
    },
    Scenario {
        name: "mainnet-v0.6-header",
        root_header: "availability_header_38050417.json",
        header_proof: None,
        ns_proof: "light-client_namespace_38050417_33139.json",
        block: 38_050_417,
        namespace: 33_139,
        num_txs: 3,
    },
    Scenario {
        name: "decaf-v0.7-anchored",
        root_header: "availability_header_27953760.json",
        header_proof: Some("light-client_header_27953760_27953759.json"),
        ns_proof: "light-client_namespace_27953759_3313939.json",
        block: 27_953_759,
        namespace: 3_313_939,
        num_txs: 1,
    },
];

#[derive(Clone)]
struct Docs([Option<Value>; 3]);

const ROOT_HEADER: usize = 0;
const HEADER_PROOF: usize = 1;
const NS_PROOF: usize = 2;

impl Scenario {
    fn docs(&self) -> Docs {
        Docs([
            Some(fixture_json(self.root_header)),
            self.header_proof.map(fixture_json),
            Some(fixture_json(self.ns_proof)),
        ])
    }
}

/// Where a pipeline stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    ParseRootHeader,
    ParseHeaderProof,
    HeaderProof,
    ParseNsProof,
    NamespaceProof,
    Panic,
}

const PARSE_STAGE: [Stage; 3] = [
    Stage::ParseRootHeader,
    Stage::ParseHeaderProof,
    Stage::ParseNsProof,
];

/// Everything one side computes from a scenario. Equal outcomes mean equal verdicts and
/// equal intermediate values.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    /// `hash_bytes_to_field` of the root, as little-endian bytes.
    root_digest: Option<Vec<u8>>,
    root_header_commit: Option<Vec<u8>>,
    /// Commitment of the header the namespace proof is checked against.
    header_commit: Option<Vec<u8>>,
    result: Result<Vec<Vec<u8>>, Stage>,
}

impl Outcome {
    fn new() -> Self {
        Self {
            root_digest: None,
            root_header_commit: None,
            header_commit: None,
            result: Err(Stage::ParseRootHeader),
        }
    }

    fn panicked() -> Self {
        Self {
            result: Err(Stage::Panic),
            ..Self::new()
        }
    }
}

fn parse<T: serde::de::DeserializeOwned>(doc: &Option<Value>) -> Option<T> {
    serde_json::from_value(doc.clone()?).ok()
}

fn commit_bytes<T: Committable>(value: &T) -> Vec<u8> {
    AsRef::<[u8]>::as_ref(&value.commit()).to_vec()
}

fn digest_bytes<F: PrimeField, E>(field: Result<F, E>) -> Vec<u8> {
    let Ok(field) = field else {
        panic!("hash_bytes_to_field failed")
    };
    field.into_bigint().to_bytes_le()
}

fn run_vendored(docs: &Docs, s: &Scenario) -> Outcome {
    use vendored::vendor::hotshot_types::light_client::{hash_bytes_to_field, CircuitField};

    let mut out = Outcome::new();
    let Some(root_header) = parse::<vendored::Header>(&docs.0[ROOT_HEADER]) else {
        return out;
    };
    out.root_header_commit = Some(commit_bytes(&root_header));
    let root = root_header.block_merkle_tree_root();
    let mut bytes = Vec::new();
    root.serialize_compressed(&mut bytes)
        .expect("serialize root");
    let digest = digest_bytes(hash_bytes_to_field::<CircuitField>(&bytes));
    assert!(vendored::root_binds(U256::from_le_slice(&digest), &root));
    out.root_digest = Some(digest);

    let header = match &docs.0[HEADER_PROOF] {
        None if s.header_proof.is_none() => root_header,
        None => {
            out.result = Err(Stage::ParseHeaderProof);
            return out;
        }
        Some(_) => {
            let Some(proof) = parse::<vendored::HeaderProof>(&docs.0[HEADER_PROOF]) else {
                out.result = Err(Stage::ParseHeaderProof);
                return out;
            };
            out.header_commit = Some(commit_bytes(proof.header()));
            match vendored::verify_header_at(proof, root, s.block) {
                Ok(header) => header,
                Err(_) => {
                    out.result = Err(Stage::HeaderProof);
                    return out;
                }
            }
        }
    };
    out.header_commit = Some(commit_bytes(&header));

    let Some(ns_proof) = parse::<vendored::NamespaceProof>(&docs.0[NS_PROOF]) else {
        out.result = Err(Stage::ParseNsProof);
        return out;
    };
    out.result = vendored::namespace_transactions(&ns_proof, &header, s.namespace)
        .map_err(|_| Stage::NamespaceProof);
    out
}

fn run_upstream(docs: &Docs, s: &Scenario) -> Outcome {
    use espresso_types::{Header, NamespaceId};
    use hotshot_types::light_client::{hash_bytes_to_field, CircuitField};
    use light_client::consensus::{header::HeaderProof, namespace::NamespaceProof};

    let mut out = Outcome::new();
    let Some(root_header) = parse::<Header>(&docs.0[ROOT_HEADER]) else {
        return out;
    };
    out.root_header_commit = Some(commit_bytes(&root_header));
    let root = root_header.block_merkle_tree_root();
    let mut bytes = Vec::new();
    root.serialize_compressed(&mut bytes)
        .expect("serialize root");
    out.root_digest = Some(digest_bytes(hash_bytes_to_field::<CircuitField>(&bytes)));

    let header = match &docs.0[HEADER_PROOF] {
        None if s.header_proof.is_none() => root_header,
        None => {
            out.result = Err(Stage::ParseHeaderProof);
            return out;
        }
        Some(_) => {
            let Some(proof) = parse::<HeaderProof>(&docs.0[HEADER_PROOF]) else {
                out.result = Err(Stage::ParseHeaderProof);
                return out;
            };
            out.header_commit = Some(commit_bytes(proof.header()));
            match proof.verify_at_height(root, s.block) {
                Ok(header) => header,
                Err(_) => {
                    out.result = Err(Stage::HeaderProof);
                    return out;
                }
            }
        }
    };
    out.header_commit = Some(commit_bytes(&header));

    let Some(ns_proof) = parse::<NamespaceProof>(&docs.0[NS_PROOF]) else {
        out.result = Err(Stage::ParseNsProof);
        return out;
    };
    out.result = ns_proof
        .verify(&header, NamespaceId::from(s.namespace))
        .map(|txs| txs.into_iter().map(|tx| tx.into_payload()).collect())
        .map_err(|_| Stage::NamespaceProof);
    out
}

fn guarded(run: impl FnOnce() -> Outcome) -> Outcome {
    catch_unwind(AssertUnwindSafe(run)).unwrap_or_else(|_| Outcome::panicked())
}

// Unmutated fixtures.

#[test]
fn fixtures_verify_identically() {
    for s in &SCENARIOS {
        let docs = s.docs();
        let vendored = run_vendored(&docs, s);
        let upstream = run_upstream(&docs, s);
        assert_eq!(vendored, upstream, "{}", s.name);
        let txs = vendored.result.expect("fixture verifies");
        assert_eq!(txs.len(), s.num_txs, "{}", s.name);
    }
}

/// JSON and bincode (the layout VBS wraps) encodings are byte-identical, and each side
/// reads the other's bincode.
#[test]
fn encodings_match_upstream() {
    fn check<V, U>(name: &str, json: &Value)
    where
        V: serde::Serialize + serde::de::DeserializeOwned,
        U: serde::Serialize + serde::de::DeserializeOwned,
    {
        let v: V = serde_json::from_value(json.clone()).expect(name);
        let u: U = serde_json::from_value(json.clone()).expect(name);
        assert_eq!(
            serde_json::to_value(&v).expect(name),
            serde_json::to_value(&u).expect(name),
            "json {name}"
        );
        let v_bin = bincode::serialize(&v).expect(name);
        let u_bin = bincode::serialize(&u).expect(name);
        assert_eq!(v_bin, u_bin, "bincode {name}");
        let v_from_u: V = bincode::deserialize(&u_bin).expect(name);
        let u_from_v: U = bincode::deserialize(&v_bin).expect(name);
        assert_eq!(bincode::serialize(&v_from_u).expect(name), u_bin, "{name}");
        assert_eq!(bincode::serialize(&u_from_v).expect(name), v_bin, "{name}");
    }

    for s in &SCENARIOS {
        let docs = s.docs();
        check::<vendored::Header, espresso_types::Header>(
            s.root_header,
            docs.0[ROOT_HEADER].as_ref().expect("root header"),
        );
        if let Some(json) = &docs.0[HEADER_PROOF] {
            check::<vendored::HeaderProof, light_client::consensus::header::HeaderProof>(
                s.header_proof.expect("header proof"),
                json,
            );
        }
        check::<vendored::NamespaceProof, light_client::consensus::namespace::NamespaceProof>(
            s.ns_proof,
            docs.0[NS_PROOF].as_ref().expect("namespace proof"),
        );
    }
}

/// The deliberate verdict difference: the vendored `Header` reads versions 0.6 and 0.7
/// only, where upstream also reads older ones.
#[test]
fn header_versions_other_than_v06_v07_rejected() {
    let mut json = fixture_json("availability_header_37992819.json");
    for (major, minor) in [(0, 1), (0, 2), (0, 3), (0, 4), (0, 5), (0, 8), (1, 6)] {
        json["version"]["Version"] = serde_json::json!({ "major": major, "minor": minor });
        let result = serde_json::from_value::<vendored::Header>(json.clone());
        assert!(result.is_err(), "{major}.{minor}");
    }

    // v0.5 headers have the v0.6 layout, so upstream reads this one.
    json["version"]["Version"] = serde_json::json!({ "major": 0, "minor": 5 });
    let upstream: espresso_types::Header = serde_json::from_value(json).expect("upstream v0.5");
    assert_eq!(upstream.version().minor, 5);
}

// Seeded mutations.

const MUTATIONS_PER_DOC: usize = 150;
const SEED: u64 = 0x5eed_e5b2_e550;

#[derive(Default, Debug)]
struct Tally {
    both_accept: usize,
    both_reject_same_stage: usize,
    both_reject_other_stage: usize,
    unsupported_only_vendored_rejects: usize,
}

/// Mutates one JSON value of `doc` and returns a category for the mutation: the
/// value's pointer, with array indices replaced by `#`. `None` if nothing changed or
/// the mutation is skipped.
fn mutate(rng: &mut StdRng, doc: &mut Value) -> Option<String> {
    let mut leaves = Vec::new();
    let mut keys = Vec::new();
    collect(doc, String::new(), &mut leaves, &mut keys);

    if rng.gen_bool(0.125) && !keys.is_empty() {
        let (parent, key) = keys[rng.gen_range(0..keys.len())].clone();
        let object = doc.pointer_mut(&parent)?.as_object_mut()?;
        let new_key = renamed_key(rng, &key);
        let value = object.remove(&key)?;
        object.insert(new_key.clone(), value);
        return Some(format!("{}/<rename {key} -> {new_key}>", category(&parent)));
    }

    let pointer = leaves[rng.gen_range(0..leaves.len())].clone();
    let leaf = doc.pointer_mut(&pointer)?;
    let mutated = mutated_leaf(rng, leaf)?;
    if mutated == *leaf {
        return None;
    }
    *leaf = mutated;
    Some(category(&pointer))
}

fn collect(v: &Value, at: String, leaves: &mut Vec<String>, keys: &mut Vec<(String, String)>) {
    match v {
        Value::Object(map) if !map.is_empty() => {
            for (k, child) in map {
                keys.push((at.clone(), k.clone()));
                collect(child, format!("{at}/{k}"), leaves, keys);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (i, child) in items.iter().enumerate() {
                collect(child, format!("{at}/{i}"), leaves, keys);
            }
        }
        _ => leaves.push(at),
    }
}

fn category(pointer: &str) -> String {
    pointer
        .split('/')
        .map(|seg| {
            if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
                "#"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Renames a key, preferring the other variant names of the same enum so that the
/// placeholders for unsupported variants are exercised.
fn renamed_key(rng: &mut StdRng, key: &str) -> String {
    const VARIANTS: [&str; 5] = ["V0", "V1", "V1IncorrectEncoding", "V2", "V3"];
    const EITHER: [&str; 3] = ["Left", "Right", "Version"];
    let pick = |rng: &mut StdRng, names: &[&str]| -> String {
        let others: Vec<_> = names.iter().filter(|n| **n != key).collect();
        others[rng.gen_range(0..others.len())].to_string()
    };
    if VARIANTS.contains(&key) {
        pick(rng, &VARIANTS)
    } else if EITHER.contains(&key) {
        pick(rng, &EITHER)
    } else if rng.gen_bool(0.5) {
        // Upstream trims map keys of a header, so this must not change any verdict.
        format!(" {key}")
    } else {
        format!("{key}x")
    }
}

fn mutated_leaf(rng: &mut StdRng, leaf: &Value) -> Option<Value> {
    Some(match leaf {
        Value::Number(n) => {
            let x = n.as_u64()?;
            match rng.gen_range(0..7) {
                0 => x.wrapping_add(1).into(),
                1 => x.wrapping_sub(1).into(),
                2 => 0u64.into(),
                3 => u64::MAX.into(),
                4 => (u64::from(u32::MAX) + 1).into(),
                5 => (-1i64).into(),
                _ => x.to_string().into(),
            }
        }
        Value::String(s) => mutated_string(rng, s)?.into(),
        Value::Bool(b) => (!b).into(),
        Value::Null => 0u64.into(),
        Value::Array(_) | Value::Object(_) => Value::Null,
    })
}

/// `None` for a mutation that is skipped, see [`grows_a_length_prefix`].
fn mutated_string(rng: &mut StdRng, s: &str) -> Option<String> {
    if let Ok(tb64) = TaggedBase64::parse(s) {
        let tag = tb64.tag();
        let mut value = tb64.value();
        match rng.gen_range(0..3) {
            0 if !value.is_empty() => {
                let before = value.clone();
                let at = flip_bit(rng, &mut value);
                if grows_a_length_prefix(&before, &value, at) {
                    return None;
                }
            }
            1 => {
                const TAGS: [&str; 5] = ["HASH", "AvidMCommit", "AvidmGf2Commit", "FIELD", "X"];
                let other = TAGS[rng.gen_range(0..TAGS.len())];
                return Some(TaggedBase64::new(other, &value).expect("tag").to_string());
            }
            _ => {
                value.pop();
            }
        }
        return Some(TaggedBase64::new(&tag, &value).expect("tag").to_string());
    }
    if let Some(hex) = s.strip_prefix("0x") {
        let mut digits: Vec<u8> = hex.bytes().collect();
        if !digits.is_empty() && rng.gen_bool(0.8) {
            let i = rng.gen_range(0..digits.len());
            digits[i] = if digits[i] == b'0' { b'f' } else { b'0' };
        } else {
            digits.push(b'1');
        }
        return Some(format!("0x{}", String::from_utf8(digits).expect("ascii")));
    }
    if let Ok(mut bytes) = STANDARD.decode(s) {
        match rng.gen_range(0..3) {
            0 if !bytes.is_empty() => {
                let before = bytes.clone();
                let at = flip_bit(rng, &mut bytes);
                if grows_a_length_prefix(&before, &bytes, at) {
                    return None;
                }
            }
            1 => bytes.push(rng.gen()),
            _ => {
                bytes.pop();
            }
        }
        return Some(STANDARD.encode(bytes));
    }
    Some(format!("{s}0"))
}

/// Flips one bit and returns the index of its byte.
fn flip_bit(rng: &mut StdRng, bytes: &mut [u8]) -> usize {
    let i = rng.gen_range(0..bytes.len());
    bytes[i] ^= 1 << rng.gen_range(0..8);
    i
}

/// Whether the flip at byte `at` turned a small little-endian `u64` into a huge one.
///
/// Such a value is most likely an ark-serialize `Vec` length, and both upstream and the
/// vendored subset (the same jellyfish and ark-serialize code) then call
/// `Vec::with_capacity` with it, which aborts the process instead of returning an error.
/// An abort cannot be compared, so these mutations are skipped. The bound is the element
/// count times the element size: 2^20 keeps the largest such allocation far below a CI
/// runner's memory, while real proofs hold a few hundred elements at most. Hash and field
/// bytes rarely form a `u64` below 2^20, so this skips little else.
fn grows_a_length_prefix(before: &[u8], after: &[u8], at: usize) -> bool {
    const SMALL: u64 = 1 << 20;
    let word = |bytes: &[u8], start: usize| {
        u64::from_le_bytes(bytes[start..start + 8].try_into().expect("8 bytes"))
    };
    let first = at.saturating_sub(7);
    let last = at.min(before.len().saturating_sub(8));
    (first..=last)
        .filter(|start| start + 8 <= before.len())
        .any(|start| word(before, start) < SMALL && word(after, start) >= SMALL)
}

/// Whether the mutation at `pointer` made the header use a version the vendored subset
/// does not read, upstream reads, and v0.6+ headers never carry: a header version other
/// than 0.6 or 0.7, or a payload commitment other than the AvidmGf2 (V2) one.
/// `pointer` holds no array indices on these paths, so the category is the pointer.
fn is_unsupported_version(doc: &Value, pointer: &str) -> bool {
    if pointer.ends_with("/payload_commitment") {
        let tag = doc
            .pointer(pointer)
            .and_then(Value::as_str)
            .and_then(|s| TaggedBase64::parse(s).ok())
            .map(|tb64| tb64.tag());
        return matches!(tag.as_deref(), Some("HASH" | "AvidMCommit"));
    }
    let Some(at) = pointer.find("/version") else {
        return false;
    };
    let version = format!("{}/version/Version", &pointer[..at]);
    let part = |name: &str| doc.pointer(&format!("{version}/{name}"))?.as_u64();
    !matches!((part("major"), part("minor")), (Some(0), Some(6 | 7)))
}

/// Mutates one fixture value at a time and runs both pipelines on the result.
///
/// Required: wherever either side accepts, both accept with identical transactions and
/// intermediate values, except that only the vendored side rejects a header of a version
/// it does not read (see `is_unsupported_version`). The vendored side may reject at another stage (for
/// example, it fails to parse unsupported variants that upstream parses and then
/// rejects), but never panics where upstream does not.
#[test]
fn mutations_get_the_same_verdict() {
    let mutations = std::env::var("MUTATIONS_PER_DOC")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(MUTATIONS_PER_DOC);
    let mut rng = StdRng::seed_from_u64(SEED);
    let mut tallies: BTreeMap<String, Tally> = BTreeMap::new();
    let mut total = Tally::default();
    let mut skipped = 0;

    for s in &SCENARIOS {
        let docs = s.docs();
        for doc in [ROOT_HEADER, HEADER_PROOF, NS_PROOF] {
            if docs.0[doc].is_none() {
                continue;
            }
            for _ in 0..mutations {
                let mut mutated = docs.clone();
                let Some(cat) = mutate(&mut rng, mutated.0[doc].as_mut().expect("doc")) else {
                    skipped += 1;
                    continue;
                };
                let vendored = guarded(|| run_vendored(&mutated, s));
                let upstream = guarded(|| run_upstream(&mutated, s));

                let context =
                    || format!("{} doc {doc} {cat}:\n{vendored:#?}\n{upstream:#?}", s.name);
                for (v, u) in [
                    (&vendored.root_digest, &upstream.root_digest),
                    (&vendored.root_header_commit, &upstream.root_header_commit),
                    (&vendored.header_commit, &upstream.header_commit),
                ] {
                    if let (Some(v), Some(u)) = (v, u) {
                        assert_eq!(v, u, "{}", context());
                    }
                }

                let tally = tallies
                    .entry(format!("{} {}", s.name, cat_prefix(doc, &cat)))
                    .or_default();
                let counter = match (&vendored.result, &upstream.result) {
                    (Ok(v), Ok(u)) => {
                        assert_eq!(v, u, "{}", context());
                        &mut tally.both_accept
                    }
                    (Err(v), Err(u)) if v == u => &mut tally.both_reject_same_stage,
                    (Err(Stage::Panic), _) => panic!("only vendored panics: {}", context()),
                    (Err(v), _)
                        if *v == PARSE_STAGE[doc]
                            && is_unsupported_version(
                                mutated.0[doc].as_ref().expect("doc"),
                                &cat,
                            ) =>
                    {
                        &mut tally.unsupported_only_vendored_rejects
                    }
                    (Err(_), Err(_)) => &mut tally.both_reject_other_stage,
                    _ => panic!("verdicts differ: {}", context()),
                };
                *counter += 1;
            }
        }
    }

    for (cat, t) in &tallies {
        eprintln!("{cat}: {t:?}");
        total.both_accept += t.both_accept;
        total.both_reject_same_stage += t.both_reject_same_stage;
        total.both_reject_other_stage += t.both_reject_other_stage;
        total.unsupported_only_vendored_rejects += t.unsupported_only_vendored_rejects;
    }
    eprintln!("total: {total:?}, skipped mutations: {skipped}");
    // The mutations reach both verdicts, so the comparison above discriminates.
    assert!(
        total.both_accept > 0 && total.both_reject_same_stage > 0,
        "{total:?}"
    );
}

/// Groups categories by document and top-level field, to keep the summary short.
fn cat_prefix(doc: usize, cat: &str) -> String {
    const DOCS: [&str; 3] = ["root_header", "header_proof", "ns_proof"];
    let depth = if doc == HEADER_PROOF { 4 } else { 3 };
    let prefix: Vec<_> = cat.split('/').take(depth).collect();
    format!("{}{}", DOCS[doc], prefix.join("/"))
}
