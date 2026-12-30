# Vendored espresso-network subset

`src/vendor` holds the part of espresso-network, rev
`026fe70683e5a38baf07840f23d5b6a07bfc7dde`, that evidence verification needs. Upstream
`espresso-types`, `hotshot-types` and `light-client` cannot link into a zkVM guest:
they pull in tokio, alloy 2, `hotshot-contract-adapter`, the 32 MiB KZG SRS and rayon.
The vendored code builds on the same primitives as upstream (`committable`, jellyfish
`jf-merkle-tree`/`jf-merkle-tree-compat`/`jf-rescue`/`jf-crhf`, `reed-solomon-simd`,
`blake3`, `tagged-base64`), so commitments, Merkle and VID verification run the same
code as upstream.

Upstream stays a dev-dependency: `tests/differential.rs` checks the subset against it.

## Layout

Each upstream crate root is a module under `src/vendor`, and each file keeps its
upstream path. Paths are rewritten mechanically: `crate::` becomes
`crate::vendor::<crate>::`. Every file starts with a header naming its upstream file
and listing what was kept and removed; upstream doc comments are kept verbatim.

| Module | Upstream | Lines |
|--------|----------|------:|
| `alloy_compat` | `crates/alloy-compat/src/lib.rs` (`ethers_serde`) | 140 |
| `espresso_utils` | `crates/espresso/utils/src/ser.rs` | 98 |
| `vbs` | crates.io `vbs` 0.1.7, `src/version.rs` (`Version`) | 16 |
| `vid` | `crates/vid/src/{lib,utils,utils/blake3,avidm_gf2,avidm_gf2/*}.rs` | 479 |
| `hotshot_types` | `crates/hotshot/types/src/{lib,data,light_client,utils,vid/avidm_gf2}.rs` | 163 |
| `espresso_types` | `crates/espresso/types/src/{lib,eth_signature_key}.rs`, `src/v0/**` | 2229 |
| `light_client` | `crates/light-client/src/{lib,consensus/header,consensus/namespace}.rs` | 173 |
| | total, with `mod.rs` | 3293 |

Within `espresso_types/v0`, the files map one to one to upstream files of the same
name; `x.rs` next to `x/` stands for upstream `x/mod.rs`.

## Deviations from upstream

- **Header versions.** `Header` has the V6 and V7 variants only. Any other version,
  including v0.1 headers, fails to deserialize (a serde error) where upstream reads it.
  Versions 0.6 and later are the only ones a v0.6+ chain produces
  (`NEW_PROTOCOL_VERSION` is 0.6). An unsupported variant would make
  `Header::commit` fallible.
- **Unsupported variants.** `NsProof::{V0, V1, V1IncorrectEncoding}`,
  `VidCommon::{V0, V1}` and `EitherOrVersion::{Left, Right}` hold the `Unsupported`
  placeholder (`src/vendor/mod.rs`), which keeps the variant indices of upstream.
  JSON input of these variants deserializes (the payload is skipped) and verification
  rejects it, as upstream does for a version mismatch; they never serialize.
- **VID commitment.** `VidCommitment` has the V2 (`AvidmGf2Commit`) variant only; the
  `HASH` and `AvidMCommit` tags fail to parse.
- **ethers types.** `ethers_core::types::{U256, H160, H256}` are spelled
  `primitive_types::*`, the types `ethers-core` re-exports, so serde encodings are
  unchanged.
- **Parallelism.** `par_iter` in VID is `iter`, and `jf-merkle-tree` is built without
  its default `parallel` feature.
- **Untrusted lengths.** `NsProof::ns_proof` (the namespace Merkle path) deserializes
  through `src/ark_lengths.rs`, which rejects any ark-serialize `Vec` length whose
  elements cannot fit in the bytes after it before ark-serialize allocates for it.
  Upstream aborts the process on such a length; here it is a serde error. Encodings
  are unchanged, and every input rejected this way upstream rejects too (or aborts on).
- **Visibility.** `NsTable::read_ns_offset_unchecked` is `pub(crate)`, for the length rule
  below.
- **Pruning.** Builders, construction, state transitions, query types, logging and
  upstream tests are removed. `StakeTableState` is an uninhabited type: a header only
  carries its commitment, which depends on the tag alone.

## Stricter than upstream

`namespace_transactions` (`src/lib.rs`), which wraps the vendored `NamespaceProof::verify`,
rejects two kinds of proof that upstream accepts: one for another namespace table entry
than the first that holds the namespace, and one whose payload is not as long as that
entry's range in the table. The second is a soundness rule: the prover supplies the
Reed-Solomon parameters, and the namespace commitment binds neither them nor the length.

The bincode layout (what VBS wraps) is preserved and checked by the differential tests
on the fixtures; no VBS envelope is tested.

## Differential tests

`tests/differential.rs` runs upstream and the vendored subset on the same input:

- `fixtures_verify_identically`: equal root digests (`hash_bytes_to_field`), header
  commitments and transactions on all fixtures.
- `encodings_match_upstream`: equal JSON and bincode encodings, and cross-decoding.
- `header_versions_other_than_v06_v07_rejected`: the version deviation above.
- `mutations_get_the_same_verdict`: seeded single-value mutations of every fixture
  (`MUTATIONS_PER_DOC`, default 150 per document). Wherever either side accepts, both
  accept with identical transactions and intermediate values; the vendored side may
  reject only an unsupported version or a namespace table that breaks the length rule on
  its own, and never panics where upstream does
  not. The vendored side runs every mutation. Upstream skips the mutations that
  `check_ark_lengths` rejects, since it would abort in `Vec::with_capacity`; the
  vendored side must reject those at parsing.

## Re-vendoring

1. Bump `REV` in the file headers, `src/lib.rs` and the dev-dependencies in
   `Cargo.toml`, and align the jellyfish, `committable` and `reed-solomon-simd` pins
   with the upstream `Cargo.toml`.
2. For each file in the table, diff the upstream file between the old and new revision
   (`git diff OLD NEW -- <path>`) and port the changes to the kept items.
3. If a new header version appears, add its variant to `Header` and its arms to
   `impls/header.rs`, and widen `is_unsupported_version` in the differential tests.
4. Add fixtures of the new version (see `tests/fixtures/README.md`) and run
   `just test-espresso-da-verify`.
