// Vendored from espresso-network rev 026fe70683e5a38baf07840f23d5b6a07bfc7dde,
// `crates/hotshot/types/src/light_client.rs`.
//
// Kept: `CircuitField` and `hash_bytes_to_field`.
// Removed: the light-client and stake-table state types, the state key pairs, `ToFieldsLightClientCompat`
// and the tests.

use ark_ff::PrimeField;
use jf_crhf::CRHF;
use jf_rescue::{crhf::VariableLengthRescueCRHF, RescueError, RescueParameter};

/// Base field in the prover circuit
pub type CircuitField = ark_ed_on_bn254::Fq;

pub fn hash_bytes_to_field<F: RescueParameter>(bytes: &[u8]) -> Result<F, RescueError> {
    // make sure that `mod_order` won't happen.
    let bytes_len = (<F as PrimeField>::MODULUS_BIT_SIZE.div_ceil(8) - 1) as usize;
    let elem = bytes
        .chunks(bytes_len)
        .map(F::from_le_bytes_mod_order)
        .collect::<Vec<_>>();
    Ok(VariableLengthRescueCRHF::<_, 1>::evaluate(elem)?[0])
}
