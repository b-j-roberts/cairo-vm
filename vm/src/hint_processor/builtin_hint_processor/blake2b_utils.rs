use crate::stdlib::{borrow::Cow, collections::HashMap, prelude::*};

use crate::types::errors::math_errors::MathError;
use crate::Felt252;
use crate::{
    hint_processor::{
        builtin_hint_processor::{
            blake2b_hash::{blake2b_compress, IV},
            hint_utils::{get_ptr_from_var_name, get_relocatable_from_var_name},
        },
        hint_processor_definition::HintReference,
    },
    math_utils::pow2_const_nz,
    serde::deserialize_program::ApTracking,
    types::relocatable::{MaybeRelocatable, Relocatable},
    vm::{errors::hint_errors::HintError, vm_core::VirtualMachine},
};

use num_traits::ToPrimitive;

use super::hint_utils::get_integer_from_var_name;

/// Convert a range of Felt252 values to a fixed-size u64 array
fn get_fixed_size_u64_array<const T: usize>(
    h_range: &Vec<Cow<Felt252>>,
) -> Result<[u64; T], HintError> {
    let mut u64_vec = Vec::<u64>::with_capacity(h_range.len());
    for num in h_range {
        u64_vec.push(num.to_u64().ok_or(HintError::BigintToU64Fail)?);
    }
    u64_vec
        .try_into()
        .map_err(|_| HintError::FixedSizeArrayFail(T))
}

/// Convert a Vec<u64> to Vec<MaybeRelocatable> for writing to VM memory
fn get_maybe_relocatable_array_from_u64(array: &Vec<u64>) -> Vec<MaybeRelocatable> {
    let mut new_array = Vec::<MaybeRelocatable>::with_capacity(array.len());
    for element in array {
        new_array.push(MaybeRelocatable::from(Felt252::from(*element)));
    }
    new_array
}

/// Helper function for the Cairo blake2b() implementation.
/// Computes the blake2b compress function and fills the value in the right position.
///
/// Memory layout for Blake2b (using 64-bit words):
/// - output_ptr - 42: h[0..8] (8 u64 values = 8 felts)
/// - output_ptr - 34: message[0..16] (16 u64 values = 16 felts)
/// - output_ptr - 18: t0 (1 felt for low 64 bits of counter)
/// - output_ptr - 17: t1 (1 felt for high 64 bits of counter)
/// - output_ptr - 16: f0 (1 felt for finalization flag)
/// - output_ptr - 15..output_ptr: reserved
/// - output_ptr: output[0..8] (8 u64 values = 8 felts)
fn compute_blake2b_func(vm: &mut VirtualMachine, output_ptr: Relocatable) -> Result<(), HintError> {
    let h = get_fixed_size_u64_array::<8>(&vm.get_integer_range((output_ptr - 26)?, 8)?)?;
    let message = get_fixed_size_u64_array::<16>(&vm.get_integer_range((output_ptr - 18)?, 16)?)?;
    let t = vm.get_integer((output_ptr - 2)?)?.to_u64().ok_or(HintError::BigintToU64Fail)?;
    let f = vm.get_integer((output_ptr - 1)?)?.to_u64().ok_or(HintError::BigintToU64Fail)?;
    let new_state =
        get_maybe_relocatable_array_from_u64(&blake2b_compress(&h, &message, t, 0, f, 0));
    vm.load_data(output_ptr, &new_state)
        .map_err(HintError::Memory)?;
    Ok(())
}

/// Implements hint:
///    from starkware.cairo.common.cairo_blake2b.blake2b_utils import compute_blake2b_func
///    compute_blake2b_func(segments=segments, output_ptr=ids.output)
pub fn compute_blake2b(
    vm: &mut VirtualMachine,
    ids_data: &HashMap<String, HintReference>,
    ap_tracking: &ApTracking,
) -> Result<(), HintError> {
    let output = get_ptr_from_var_name("output", vm, ids_data, ap_tracking)?;
    compute_blake2b_func(vm, output)
}

/// Implements Hint for finalize_blake2b
/// Adds dummy pairs of input and output for proof verification.
///
/// For Blake2b:
/// - Uses 64-byte output config: IV[0] ^ 0x01010040
/// - N_PACKED_INSTANCES = 7 (same as Blake2s)
/// - Message block is 16 x u64 = 128 bytes
pub fn finalize_blake2b(
    vm: &mut VirtualMachine,
    ids_data: &HashMap<String, HintReference>,
    ap_tracking: &ApTracking,
) -> Result<(), HintError> {
    const N_PACKED_INSTANCES: usize = 7;
    let blake2b_ptr_end = get_ptr_from_var_name("blake2b_ptr_end", vm, ids_data, ap_tracking)?;
    let message: [u64; 16] = [0; 16];
    let mut modified_iv = IV;
    // Config byte for 64-byte output, no key: 0x01010040
    modified_iv[0] = IV[0] ^ 0x01010040;
    let output = blake2b_compress(&modified_iv, &message, 0, 0, 0xffffffffffffffff, 0);

    // Build padding: modified_iv + message + [0, 0xffffffffffffffff] + output
    let mut padding = modified_iv.to_vec();
    padding.extend(message);
    padding.extend([0u64, 0xffffffffffffffffu64]);
    padding.extend(output);
    let padding = padding.as_slice();

    let mut full_padding = Vec::<u64>::with_capacity(padding.len() * N_PACKED_INSTANCES);
    for _ in 0..N_PACKED_INSTANCES - 1 {
        full_padding.extend_from_slice(padding);
    }
    let data = get_maybe_relocatable_array_from_u64(&full_padding);
    vm.load_data(blake2b_ptr_end, &data)
        .map_err(HintError::Memory)?;
    Ok(())
}

/// Implements Hint for finalize_blake2b_v3
/// Same as finalize_blake2b but with different padding order:
/// message + modified_iv + [0, 0xffffffffffffffff] + output
pub fn finalize_blake2b_v3(
    vm: &mut VirtualMachine,
    ids_data: &HashMap<String, HintReference>,
    ap_tracking: &ApTracking,
) -> Result<(), HintError> {
    const N_PACKED_INSTANCES: usize = 7;
    let blake2b_ptr_end = get_ptr_from_var_name("blake2b_ptr_end", vm, ids_data, ap_tracking)?;
    let message: [u64; 16] = [0; 16];
    let mut modified_iv = IV;
    modified_iv[0] = IV[0] ^ 0x01010040;
    let output = blake2b_compress(&modified_iv, &message, 0, 0, 0xffffffffffffffff, 0);

    // Different padding order for v3
    let mut padding = message.to_vec();
    padding.extend(modified_iv);
    padding.extend([0u64, 0xffffffffffffffffu64]);
    padding.extend(output);
    let padding = padding.as_slice();

    let mut full_padding = Vec::<u64>::with_capacity(padding.len() * N_PACKED_INSTANCES);
    for _ in 0..N_PACKED_INSTANCES - 1 {
        full_padding.extend_from_slice(padding);
    }
    let data = get_maybe_relocatable_array_from_u64(&full_padding);
    vm.load_data(blake2b_ptr_end, &data)
        .map_err(HintError::Memory)?;
    Ok(())
}

/// Implements Hint:
///     B = 64
///     MASK = 2 ** 64 - 1
///     segments.write_arg(ids.data, [(ids.low >> (B * i)) & MASK for i in range(2)])
///     segments.write_arg(ids.data + 2, [(ids.high >> (B * i)) & MASK for i in range(2)])
///
/// Breaks a Uint256 into 4 u64 limbs (2 from low, 2 from high)
pub fn blake2b_add_uint256(
    vm: &mut VirtualMachine,
    ids_data: &HashMap<String, HintReference>,
    ap_tracking: &ApTracking,
) -> Result<(), HintError> {
    let data_ptr = get_ptr_from_var_name("data", vm, ids_data, ap_tracking)?;
    let low_addr = get_relocatable_from_var_name("low", vm, ids_data, ap_tracking)?;
    let high_addr = get_relocatable_from_var_name("high", vm, ids_data, ap_tracking)?;
    let mut low = vm.get_integer(low_addr)?.into_owned();
    let mut high = vm.get_integer(high_addr)?.into_owned();

    let b = pow2_const_nz(64);
    let mut data = Vec::<MaybeRelocatable>::with_capacity(4);

    // Split low into 2 u64 limbs
    for _ in 0..2 {
        let (q, r) = low.div_rem(b);
        data.push(r.into());
        low = q;
    }
    // Split high into 2 u64 limbs
    for _ in 0..2 {
        let (q, r) = high.div_rem(b);
        data.push(r.into());
        high = q;
    }

    vm.load_data(data_ptr, &data).map_err(HintError::Memory)?;
    Ok(())
}

/// Implements Hint (big-endian version):
///     B = 64
///     MASK = 2 ** 64 - 1
///     segments.write_arg(ids.data, [(ids.high >> (B * (1 - i))) & MASK for i in range(2)])
///     segments.write_arg(ids.data + 2, [(ids.low >> (B * (1 - i))) & MASK for i in range(2)])
pub fn blake2b_add_uint256_bigend(
    vm: &mut VirtualMachine,
    ids_data: &HashMap<String, HintReference>,
    ap_tracking: &ApTracking,
) -> Result<(), HintError> {
    let data_ptr = get_ptr_from_var_name("data", vm, ids_data, ap_tracking)?;
    let low_addr = get_relocatable_from_var_name("low", vm, ids_data, ap_tracking)?;
    let high_addr = get_relocatable_from_var_name("high", vm, ids_data, ap_tracking)?;
    let mut low = vm.get_integer(low_addr)?.into_owned();
    let mut high = vm.get_integer(high_addr)?.into_owned();

    let b = pow2_const_nz(64);
    let mut data = Vec::<MaybeRelocatable>::with_capacity(4);

    // Split low into 2 u64 limbs
    for _ in 0..2 {
        let (q, r) = low.div_rem(b);
        data.push(r.into());
        low = q;
    }
    // Split high into 2 u64 limbs
    for _ in 0..2 {
        let (q, r) = high.div_rem(b);
        data.push(r.into());
        high = q;
    }

    // Reverse for big-endian
    data.reverse();

    vm.load_data(data_ptr, &data).map_err(HintError::Memory)?;
    Ok(())
}

/// Example blake2b compress hint for cairo_examples library
pub fn example_blake2b_compress(
    vm: &mut VirtualMachine,
    ids_data: &HashMap<String, HintReference>,
    ap_tracking: &ApTracking,
) -> Result<(), HintError> {
    let blake2b_start = get_ptr_from_var_name("blake2b_start", vm, ids_data, ap_tracking)?;
    let output = get_ptr_from_var_name("output", vm, ids_data, ap_tracking)?;
    let n_bytes = get_integer_from_var_name("n_bytes", vm, ids_data, ap_tracking).map(|x| {
        x.to_u64()
            .ok_or_else(|| HintError::Math(MathError::Felt252ToU64Conversion(Box::new(x))))
    })??;

    let message = get_fixed_size_u64_array::<16>(&vm.get_integer_range(blake2b_start, 16)?)?;
    let mut modified_iv = IV;
    modified_iv[0] = IV[0] ^ 0x01010040;
    let new_state = blake2b_compress(&modified_iv, &message, n_bytes, 0, 0xffffffffffffffff, 0);
    let new_state: Vec<MaybeRelocatable> = new_state
        .iter()
        .map(|x| MaybeRelocatable::from(Felt252::from(*x)))
        .collect();
    vm.segments.write_arg(output, &new_state)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{relocatable, utils::test_utils::*};
    use assert_matches::assert_matches;

    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::*;

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn finalize_blake2b_valid() {
        let mut vm = vm!();
        vm.run_context.fp = 1;
        vm.segments = segments![((1, 0), (2, 0))];
        add_segments!(vm, 1);
        let ids_data = ids_data!["blake2b_ptr_end"];

        assert_matches!(finalize_blake2b(&mut vm, &ids_data, &ApTracking::default()), Ok(()));

        // Verify that data was written (N_PACKED_INSTANCES - 1 = 6 instances)
        // Each instance: 8 (iv) + 16 (message) + 2 (t,f) + 8 (output) = 34 u64 values
        // Total: 34 * 6 = 204 u64 values
        let written_data = vm.segments.memory.get_integer_range(relocatable!(2, 0), 204);
        assert!(written_data.is_ok());
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn blake2b_add_uint256_valid_zero() {
        let mut vm = vm!();
        vm.run_context.fp = 3;
        vm.segments = segments![((1, 0), (2, 0)), ((1, 1), 0), ((1, 2), 0)];
        vm.segments.add();
        let ids_data = ids_data!["data", "high", "low"];

        assert_matches!(blake2b_add_uint256(&mut vm, &ids_data, &ApTracking::default()), Ok(()));

        // Should write 4 zeros (2 from low, 2 from high)
        check_memory![
            vm.segments.memory,
            ((2, 0), 0),
            ((2, 1), 0),
            ((2, 2), 0),
            ((2, 3), 0)
        ];
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn blake2b_add_uint256_valid_non_zero() {
        let mut vm = vm!();
        vm.run_context.fp = 3;
        // low = 20, high = 25
        vm.segments = segments![((1, 0), (2, 0)), ((1, 1), 25), ((1, 2), 20)];
        vm.segments.add();
        let ids_data = ids_data!["data", "high", "low"];

        assert_matches!(blake2b_add_uint256(&mut vm, &ids_data, &ApTracking::default()), Ok(()));

        check_memory![
            vm.segments.memory,
            ((2, 0), 20),  // low limb 0
            ((2, 1), 0),   // low limb 1
            ((2, 2), 25),  // high limb 0
            ((2, 3), 0)    // high limb 1
        ];
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn blake2b_add_uint256_bigend_valid() {
        let mut vm = vm!();
        vm.run_context.fp = 3;
        vm.segments = segments![((1, 0), (2, 0)), ((1, 1), 25), ((1, 2), 20)];
        vm.segments.add();
        let ids_data = ids_data!["data", "high", "low"];

        assert_matches!(blake2b_add_uint256_bigend(&mut vm, &ids_data, &ApTracking::default()), Ok(()));

        // Big-endian: reversed order
        check_memory![
            vm.segments.memory,
            ((2, 0), 0),   // high limb 1 (reversed)
            ((2, 1), 25),  // high limb 0 (reversed)
            ((2, 2), 0),   // low limb 1 (reversed)
            ((2, 3), 20)   // low limb 0 (reversed)
        ];
    }
}
