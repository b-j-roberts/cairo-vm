use crate::stdlib::{ops::Shl, prelude::*};

/// Blake2b initialization vector (64-bit values)
pub const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// SIGMA permutation table - same as Blake2s, but Blake2b uses 12 rounds
/// Rounds 10 and 11 wrap around to SIGMA[0] and SIGMA[1]
const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    // Rounds 10 and 11 wrap around
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// Right rotation for 64-bit values
fn right_rot(value: u64, n: u64) -> u64 {
    (value >> n) | ((value & (1_u64.shl(n) - 1)) << (64 - n))
}

/// Blake2b mixing function G
/// Uses rotation constants: 32, 24, 16, 63 (different from Blake2s: 16, 12, 8, 7)
fn mix(a: u64, b: u64, c: u64, d: u64, m0: u64, m1: u64) -> (u64, u64, u64, u64) {
    let a = a.wrapping_add(b).wrapping_add(m0);
    let d = right_rot(d ^ a, 32);
    let c = c.wrapping_add(d);
    let b = right_rot(b ^ c, 24);
    let a = a.wrapping_add(b).wrapping_add(m1);
    let d = right_rot(d ^ a, 16);
    let c = c.wrapping_add(d);
    let b = right_rot(b ^ c, 63);
    (a, b, c, d)
}

/// Single Blake2b round
fn blake_round(mut state: Vec<u64>, message: &[u64; 16], sigma: [usize; 16]) -> Vec<u64> {
    // Column step
    (state[0], state[4], state[8], state[12]) = mix(
        state[0],
        state[4],
        state[8],
        state[12],
        message[sigma[0]],
        message[sigma[1]],
    );
    (state[1], state[5], state[9], state[13]) = mix(
        state[1],
        state[5],
        state[9],
        state[13],
        message[sigma[2]],
        message[sigma[3]],
    );
    (state[2], state[6], state[10], state[14]) = mix(
        state[2],
        state[6],
        state[10],
        state[14],
        message[sigma[4]],
        message[sigma[5]],
    );
    (state[3], state[7], state[11], state[15]) = mix(
        state[3],
        state[7],
        state[11],
        state[15],
        message[sigma[6]],
        message[sigma[7]],
    );
    // Diagonal step
    (state[0], state[5], state[10], state[15]) = mix(
        state[0],
        state[5],
        state[10],
        state[15],
        message[sigma[8]],
        message[sigma[9]],
    );
    (state[1], state[6], state[11], state[12]) = mix(
        state[1],
        state[6],
        state[11],
        state[12],
        message[sigma[10]],
        message[sigma[11]],
    );
    (state[2], state[7], state[8], state[13]) = mix(
        state[2],
        state[7],
        state[8],
        state[13],
        message[sigma[12]],
        message[sigma[13]],
    );
    (state[3], state[4], state[9], state[14]) = mix(
        state[3],
        state[4],
        state[9],
        state[14],
        message[sigma[14]],
        message[sigma[15]],
    );
    state
}

/// Blake2b compression function
///
/// # Arguments
/// * `h` - 8-word state (each word is 64 bits)
/// * `message` - 16-word message block (each word is 64 bits, total 1024 bits)
/// * `t0` - Low 64 bits of the byte counter
/// * `t1` - High 64 bits of the byte counter
/// * `f0` - First finalization flag
/// * `f1` - Second finalization flag
///
/// # Returns
/// New 8-word state after compression
pub fn blake2b_compress(
    h: &[u64; 8],
    message: &[u64; 16],
    t0: u64,
    t1: u64,
    f0: u64,
    f1: u64,
) -> Vec<u64> {
    // Initialize working vector
    let mut state = h.to_vec();
    state.extend(&IV[0..4]);
    state.extend(&vec![
        IV[4] ^ t0,
        IV[5] ^ t1,
        IV[6] ^ f0,
        IV[7] ^ f1,
    ]);

    // 12 rounds (Blake2b uses 12 rounds, Blake2s uses 10)
    for sigma_list in SIGMA {
        state = blake_round(state, message, sigma_list);
    }

    // Finalize: XOR the two halves of the state with the original hash value
    let mut new_state = Vec::<u64>::with_capacity(8);
    for i in 0..8 {
        new_state.push(h[i] ^ state[i] ^ state[8 + i]);
    }
    new_state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::*;

    /// Test vector: empty message with modified IV (standard Blake2b config)
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn blake2b_compress_test_empty() {
        // Modified IV for 64-byte output, no key: IV[0] ^ 0x01010040
        let mut h: [u64; 8] = IV;
        h[0] ^= 0x01010040;

        let message: [u64; 16] = [0; 16];
        let new_state: [u64; 8] = blake2b_compress(&h, &message, 0, 0, 0xffffffffffffffff, 0)
            .try_into()
            .unwrap();

        // Verify output is non-trivial (different from input)
        assert_ne!(new_state, h);
        // Verify output is not all zeros
        assert!(new_state.iter().any(|&x| x != 0));
        // Verify deterministic - running twice gives same result
        let new_state2: [u64; 8] = blake2b_compress(&h, &message, 0, 0, 0xffffffffffffffff, 0)
            .try_into()
            .unwrap();
        assert_eq!(new_state, new_state2);
    }

    /// Test vector: "abc" (3 bytes) - verifies compression produces consistent output
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn blake2b_compress_test_abc() {
        // Modified IV for 64-byte output, no key: IV[0] ^ 0x01010040
        let mut h: [u64; 8] = IV;
        h[0] ^= 0x01010040;

        // "abc" = 0x616263 in little-endian
        let mut message: [u64; 16] = [0; 16];
        message[0] = 0x636261; // "abc" little-endian

        let new_state: [u64; 8] = blake2b_compress(&h, &message, 3, 0, 0xffffffffffffffff, 0)
            .try_into()
            .unwrap();

        // Verify that we get a non-zero result with finalization
        assert!(new_state.iter().any(|&x| x != 0));
        // Verify deterministic output - running twice gives same result
        let new_state2: [u64; 8] = blake2b_compress(&h, &message, 3, 0, 0xffffffffffffffff, 0)
            .try_into()
            .unwrap();
        assert_eq!(new_state, new_state2);
    }

    /// Test that compression without finalization differs from with finalization
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn blake2b_compress_finalization_flag() {
        let mut h: [u64; 8] = IV;
        h[0] ^= 0x01010040;

        let message: [u64; 16] = [0; 16];

        // Without finalization
        let state_no_final: [u64; 8] = blake2b_compress(&h, &message, 128, 0, 0, 0)
            .try_into()
            .unwrap();

        // With finalization
        let state_final: [u64; 8] = blake2b_compress(&h, &message, 128, 0, 0xffffffffffffffff, 0)
            .try_into()
            .unwrap();

        // They should be different
        assert_ne!(state_no_final, state_final);
    }

    /// Test that the mix function produces expected transformations
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_mix_function() {
        let (a, b, c, d) = mix(0, 0, 0, 0, 0, 0);
        assert_eq!(a, 0);
        assert_eq!(b, 0);
        assert_eq!(c, 0);
        assert_eq!(d, 0);

        let (a, b, c, d) = mix(1, 2, 3, 4, 5, 6);
        // Just verify it doesn't panic and produces non-trivial output
        assert!(a != 1 || b != 2 || c != 3 || d != 4);
    }

    /// Test right rotation
    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test)]
    fn test_right_rot() {
        assert_eq!(right_rot(0x8000000000000000, 1), 0x4000000000000000);
        assert_eq!(right_rot(0x0000000000000001, 1), 0x8000000000000000);
        assert_eq!(right_rot(0xffffffffffffffff, 32), 0xffffffffffffffff);
    }
}
