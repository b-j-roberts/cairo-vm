%builtins range_check bitwise

from starkware.cairo.common.alloc import alloc
from starkware.cairo.common.bool import FALSE, TRUE

// Blake2b constants
const STATE_SIZE_FELTS = 8;
const INPUT_BLOCK_FELTS = 16;
const COUNTER = 128;  // Blake2b block size is 128 bytes
const U64_MASK = 0xffffffffffffffff;

// Blake2b IV values (64-bit)
const IV0 = 0x6a09e667f3bcc908;
const IV1 = 0xbb67ae8584caa73b;
const IV2 = 0x3c6ef372fe94f82b;
const IV3 = 0xa54ff53a5f1d36f1;
const IV4 = 0x510e527fade682d1;
const IV5 = 0x9b05688c2b3e6c1f;
const IV6 = 0x1f83d9abfb41bd6b;
const IV7 = 0x5be0cd19137e2179;

// Tests the Blake2b and Blake2bLastBlock opcode runners.
// The initial state, a random message of 128 bytes and a counter are used as input.
// The opcode is run and its output is verified to be non-empty.
func main{range_check_ptr, bitwise_ptr}() {
    run_blake2b_test(is_last_block=FALSE);
    run_blake2b_test(is_last_block=TRUE);
    return ();
}

func run_blake2b_test{range_check_ptr, bitwise_ptr}(is_last_block: felt) {
    alloc_locals;

    // Create a random message of 16 u64 values (128 bytes)
    let (local random_message) = alloc();
    assert random_message[0] = 0x0102030405060708;
    assert random_message[1] = 0x090a0b0c0d0e0f10;
    assert random_message[2] = 0x1112131415161718;
    assert random_message[3] = 0x191a1b1c1d1e1f20;
    assert random_message[4] = 0x2122232425262728;
    assert random_message[5] = 0x292a2b2c2d2e2f30;
    assert random_message[6] = 0x3132333435363738;
    assert random_message[7] = 0x393a3b3c3d3e3f40;
    assert random_message[8] = 0x4142434445464748;
    assert random_message[9] = 0x494a4b4c4d4e4f50;
    assert random_message[10] = 0x5152535455565758;
    assert random_message[11] = 0x595a5b5c5d5e5f60;
    assert random_message[12] = 0x6162636465666768;
    assert random_message[13] = 0x696a6b6c6d6e6f70;
    assert random_message[14] = 0x7172737475767778;
    assert random_message[15] = 0x797a7b7c7d7e7f80;

    let (local input_state) = alloc();
    // Set the initial state to IV (IV[0] is modified for 64-byte output).
    // Config: 0x01010040 = digest length 64, no key
    assert input_state[0] = 0x6a09e667f3bcc948;  // IV[0] ^ 0x01010040
    assert input_state[1] = IV1;
    assert input_state[2] = IV2;
    assert input_state[3] = IV3;
    assert input_state[4] = IV4;
    assert input_state[5] = IV5;
    assert input_state[6] = IV6;
    assert input_state[7] = IV7;

    // Run the blake2b opcode runner on the inputs and store its output.
    let vm_output = run_blake2b_opcode(
        is_last_block=is_last_block,
        dst=COUNTER,
        op0=input_state,
        op1=random_message,
    );

    // Verify that the opcode runner has written 8 felts to the correct location.
    tempvar check_nonempty = vm_output[0];
    tempvar check_nonempty = vm_output[1];
    tempvar check_nonempty = vm_output[2];
    tempvar check_nonempty = vm_output[3];
    tempvar check_nonempty = vm_output[4];
    tempvar check_nonempty = vm_output[5];
    tempvar check_nonempty = vm_output[6];
    tempvar check_nonempty = vm_output[7];

    return ();
}

// Forces the runner to execute the Blake2b or Blake2bLastBlock opcode with the given operands.
// op0 is a pointer to an array of 8 felts as u64 integers of the state.
// op1 is a pointer to an array of 16 felts as u64 integers of the message.
// dst is a felt representing a u64 of the counter.
// ap contains a pointer to an array of 8 felts as u64 integers of the output state.
// Those values are stored within addresses fp-5, fp-4 and fp-3 respectively.
// An instruction encoding is built from offsets -5, -4, -3 and flags which are all 0 except for
// those denoting uses of fp as the base for operand addresses and flag_opcode_blake2b (bits 63+).
// The instruction is then written to [pc] and the runner is forced to execute Blake2b.
func run_blake2b_opcode(
    is_last_block: felt,
    dst: felt,
    op0: felt*,
    op1: felt*,
) -> felt* {
    alloc_locals;

    // Set the offsets for the operands.
    let offset0 = (2 ** 15) - 5;
    let offset1 = (2 ** 15) - 4;
    let offset2 = (2 ** 15) - 3;
    static_assert dst == [fp - 5];
    static_assert op0 == [fp - 4];
    static_assert op1 == [fp - 3];

    // Set the flags for the instruction.
    let flag_dst_base_fp = 1;
    let flag_op0_base_fp = 1;
    let flag_op1_imm = 0;
    let flag_op1_base_fp = 1;
    let flag_op1_base_ap = 0;
    let flag_res_add = 0;
    let flag_res_mul = 0;
    let flag_PC_update_jump = 0;
    let flag_PC_update_jump_rel = 0;
    let flag_PC_update_jnz = 0;
    let flag_ap_update_add = 0;
    let flag_ap_update_add_1 = 0;
    let flag_opcode_call = 0;
    let flag_opcode_ret = 0;
    let flag_opcode_assert_eq = 0;

    let flag_num = flag_dst_base_fp + flag_op0_base_fp * (2 ** 1) + flag_op1_imm * (2 ** 2) + flag_op1_base_fp * (2 ** 3);

    // Opcode extension numbers for Blake2b (4) and Blake2bFinalize (5)
    let blake2b_opcode_extension_num = 4;
    let blake2b_last_block_opcode_extension_num = 5;

    let blake2b_instruction_num = offset0 + offset1 * (2 ** 16) + offset2 * (2 ** 32) + flag_num * (2 ** 48) + blake2b_opcode_extension_num * (2 ** 63);
    let blake2b_last_block_instruction_num = offset0 + offset1 * (2 ** 16) + offset2 * (2 ** 32) + flag_num * (2 ** 48) + blake2b_last_block_opcode_extension_num * (2 ** 63);

    // Write the instruction to [pc] and point [ap] to the designated output.
    let (local vm_output) = alloc();
    assert [ap] = cast(vm_output, felt);

    jmp last_block if is_last_block != 0;
    dw blake2b_instruction_num;
    return cast([ap], felt*);

    last_block:
    dw blake2b_last_block_instruction_num;
    return cast([ap], felt*);
}
