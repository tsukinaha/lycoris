// Ported from apple-auth src/adi/file_key/mutation.cpp (MIT).

use crate::adi::tables;

/// File-key diffusion state (`FileKeyDiffusionState` in internal.hpp).
pub(crate) type FileKeyDiffusionState = [u8; 319];

/// File-key nonlinear state (`FileKeyNonlinearState` in internal.hpp).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct FileKeyNonlinearState {
    pub state: FileKeyDiffusionState,
    pub tables: [u8; 128],
    pub input: [u8; 16],
}

/// Prepared file-key buffer (`FileKeyPreparedBuffer` in internal.hpp).
pub(crate) type FileKeyPreparedBuffer = [u8; 255];

fn byte(value: u32) -> u8 {
    value as u8
}

fn word(value: u32) -> u32 {
    value
}

fn cube_byte(value: u8) -> u8 {
    let v = u32::from(value);
    byte(v.wrapping_mul(v).wrapping_mul(v))
}

fn xor_shifts(value: u32, left: u32, right: u32) -> u8 {
    byte(value.wrapping_shl(left) ^ value.wrapping_shr(right))
}

fn rotl8(value: u8, shift: u32) -> u8 {
    value.rotate_left(shift)
}


fn reduction_input(bias: &[u8; 13]) -> [u8; 16] {
    let mut input = [0u8; 16];
    // Reduction input; this is separate from the provisioned OTP seed.
    input[0] = byte(u32::from(bias[7]) + u32::from(bias[6]) + 0x97);
    input[1] = 0x27;
    input[2] = byte((u32::from(rotl8(bias[12], 6)) ^ 0x61) + 0x87);
    input[3] = byte(u32::from(bias[5]) + u32::from(bias[8]) + 0xA9);
    input[4] = 0xD5;
    input[5] = 0x0F;
    input[6] = byte((u32::from(bias[1]) ^ 0x70) + 0xB9);
    input[7] = byte((u32::from(bias[2]) ^ 0xDA) + 0x47);
    input[8] = byte(u32::from(bias[11]) + 3);
    input[9] = 0x25;
    input[10] = byte(0u32.wrapping_sub(u32::from(bias[3])).wrapping_add(0x0E));
    input[11] = 0x23;
    input[12] = byte(0u32.wrapping_sub(u32::from(bias[0])).wrapping_add(0xEB));
    input[13] = byte(u32::from(bias[4]) + (u32::from(bias[10]) ^ 0x34) + 0x0B);
    input[14] = 0x93;
    input[15] = byte((u32::from(bias[9]) ^ 0x24) + 0xCD);
    input
}

pub(crate) fn mutate_file_key_state(
    initial: &FileKeyDiffusionState,
    tables_in: &[u8; 128],
) -> FileKeyNonlinearState {
    let initial = *initial;
    let tables_in = *tables_in;
    let mut result = FileKeyNonlinearState {
        state: initial,
        tables: tables_in,
        input: [0u8; 16],
    };
    let fixed = &tables::file_key_fixed_table;

    let state_94_lookup = result.tables[usize::from(initial[40] & 0x3F)];
    let state_94_mask = result.tables[64 + usize::from(initial[52] & 0x3F)];
    let selected_bits = byte(
        ((u32::from(state_94_lookup) ^ 0x73) & 0x75)
            | ((u32::from(tables_in[33]) ^ 0x73) & 0x8A),
    );
    result.state[94] = byte(
        u32::from(initial[94]).wrapping_sub(
            ((u32::from(selected_bits) ^ 0x73)
                & (((u32::from(tables_in[36]) ^ 0x73) & 0x20)
                    | (u32::from(state_94_mask) & u32::from(tables_in[36]))))
                | (((u32::from(selected_bits) ^ 0xF3)
                    | ((u32::from(tables_in[36]) ^ 0x73) & 0x20)
                    | (u32::from(state_94_mask) & u32::from(tables_in[36])))
                    & 0x2B),
        ),
    );
    result.state[64] = byte(
        u32::from(initial[64])
            ^ (u32::from(fixed[usize::from(initial[85] & 0x3F)]) & 0x0A)
            ^ 0x22,
    );
    let bias_2_lookup = result.tables[usize::from(initial[157] & 0x3F)];
    let bias_6_lookup = result.tables[usize::from(initial[104] & 0x3F)];
    result.tables[8] = 0xFC;
    result.state[175] = byte(u32::from(initial[175]).wrapping_sub(u32::from(initial[52])));
    let bias_1_lookup = result.tables[64 + usize::from(initial[44] & 0x3F)];
    result.state[100] = byte(u32::from(initial[100]).wrapping_sub(3));
    result.tables[67] = byte(
        u32::from(result.tables[usize::from(initial[17] & 0x3F)]) + u32::from(tables_in[67]),
    );
    result.state[101] = byte(
        u32::from(initial[101]).wrapping_sub(
            u32::from(byte(
                (((u32::from(tables_in[96]) ^ 0x73) & 0x8C)
                    | ((u32::from(fixed[usize::from(initial[57] & 0x3F)]) ^ 0x73) & 0x73))
                    ^ 0x30,
            )) / 3,
        ),
    );
    let state_249_lookup = fixed[usize::from(initial[217] & 0x3F)];
    result.state[249] = byte(
        u32::from(initial[249]).wrapping_sub(
            (u32::from(initial[7]) >> 1)
                | ((u32::from(state_249_lookup) & 0x36) ^ 6)
                | (u32::from(tables_in[79])
                    & ((u32::from(state_249_lookup) ^ 0x73) | 0x36)),
        ),
    );
    result.state[30] = byte(u32::from(initial[30]) ^ 0x58);
    result.state[215] = cube_byte(byte(
        (u32::from(result.tables[usize::from(initial[241] & 0x3F)]) & 0xC8)
            | (u32::from(tables_in[64]) & 0x37),
    ));
    let cubed_bits = cube_byte(byte(
        (u32::from(initial[21]) & u32::from(initial[109]))
            | ((u32::from(initial[21]) | u32::from(initial[109])) & 0x73),
    ));
    result.tables[127] = result.tables[(0u32.wrapping_sub(u32::from(cubed_bits)) & 0x3F) as usize];
    let table_62_lookup = result.tables[usize::from(initial[13] & 0x3F)];
    result.tables[62] = byte(u32::from(xor_shifts(
        u32::from(table_62_lookup) & 0x2C,
        u32::from(cube_byte(initial[146])) & 7,
        0u32.wrapping_sub(u32::from(cube_byte(initial[146]))) & 7,
    )));
    let table_11_shift = result.tables[64 + usize::from(initial[220] & 0x3F)];
    let majority_bits = byte(
        (u32::from(tables_in[74]) & u32::from(initial[131]))
            | (u32::from(tables_in[81])
                & (u32::from(tables_in[74]) | u32::from(initial[131]))),
    );
    result.tables[11] = byte(
        u32::from(tables_in[11])
            + u32::from(xor_shifts(
                u32::from(majority_bits),
                0u32.wrapping_sub(u32::from(table_11_shift)) & 7,
                u32::from(table_11_shift) & 7,
            )),
    );
    let state_67_shift = result.tables[64 + usize::from(initial[27] & 0x3F)];
    let state_67_squared =
        word(u32::from(state_67_shift) * u32::from(state_67_shift));
    result.state[67] = byte(u32::from(initial[67]).wrapping_sub(u32::from(xor_shifts(
        u32::from(initial[10]) >> 1,
        0u32.wrapping_sub(state_67_squared) & 7,
        u32::from(byte(state_67_squared)) & 7,
    ))));
    result.state[195] = byte(
        u32::from(initial[195])
            + ((u32::from(fixed[usize::from(initial[136] & 0x3F)]) & 0xAC) ^ 0x16),
    );
    let bias_4_lookup = result.tables[usize::from(initial[182] & 0x3F)];
    let table_104_left = result.tables[usize::from(initial[196] & 0x3F)];
    let table_104_right = result.tables[64 + usize::from(initial[21] & 0x3F)];
    result.tables[104] = byte(
        u32::from(tables_in[104])
            .wrapping_add(u32::from(result.tables[64 + usize::from(initial[127] & 0x3F)]))
            .wrapping_sub((u32::from(table_104_right) & u32::from(table_104_left))
                | (((u32::from(table_104_right) ^ 0x32)
                    | (u32::from(table_104_left) ^ 0x32))
                    & 0x49)),
    );
    result.tables[50] = byte(
        ((((u32::from(initial[140]) + 0x40)
            & ((u32::from(result.tables[64 + usize::from(initial[65] & 0x3F)]) & 2) ^ 0x24))
            ^ 0x22)
            .wrapping_add(0x51))
            ^ 0x73,
    );
    result.state[151] = 0;
    result.tables[2] = byte(
        u32::from(byte(
            (u32::from(initial[134]) & 0x89) | 0x74,
        )) / 5,
    );
    result.tables[11] = byte(
        u32::from(result.tables[11])
            + ((((u32::from(result.tables[usize::from(initial[39] & 0x3F)]) ^ 0x40) + 0x32)
                & 0x32)
                | (u32::from(byte(
                    word(u32::from(tables_in[20]) * 0xAB) >> 9,
                )) & 0x4D)),
    );
    result.state[237] = byte(
        u32::from(initial[237])
            + (u32::from(fixed[usize::from(initial[201] & 0x3F)]) ^ 0xB8),
    );
    let table_16_lookup =
        result.tables[((u32::from(bias_4_lookup) + 0x4D) & 0x3F) as usize];
    let bias_0_lookup = result.tables[64 + usize::from(initial[120] & 0x3F)];
    result.tables[16] = byte(
        u32::from(tables_in[16])
            + (((u32::from(initial[208]) + 0x2B)
                & (u32::from(result.tables[8]) ^ 0xFF))
                | (u32::from(result.tables[8])
                    & (u32::from(table_16_lookup) >> 1))),
    );
    let table_75_lookup = result.tables[64 + usize::from(initial[162] & 0x3F)];
    result.tables[75] = byte(
        u32::from(tables_in[75])
            ^ (u32::from(byte(
                (u32::from(table_75_lookup) & 0x7E)
                    | ((u32::from(tables_in[4]) ^ 1)
                        & ((u32::from(table_75_lookup) ^ 0x73) | 0x7E)),
            )) >> 1),
    );
    result.tables[37] = byte(
        ((u32::from(result.tables[usize::from(initial[65] & 0x3F)]) + 0x31)
            ^ u32::from(tables_in[37]))
            ^ 0x12,
    );
    result.tables[117] = byte(
        0u32.wrapping_sub(u32::from(initial[103])).wrapping_add(u32::from(tables_in[117])),
    );
    result.state[227] = byte(
        u32::from(initial[227])
            + (0xFEu32.wrapping_mul(u32::from(
                result.tables[64 + usize::from(initial[173] & 0x3F)],
            ))),
    );
    let scaled_lookup = byte(
        (((u32::from(fixed[usize::from(initial[56] & 0x3F)]) ^ 0xA1).wrapping_mul(0xAB))
            & 0xFE00)
            >> 9,
    );
    result.tables[64] = byte(
        u32::from(result.tables[64 + usize::from(scaled_lookup & 0x3F)])
            ^ u32::from(tables_in[64]),
    );
    result.tables[31] = byte(
        u32::from(tables_in[31])
            .wrapping_add(0u32.wrapping_sub(u32::from(initial[26]) * u32::from(initial[26]))),
    );
    let table_39_lookup = result.tables[usize::from(initial[136] & 0x3F)];
    let table_39_bits = byte(
        (u32::from(table_39_lookup) & u32::from(tables_in[66]))
            | (u32::from(tables_in[59])
                & (u32::from(table_39_lookup) | u32::from(tables_in[66]))),
    );
    result.tables[39] = byte(
        ((u32::from(tables_in[55]) >> 1) & u32::from(table_39_bits))
            | (((u32::from(byte(u32::from(tables_in[55]) ^ 0x73)) >> 1) & 0x3D) ^ 0x39)
            | (u32::from(table_39_bits) & 0xBD),
    );
    let shifted_bits = byte(
        (u32::from(initial[92]) & (u32::from(tables_in[103]) ^ 0xFF))
            | (u32::from(tables_in[103]) & 0x8A),
    );
    result.tables[76] = byte(
        u32::from(tables_in[76]).wrapping_sub(u32::from(xor_shifts(
            u32::from(shifted_bits),
            (u32::from(initial[155]) / 5) & 7,
            0u32.wrapping_sub(u32::from(initial[155]) / 5) & 7,
        ))),
    );
    result.tables[26] = byte(u32::from(tables_in[26]) ^ 0xFD);
    result.tables[24] = byte(
        u32::from(tables_in[24])
            .wrapping_add(0xD3u32.wrapping_mul(u32::from(tables_in[47])).wrapping_mul(
                u32::from(tables_in[47]),
            )),
    );
    let bias_11_lookup = result.tables[usize::from(initial[116] & 0x3F)];
    result.state[96] = byte(
        0xFEu32.wrapping_mul(u32::from(
            result.tables[64 + usize::from(initial[85] & 0x3F)],
        ))
        .wrapping_sub(1),
    );
    let state_39_bits = byte((u32::from(initial[39]) >> 1) & 0x33);
    result.tables[54] = byte(
        u32::from(tables_in[54])
            ^ (u32::from(
                result.tables[((u32::from(state_39_bits) + 0x26) & 0x3F) as usize],
            ) & (u32::from(fixed[usize::from(initial[33] & 0x3F)]) ^ 0x47)),
    );
    let table_52_left = result.tables[64 + usize::from(initial[239] & 0x3F)];
    let bias_9_lookup = result.tables[64 + usize::from(initial[105] & 0x3F)];
    let table_122_bits = byte(
        (u32::from(tables_in[20]) & (u32::from(tables_in[35]) ^ 0x7F))
            | ((u32::from(initial[221]) + 0x80) & u32::from(tables_in[35])),
    );
    result.tables[122] = byte(
        ((((u32::from(initial[142]) & 0x80) | (u32::from(table_122_bits) & 0x7F))
            .wrapping_sub((word(u32::from(table_122_bits)) * 2) & 0xE6))
            .wrapping_add(0x73))
            ^ 0x73,
    );
    result.state[44] = byte(
        u32::from(initial[44])
            ^ ((u32::from(result.tables[usize::from(initial[171] & 0x3F)]) / 5)
                + u32::from(initial[24])),
    );
    result.tables[104] = byte(
        (((u32::from(initial[137]) >> 1) & 0x5F)
            | ((u32::from(tables_in[10]) ^ 0x73) & 0x20))
            ^ u32::from(result.tables[104])
            ^ 0x20,
    );
    result.tables[25] = byte(
        u32::from(tables_in[25])
            ^ (u32::from(byte((u32::from(result.state[67]) & 0x4F) ^ 0x20)) * 3),
    );
    result.tables[51] = 0xB5;
    result.tables[100] = byte(u32::from(tables_in[100]) ^ 0xBD);
    let state_188_bits = ((u32::from(result.tables[usize::from(initial[37] & 0x3F)]) ^ 0x73)
        & 0x5E)
        | ((u32::from(tables_in[81]) ^ 0x73) & 0xA1);
    result.state[188] = byte(
        (state_188_bits ^ 0x7D).wrapping_add(u32::from(initial[188])),
    );
    let table_38_lookup = fixed[usize::from(initial[193] & 0x3F)];
    result.tables[38] = byte(
        u32::from(tables_in[38]).wrapping_sub(
            ((u32::from(table_38_lookup) ^ 0x47) & u32::from(initial[61]))
                | (u32::from(tables_in[84])
                    & ((u32::from(table_38_lookup) ^ 0x47)
                        | u32::from(initial[61]))),
        ),
    );
    let table_52_right = result.tables[usize::from(initial[159] & 0x3F)];
    let table_52_bits = ((((u32::from(table_52_left) | u32::from(initial[148])) & 6) ^ 6)
        & (u32::from(table_52_right) ^ 0x71))
        | ((u32::from(table_52_left) | u32::from(initial[148])) & 2)
        | ((u32::from(table_52_right) ^ 0x73) & 0x11);
    result.tables[52] =
        byte((table_52_bits ^ u32::from(tables_in[52])) ^ 0x31);
    let state_39_bias = byte(u32::from(state_39_bits) + 0x66);
    let table_28_bits = byte(
        (u32::from(tables_in[97]) & u32::from(initial[116]))
            | (u32::from(tables_in[30])
                & (u32::from(tables_in[97]) | u32::from(initial[116]))),
    );
    let shifted_bias = byte(u32::from(state_39_bias) >> 1);
    result.tables[28] = byte(
        (u32::from(shifted_bias) & u32::from(table_28_bits))
            | (u32::from(result.tables[2])
                & (u32::from(table_28_bits) | u32::from(shifted_bias))),
    );
    let table_35_lookup = result.tables[64 + usize::from(initial[41] & 0x3F)];
    let bias_12_lookup =
        result.tables[64 + usize::from(result.state[188] & 0x3F)];
    let table_35_bits = byte(
        (u32::from(table_35_lookup) & u32::from(initial[247]))
            | (u32::from(tables_in[96])
                & (u32::from(table_35_lookup) | u32::from(initial[247]))),
    );
    let shifted_table = byte(u32::from(xor_shifts(
        u32::from(tables_in[111]),
        u32::from(initial[4]) & 7,
        0u32.wrapping_sub(u32::from(initial[4])) & 7,
    )));
    result.tables[35] = byte(
        u32::from(tables_in[35])
            + ((u32::from(table_35_bits) & u32::from(shifted_table))
                | (u32::from(result.tables[62]) & u32::from(shifted_table))
                | (u32::from(table_35_bits) & u32::from(result.tables[62]))),
    );
    let square_input = byte(
        (u32::from(tables_in[53]) & (u32::from(tables_in[123]) ^ 0xFF))
            | (u32::from(tables_in[123]) & 0x23),
    );
    result.tables[20] = byte(u32::from(square_input) * u32::from(square_input));
    result.tables[42] = byte(
        u32::from(tables_in[42])
            .wrapping_add(u32::from(tables_in[3]))
            .wrapping_sub((u32::from(tables_in[125]) & 0x25) ^ 0x0A),
    );

    // Byte biases used to prepare the reduction's sixteen-byte input.
    let bias_bits = byte(
        (u32::from(bias_0_lookup) & u32::from(tables_in[81]))
            | (u32::from(tables_in[73])
                & (u32::from(bias_0_lookup) | u32::from(tables_in[81]))),
    );
    let shifted_constant = xor_shifts(
        0x37,
        u32::from(tables_in[3]) & 7,
        0u32.wrapping_sub(u32::from(tables_in[3])) & 7,
    );
    result.input = reduction_input(&[
        byte(
            (u32::from(bias_bits) & u32::from(tables_in[117]))
                | (((u32::from(bias_bits) ^ 0x30)
                    | (u32::from(tables_in[117]) ^ 0x30))
                    & 0x4F),
        ),
        byte(u32::from(bias_1_lookup) / 5),
        byte(
            ((u32::from(initial[125]) & 0xC9) | 2)
                ^ (u32::from(bias_2_lookup) ^ 0xFF).wrapping_sub(2),
        ),
        byte(u32::from(cubed_bits) + 0x80),
        byte(u32::from(bias_4_lookup) + 0x1A),
        byte(u32::from(scaled_lookup) + 0x6F),
        byte(
            (((u32::from(tables_in[68]) & 0x9F) ^ 0x3E)
                & (word(u32::from(bias_6_lookup)) * u32::from(bias_6_lookup)))
                ^ 0x4B,
        ),
        byte(
            (u32::from(shifted_constant) & 0x2D)
                | ((u32::from(shifted_constant) | 0x2D) & u32::from(tables_in[82])),
        ),
        state_39_bias,
        byte(
            ((u32::from(bias_9_lookup) ^ 0x73) & 0x20)
                | (((u32::from(table_52_left) | u32::from(initial[148])) ^ 0x14)
                    & 0xC6),
        ),
        byte(u32::from(fixed[usize::from(initial[239] & 0x3F)]) ^ 0x73),
        byte(
            u32::from(byte(
                (u32::from(initial[69]) & 0x55) ^ 0x22,
            )) * (u32::from(bias_11_lookup) ^ 0xFF),
        ),
        byte(u32::from(bias_12_lookup) ^ 0x73),
    ]);
    result
}

