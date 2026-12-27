//! Ported from apple-auth `src/sap/mac_key.hpp` (MIT).
//!
//! Recovers the 16-byte authenticator key from the two prepared 576-byte
//! fields: a control program folds masked shares into pair sums, eight
//! observed AES round words are inverted to the round-4 state, and the
//! fifth round key is expanded and checked against the redundant words.

use super::crypto::{aes_inverse_sbox, aes_mix_columns, aes_sbox, expand_aes128_key, Block};
use super::data::{
    mac_divisors, mac_offsets, mac_pair_outputs, mac_pair_sources, mac_pairs, mac_permutation,
    mac_rcon, mac_rows, mac_sources, mac_widths,
};
use super::{SapError, SapResult};

type MacWord = [u8; 4];
type ByteLinearMap = [u8; 8];

struct MacKeyRoundParameters {
    word_columns: [ByteLinearMap; 4],
    pair_columns: [ByteLinearMap; 4],
    constant: MacWord,
}

pub(crate) struct MacKeyParameters {
    word_bias: MacWord,
    rounds: [MacKeyRoundParameters; 8],
}

pub(crate) fn mac_parameters(decoder_constants: &[u8]) -> SapResult<MacKeyParameters> {
    let mut cursor = 48;
    let mut take = |target: &mut [u8]| -> SapResult<()> {
        let end = cursor + target.len();
        let source = decoder_constants
            .get(cursor..end)
            .ok_or_else(|| SapError::new("Truncated SAP decoder constants"))?;
        target.copy_from_slice(source);
        cursor = end;
        Ok(())
    };
    let mut word_bias = [0u8; 4];
    take(&mut word_bias)?;
    let mut rounds: [MacKeyRoundParameters; 8] = std::array::from_fn(|_| MacKeyRoundParameters {
        word_columns: [[0u8; 8]; 4],
        pair_columns: [[0u8; 8]; 4],
        constant: [0u8; 4],
    });
    for round in rounds.iter_mut() {
        for columns in round.word_columns.iter_mut() {
            take(columns)?;
        }
        for columns in round.pair_columns.iter_mut() {
            take(columns)?;
        }
        take(&mut round.constant)?;
    }
    Ok(MacKeyParameters { word_bias, rounds })
}

fn apply_byte_linear_map(columns: &ByteLinearMap, value: u8) -> u8 {
    let mut result = 0u8;
    for (bit, column) in columns.iter().enumerate() {
        if (value >> bit) & 1 != 0 {
            result ^= column;
        }
    }
    result
}

/// The 36 stored words precede the per-round share transformation.
fn mac_raw_round_words(field: &[u8], bias: &MacWord) -> SapResult<[u8; 144]> {
    if field.len() != 576 {
        return Err(SapError::new("Expected SAP MAC field576"));
    }
    let mut result = [0u8; 144];
    for round in 0..9 {
        for word in 0..4 {
            let source = mac_sources[4 * round + word] as usize;
            for byte in 0..4 {
                result[16 * round + 4 * word + byte] = field[source + byte]
                    ^ field[208 + 4 * ((round + word) % 4) + byte]
                    ^ bias[byte];
            }
        }
    }
    Ok(result)
}

/// Recover AES-128 from one word per round K9..K2; validate redundant words.
fn recover_mac_key_from_second_words(observed: &[MacWord; 8]) -> SapResult<Block> {
    let mut second = [[0u8; 4]; 10];
    let mut first = [[0u8; 4]; 10];
    for i in 0..observed.len() {
        second[9 - i] = observed[i];
    }
    for round in 3..=9 {
        for byte in 0..4 {
            first[round][byte] = second[round][byte] ^ second[round - 1][byte];
        }
    }
    let last = |round: usize| -> MacWord {
        let mut difference = [0u8; 4];
        for byte in 0..4 {
            difference[byte] = first[round + 1][byte] ^ first[round][byte];
        }
        [
            aes_inverse_sbox[difference[3] as usize],
            aes_inverse_sbox[(difference[0] ^ mac_rcon[round + 1]) as usize],
            aes_inverse_sbox[difference[1] as usize],
            aes_inverse_sbox[difference[2] as usize],
        ]
    };
    let mut current = [0u8; 16];
    let last3 = last(3);
    let last4 = last(4);
    for byte in 0..4 {
        current[byte] = first[4][byte];
        current[4 + byte] = second[4][byte];
        current[8 + byte] = last4[byte] ^ last3[byte];
        current[12 + byte] = last4[byte];
    }
    for round in (1..=4u8).rev() {
        let mut previous = [0u8; 16];
        for byte in 4..16 {
            previous[byte] = current[byte] ^ current[byte - 4];
        }
        let transformed = [
            aes_sbox[previous[13] as usize] ^ mac_rcon[round as usize],
            aes_sbox[previous[14] as usize],
            aes_sbox[previous[15] as usize],
            aes_sbox[previous[12] as usize],
        ];
        for byte in 0..4 {
            previous[byte] = current[byte] ^ transformed[byte];
        }
        current = previous;
    }
    let schedule = expand_aes128_key(&current);
    for i in 0..observed.len() {
        if observed[i] != schedule[9 - i][4..8] {
            return Err(SapError::new(
                "Prepared SAP material does not form an AES-128 key schedule",
            ));
        }
    }
    Ok(current)
}

fn recover_mac_key(
    field: &[u8],
    prepared_pool: &[u8; 576],
    parameters: &MacKeyParameters,
) -> SapResult<Block> {
    let words = mac_raw_round_words(field, &parameters.word_bias)?;
    let mut observed = [[0u8; 4]; 8];
    for round in 0..8 {
        let item = &parameters.rounds[round];
        let mut transformed = [0u8; 16];
        for byte in 0..4 {
            transformed[byte] =
                apply_byte_linear_map(&item.word_columns[byte], words[16 * (8 - round) + 4 + byte]);
        }
        aes_mix_columns(&mut transformed);
        for byte in 0..4 {
            observed[round][byte] = transformed[byte] ^ item.constant[byte];
        }
        for j in 0..4 {
            let address = mac_offsets[round] as usize + 2 * mac_pairs[j] as usize;
            let sum = prepared_pool[address].wrapping_add(prepared_pool[address + 1]);
            observed[round][mac_rows[j] as usize] ^=
                apply_byte_linear_map(&item.pair_columns[j], sum);
        }
    }
    recover_mac_key_from_second_words(&observed)
}

type MacControlProgram = [[u8; 11]; 16];

fn mac_control_program(field: &[u8]) -> SapResult<MacControlProgram> {
    if field.len() != 576 {
        return Err(SapError::new("Expected SAP MAC field576"));
    }
    let mut program = [[0u8; 11]; 16];
    for index in 0..44usize {
        let source = if index < 32 {
            224 + index
        } else {
            192 + index - 32
        };
        let value = field[source] ^ field[48 + index % 16];
        for digit in 0..4 {
            program[4 * (index % 4) + digit][index / 4] =
                mac_widths[((value as u32 % mac_divisors[(index / 16) * 4 + digit]) & 3) as usize];
        }
    }
    let seed = (field[193] ^ field[49]) & 15;
    for column in 0..11 {
        let mut cost = 0u32;
        for row in program.iter() {
            cost += row[column] as u32;
        }
        let mut row = seed as usize;
        while cost > 32 {
            cost = cost
                .wrapping_sub(program[row][column] as u32)
                .wrapping_add(1);
            program[row][column] = 1;
            row = (row + 5) & 15;
        }
    }
    Ok(program)
}

/// Replace address-encoded shares with (zero, sum).
/// Each command folds 1, 3 or 5 source bytes.
fn prepare_mac_pair_sums(field: &[u8], masks: &[u8]) -> SapResult<[u8; 576]> {
    if masks.len() != 2304 {
        return Err(SapError::new("Expected SAP pair masks2304"));
    }
    let program = mac_control_program(field)?;
    let mut pool = [0u8; 576];
    for stage in 0..9usize {
        let mut cursor = 0usize;
        for row in 0..16usize {
            let width = program[row][stage + 1] as usize;
            let mut value = 0x66u8;
            for byte in 0..width {
                value ^= field[mac_pair_sources[stage] as usize + cursor + byte]
                    ^ masks[256 * stage + 16 * row + ((cursor + byte) & 15)];
            }
            pool[mac_pair_outputs[stage] as usize + 2 * mac_permutation[row] as usize + 1] = value;
            cursor += width;
        }
    }
    Ok(pool)
}

pub(crate) fn recover_mac_key_from_field(
    field: &[u8],
    parameters: &MacKeyParameters,
    masks: &[u8],
) -> SapResult<Block> {
    let pool = prepare_mac_pair_sums(field, masks)?;
    recover_mac_key(field, &pool, parameters)
}
