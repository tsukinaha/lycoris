//! OTP hashes, secondary-key decoding and the Store/GrandSlam hashes.
//!
//! Ported from apple-auth src/adi/otp.cpp (MIT).

use crate::adi::crypto::{
    decrypt_aes128_block, encrypt_aes128_block, expand_aes128_key, recover_aes128_key,
};
use crate::adi::data_mask;
use crate::adi::parameters::{
    GsaKeyParameters, GsaMixedKeyParameters, SecondaryCipherParameters,
};
use crate::adi::tables::{
    arithmetic_hash_initial_state, arithmetic_hash_round_constants, decoded_key_offsets,
    encoded_key_offsets, gsa_hash_initial_state, gsa_hash_round_constants, gsa_key_mix_positions,
    key_output_maps, matrix_codecs,
};
use crate::adi::{AdiError, AdiResult, AffineByteMap, Block};

pub(crate) type OtpHashes = [[u8; 32]; 3];

pub(crate) fn compute_otp_mac(hashes: &OtpHashes, device_key: &Block) -> Block {
    let schedule = expand_aes128_key(device_key);
    let mut state = [0u8; 16];
    for hash in hashes {
        let mut offset = 0;
        while offset < hash.len() {
            for byte in 0..state.len() {
                state[byte] ^= hash[offset + byte];
            }
            state = encrypt_aes128_block(state, &schedule);
            offset += state.len();
        }
    }
    state
}

pub(crate) fn decode_store_secondary(
    input: &[u8],
    parameters: &SecondaryCipherParameters,
) -> AdiResult<Vec<u8>> {
    if !input.len().is_multiple_of(16) {
        return Err(AdiError::InvalidArgument(
            "Secondary cipher input must contain complete AES blocks".into(),
        ));
    }
    let schedule = expand_aes128_key(&parameters.key);
    let mut previous = parameters.iv;
    let mut output = vec![0u8; input.len()];
    let mut offset = 0;
    while offset < input.len() {
        let mut ciphertext = [0u8; 16];
        ciphertext.copy_from_slice(&input[offset..offset + 16]);
        let plaintext = decrypt_aes128_block(ciphertext, &schedule);
        for (index, value) in plaintext.iter().enumerate() {
            let decoded = *value ^ previous[index] ^ parameters.whitening[index];
            output[offset + (index ^ 3)] =
                parameters.output_maps[index % 4].apply(decoded);
        }
        previous = ciphertext;
        offset += 16;
    }
    Ok(output)
}

pub(crate) fn decode_store_byte_maps(parameters: &[u8; 64]) -> [AffineByteMap; 8] {
    let mut result = [AffineByteMap::default(); 8];
    for (index, decoded) in result.iter_mut().enumerate() {
        let codec = &matrix_codecs[index];
        decoded.offset = codec.offset;
        decoded.linear.basis = codec.basis_offset;
        for column in &codec.columns {
            let image = column.column_map.apply(parameters[column.source_byte]);
            for (bit, basis) in decoded.linear.basis.iter_mut().enumerate() {
                if column.row_mask & (1u8 << bit) != 0 {
                    *basis ^= image;
                }
            }
        }
    }
    result
}

pub(crate) fn decode_store_device_key(secondary: &[u8; 272]) -> Block {
    let maps = decode_store_byte_maps(secondary[208..272].try_into().unwrap());
    let word_mask = data_mask::decode([0x7Eu8, 0x20, 0xB9, 0x8B], 0xC845_75C4);
    let mut final_round_key = [0u8; 16];
    for byte in 0..final_round_key.len() {
        let position = 160 + byte;
        let encoded = secondary[position]
            ^ secondary[176 + position % 32]
            ^ word_mask[byte % 4]
            ^ encoded_key_offsets[byte];
        let intermediate = maps[byte % 4].linear.apply(encoded);
        final_round_key[byte ^ 3] =
            key_output_maps[byte % 4].apply(intermediate) ^ decoded_key_offsets[byte];
    }
    recover_aes128_key(final_round_key)
}

pub(crate) type ArithmeticHashState = [u32; 8];

pub(crate) fn arithmetic_hash_round(
    state: &ArithmeticHashState,
    message_word: u32,
    round_constant: u32,
) -> ArithmeticHashState {
    let [a, b, c, d, e, f, g, h] = *state;
    let first = h
        .wrapping_add(e.rotate_right(25))
        .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11))
        .wrapping_add(2u32.wrapping_mul(g))
        .wrapping_add(e)
        .wrapping_add(f ^ e)
        .wrapping_add(message_word)
        .wrapping_add(round_constant);
    let second = c
        .wrapping_sub(a)
        .wrapping_sub(a ^ c)
        .wrapping_add(2u32.wrapping_mul(b))
        .wrapping_add(a.rotate_right(2))
        .wrapping_sub(a.rotate_right(13))
        .wrapping_sub(a.rotate_right(22));
    [
        first.wrapping_add(second),
        a,
        b,
        c,
        d.wrapping_add(first),
        e,
        f,
        g,
    ]
}

pub(crate) fn arithmetic_hash_schedule_word(
    oldest: u32,
    previous_fifteen: u32,
    previous_seven: u32,
    previous_two: u32,
) -> u32 {
    let first = previous_fifteen
        .rotate_right(7)
        .wrapping_add(previous_fifteen.rotate_right(18))
        .wrapping_sub(previous_fifteen >> 3);
    let second = previous_two
        .rotate_right(17)
        .wrapping_sub(previous_two.rotate_right(19))
        .wrapping_sub(previous_two >> 10);
    previous_seven
        .wrapping_sub(oldest)
        .wrapping_add(first ^ second)
}

pub(crate) fn arithmetic_hash_compress(
    initial: &ArithmeticHashState,
    block: &[u8; 64],
) -> ArithmeticHashState {
    let mut schedule = [0u32; 64];
    for index in 0..16 {
        for byte in 0..4 {
            schedule[index] = (schedule[index] << 8) | u32::from(block[index * 4 + byte]);
        }
    }
    for index in 16..schedule.len() {
        schedule[index] = arithmetic_hash_schedule_word(
            schedule[index - 16],
            schedule[index - 15],
            schedule[index - 7],
            schedule[index - 2],
        );
    }
    let mut state = *initial;
    for index in 0..schedule.len() {
        state = arithmetic_hash_round(&state, schedule[index], arithmetic_hash_round_constants[index]);
    }
    [
        state[0].wrapping_sub(initial[0]),
        state[1].wrapping_sub(initial[1]),
        state[2].wrapping_sub(initial[2]),
        state[3].wrapping_add(initial[3]),
        state[4].wrapping_sub(initial[4]),
        state[5].wrapping_add(initial[5]),
        state[6] ^ initial[6],
        state[7] ^ initial[7],
    ]
}

fn hash_tail(remaining_bytes: &[u8], total_length: usize, tail: &mut [u8; 128]) -> usize {
    let remaining = remaining_bytes.len();
    tail[..remaining].copy_from_slice(remaining_bytes);
    tail[remaining] = 0x80;
    let padded = if remaining < 56 { 64 } else { 128 };
    let bit_length = (total_length as u64).wrapping_mul(8);
    for byte in 0..8 {
        tail[padded - 1 - byte] = (bit_length >> (byte * 8)) as u8;
    }
    padded
}

pub(crate) fn arithmetic_hash(message: &[u8]) -> [u8; 32] {
    let mut state = arithmetic_hash_initial_state;
    let complete_bytes = message.len() - message.len() % 64;
    let mut offset = 0;
    while offset < complete_bytes {
        state = arithmetic_hash_compress(
            &state,
            message[offset..offset + 64].try_into().unwrap(),
        );
        offset += 64;
    }
    let mut tail = [0u8; 128];
    let padded_size = hash_tail(&message[complete_bytes..], message.len(), &mut tail);
    let mut offset = 0;
    while offset < padded_size {
        state = arithmetic_hash_compress(&state, tail[offset..offset + 64].try_into().unwrap());
        offset += 64;
    }
    let mut digest = [0u8; 32];
    for index in 0..state.len() {
        for byte in 0..4 {
            digest[index * 4 + byte] = (state[index] >> (24 - byte * 8)) as u8;
        }
    }
    digest
}

pub(crate) fn expand_arithmetic_digest(digest: &[u8; 32]) -> [u8; 64] {
    let mut expanded = [0u8; 64];
    for (index, value) in expanded.iter_mut().enumerate() {
        let left = (5 * index + 7) % digest.len();
        let right = (5 * index * index + 9) % digest.len();
        let adjusted = digest[right].wrapping_add(42);
        *value = digest[left] ^ adjusted;
    }
    expanded
}

pub(crate) fn store_counter_message(seed: &[u8; 32], counter: u32) -> [u8; 55] {
    let moduli = data_mask::decode(
        [0xBFD6_E222u32, 0xAB5D_4239, 0x854D_91DA, 0xBDB8_F5EE],
        0x3C0D_2741,
    );
    let mut message = [0u8; 55];
    for (index, modulus) in moduli.iter().enumerate() {
        let remainder = counter % modulus;
        message[index * 2] = (remainder >> 8) as u8;
        message[index * 2 + 1] = remainder as u8;
    }
    let mut rolling = 0x6B53_2D89u32;
    for index in 0..seed.len() * 3 {
        let destination = (index + 7) % message.len();
        let mixed = (rolling ^ 0x1A).wrapping_add(u32::from(seed[(index * 2 + 1) % seed.len()])) as u8;
        message[destination] ^= mixed;
        rolling ^= u32::from(message[destination]).wrapping_mul(0x5D80_9044);
    }
    message
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct StoreHashMaterial {
    pub seed_hash: [u8; 32],
    pub expanded_hash: [u8; 32],
    pub counter_hash: [u8; 32],
}

pub(crate) fn derive_store_hash_material(
    seed: &[u8; 32],
    counter: u32,
) -> StoreHashMaterial {
    let seed_hash = arithmetic_hash(seed);
    let expanded = expand_arithmetic_digest(&seed_hash);
    let counter_message = store_counter_message(seed, counter);
    StoreHashMaterial {
        seed_hash,
        expanded_hash: arithmetic_hash(&expanded),
        counter_hash: arithmetic_hash(&counter_message),
    }
}

pub(crate) fn generate_store_otp(seed: &[u8; 32], counter: u32, device_key: &Block) -> Block {
    let material = derive_store_hash_material(seed, counter);
    compute_otp_mac(
        &[material.seed_hash, material.expanded_hash, material.counter_hash],
        device_key,
    )
}

pub(crate) type GsaKeyState = [u8; 208];

pub(crate) fn mix_gsa_key_state(input: &[u8; 208]) -> GsaKeyState {
    let mut state = [0u8; 208];
    for (index, value) in state.iter_mut().enumerate() {
        *value = input[index] ^ 5;
    }
    let mut feedback = state[207]
        .wrapping_add(state[147])
        .wrapping_add(state[8])
        .wrapping_add(state[123]);
    state[31] = state[31].wrapping_sub(feedback);
    for destination in gsa_key_mix_positions {
        let value = &mut state[destination as usize];
        match feedback & 7 {
            3 => *value = value.wrapping_sub(feedback),
            5 => *value = value.wrapping_add(feedback),
            6 | 7 => *value ^= feedback,
            _ => {}
        }
        feedback = (*value ^ feedback).wrapping_add(0x6E);
    }
    for value in &mut state {
        *value ^= 5;
    }
    state
}

pub(crate) fn decode_gsa_final_round_key(
    mixed_state: &[u8; 208],
    parameters: &GsaMixedKeyParameters,
) -> AdiResult<Block> {
    let mut round_key = [0u8; 16];
    for (index, key_byte) in round_key.iter_mut().enumerate() {
        let sources = &parameters.sources[index];
        for source in sources {
            if *source as usize >= mixed_state.len() {
                return Err(AdiError::InvalidArgument(
                    "GrandSlam key source exceeds the 208-byte state".into(),
                ));
            }
        }
        let mapped = mixed_state[sources[1] as usize] ^ mixed_state[sources[2] as usize];
        *key_byte = parameters.offsets[index]
            ^ mixed_state[sources[0] as usize]
            ^ parameters.mapped_sources.apply(mapped);
    }
    Ok(round_key)
}

pub(crate) fn decode_gsa_device_key_from_mixed_state(
    mixed_state: &[u8; 208],
    parameters: &GsaMixedKeyParameters,
) -> AdiResult<Block> {
    Ok(recover_aes128_key(decode_gsa_final_round_key(
        mixed_state,
        parameters,
    )?))
}

pub(crate) fn decode_gsa_secondary(
    ciphertext: &[u8],
    parameters: &SecondaryCipherParameters,
) -> AdiResult<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(AdiError::InvalidArgument(
            "GrandSlam secondary input needs complete AES blocks".into(),
        ));
    }
    let schedule = expand_aes128_key(&parameters.key);
    let mut previous = parameters.iv;
    let mut output = vec![0u8; ciphertext.len()];
    let mut offset = 0;
    while offset < ciphertext.len() {
        let mut block = [0u8; 16];
        block.copy_from_slice(&ciphertext[offset..offset + 16]);
        let plaintext = decrypt_aes128_block(block, &schedule);
        for (index, value) in plaintext.iter().enumerate() {
            let value = *value ^ previous[index] ^ parameters.whitening[index];
            output[offset + index] = parameters.output_maps[index % 4].apply(value);
        }
        previous = block;
        offset += 16;
    }
    Ok(output)
}

pub(crate) fn decode_gsa_device_key(
    opaque_state: &[u8; 208],
    parameters: &GsaKeyParameters,
) -> AdiResult<Block> {
    let decoded = decode_gsa_secondary(opaque_state, &parameters.secondary_cipher)?;
    let mixed = mix_gsa_key_state(decoded[..208].try_into().unwrap());
    decode_gsa_device_key_from_mixed_state(&mixed, &parameters.mixed_key)
}

pub(crate) type GsaHashState = [u32; 8];
pub(crate) type GsaHashDigest = [u8; 32];

pub(crate) fn gsa_hash_round(
    state: &GsaHashState,
    message: u32,
    constant: u32,
) -> GsaHashState {
    let [a, b, c, d, e, f, g, h] = *state;
    let sigma_a = a
        .rotate_right(2)
        .wrapping_add(a.rotate_right(13))
        .wrapping_sub(a.rotate_right(22));
    let mixed_abc = (a ^ b)
        .wrapping_sub(a ^ c)
        .wrapping_sub(b)
        .wrapping_sub(c);
    let sigma_e = (e.rotate_right(6).wrapping_sub(e.rotate_right(11))) ^ e.rotate_right(25);
    let mixed_efg = (f.wrapping_add(e) ^ e ^ g).wrapping_add(g);
    let first = (h.wrapping_add(sigma_e).wrapping_sub(mixed_efg).wrapping_add(constant)) ^ message;
    let second = sigma_a ^ mixed_abc;
    [
        first.wrapping_add(second),
        a,
        b,
        c,
        d.wrapping_add(first),
        e,
        f,
        g,
    ]
}

pub(crate) fn gsa_hash_schedule_word(
    oldest: u32,
    previous_fifteen: u32,
    previous_seven: u32,
    previous_two: u32,
) -> u32 {
    let first = previous_fifteen
        .rotate_right(7)
        .wrapping_sub(previous_fifteen.rotate_right(18))
        .wrapping_sub(previous_fifteen >> 3);
    let second = (previous_two.rotate_right(17) ^ previous_two.rotate_right(19))
        .wrapping_add(previous_two >> 10);
    (first.wrapping_sub(second).wrapping_sub(previous_seven)) ^ oldest
}

pub(crate) fn gsa_hash_compress(initial: &GsaHashState, block: &[u8; 64]) -> GsaHashState {
    let mut schedule = [0u32; 64];
    for index in 0..16 {
        for byte in 0..4 {
            schedule[index] = (schedule[index] << 8) | u32::from(block[index * 4 + byte]);
        }
    }
    for index in 16..schedule.len() {
        schedule[index] = gsa_hash_schedule_word(
            schedule[index - 16],
            schedule[index - 15],
            schedule[index - 7],
            schedule[index - 2],
        );
    }
    let mut state = *initial;
    for index in 0..schedule.len() {
        state = gsa_hash_round(&state, schedule[index], gsa_hash_round_constants[index]);
    }
    [
        state[0].wrapping_sub(initial[0]),
        state[1].wrapping_add(initial[1]),
        state[2] ^ initial[2],
        state[3] ^ initial[3],
        state[4].wrapping_sub(initial[4]),
        state[5].wrapping_sub(initial[5]),
        state[6].wrapping_sub(initial[6]),
        state[7].wrapping_add(initial[7]),
    ]
}

pub(crate) fn gsa_hash(message: &[u8]) -> GsaHashDigest {
    let mut state = gsa_hash_initial_state;
    let complete_bytes = message.len() - message.len() % 64;
    let mut offset = 0;
    while offset < complete_bytes {
        state = gsa_hash_compress(&state, message[offset..offset + 64].try_into().unwrap());
        offset += 64;
    }
    let mut tail = [0u8; 128];
    let padded_size = hash_tail(&message[complete_bytes..], message.len(), &mut tail);
    let mut offset = 0;
    while offset < padded_size {
        state = gsa_hash_compress(&state, tail[offset..offset + 64].try_into().unwrap());
        offset += 64;
    }
    let mut digest = [0u8; 32];
    for index in 0..state.len() {
        for byte in 0..4 {
            digest[index * 4 + byte] = (state[index] >> (24 - byte * 8)) as u8;
        }
    }
    digest
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct GsaHashMaterial {
    pub seed_hash: GsaHashDigest,
    pub expanded_hash: GsaHashDigest,
    pub counter_hash: GsaHashDigest,
}

pub(crate) fn derive_gsa_hash_material(
    seed: &[u8; 32],
    counter: u32,
) -> GsaHashMaterial {
    let seed_hash = gsa_hash(seed);
    let expanded = expand_arithmetic_digest(&seed_hash);
    let counter_message = store_counter_message(seed, counter);
    GsaHashMaterial {
        seed_hash,
        expanded_hash: gsa_hash(&expanded),
        counter_hash: gsa_hash(&counter_message),
    }
}

pub(crate) fn generate_gsa_otp(seed: &[u8; 32], counter: u32, device_key: &Block) -> Block {
    let material = derive_gsa_hash_material(seed, counter);
    compute_otp_mac(
        &[material.seed_hash, material.expanded_hash, material.counter_hash],
        device_key,
    )
}
