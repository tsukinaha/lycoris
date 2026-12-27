//! Android secondary-key decoding and OTP hash.
//!
//! Ported from apple-auth src/adi/android.cpp (MIT).

use crate::adi::crypto::recover_aes128_key;
use crate::adi::otp::{
    compute_otp_mac, decode_gsa_secondary, expand_arithmetic_digest, store_counter_message,
};
use crate::adi::parameters::SecondaryCipherParameters;
use crate::adi::tables::{android_hash_data, android_profile_data};
use crate::adi::{AdiResult, Block, LinearByteMap};

pub(crate) fn android_secondary_cipher_parameters() -> SecondaryCipherParameters {
    let data = &android_profile_data::secondary_cipher;
    let mut output_maps = [LinearByteMap::default(); 4];
    for (map, output) in output_maps.iter_mut().enumerate() {
        output
            .basis
            .copy_from_slice(&data[48 + map * 8..48 + map * 8 + 8]);
    }
    SecondaryCipherParameters {
        key: data[0..16].try_into().unwrap(),
        iv: data[16..32].try_into().unwrap(),
        whitening: data[32..48].try_into().unwrap(),
        output_maps,
    }
}

pub(crate) fn mix_android_key_state(input: &[u8; 384]) -> [u8; 384] {
    let mut state = [0u8; 384];
    for (index, value) in state.iter_mut().enumerate() {
        *value = input[index] ^ 0x46;
    }
    let mut feedback = state[378]
        .wrapping_add(state[286])
        .wrapping_add(state[106])
        .wrapping_add(state[93]);
    state[74] = state[74].wrapping_sub(feedback);
    for destination in android_profile_data::mixing_positions {
        let value = &mut state[destination as usize];
        match feedback & 3 {
            0 => *value = value.wrapping_add(feedback),
            1 => *value = value.wrapping_sub(feedback),
            2 => *value ^= feedback,
            _ => {}
        }
        feedback = (*value ^ feedback).wrapping_add(0x1B);
    }
    for value in &mut state {
        *value ^= 0x46;
    }
    state
}

pub(crate) fn decode_android_final_round_key(mixed_state: &[u8; 384]) -> Block {
    let map = LinearByteMap {
        basis: android_profile_data::key_map,
    };
    let mut key = android_profile_data::key_offsets;
    for (index, key_byte) in key.iter_mut().enumerate() {
        let sources = &android_profile_data::key_sources[index];
        *key_byte ^= mixed_state[sources[0] as usize]
            ^ map.apply(mixed_state[sources[1] as usize] ^ mixed_state[sources[2] as usize]);
    }
    key
}

pub(crate) fn decode_android_device_key(opaque_state: &[u8; 384]) -> AdiResult<Block> {
    let decoded = decode_gsa_secondary(opaque_state, &android_secondary_cipher_parameters())?;
    let mixed = mix_android_key_state(decoded[..384].try_into().unwrap());
    Ok(recover_aes128_key(decode_android_final_round_key(&mixed)))
}

pub(crate) type AndroidHashState = [u32; 8];
pub(crate) type AndroidHashDigest = [u8; 32];

pub(crate) fn android_hash_round(
    state: &AndroidHashState,
    message: u32,
    constant: u32,
) -> AndroidHashState {
    let [a, b, c, d, e, f, g, h] = *state;
    let sigma_e = e
        .rotate_right(25)
        .wrapping_sub(e.rotate_right(6))
        .wrapping_sub(e.rotate_right(11));
    let mixed_efg = (e.wrapping_add(g)) ^ (e.wrapping_add(f)) ^ g;
    let first = h
        .wrapping_add(sigma_e)
        .wrapping_add(mixed_efg)
        .wrapping_add(message)
        .wrapping_add(constant);
    let sigma_a = (a.rotate_right(2).wrapping_sub(a.rotate_right(13))) ^ a.rotate_right(22);
    let mixed_abc = (b ^ c).wrapping_add((a ^ b) ^ a.wrapping_add(c));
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

pub(crate) fn android_hash_schedule_word(
    oldest: u32,
    fifteen: u32,
    seven: u32,
    two: u32,
) -> u32 {
    let first = (fifteen.rotate_right(7) ^ fifteen.rotate_right(18)).wrapping_add(fifteen >> 3);
    let second = (two.rotate_right(17).wrapping_sub(two.rotate_right(19))) ^ (two >> 10);
    (first ^ seven ^ second).wrapping_sub(oldest)
}

pub(crate) fn android_hash_compress(
    initial: &AndroidHashState,
    block: &[u8; 64],
) -> AndroidHashState {
    let mut words = [0u32; 64];
    for index in 0..16 {
        for byte in 0..4 {
            words[index] = (words[index] << 8) | u32::from(block[index * 4 + byte]);
        }
    }
    for index in 16..words.len() {
        words[index] = android_hash_schedule_word(
            words[index - 16],
            words[index - 15],
            words[index - 7],
            words[index - 2],
        );
    }
    let mut state = *initial;
    for (index, word) in words.iter().enumerate() {
        state = android_hash_round(&state, *word, android_hash_data::round_constants[index]);
    }
    [
        state[0].wrapping_sub(initial[0]),
        state[1].wrapping_add(initial[1]),
        state[2].wrapping_add(initial[2]),
        state[3].wrapping_add(initial[3]),
        state[4] ^ initial[4],
        state[5].wrapping_sub(initial[5]),
        state[6].wrapping_add(initial[6]),
        state[7] ^ initial[7],
    ]
}

pub(crate) fn android_hash(message: &[u8]) -> AndroidHashDigest {
    let mut state = android_hash_data::initial_state;
    let complete = message.len() - message.len() % 64;
    let mut offset = 0;
    while offset < complete {
        state = android_hash_compress(&state, message[offset..offset + 64].try_into().unwrap());
        offset += 64;
    }
    let mut tail = [0u8; 128];
    let remaining = message.len() - complete;
    tail[..remaining].copy_from_slice(&message[complete..]);
    tail[remaining] = 0x80;
    let padded = if remaining < 56 { 64 } else { 128 };
    let bit_length = (message.len() as u64).wrapping_mul(8);
    for byte in 0..8 {
        tail[padded - 1 - byte] = (bit_length >> (byte * 8)) as u8;
    }
    let mut offset = 0;
    while offset < padded {
        state = android_hash_compress(&state, tail[offset..offset + 64].try_into().unwrap());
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

pub(crate) fn generate_android_otp(seed: &[u8; 32], counter: u32, device_key: &Block) -> Block {
    let seed_hash = android_hash(seed);
    compute_otp_mac(
        &[
            seed_hash,
            android_hash(&expand_arithmetic_digest(&seed_hash)),
            android_hash(&store_counter_message(seed, counter)),
        ],
        device_key,
    )
}
