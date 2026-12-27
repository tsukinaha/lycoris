//! Mac secondary-key decoding and OTP hash.
//!
//! Ported from apple-auth src/adi/mac.cpp (MIT).

use crate::adi::crypto::recover_aes128_key;
use crate::adi::otp::{
    compute_otp_mac, decode_gsa_secondary, expand_arithmetic_digest, store_counter_message,
    OtpHashes,
};
use crate::adi::parameters::SecondaryCipherParameters;
use crate::adi::tables::{mac_hash_data, mac_profile_data};
use crate::adi::{AdiResult, Block, LinearByteMap};

pub(crate) fn mac_secondary_cipher_parameters() -> SecondaryCipherParameters {
    let data = &mac_profile_data::secondary_cipher;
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

pub(crate) fn decode_mac_secondary(input: &[u8; 400]) -> AdiResult<[u8; 400]> {
    let decoded = decode_gsa_secondary(input, &mac_secondary_cipher_parameters())?;
    let mut output = [0u8; 400];
    output.copy_from_slice(&decoded);
    Ok(output)
}

pub(crate) fn mix_mac_key_state(input: &[u8; 400]) -> [u8; 400] {
    let mut state = [0u8; 400];
    for (index, value) in state.iter_mut().enumerate() {
        *value = input[index] ^ 0x4D;
    }
    let mut feedback = state[14]
        .wrapping_add(state[292])
        .wrapping_add(state[290])
        .wrapping_add(state[319]);
    state[108] = state[108].wrapping_sub(feedback);
    for destination in mac_profile_data::mixing_positions {
        let value = &mut state[destination as usize];
        match feedback & 7 {
            0 => *value = value.wrapping_sub(feedback),
            1 => *value = value.wrapping_add(feedback),
            2 | 3 => *value ^= feedback,
            _ => {}
        }
        feedback = (*value ^ feedback).wrapping_add(0x12);
    }
    for value in &mut state {
        *value ^= 0x4D;
    }
    state
}

pub(crate) fn decode_mac_final_round_key(mixed_state: &[u8; 400]) -> Block {
    let map = LinearByteMap {
        basis: mac_profile_data::key_map,
    };
    let mut key = mac_profile_data::key_offsets;
    for (index, key_byte) in key.iter_mut().enumerate() {
        let sources = &mac_profile_data::key_sources[index];
        let encoded = mixed_state[sources[1] as usize]
            ^ mixed_state[sources[2] as usize]
            ^ mixed_state[sources[3] as usize];
        *key_byte ^= mixed_state[sources[0] as usize] ^ map.apply(encoded);
    }
    key
}

pub(crate) fn decode_mac_device_key(opaque_state: &[u8; 400]) -> AdiResult<Block> {
    let decoded = decode_mac_secondary(opaque_state)?;
    let mixed = mix_mac_key_state(&decoded);
    Ok(recover_aes128_key(decode_mac_final_round_key(&mixed)))
}

pub(crate) type MacHashState = [u32; 8];
pub(crate) type MacHashDigest = [u8; 32];

pub(crate) fn mac_hash_round(
    state: &MacHashState,
    message: u32,
    constant: u32,
) -> MacHashState {
    let [a, b, c, d, e, f, g, h] = *state;
    let sigma_e = e
        .rotate_right(6)
        .wrapping_sub(e.rotate_right(11))
        .wrapping_add(e.rotate_right(25));
    let first = (sigma_e ^ h)
        .wrapping_add(2u32.wrapping_mul(g))
        .wrapping_sub(e)
        .wrapping_sub(f ^ e)
        .wrapping_add(constant)
        .wrapping_sub(message);
    let mixed_abc = (a ^ b)
        .wrapping_sub(a ^ c)
        .wrapping_add(c)
        .wrapping_sub(b);
    let second = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22) ^ mixed_abc;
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

pub(crate) fn mac_hash_schedule_word(
    oldest: u32,
    fifteen: u32,
    seven: u32,
    two: u32,
) -> u32 {
    let first = (fifteen.rotate_right(7) ^ fifteen.rotate_right(18)).wrapping_sub(fifteen >> 3);
    let second = two.rotate_right(17) ^ two.rotate_right(19) ^ (two >> 10);
    oldest.wrapping_add(first ^ seven ^ second)
}

pub(crate) fn mac_hash_compress(initial: &MacHashState, block: &[u8; 64]) -> MacHashState {
    let mut words = [0u32; 64];
    for index in 0..16 {
        for byte in 0..4 {
            words[index] = (words[index] << 8) | u32::from(block[index * 4 + byte]);
        }
    }
    for index in 16..words.len() {
        words[index] = mac_hash_schedule_word(
            words[index - 16],
            words[index - 15],
            words[index - 7],
            words[index - 2],
        );
    }
    let mut state = *initial;
    for (index, word) in words.iter().enumerate() {
        state = mac_hash_round(&state, *word, mac_hash_data::round_constants[index]);
    }
    [
        state[0].wrapping_sub(initial[0]),
        state[1] ^ initial[1],
        state[2].wrapping_sub(initial[2]),
        state[3] ^ initial[3],
        state[4].wrapping_add(initial[4]),
        state[5] ^ initial[5],
        state[6].wrapping_sub(initial[6]),
        state[7].wrapping_sub(initial[7]),
    ]
}

pub(crate) fn mac_hash(message: &[u8]) -> MacHashDigest {
    let mut state = mac_hash_data::initial_state;
    let complete = message.len() - message.len() % 64;
    let mut offset = 0;
    while offset < complete {
        state = mac_hash_compress(&state, message[offset..offset + 64].try_into().unwrap());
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
        state = mac_hash_compress(&state, tail[offset..offset + 64].try_into().unwrap());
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

pub(crate) fn derive_mac_hash_material(seed: &[u8; 32], counter: u32) -> OtpHashes {
    let seed_hash = mac_hash(seed);
    [
        seed_hash,
        mac_hash(&expand_arithmetic_digest(&seed_hash)),
        mac_hash(&store_counter_message(seed, counter)),
    ]
}

pub(crate) fn generate_mac_otp(seed: &[u8; 32], counter: u32, device_key: &Block) -> Block {
    compute_otp_mac(&derive_mac_hash_material(seed, counter), device_key)
}
