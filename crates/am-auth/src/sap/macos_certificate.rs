//! Ported from apple-auth `src/sap/macos_certificate.hpp` and
//! `src/sap/data/macos_certificate.hpp` (MIT).
//!
//! macOS SAP1 builds a 256-byte "profile certificate" from 78 nonzero
//! entropy bytes: two 128-byte blocks are assembled from fixed headers and
//! seven rounds of a byte-oriented permutation.

use super::data::{
    macos_arithmetic as arithmetic, macos_first as first, macos_header110 as header110,
    macos_header68 as header68, macos_last as last, macos_left as left, macos_right as right,
    macos_tail16 as tail16,
};
use super::{SapError, SapResult};

fn transform_macos_certificate_block(seed: &[u8; 128]) -> [u8; 128] {
    let mut state = [0u8; 128];
    for index in 0..128 {
        state[index] = seed[index] ^ arithmetic[0];
    }
    for _ in 0..7 {
        let mut work = [0u8; 80];
        for (index, item) in work.iter_mut().enumerate() {
            let source = if index < 64 {
                state[64 + index]
            } else {
                tail16[index - 64]
            };
            *item = (source ^ arithmetic[0]).wrapping_add(index as u8) ^ arithmetic[1];
        }
        for (index, item) in work.iter_mut().enumerate() {
            *item = first[(*item ^ arithmetic[1]) as usize]
                .wrapping_add(arithmetic[2])
                .wrapping_add(index as u8)
                ^ arithmetic[1];
        }
        // Each pass updates in place: later bytes see earlier byte updates.
        for bias in [arithmetic[3], arithmetic[4], arithmetic[5], arithmetic[6]] {
            for index in 0..80 {
                let value = left[(work[(index + 75) % 80] ^ arithmetic[1]) as usize]
                    .wrapping_add(right[(work[(index + 55) % 80] ^ arithmetic[1]) as usize])
                    .wrapping_add(bias)
                    .wrapping_add(index as u8);
                work[index] ^= value;
            }
        }
        for (index, item) in work.iter_mut().enumerate() {
            *item = last[(*item ^ arithmetic[1]) as usize]
                .wrapping_add(arithmetic[7])
                .wrapping_add(index as u8)
                ^ arithmetic[1];
        }
        let mut next = [0u8; 128];
        next[..64].copy_from_slice(&state[64..]);
        for index in 0..64 {
            next[64 + index] = state[index] ^ work[index] ^ arithmetic[1];
        }
        state = next;
    }
    for value in state.iter_mut() {
        *value ^= arithmetic[0];
    }
    state
}

/// The caller supplies 78 uniformly sampled, nonzero bytes. Native storage
/// rejects 0x5f; applying its codec here preserves that rejection policy.
pub(crate) fn make_macos_profile_certificate(entropy: &[u8; 78]) -> SapResult<[u8; 256]> {
    if entropy.contains(&0) {
        return Err(SapError::new(
            "Expected SAP macOS certificate entropy78 without zero bytes",
        ));
    }
    let mut first_block = [0u8; 128];
    let mut second_block = [0u8; 128];
    first_block[..68].copy_from_slice(&header68);
    second_block[..110].copy_from_slice(&header110);
    for index in 0..60 {
        first_block[68 + index] = entropy[index] ^ arithmetic[8];
    }
    for index in 0..18 {
        second_block[110 + index] = entropy[60 + index] ^ arithmetic[8];
    }
    let first_half = transform_macos_certificate_block(&first_block);
    let second_half = transform_macos_certificate_block(&second_block);
    let mut result = [0u8; 256];
    result[..128].copy_from_slice(&first_half);
    result[128..].copy_from_slice(&second_half);
    Ok(result)
}
