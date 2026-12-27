//! Ported from apple-auth src/crypto/crypto.cpp (MIT).
//!
//! AES-128 schedule expansion / key recovery, block operations over the
//! `aes` crate, and the SHA-1 / SHA-256 / MD5 wrappers the ADI code uses.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;

use crate::adi::{Aes128Schedule, Block, Md5Digest, Sha1Digest, Sha256Digest};

const fn aes_multiply(mut left: u8, mut right: u8) -> u8 {
    let mut result = 0u8;
    while right != 0 {
        if right & 1 != 0 {
            result ^= left;
        }
        let high_bit = left & 0x80 != 0;
        left <<= 1;
        if high_bit {
            left ^= 0x1B;
        }
        right >>= 1;
    }
    result
}

const fn invert_aes_field_byte(value: u8) -> u8 {
    let mut inverse = if value == 0 { 0 } else { 1 };
    let mut power = value;
    let mut exponent = 254u32;
    while exponent != 0 {
        if exponent & 1 != 0 {
            inverse = aes_multiply(inverse, power);
        }
        power = aes_multiply(power, power);
        exponent >>= 1;
    }
    inverse
}

const fn aes_substitute(value: u8) -> u8 {
    let inverse = invert_aes_field_byte(value);
    let mut result = inverse ^ 0x63;
    let mut rotation = 1u32;
    while rotation < 5 {
        result ^= inverse.rotate_left(rotation);
        rotation += 1;
    }
    result
}

const AES_SBOX: [u8; 256] = {
    let mut result = [0u8; 256];
    let mut index = 0;
    while index < result.len() {
        result[index] = aes_substitute(index as u8);
        index += 1;
    }
    result
};

/// `expand_aes128_key`: the 11 round keys of the reference representation.
pub(crate) fn expand_aes128_key(key: &Block) -> Aes128Schedule {
    let mut schedule = [[0u8; 16]; 11];
    schedule[0] = *key;
    let mut round_constant = 1u8;
    let mut round = 1;
    while round < schedule.len() {
        let previous = schedule[round - 1];
        let transformed = [
            AES_SBOX[previous[13] as usize] ^ round_constant,
            AES_SBOX[previous[14] as usize],
            AES_SBOX[previous[15] as usize],
            AES_SBOX[previous[12] as usize],
        ];
        let mut current = [0u8; 16];
        let mut index = 0;
        while index < 16 {
            let word = if index < 4 {
                transformed[index]
            } else {
                current[index - 4]
            };
            current[index] = previous[index] ^ word;
            index += 1;
        }
        schedule[round] = current;
        round_constant = aes_multiply(round_constant, 2);
        round += 1;
    }
    schedule
}

pub(crate) fn aes_add_round_key(state: &mut Block, key: &Block) {
    let mut index = 0;
    while index < state.len() {
        state[index] ^= key[index];
        index += 1;
    }
}

/// `recover_aes128_key`: invert the final round-key expansion step.
pub(crate) fn recover_aes128_key(mut current: Block) -> Block {
    const ROUND_CONSTANTS: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];
    let mut round = ROUND_CONSTANTS.len();
    while round != 0 {
        let mut previous = [0u8; 16];
        let mut byte = 4;
        while byte < previous.len() {
            previous[byte] = current[byte] ^ current[byte - 4];
            byte += 1;
        }
        let transformed = [
            AES_SBOX[previous[13] as usize] ^ ROUND_CONSTANTS[round - 1],
            AES_SBOX[previous[14] as usize],
            AES_SBOX[previous[15] as usize],
            AES_SBOX[previous[12] as usize],
        ];
        byte = 0;
        while byte < transformed.len() {
            previous[byte] = current[byte] ^ transformed[byte];
            byte += 1;
        }
        current = previous;
        round -= 1;
    }
    current
}

pub(crate) fn encrypt_aes128_block(input: Block, schedule: &Aes128Schedule) -> Block {
    let cipher = Aes128::new_from_slice(&schedule[0]).expect("AES-128 key is 16 bytes");
    let mut block = aes::Block::from(input);
    cipher.encrypt_block(&mut block);
    block.into()
}

pub(crate) fn decrypt_aes128_block(input: Block, schedule: &Aes128Schedule) -> Block {
    let cipher = Aes128::new_from_slice(&schedule[0]).expect("AES-128 key is 16 bytes");
    let mut block = aes::Block::from(input);
    cipher.decrypt_block(&mut block);
    block.into()
}

pub(crate) fn sha1(input: &[u8]) -> Sha1Digest {
    use sha1::Digest as _;
    let value = sha1::Sha1::digest(input);
    let mut output = [0u8; 20];
    output.copy_from_slice(&value);
    output
}

pub(crate) fn sha256(input: &[u8]) -> Sha256Digest {
    use sha2::Digest as _;
    let value = sha2::Sha256::digest(input);
    let mut output = [0u8; 32];
    output.copy_from_slice(&value);
    output
}

pub(crate) fn md5(input: &[u8]) -> Md5Digest {
    use md5::Digest as _;
    let value = md5::Md5::digest(input);
    let mut output = [0u8; 16];
    output.copy_from_slice(&value);
    output
}

/// `crypto::random`: OS-backed fill, as the reference DRBG provides.
pub(crate) fn random(output: &mut [u8]) {
    use rand::RngCore;
    let mut generator = rand::rngs::OsRng;
    generator.fill_bytes(output);
}

/// `crypto::wipe`: zeroize without letting the optimizer elide the store.
pub(crate) fn wipe(data: &mut [u8]) {
    for byte in data.iter_mut() {
        // SAFETY: `byte` is a valid mutable reference to an initialized u8.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
}

/// `crypto::equal`: length check plus volatile-free constant-ish compare.
pub(crate) fn equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    let mut index = 0;
    while index < left.len() {
        difference |= left[index] ^ right[index];
        index += 1;
    }
    difference == 0
}
