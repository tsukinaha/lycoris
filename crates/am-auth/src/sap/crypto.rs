//! Ported from apple-auth `src/sap/crypto.hpp` and `src/sap/data/aes.hpp` (MIT).
//!
//! The AES-128 schedule, block operations, SHA-1 and the CSPRNG are the
//! crate's existing ADI primitives; only the GF(2^8) multiply used by the
//! `aes_mix_columns` step is SAL-specific here.

pub(crate) use crate::adi::crypto::{
    decrypt_aes128_block, encrypt_aes128_block, expand_aes128_key, sha1,
};
pub(crate) use crate::adi::{Block, Sha1Digest};

pub(crate) use super::data::{aes_inverse_sbox, aes_sbox};

/// `multiply` in `sap/crypto.hpp`: GF(2^8) product with the AES modulus.
pub(crate) const fn multiply(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        let high = a & 0x80 != 0;
        a <<= 1;
        if high {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    result
}

/// `aes_mix_columns` in `sap/crypto.hpp`, applied column by column.
pub(crate) fn aes_mix_columns(block: &mut Block) {
    let mut i = 0;
    while i < 16 {
        let c = [block[i], block[i + 1], block[i + 2], block[i + 3]];
        let mut row = 0;
        while row < 4 {
            block[i + row] = multiply(c[row], 2)
                ^ multiply(c[(row + 1) % 4], 3)
                ^ c[(row + 2) % 4]
                ^ c[(row + 3) % 4];
            row += 1;
        }
        i += 4;
    }
}
