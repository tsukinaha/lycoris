//! AES helpers used across the protocol.
//!
//! All modes are "no padding" — the protocol only ever moves exact
//! multiples of one AES block (16 bytes), matching the C# reference
//! (`PaddingMode.None`, `CipherMode.CBC`/`ECB`):
//! `/tmp/am-ref/FairPlay-KSM/sources/Crypto/TLLVCrypto.cs`,
//! `SKR1Crypto.cs`, `EncryptedCKCrypto.cs`, `DFunction.cs`.

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use cbc::Decryptor as CbcDecryptor;
use cbc::Encryptor as CbcEncryptor;

/// AES-128-CBC **encrypt**, no padding. Panics (via the cipher crate) if
/// the plaintext is not a multiple of 16 bytes — callers guarantee
/// block alignment by protocol construction.
pub fn cbc_encrypt(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    // NoPadding + misaligned input panics inside the cipher crate —
    // exactly the strictness we want.
    CbcEncryptor::<Aes128>::new(key.into(), iv.into())
        .encrypt_padded_vec_mut::<NoPadding>(plaintext)
}

/// AES-128-CBC **decrypt**, no padding. Same alignment contract.
pub fn cbc_decrypt(key: &[u8; 16], iv: &[u8; 16], ciphertext: &[u8]) -> Vec<u8> {
    CbcDecryptor::<Aes128>::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<NoPadding>(ciphertext)
        .expect("input is block-aligned by protocol construction")
}

/// AES-128-ECB **encrypt** of a single 16-byte block.
///
/// Used by `DFunction` (hash under ASK) and by the CKC unwrap chain
/// (`AES-128-ECB(SHA1(R1)[:16], AR seed)`), per `DFunction.cs` and
/// `FPServer.GenerateCKC`/`FPExtractor.FetchKey`.
pub fn ecb_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let mut buf = aes::Block::from(*block);
    Aes128::new(key.into()).encrypt_block(&mut buf);
    buf.into()
}

/// AES-128-ECB **decrypt** of a single 16-byte block.
pub fn ecb_decrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let mut buf = aes::Block::from(*block);
    Aes128::new(key.into()).decrypt_block(&mut buf);
    buf.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbc_round_trip_and_alignment() {
        let key = [1u8; 16];
        let iv = [2u8; 16];
        let pt = [3u8; 48];
        let ct = cbc_encrypt(&key, &iv, &pt);
        assert_eq!(ct.len(), 48);
        assert_ne!(ct, pt);
        assert_eq!(cbc_decrypt(&key, &iv, &ct), pt);
    }

    #[test]
    fn ecb_block_round_trip() {
        let key = [9u8; 16];
        let block = [0xA5u8; 16];
        let ct = ecb_encrypt_block(&key, &block);
        assert_ne!(ct, block);
        assert_eq!(ecb_decrypt_block(&key, &ct), block);
    }

    #[test]
    #[should_panic]
    fn cbc_encrypt_panics_on_misaligned() {
        let _ = cbc_encrypt(&[0u8; 16], &[0u8; 16], &[1u8; 15]);
    }
}
