//! Pure-Rust port of Kotone's D-function (`DASk = D(R2)`) and
//! `SessionKeyR1` builder/verifier.
//!
//! Recovered algebraic structure (mirrors `kotone/session_key.py`):
//!
//! ```text
//! H16  = SHA-1(R2 || TAIL27)[:16]
//! S3   = Stage3(R2 || TAIL27)     # 47-round 16-lane S-box machine + final-byte XOR
//! Y    = AES-128-ECB-ENC(K3, H16)
//! DASk = Y ^ S3
//! ```
//!
//! `SessionKeyR1` layout:
//!
//! ```text
//! SessionKeyR1[0:16]   = IV (16 bytes)
//! SessionKeyR1[16:112] = AES-128-CBC(DASk, IV,
//!                                   SK(16) || HU(20) || R1(44) || Integrity(16))
//! ```

use crate::cbc_cipher::{cbc_decrypt, cbc_encrypt, ecb_decrypt_block, ecb_encrypt_block};
use crate::kotone::rng::{OsRng, RngLike};
use sha1::{Digest, Sha1};

/// Trailing 27 bytes appended to the 21-byte R2 input (48 bytes total).
pub const TAIL27: [u8; 27] = [
    0x80, 0xD3, 0x5C, 0xE9, 0x7A, 0x0F, 0xA8, 0x45, 0xE6, 0x8B, 0x34, 0xE1, 0x92, 0x47, 0x00, 0xBD,
    0x7E, 0x43, 0x0C, 0xD9, 0xAA, 0x7F, 0x58, 0x35, 0x16, 0xFB, 0xE4,
];

/// Initial 16-lane state for Stage 3.
pub const STAGE3_INIT: [u8; 16] = [
    0x05, 0x06, 0x89, 0x9E, 0xDF, 0xBE, 0x48, 0x1C, 0x97, 0x4F, 0x0A, 0xDD, 0x1B, 0x18, 0x72, 0xA5,
];

/// Static AES key derived by Stage 4, used by Stage 5.
pub const K3: [u8; 16] = [
    0x2C, 0x27, 0x2C, 0xAB, 0x2D, 0x8C, 0x32, 0xFC, 0xAC, 0xB3, 0xA4, 0xAA, 0x37, 0x53, 0x45, 0x63,
];

/// Stage 3 substitution table.
pub const STAGE3_SBOX: [u8; 256] = [
    0xFD, 0x64, 0x21, 0x0E, 0xBA, 0x8C, 0xBF, 0xD7, 0xEE, 0x79, 0x86, 0x63, 0x16, 0x2B, 0xCD, 0x7A,
    0xF5, 0x25, 0xC0, 0x14, 0xA5, 0x80, 0x52, 0x0B, 0xDC, 0xD8, 0xB7, 0x13, 0x7E, 0xC1, 0x2F, 0x2A,
    0x56, 0x04, 0x1B, 0x4C, 0xF8, 0x54, 0x2E, 0xCE, 0x3B, 0xA8, 0xE8, 0xF1, 0x03, 0x6B, 0xED, 0xFE,
    0x58, 0x37, 0x87, 0xDA, 0x93, 0xB6, 0xC9, 0x50, 0x0F, 0xA1, 0x35, 0x60, 0x66, 0x72, 0x6A, 0xDF,
    0x32, 0x94, 0x42, 0xE3, 0x78, 0xE5, 0x5F, 0xB0, 0x19, 0xD9, 0xF0, 0x15, 0x17, 0xB1, 0xEA, 0xA9,
    0x71, 0x73, 0x0D, 0x77, 0x31, 0x92, 0xCC, 0x44, 0xE2, 0xF9, 0x7C, 0x05, 0x9E, 0x97, 0x9D, 0xC8,
    0xC3, 0x06, 0x5D, 0x43, 0x5C, 0x85, 0x6F, 0xBC, 0x3D, 0xF3, 0xD2, 0xAB, 0x09, 0x00, 0x5B, 0x51,
    0x1C, 0xB8, 0x5A, 0xE4, 0x83, 0x38, 0xC2, 0xD3, 0xA7, 0x26, 0x8E, 0x70, 0xC7, 0x18, 0xCB, 0xBD,
    0x74, 0x2D, 0xBE, 0x7F, 0xEF, 0x57, 0xD1, 0x99, 0xE6, 0x6D, 0xE9, 0xD0, 0x9B, 0x40, 0xA3, 0xDD,
    0xCF, 0x90, 0x69, 0xCA, 0x48, 0xD4, 0xA6, 0xB9, 0x11, 0x8F, 0xB4, 0xAC, 0x7B, 0xD5, 0x59, 0xB2,
    0x84, 0x55, 0x67, 0x65, 0x91, 0x1E, 0x3F, 0x82, 0x1F, 0x1D, 0x07, 0x9F, 0x45, 0x8D, 0x34, 0xEB,
    0xE7, 0xC6, 0x88, 0x68, 0x36, 0x75, 0x53, 0x46, 0xAE, 0x89, 0xF7, 0x02, 0xF4, 0x41, 0x33, 0x98,
    0xC5, 0x12, 0xA4, 0xA2, 0xAD, 0x0A, 0x4D, 0x10, 0xB5, 0xFB, 0x08, 0xE0, 0x01, 0x95, 0x22, 0x3C,
    0xAF, 0x3E, 0x96, 0x29, 0x23, 0xFF, 0x49, 0xF6, 0xBB, 0xFA, 0xEC, 0x24, 0x9A, 0x0C, 0xE1, 0x20,
    0x6C, 0x61, 0x28, 0x9C, 0x2C, 0x76, 0xFC, 0xD6, 0x4E, 0xC4, 0x8B, 0xF2, 0x4F, 0x47, 0xDB, 0x4B,
    0x27, 0x4A, 0xDE, 0x30, 0x8A, 0xAA, 0x6E, 0xB3, 0x5E, 0x3A, 0xA0, 0x81, 0x39, 0x62, 0x7D, 0x1A,
];

/// SHA-1 digest of `data`.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// AES-128-ECB encryption of a single block.
pub fn aes128_ecb_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    ecb_encrypt_block(key, block)
}

/// AES-128-ECB decryption of a single block.
pub fn aes128_ecb_decrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    ecb_decrypt_block(key, block)
}

/// Stage 1: `H16 = SHA-1(R2 || TAIL27)[:16]`.
///
/// Returns an error unless `r2` is exactly 21 bytes.
pub fn stage1(r2: &[u8]) -> Result<[u8; 16], String> {
    if r2.len() != 21 {
        return Err(format!("R2 must be 21 bytes, got {}", r2.len()));
    }
    let mut buf = [0u8; 48];
    buf[..21].copy_from_slice(r2);
    buf[21..].copy_from_slice(&TAIL27);
    let digest = sha1(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    Ok(out)
}

/// Stage 3: 47-round 16-lane S-box state machine over `R2 || TAIL27`,
/// finalised by XORing every lane with the last byte of the 48-byte buffer.
///
/// Returns an error unless `r2` is exactly 21 bytes.
pub fn stage3(r2: &[u8]) -> Result<[u8; 16], String> {
    if r2.len() != 21 {
        return Err(format!("R2 must be 21 bytes, got {}", r2.len()));
    }
    let mut buf = [0u8; 48];
    buf[..21].copy_from_slice(r2);
    buf[21..].copy_from_slice(&TAIL27);

    let mut state = STAGE3_INIT;
    for &c in &buf[..47] {
        for lane in &mut state {
            *lane = STAGE3_SBOX[(*lane ^ c) as usize];
        }
    }
    let last = buf[47];
    for lane in &mut state {
        *lane ^= last;
    }
    Ok(state)
}

/// Stage 5 (AES #3): `AES-128-ECB-ENC(K3, H16)`.
///
/// Returns an error unless `h16` is exactly 16 bytes.
pub fn stage5_aes3(h16: &[u8]) -> Result<[u8; 16], String> {
    if h16.len() != 16 {
        return Err(format!("H16 must be 16 bytes, got {}", h16.len()));
    }
    let mut block = [0u8; 16];
    block.copy_from_slice(h16);
    Ok(aes128_ecb_encrypt_block(&K3, &block))
}

/// Compute the 16-byte `DASk = D(R2)`.
///
/// Returns an error unless `r2` is exactly 21 bytes.
pub fn dfunc(r2: &[u8]) -> Result<[u8; 16], String> {
    let h16 = stage1(r2)?;
    let s3 = stage3(r2)?;
    let y = stage5_aes3(&h16)?;
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = y[i] ^ s3[i];
    }
    Ok(out)
}

/// Derive the 20-byte HU value from either a raw serial or a config string.
///
/// Mirrors `derive_hu_from_config`: a present `serial` takes precedence and
/// is hashed verbatim; otherwise `config_hex` is trimmed, an optional `0x`
/// prefix is removed, ASCII letters are upper-cased, and the result is
/// hashed. With neither present, the hash of `"0123456789ABCDEF"` is used.
pub fn derive_hu_from_config(config_hex: Option<&str>, serial: Option<&[u8]>) -> [u8; 20] {
    if let Some(serial) = serial {
        return sha1(serial);
    }
    if let Some(config_hex) = config_hex {
        let trimmed = config_hex.trim();
        let stripped = if trimmed.len() >= 2 && trimmed.as_bytes()[..2].eq_ignore_ascii_case(b"0x")
        {
            &trimmed[2..]
        } else {
            trimmed
        };
        let mut hasher = Sha1::new();
        for byte in stripped.bytes() {
            hasher.update([byte.to_ascii_uppercase()]);
        }
        return hasher.finalize().into();
    }
    sha1(b"0123456789ABCDEF")
}

/// Draw `n` random bytes from `rng`, or the OS source when absent.
fn random_bytes(rng: &mut Option<&mut dyn RngLike>, n: usize) -> Vec<u8> {
    match rng {
        Some(source) => source.randbytes(n),
        None => OsRng.randbytes(n),
    }
}

/// Build a 112-byte `SessionKeyR1` and its 16-byte integrity value.
///
/// Missing inputs are drawn from `rng` in the reference order:
/// `sk` (16), `hu` (20), `r1` (44), `iv` (16), `integrity` (16). When `rng`
/// is `None`, bytes come from the OS random source. Length validation runs
/// after all defaults have been drawn, matching the Python implementation.
pub fn build_session_key_r1(
    r2: &[u8],
    sk: Option<&[u8]>,
    hu: Option<&[u8]>,
    r1: Option<&[u8]>,
    iv: Option<&[u8]>,
    integrity: Option<&[u8]>,
    rng: Option<&mut dyn RngLike>,
) -> Result<([u8; 112], [u8; 16]), String> {
    if r2.len() != 21 {
        return Err(format!("R2 must be 21 bytes, got {}", r2.len()));
    }

    let mut rng = rng;
    let sk_generated;
    let sk_b: &[u8] = match sk {
        Some(value) => value,
        None => {
            sk_generated = random_bytes(&mut rng, 16);
            &sk_generated
        }
    };
    let hu_generated;
    let hu_b: &[u8] = match hu {
        Some(value) => value,
        None => {
            hu_generated = random_bytes(&mut rng, 20);
            &hu_generated
        }
    };
    let r1_generated;
    let r1_b: &[u8] = match r1 {
        Some(value) => value,
        None => {
            r1_generated = random_bytes(&mut rng, 44);
            &r1_generated
        }
    };
    let iv_generated;
    let iv_b: &[u8] = match iv {
        Some(value) => value,
        None => {
            iv_generated = random_bytes(&mut rng, 16);
            &iv_generated
        }
    };
    let integrity_generated;
    let int_b: &[u8] = match integrity {
        Some(value) => value,
        None => {
            integrity_generated = random_bytes(&mut rng, 16);
            &integrity_generated
        }
    };

    if sk_b.len() != 16 {
        return Err(format!("SK must be 16 bytes, got {}", sk_b.len()));
    }
    if hu_b.len() != 20 {
        return Err(format!("HU must be 20 bytes, got {}", hu_b.len()));
    }
    if r1_b.len() != 44 {
        return Err(format!("R1 must be 44 bytes, got {}", r1_b.len()));
    }
    if iv_b.len() != 16 {
        return Err(format!("IV must be 16 bytes, got {}", iv_b.len()));
    }
    if int_b.len() != 16 {
        return Err(format!("Integrity must be 16 bytes, got {}", int_b.len()));
    }

    let dask = dfunc(r2)?;
    let mut plaintext = [0u8; 96];
    plaintext[0..16].copy_from_slice(sk_b);
    plaintext[16..36].copy_from_slice(hu_b);
    plaintext[36..80].copy_from_slice(r1_b);
    plaintext[80..96].copy_from_slice(int_b);

    let mut iv_block = [0u8; 16];
    iv_block.copy_from_slice(iv_b);
    let ciphertext = cbc_encrypt(&dask, &iv_block, &plaintext);

    let mut blob = [0u8; 112];
    blob[..16].copy_from_slice(&iv_block);
    blob[16..].copy_from_slice(&ciphertext);
    let mut integrity_out = [0u8; 16];
    integrity_out.copy_from_slice(int_b);
    Ok((blob, integrity_out))
}

/// Result of decrypting and verifying a `SessionKeyR1` parcel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionKeyCheck {
    /// Whether the Decrypted trailing 16 bytes equal the supplied integrity.
    pub valid: bool,
    /// Decryption key `DASk = D(R2)`.
    pub dask: [u8; 16],
    /// Recovered session key.
    pub sk: [u8; 16],
    /// Recovered HU value.
    pub hu: [u8; 20],
    /// Recovered R1 value.
    pub r1: [u8; 44],
    /// Recovered integrity bytes (last 16 bytes of the plaintext).
    pub integrity_decrypted: [u8; 16],
}

/// Decrypt `SessionKeyR1[16:112]` with `DASk = D(R2)` and compare the
/// trailing 16 plaintext bytes against `integrity`.
///
/// Validation order and error messages mirror the reference: the parcel
/// length is checked first, then the integrity length, then `R2` via [`dfunc`].
pub fn verify_session_key_r1(
    r2: &[u8],
    session_key_r1: &[u8],
    integrity: &[u8],
) -> Result<SessionKeyCheck, String> {
    if session_key_r1.len() != 112 {
        return Err(format!(
            "SessionKeyR1 must be 112 bytes, got {}",
            session_key_r1.len()
        ));
    }
    if integrity.len() != 16 {
        return Err(format!(
            "SessionKeyR1Integrity must be 16 bytes, got {}",
            integrity.len()
        ));
    }

    let dask = dfunc(r2)?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&session_key_r1[..16]);
    let plaintext = cbc_decrypt(&dask, &iv, &session_key_r1[16..112]);

    let mut sk = [0u8; 16];
    sk.copy_from_slice(&plaintext[0..16]);
    let mut hu = [0u8; 20];
    hu.copy_from_slice(&plaintext[16..36]);
    let mut r1 = [0u8; 44];
    r1.copy_from_slice(&plaintext[36..80]);
    let mut integrity_decrypted = [0u8; 16];
    integrity_decrypted.copy_from_slice(&plaintext[80..96]);

    Ok(SessionKeyCheck {
        valid: integrity_decrypted.as_slice() == integrity,
        dask,
        sk,
        hu,
        r1,
        integrity_decrypted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kotone::rng::{FixedByteRng, PyRandom};
    use sha1::Digest;

    fn unhex(input: &str) -> Vec<u8> {
        assert_eq!(input.len() % 2, 0);
        (0..input.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn known_dfunc_vectors() {
        let vectors = [
            ("00".repeat(21), "71ed32da851af7908977b2c5ec42dcd2"),
            ("ff".repeat(21), "641325568668b237d541f7c052d63904"),
            (
                format!("01{}", "00".repeat(20)),
                "fabc6847941069fbc88738eb33f3ba12",
            ),
            (
                format!("40{}", "00".repeat(20)),
                "a4cee8f3e1629e4fa896647d2cc9b2a3",
            ),
        ];
        for (r2_hex, expected_hex) in vectors {
            let r2 = unhex(&r2_hex);
            let got = dfunc(&r2).unwrap();
            assert_eq!(hex(&got), expected_hex, "D(R2) mismatch for {r2_hex}");
        }
    }

    #[test]
    fn stages_match_reference_vectors() {
        let cases = [
            (
                "00".repeat(21),
                "a774af219c0cbadaa969514642faff90",
                "d7934f632daf79ff516266dc05982188",
                "a67e7db9a8b58e6fd815d419e9dafd5a",
                "71ed32da851af7908977b2c5ec42dcd2",
            ),
            (
                "178cbd2a46e370c8a6041563fc3b462268b09356fb".to_string(),
                "b8f44501a6a5096217005f849effc94d",
                "178285843a86509b27bf4b0713c0cba5",
                "8e2806eea8155ad93277358fbb48f8f5",
                "99aa836a92930a4215c87e88a8883350",
            ),
        ];
        for (r2_hex, s1_hex, s3_hex, y_hex, d_hex) in cases {
            let r2 = unhex(&r2_hex);
            assert_eq!(hex(&stage1(&r2).unwrap()), s1_hex);
            assert_eq!(hex(&stage3(&r2).unwrap()), s3_hex);
            let h16 = stage1(&r2).unwrap();
            assert_eq!(hex(&stage5_aes3(&h16).unwrap()), y_hex);
            assert_eq!(hex(&dfunc(&r2).unwrap()), d_hex);
        }
    }

    #[test]
    fn dfunc_is_composition_of_stages() {
        let r2 = unhex("178cbd2a46e370c8a6041563fc3b462268b09356fb");
        let h16 = stage1(&r2).unwrap();
        let s3 = stage3(&r2).unwrap();
        let y = stage5_aes3(&h16).unwrap();
        let expected: [u8; 16] = std::array::from_fn(|i| y[i] ^ s3[i]);
        assert_eq!(dfunc(&r2).unwrap(), expected);
    }

    #[test]
    fn aes_helpers_match_fips197_vector() {
        let key: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .unwrap();
        let block: [u8; 16] = unhex("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        let expected: [u8; 16] = unhex("69c4e0d86a7b0430d8cdb78070b4c55a")
            .try_into()
            .unwrap();
        assert_eq!(aes128_ecb_encrypt_block(&key, &block), expected);
        assert_eq!(aes128_ecb_decrypt_block(&key, &expected), block);
    }

    #[test]
    fn stage_input_length_validation() {
        assert_eq!(
            stage1(&[0u8; 20]).unwrap_err(),
            "R2 must be 21 bytes, got 20"
        );
        assert_eq!(
            stage3(&[0u8; 22]).unwrap_err(),
            "R2 must be 21 bytes, got 22"
        );
        assert_eq!(
            stage5_aes3(&[0u8; 15]).unwrap_err(),
            "H16 must be 16 bytes, got 15"
        );
        assert!(dfunc(&[0u8; 20]).is_err());
    }

    #[test]
    fn derive_hu_variants() {
        let default = sha1(b"0123456789ABCDEF");
        assert_eq!(derive_hu_from_config(None, None), default);
        assert_eq!(
            derive_hu_from_config(Some("0123456789abcdef"), None),
            default
        );
        assert_eq!(derive_hu_from_config(Some(" 0xdeadBEEF "), None), {
            let expected: [u8; 20] = Sha1::digest(b"DEADBEEF").into();
            expected
        });
        assert_eq!(derive_hu_from_config(Some("ignored"), Some(b"ABC")), {
            let expected: [u8; 20] = Sha1::digest(b"ABC").into();
            expected
        });
    }

    #[test]
    fn build_and_verify_reference_seed_9() {
        let r2 = unhex(&"00".repeat(21));
        let mut rng = PyRandom::new(9);
        let (blob, integrity) =
            build_session_key_r1(&r2, None, None, None, None, None, Some(&mut rng)).unwrap();
        assert_eq!(
            hex(&blob),
            "0f25780a6cce6abac36d0761a0ba5e2bd85c7f6133d0fa88b9fd50542baaf6ea\
             9e90ad05ad8f3cb6bb0baab290bb26b36c9a3870d40577d48d761daf9b15a892\
             13315a3a70e2cd5f24a1998391f0c4d6ee6ab48823dc4993214356b5f1f21b44\
             087a6ec091eac84f8c4d05b9d9328c67"
        );
        assert_eq!(hex(&integrity), "674a17b4c42c3bf290a4b773548286f3");

        let check = verify_session_key_r1(&r2, &blob, &integrity).unwrap();
        assert!(check.valid);
        assert_eq!(hex(&check.dask), "71ed32da851af7908977b2c5ec42dcd2");
        assert_eq!(hex(&check.sk), "6ea687766eacfb9cf05e915ffceb6244");
        assert_eq!(hex(&check.hu), "aa5177230732a72f55ffd6dd5e8338ad50baa501");
        assert_eq!(
            hex(&check.r1),
            "36809c568653b6805174b6761ddbf6e5cd8acd9ad744b014e298825547abe48d\
             fefbb6eff8c6dc9d76a439b3"
        );
        assert_eq!(check.integrity_decrypted, integrity);

        let mut bad = integrity;
        bad[0] ^= 0xFF;
        assert!(!verify_session_key_r1(&r2, &blob, &bad).unwrap().valid);
    }

    #[test]
    fn build_and_verify_reference_seed_123() {
        let r2 = unhex("178cbd2a46e370c8a6041563fc3b462268b09356fb");
        let mut rng = PyRandom::new(123);
        let (blob, integrity) =
            build_session_key_r1(&r2, None, None, None, None, None, Some(&mut rng)).unwrap();
        assert_eq!(
            hex(&blob),
            "bdd45356c9349b8f2dae735531f1a1b3275a313469261fa930dedef890689021\
             aa8373325b5f599db509792fdbff979c34aa9113781eaab6f9ff825cb39c2129\
             2429baccc7ed43241fe89ed0fce41f63c310a937cbbbebf9bbe96ca0adc1e221\
             9c4f1b0765308ae45613269ce586cd78"
        );
        assert_eq!(hex(&integrity), "8c06c33e9c47ed29347b6d00546de9e7");
        let check = verify_session_key_r1(&r2, &blob, &integrity).unwrap();
        assert!(check.valid);
        assert_eq!(hex(&check.dask), "99aa836a92930a4215c87e88a8883350");
    }

    #[test]
    fn build_with_fixed_fields_matches_reference() {
        let r2 = unhex(&"00".repeat(21));
        let sk = unhex("000102030405060708090a0b0c0d0e0f");
        let hu = vec![0x11u8; 20];
        let r1 = vec![0x22u8; 44];
        let iv = vec![0x33u8; 16];
        let integrity = vec![0x44u8; 16];
        let (blob, integrity_out) = build_session_key_r1(
            &r2,
            Some(&sk),
            Some(&hu),
            Some(&r1),
            Some(&iv),
            Some(&integrity),
            None,
        )
        .unwrap();
        assert_eq!(
            hex(&blob),
            "33333333333333333333333333333333b3fa1188518d49adcaf27a2b4d398e42\
             096bf905cd430f9ee54e94b94e569693e50bcd66a4e346492b3292eae70138c5\
             b18bac9b0dc113fea72b9fd93879d1f803b9c5c1b328e7ece4dda8eef478e74c\
             9c08ff8b646ecb82798802f274d4983f"
        );
        assert_eq!(integrity_out.as_slice(), integrity.as_slice());

        let check = verify_session_key_r1(&r2, &blob, &integrity_out).unwrap();
        assert!(check.valid);
        assert_eq!(check.sk.as_slice(), sk.as_slice());
        assert_eq!(check.hu.as_slice(), hu.as_slice());
        assert_eq!(check.r1.as_slice(), r1.as_slice());
        assert_eq!(check.integrity_decrypted, integrity_out);
    }

    #[test]
    fn fixed_byte_rng_draws_every_default_field() {
        let r2 = unhex(&"00".repeat(21));
        let mut rng = FixedByteRng::new(0xAA);
        let (blob, integrity) =
            build_session_key_r1(&r2, None, None, None, None, None, Some(&mut rng)).unwrap();
        assert_eq!(&blob[..16], &[0xAAu8; 16]);
        assert_eq!(integrity, [0xAAu8; 16]);
        let check = verify_session_key_r1(&r2, &blob, &integrity).unwrap();
        assert!(check.valid);
        assert_eq!(check.sk, [0xAAu8; 16]);
        assert_eq!(check.hu, [0xAAu8; 20]);
        assert_eq!(check.r1, [0xAAu8; 44]);
    }

    #[test]
    fn build_validation_failures() {
        let r2 = unhex(&"00".repeat(21));
        let good16 = vec![1u8; 16];
        let good20 = vec![2u8; 20];
        let good44 = vec![3u8; 44];

        assert_eq!(
            build_session_key_r1(&[0u8; 20], None, None, None, None, None, None).unwrap_err(),
            "R2 must be 21 bytes, got 20"
        );
        assert_eq!(
            build_session_key_r1(
                &r2,
                Some(&good16[..15]),
                Some(&good20),
                Some(&good44),
                Some(&good16),
                Some(&good16),
                None
            )
            .unwrap_err(),
            "SK must be 16 bytes, got 15"
        );
        assert_eq!(
            build_session_key_r1(
                &r2,
                Some(&good16),
                Some(&good20[..19]),
                Some(&good44),
                Some(&good16),
                Some(&good16),
                None
            )
            .unwrap_err(),
            "HU must be 20 bytes, got 19"
        );
        assert_eq!(
            build_session_key_r1(
                &r2,
                Some(&good16),
                Some(&good20),
                Some(&good44[..43]),
                Some(&good16),
                Some(&good16),
                None
            )
            .unwrap_err(),
            "R1 must be 44 bytes, got 43"
        );
        let bad17 = [0u8; 17];
        assert_eq!(
            build_session_key_r1(
                &r2,
                Some(&good16),
                Some(&good20),
                Some(&good44),
                Some(&bad17),
                Some(&good16),
                None
            )
            .unwrap_err(),
            "IV must be 16 bytes, got 17"
        );
        assert_eq!(
            build_session_key_r1(
                &r2,
                Some(&good16),
                Some(&good20),
                Some(&good44),
                Some(&good16),
                Some(&good16[..0]),
                None
            )
            .unwrap_err(),
            "Integrity must be 16 bytes, got 0"
        );
    }

    #[test]
    fn verify_validation_failures() {
        let r2 = unhex(&"00".repeat(21));
        let mut rng = PyRandom::new(9);
        let (blob, integrity) =
            build_session_key_r1(&r2, None, None, None, None, None, Some(&mut rng)).unwrap();

        assert_eq!(
            verify_session_key_r1(&r2, &blob[..111], &integrity).unwrap_err(),
            "SessionKeyR1 must be 112 bytes, got 111"
        );
        assert_eq!(
            verify_session_key_r1(&r2, &blob, &integrity[..15]).unwrap_err(),
            "SessionKeyR1Integrity must be 16 bytes, got 15"
        );
        assert_eq!(
            verify_session_key_r1(&[0u8; 20], &blob, &integrity).unwrap_err(),
            "R2 must be 21 bytes, got 20"
        );
    }
}
