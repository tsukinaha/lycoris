//! Ported from apple-auth `src/sap/initial.hpp` (MIT).
//!
//! The SAP setup request: an RSA-2048 OAEP-SHA1 block over the loader key
//! and nonce, AES-CBC of the transport header, and an HMAC-SHA1 tag.

use super::certificate::rsa_public;
use super::crypto::{encrypt_aes128_block, expand_aes128_key, sha1, Sha1Digest};
use super::{SapError, SapResult};

/// `encrypt_initial_payload`: three AES-CBC blocks, IV included in clear.
pub(crate) fn encrypt_initial_payload(
    loader_key: &[u8; 16],
    payload_nonce: &[u8; 16],
    padding: &[u8; 11],
    transport_key: &[u8; 16],
    iv: &[u8; 16],
    device_type: u32,
) -> [u8; 48] {
    let mut plaintext = [0u8; 48];
    plaintext[0] = 2;
    for byte in 0..4 {
        plaintext[1 + byte] = (device_type >> (24 - 8 * byte)) as u8;
    }
    plaintext[5..21].copy_from_slice(loader_key);
    plaintext[21..37].copy_from_slice(payload_nonce);
    plaintext[37..48].copy_from_slice(padding);

    let schedule = expand_aes128_key(transport_key);
    let mut previous = *iv;
    let mut ciphertext = [0u8; 48];
    let mut offset = 0;
    while offset < 48 {
        let mut block = [0u8; 16];
        for byte in 0..16 {
            block[byte] = plaintext[offset + byte] ^ previous[byte];
        }
        previous = encrypt_aes128_block(block, &schedule);
        ciphertext[offset..offset + 16].copy_from_slice(&previous);
        offset += 16;
    }
    ciphertext
}

/// `initial_mgf1_sha1`: MGF1 over SHA-1.
fn initial_mgf1_sha1(seed: &[u8], length: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(length);
    let mut counter = 0u32;
    while output.len() < length {
        let mut input = seed.to_vec();
        for byte in 0..4 {
            input.push((counter >> (24 - 8 * byte)) as u8);
        }
        let digest = sha1(&input);
        let count = digest.len().min(length - output.len());
        output.extend_from_slice(&digest[..count]);
        counter = counter.wrapping_add(1);
    }
    output
}

/// `encode_initial_oaep`: RSA-2048 OAEP with SHA-1 and an empty label.
pub(crate) fn encode_initial_oaep(message: &[u8], seed: &[u8; 20]) -> SapResult<[u8; 256]> {
    if message.len() > 214 {
        return Err(SapError::new(
            "Expected an OAEP-SHA1 message up to214 and seed20",
        ));
    }
    let mut encoded = [0u8; 256];
    let label_hash = sha1(&[]);
    let database_start = 21;
    let database_len = 256 - database_start;
    encoded[database_start..database_start + 20].copy_from_slice(&label_hash);
    let message_offset = 256 - message.len();
    encoded[message_offset - 1] = 1;
    encoded[message_offset..].copy_from_slice(message);

    let db_mask = initial_mgf1_sha1(seed, database_len);
    for byte in 0..database_len {
        encoded[database_start + byte] ^= db_mask[byte];
    }
    let seed_mask = initial_mgf1_sha1(&encoded[database_start..], seed.len());
    for byte in 0..seed.len() {
        encoded[1 + byte] = seed[byte] ^ seed_mask[byte];
    }
    Ok(encoded)
}

/// `initial_hmac_sha1`: one-block-key HMAC-SHA1.
fn initial_hmac_sha1(key: &[u8], message: &[u8]) -> Sha1Digest {
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..20].copy_from_slice(&sha1(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    let mut outer = Vec::with_capacity(64 + 20);
    for byte in block {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(message);
    let digest = sha1(&inner);
    outer.extend_from_slice(&digest);
    sha1(&outer)
}

/// `assemble_initial_request`: the 354-byte setup body.
pub(crate) fn assemble_initial_request(
    key_identifier: &[u8; 8],
    rsa_block: &[u8; 256],
    iv: &[u8; 16],
    encrypted: &[u8; 48],
    authentication_key: &[u8; 20],
) -> [u8; 354] {
    let mut packet = [0u8; 354];
    packet[0] = 1;
    packet[1] = 8;
    packet[2..10].copy_from_slice(key_identifier);
    packet[10..266].copy_from_slice(rsa_block);
    packet[266..282].copy_from_slice(iv);
    packet[285] = 48;
    packet[286..334].copy_from_slice(encrypted);
    let mac = initial_hmac_sha1(authentication_key, encrypted);
    packet[334..354].copy_from_slice(&mac);
    packet
}

/// Build the whole request packet from the entropy-derived pieces.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_request(
    certificate_modulus: &[u8; 256],
    certificate_identifier: &[u8; 8],
    device_type: u32,
    loader_key: &[u8; 16],
    setup_nonce: &[u8; 16],
    entropy: &[u8; 104],
) -> SapResult<[u8; 354]> {
    let mut seed = [0u8; 20];
    seed.copy_from_slice(&entropy[36..56]);
    let oaep = encode_initial_oaep(&entropy[0..36], &seed)?;
    let rsa_block = rsa_public(&oaep, certificate_modulus)?;
    let mut transport_key = [0u8; 16];
    transport_key.copy_from_slice(&entropy[0..16]);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&entropy[88..104]);
    let ciphertext = encrypt_initial_payload(
        loader_key,
        setup_nonce,
        &super::data::payload_padding,
        &transport_key,
        &iv,
        device_type,
    );
    let mut authentication_key = [0u8; 20];
    authentication_key.copy_from_slice(&entropy[16..36]);
    Ok(assemble_initial_request(
        certificate_identifier,
        &rsa_block,
        &iv,
        &ciphertext,
        &authentication_key,
    ))
}
