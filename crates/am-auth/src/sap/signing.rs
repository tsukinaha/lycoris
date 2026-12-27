//! Ported from apple-auth `src/sap/signing.hpp` (MIT).
//!
//! SAP 200 signs `SHA1(session_blob || HTTP_body)` with an inverse AES
//! CBC-MAC seeded by the nonce, then frames version, nonce, authenticator,
//! blob length and blob.

use super::crypto::{decrypt_aes128_block, expand_aes128_key, sha1, Block, Sha1Digest};
use super::{SapError, SapResult};

/// SAP 200 signs SHA1(session_blob || HTTP_body).
fn request_digest(session_blob: &[u8], body: &[u8]) -> SapResult<Sha1Digest> {
    if (session_blob.len() != 448 && session_blob.len() != 464) || body.len() > 1024 * 1024 {
        return Err(SapError::new(
            "Unsupported SAP session blob or request length",
        ));
    }
    let mut message = Vec::with_capacity(session_blob.len() + body.len());
    message.extend_from_slice(session_blob);
    message.extend_from_slice(body);
    Ok(sha1(&message))
}

/// Zero-pad the 20-byte digest to two AES blocks.
fn authenticator_message(session_blob: &[u8], body: &[u8]) -> SapResult<[u8; 32]> {
    let digest = request_digest(session_blob, body)?;
    let mut result = [0u8; 32];
    result[..20].copy_from_slice(&digest);
    Ok(result)
}

fn assemble_signature(
    nonce: &Block,
    authenticator: &Block,
    session_blob: &[u8],
) -> SapResult<Vec<u8>> {
    if session_blob.len() != 448 && session_blob.len() != 464 {
        return Err(SapError::new("Unsupported SAP session blob length"));
    }
    let mut result = vec![0u8; 37 + session_blob.len()];
    result[0] = 2;
    result[1..17].copy_from_slice(nonce);
    result[17..33].copy_from_slice(authenticator);
    for byte in 0..4 {
        result[33 + byte] = (session_blob.len() >> (24 - 8 * byte)) as u8;
    }
    result[37..].copy_from_slice(session_blob);
    Ok(result)
}

/// Inverse AES CBC-MAC:
/// `previous = AES_decrypt(key, message_block XOR previous)`, starting with nonce.
fn request_authenticator(
    session_key: &Block,
    nonce: &Block,
    session_blob: &[u8],
    body: &[u8],
) -> SapResult<Block> {
    let message = authenticator_message(session_blob, body)?;
    let schedule = expand_aes128_key(session_key);
    let mut previous = *nonce;
    let mut offset = 0;
    while offset < message.len() {
        for byte in 0..16 {
            previous[byte] ^= message[offset + byte];
        }
        previous = decrypt_aes128_block(previous, &schedule);
        offset += 16;
    }
    Ok(previous)
}

pub(crate) fn sign_request(
    session_key: &Block,
    nonce: &Block,
    session_blob: &[u8],
    body: &[u8],
) -> SapResult<Vec<u8>> {
    assemble_signature(
        nonce,
        &request_authenticator(session_key, nonce, session_blob, body)?,
        session_blob,
    )
}
