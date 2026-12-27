//! Ported from apple-auth `src/sap/session_blob.hpp` (MIT).
//!
//! Builds the signed session blob: device type, the profile certificate,
//! profile info (AES-encrypted first block), and the server ticket.

use super::crypto::encrypt_aes128_block;
use super::crypto::expand_aes128_key;
use super::{SapError, SapResult};

/// The last entropy byte selects a 16–32-byte prefix.
pub(crate) fn make_profile_info(entropy: &[u8; 33]) -> Vec<u8> {
    let length = 16 + (entropy[32] as usize % 17);
    entropy[..length].to_vec()
}

/// `make_profile_certificate`: the Android SAP2 placeholder certificate.
pub(crate) fn make_profile_certificate() -> [u8; 256] {
    static PATTERN: [u8; 3] = crate::adi::data_mask::decode_bytes([0x63, 0xBA, 0x27], 0x13BD7017);
    let mut result = [0u8; 256];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte = PATTERN[index % PATTERN.len()];
    }
    result
}

/// A 16-byte profile produces 448 bytes; longer profiles produce 464.
pub(crate) fn make_session_blob(
    certificate: &[u8; 256],
    profile_info: &[u8],
    profile_key: &[u8; 16],
    server_ticket: &[u8],
    device_type: u32,
) -> SapResult<Vec<u8>> {
    if !(16..=32).contains(&profile_info.len()) || server_ticket.len() != 159 {
        return Err(SapError::new(
            "Unsupported SAP profile certificate/info/key/ticket lengths",
        ));
    }
    let mut result = vec![0u8; (432 + profile_info.len() + 15) & !15usize];
    let mut offset = 0;
    let append = |result: &mut Vec<u8>, value: &[u8], offset: &mut usize| {
        result[*offset..*offset + value.len()].copy_from_slice(value);
        *offset += value.len();
    };
    let append_length = |result: &mut Vec<u8>, length: usize, offset: &mut usize| {
        for byte in 0..4 {
            result[*offset] = (length >> (24 - 8 * byte)) as u8;
            *offset += 1;
        }
    };

    result[offset] = 3;
    offset += 1;
    append_length(&mut result, device_type as usize, &mut offset);
    append_length(&mut result, certificate.len(), &mut offset);
    append(&mut result, certificate, &mut offset);
    append_length(&mut result, profile_info.len(), &mut offset);
    let schedule = expand_aes128_key(profile_key);
    // Encrypt only the first block, including for 32-byte profiles.
    let mut block = [0u8; 16];
    block.copy_from_slice(&profile_info[..16]);
    let encrypted = encrypt_aes128_block(block, &schedule);
    append(&mut result, &encrypted, &mut offset);
    append(&mut result, &profile_info[16..], &mut offset);
    append_length(&mut result, server_ticket.len(), &mut offset);
    append(&mut result, server_ticket, &mut offset);
    Ok(result) // Trailing bytes are zero-filled to the block boundary.
}
