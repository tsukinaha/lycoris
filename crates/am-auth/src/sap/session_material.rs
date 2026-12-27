//! Ported from apple-auth `src/sap/session_material.hpp` (MIT).
//!
//! Field 2 of the decoded setup material encrypts the profile; field 4
//! encodes the authenticator key.

use super::crypto::Block;
use super::key_material::{decode_key_material, parse_key_material_fields, KeyMaterialParameters};
use super::mac_key::{recover_mac_key_from_field, MacKeyParameters};
use super::{SapError, SapResult};

pub(crate) struct SessionKeys {
    pub(crate) mac: Block,
    pub(crate) profile: Block,
}

pub(crate) fn decode_session_keys(
    encoded_material: &[u8],
    loader: &KeyMaterialParameters,
    position_mask: &[u8; 16],
    mac: &MacKeyParameters,
    pair_masks: &[u8],
    expected_nonce: Option<&[u8; 16]>,
) -> SapResult<SessionKeys> {
    let logical = decode_key_material(encoded_material, loader)?;
    let fields = parse_key_material_fields(&logical, position_mask)?;
    if let Some(nonce) = expected_nonce {
        let mut difference = 0u8;
        for byte in 0..16 {
            difference |= fields.final_field[byte] ^ nonce[byte];
        }
        if difference != 0 {
            return Err(SapError::new("SAP reply does not match the setup nonce"));
        }
    }
    Ok(SessionKeys {
        mac: recover_mac_key_from_field(&fields.large_fields[1], mac, pair_masks)?,
        profile: fields.small_fields[2],
    })
}
