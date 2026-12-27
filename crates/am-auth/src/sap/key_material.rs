//! Ported from apple-auth `src/sap/key_material.hpp` and `src/sap/data/keys.hpp`
//! (MIT).
//!
//! The 1248-byte setup reply material is unmasked, decoded through a
//! 32-bit key stream, then decrypted as AES-128 CBC with a mask and a
//! rolling ciphertext feedback.

use super::crypto::{decrypt_aes128_block, expand_aes128_key};
use super::data::{initial_key_stream_state, key_material_mask, key_stream_coefficients};
use super::{SapError, SapResult};

struct KeyStreamState([u32; 4]);

struct KeyStreamStep {
    output: u8,
    state: KeyStreamState,
}

/// Arithmetic wraps at 32 bits; feedback uses the byte before XOR.
fn decode_key_stream_byte(state: KeyStreamState, input: u8) -> KeyStreamStep {
    let [a, b, c, d] = state.0;
    let mixed = a
        .wrapping_add((input as u32).wrapping_mul(key_stream_coefficients[0]))
        .wrapping_add(key_stream_coefficients[1]);
    let reduced = mixed ^ (mixed % 257);
    let combined = reduced.wrapping_add(b).wrapping_sub(c);
    let feedback = (combined ^ d).wrapping_add(key_stream_coefficients[2]);
    let first = b
        .wrapping_add(feedback)
        .wrapping_add(c)
        .wrapping_sub(d ^ feedback)
        ^ key_stream_coefficients[3];
    KeyStreamStep {
        output: input ^ (a as u8),
        state: KeyStreamState([
            first,
            (b.wrapping_add(feedback)) ^ first,
            (c ^ feedback).wrapping_sub(first),
            (d ^ feedback).wrapping_sub(first),
        ]),
    }
}

fn unmask_key_material(input: &[u8]) -> SapResult<Vec<u8>> {
    if input.len() != 1248 {
        return Err(SapError::new("Expected a 1248-byte SAP key-material block"));
    }
    let mut output = input.to_vec();
    for (index, byte) in output.iter_mut().enumerate() {
        *byte ^= key_material_mask[index % key_material_mask.len()];
    }
    Ok(output)
}

pub(crate) struct KeyMaterialParameters {
    pub(crate) key: [u8; 16],
    pub(crate) iv: [u8; 16],
    pub(crate) input_mask: [u8; 16],
    pub(crate) output_mask: [u8; 16],
}

/// Feedback uses the decoded byte, followed by masked AES-128 CBC.
fn decode_key_material_blocks(
    input: &[u8],
    parameters: &KeyMaterialParameters,
) -> SapResult<Vec<u8>> {
    if input.len() != 1248 {
        return Err(SapError::new("Expected a 1248-byte SAP key-material block"));
    }
    let mut state = KeyStreamState(initial_key_stream_state);
    let schedule = expand_aes128_key(&parameters.key);
    let mut previous = parameters.iv;
    let mut output = vec![0u8; input.len()];
    let mut offset = 0;
    while offset < input.len() {
        let mut ciphertext = [0u8; 16];
        for byte in 0..16 {
            let decoded = input[offset + byte] ^ (state.0[0] as u8);
            state = decode_key_stream_byte(state, decoded).state;
            ciphertext[byte] = decoded ^ parameters.input_mask[byte];
        }
        let plaintext = decrypt_aes128_block(ciphertext, &schedule);
        for byte in 0..16 {
            output[offset + byte] = plaintext[byte] ^ previous[byte] ^ parameters.output_mask[byte];
        }
        previous = ciphertext;
        offset += 16;
    }
    Ok(output)
}

/// Decode 1248 bytes before address encoding.
pub(crate) fn decode_key_material(
    input: &[u8],
    parameters: &KeyMaterialParameters,
) -> SapResult<Vec<u8>> {
    let mut data = unmask_key_material(input)?;
    let mut state = KeyStreamState(initial_key_stream_state);
    for byte in data.iter_mut() {
        let result = decode_key_stream_byte(state, *byte);
        *byte = result.output;
        state = result.state;
    }
    decode_key_material_blocks(&data, parameters)
}

pub(crate) struct KeyMaterialFields {
    pub(crate) small_fields: [[u8; 16]; 3],
    pub(crate) large_fields: [[u8; 576]; 2],
    pub(crate) final_field: [u8; 16],
}

/// Remove the position mask: six BE32-length-prefixed fields and eight zeros.
pub(crate) fn parse_key_material_fields(
    material: &[u8],
    position_mask: &[u8; 16],
) -> SapResult<KeyMaterialFields> {
    if material.len() != 1248 {
        return Err(SapError::new("Expected a 1248-byte SAP key-material block"));
    }
    let mut reader = Reader {
        material,
        position_mask,
        offset: 0,
    };
    let mut result = KeyMaterialFields {
        small_fields: [[0u8; 16]; 3],
        large_fields: [[0u8; 576]; 2],
        final_field: [0u8; 16],
    };
    for field in result.small_fields.iter_mut() {
        reader.read_field(field)?;
    }
    for field in result.large_fields.iter_mut() {
        reader.read_field(field)?;
    }
    reader.read_field(&mut result.final_field)?;
    while reader.offset < material.len() {
        if reader.read_byte() != 0 {
            return Err(SapError::new("Unexpected SAP material trailer"));
        }
    }
    Ok(result)
}

struct Reader<'a> {
    material: &'a [u8],
    position_mask: &'a [u8; 16],
    offset: usize,
}

impl Reader<'_> {
    fn read_byte(&mut self) -> u8 {
        let byte = self.material[self.offset] ^ self.position_mask[self.offset % 16];
        self.offset += 1;
        byte
    }

    fn read_field(&mut self, field: &mut [u8]) -> SapResult<()> {
        let mut length = 0u32;
        for _ in 0..4 {
            length = (length << 8) | self.read_byte() as u32;
        }
        if length as usize != field.len() {
            return Err(SapError::new("Unexpected SAP material field length"));
        }
        for byte in field.iter_mut() {
            *byte = self.read_byte();
        }
        Ok(())
    }
}
