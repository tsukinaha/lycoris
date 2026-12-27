// Ported from apple-auth src/adi/key_derivation.cpp (MIT).

use crate::adi::crypto;
use crate::adi::file_key::{
    mutate_file_key_state, FileKeyDiffusionState, FileKeyPreparedBuffer,
};
use crate::adi::parameters::StateBodyKeyParameters;
use crate::adi::tables;
use crate::adi::{AdiError, AdiResult, Block, Md5Digest};

fn invalid(message: &str) -> AdiError {
    AdiError::InvalidArgument(message.to_owned())
}

fn rotl8(value: u8, shift: u32) -> u8 {
    value.rotate_left(shift)
}

pub(crate) fn prepare_file_key_buffer(
    hardware_digest: &[u8; 20],
    prefix: &[u8],
    binding_word: Option<u32>,
) -> AdiResult<FileKeyPreparedBuffer> {
    if prefix.len() > 227 {
        return Err(invalid("File-key prefix exceeds the prepared buffer capacity"));
    }
    let mut prepared = tables::file_key_preparation_base;
    for (index, value) in hardware_digest.iter().enumerate() {
        prepared[index] ^= *value;
    }
    for (index, value) in prefix.iter().enumerate() {
        prepared[hardware_digest.len() + index] ^= *value;
    }
    if let Some(word) = binding_word {
        let binding = word.wrapping_mul(0x0100_0193).wrapping_add(0x5FD5_F5E1);
        for index in 0..4 {
            prepared[index] ^= (binding >> (24 - 8 * index)) as u8;
        }
    }
    Ok(prepared)
}

pub(crate) fn prepare_file_key_input(
    hardware_digest: &[u8; 20],
    prefix: &[u8],
    binding_word: Option<u32>,
) -> AdiResult<Vec<u8>> {
    let prepared = prepare_file_key_buffer(hardware_digest, prefix, binding_word)?;
    // Hardware (20), prefix, and eight further bytes of the fixed template.
    Ok(prepared[..28 + prefix.len()].to_vec())
}

pub(crate) fn assemble_file_key_md5_message(
    hardware_digest: &[u8; 20],
    prefix: &[u8],
    reduced: &[u8; 16],
    binding_word: Option<u32>,
) -> AdiResult<FileKeyPreparedBuffer> {
    let mut message = prepare_file_key_buffer(hardware_digest, prefix, binding_word)?;
    for index in 0..message.len() {
        message[index] ^= tables::file_key_input_to_hash_mask[index % 16];
    }
    for index in 0..reduced.len() {
        message[index] = reduced[index] ^ tables::file_key_reduction_to_hash_mask[index];
    }
    Ok(message)
}

pub(crate) fn mix_file_key_state(
    mut state: FileKeyDiffusionState,
    steps: u32,
) -> AdiResult<FileKeyDiffusionState> {
    const STATE_SIZE: u32 = 319;
    if steps > 4 * STATE_SIZE {
        return Err(invalid("File-key diffusion step count exceeds four passes"));
    }
    for step in 0..steps {
        let first = state[(step % STATE_SIZE) as usize]
            ^ rotl8(
                state[(step.wrapping_sub(13) % STATE_SIZE) as usize],
                3,
            );
        let second = rotl8(
            state[(step.wrapping_sub(57) % STATE_SIZE) as usize],
            5,
        );
        let third = rotl8(
            state[(step.wrapping_sub(155) % STATE_SIZE) as usize],
            7,
        );
        state[(step % STATE_SIZE) as usize] =
            first.wrapping_add(second).wrapping_sub(third);
    }
    Ok(state)
}

pub(crate) fn diffuse_file_key_input(input: &[u8]) -> AdiResult<FileKeyDiffusionState> {
    if input.is_empty() {
        return Err(invalid("File-key diffusion needs a nonempty input"));
    }
    let mut state = [0u8; 319];
    for (index, value) in state.iter_mut().enumerate() {
        *value = input[index % input.len()];
    }
    mix_file_key_state(state, 1276)
}

pub(crate) fn fold_file_key_bytes(input: &mut [u8], values: &[u8]) -> AdiResult<()> {
    if input.is_empty() {
        return Err(invalid("File-key folding needs a nonempty input"));
    }
    for (index, value) in values.iter().enumerate() {
        input[index % input.len()] ^= *value;
    }
    Ok(())
}

pub(crate) fn mix_file_key_input(input: &mut [u8], steps: u32) -> AdiResult<()> {
    if input.is_empty() || input.len() > u32::MAX as usize || steps > 256 {
        return Err(invalid("Invalid file-key input size or mixing step count"));
    }
    let size = input.len() as u32;
    for step in 0..steps {
        let first = rotl8(
            input[(step.wrapping_sub(7) % size) as usize],
            1,
        );
        let second = rotl8(
            input[(step.wrapping_sub(37) % size) as usize],
            6,
        );
        let third = rotl8(
            input[(step.wrapping_sub(177) % size) as usize],
            5,
        );
        input[(step % size) as usize] ^= first ^ second ^ third;
    }
    Ok(())
}

pub(crate) fn reduce_file_key_state(
    input: &mut [u8],
    state: &FileKeyDiffusionState,
    tables_in: &[u8; 128],
) -> AdiResult<()> {
    fold_file_key_bytes(input, &tables_in[..64])?;
    fold_file_key_bytes(input, &tables_in[64..])?;
    fold_file_key_bytes(input, state)?;
    mix_file_key_input(input, 256)
}

pub(crate) fn derive_state_file_tag_key(
    first_stage_digest: &[u8; 16],
) -> Md5Digest {
    let mut message = tables::state_file_tag_key_base_message;
    for index in 0..first_stage_digest.len() {
        message[16 + index] ^= first_stage_digest[index];
    }
    crypto::md5(&message)
}

pub(crate) fn derive_file_key_digest(
    hardware_digest: &[u8; 20],
    prefix: &[u8],
    binding_word: Option<u32>,
) -> AdiResult<Md5Digest> {
    let prepared = prepare_file_key_input(hardware_digest, prefix, binding_word)?;
    let mut nonlinear = mutate_file_key_state(
        &diffuse_file_key_input(&prepared)?,
        &tables::file_key_initial_tables,
    );
    reduce_file_key_state(&mut nonlinear.input, &nonlinear.state, &nonlinear.tables)?;
    let message =
        assemble_file_key_md5_message(hardware_digest, prefix, &nonlinear.input, binding_word)?;
    Ok(crypto::md5(&message))
}

pub(crate) fn derive_state_file_body_key(
    first_stage_digest: &[u8; 16],
    parameters: &StateBodyKeyParameters,
) -> Block {
    let mut input = [0u8; 16];
    for index in 0..input.len() {
        input[index] = first_stage_digest[index] ^ parameters.input_whitening[index];
    }
    let mut key = crypto::encrypt_aes128_block(
        input,
        &crypto::expand_aes128_key(&parameters.program_key),
    );
    for index in 0..key.len() {
        key[index] ^= parameters.output_whitening[index];
    }
    key
}
