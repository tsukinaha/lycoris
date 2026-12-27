// Ported from apple-auth src/adi/state.cpp (MIT).

use crate::adi::crypto;
use crate::adi::key_derivation::{
    derive_file_key_digest, derive_state_file_body_key, derive_state_file_tag_key,
};
use crate::adi::parameters::{StateBodyKeyParameters, StateBodySchemaParameters,
                             StateSeedCipherParameters};
use crate::adi::tables;
use crate::adi::{AdiError, AdiResult, Block, Sha1Digest};

/// Parsed ADI state-file envelope (`StateFileView` in internal.hpp).
#[derive(Debug, Clone, Copy)]
pub(crate) struct StateFileView<'a> {
    pub version: u32,
    pub prefix: &'a [u8],
    pub iv: &'a Block,
    pub ciphertext: &'a [u8],
    pub authentication_tag: &'a Sha1Digest,
}

/// Decoded ADI state body (`StateBody` in internal.hpp).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StateBody {
    pub profile: u64,
    pub profile_data: [u8; 60],
    pub secondary: Vec<u8>,
    pub encrypted_seed: [u8; 32],
    pub option: Option<u32>,
    pub extra_data: [u8; 8],
}

fn invalid(message: &str) -> AdiError {
    AdiError::InvalidArgument(message.to_owned())
}

fn word_at(bytes: &[u8], offset: usize) -> u32 {
    read_state_file_word(&[
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

pub(crate) fn read_state_file_word(bytes: &[u8; 4]) -> u32 {
    let mut result = 0u32;
    for byte in bytes {
        result = (result << 8) | u32::from(*byte);
    }
    result
}

pub(crate) fn parse_state_file(bytes: &[u8]) -> AdiResult<StateFileView<'_>> {
    const HEADER_SIZE: usize = 8;
    const IV_SIZE: usize = 16;
    const TAG_SIZE: usize = 20;
    const MINIMUM_CIPHERTEXT_SIZE: usize = 16;
    const MINIMUM_SIZE: usize =
        HEADER_SIZE + IV_SIZE + MINIMUM_CIPHERTEXT_SIZE + TAG_SIZE;
    if bytes.len() < MINIMUM_SIZE {
        return Err(invalid("Truncated ADI state file"));
    }
    let version = word_at(bytes, 0);
    if version != 1 && version != 3 {
        return Err(invalid("Unsupported ADI state file version"));
    }
    let prefix_size = word_at(bytes, 4) as usize;
    if prefix_size > bytes.len() - MINIMUM_SIZE {
        return Err(invalid("ADI state prefix exceeds the file boundary"));
    }
    let iv_offset = HEADER_SIZE + prefix_size;
    let ciphertext_offset = iv_offset + IV_SIZE;
    let tag_offset = bytes.len() - TAG_SIZE;
    let ciphertext_size = tag_offset - ciphertext_offset;
    if ciphertext_size % IV_SIZE != 0 {
        return Err(invalid("ADI ciphertext is not a complete sequence of blocks"));
    }
    let iv: &Block = bytes[iv_offset..iv_offset + IV_SIZE]
        .try_into()
        .map_err(|_| invalid("Truncated ADI state file IV"))?;
    let authentication_tag: &Sha1Digest = bytes[tag_offset..tag_offset + TAG_SIZE]
        .try_into()
        .map_err(|_| invalid("Truncated ADI state file tag"))?;
    Ok(StateFileView {
        version,
        prefix: &bytes[HEADER_SIZE..HEADER_SIZE + prefix_size],
        iv,
        ciphertext: &bytes[ciphertext_offset..ciphertext_offset + ciphertext_size],
        authentication_tag,
    })
}

fn append_integer(bytes: &mut Vec<u8>, value: u64, size: usize) {
    for index in 0..size {
        bytes.push((value >> (8 * (size - index - 1))) as u8);
    }
}

fn append_record(
    bytes: &mut Vec<u8>,
    parameters: &StateBodySchemaParameters,
    index: usize,
    value: &[u8],
) {
    append_integer(bytes, u64::from(parameters.record_tags[index]), 4);
    append_integer(bytes, value.len() as u64, 4);
    bytes.extend_from_slice(value);
}

pub(crate) fn serialize_state_body(
    state: &StateBody,
    parameters: &StateBodySchemaParameters,
    padding: &[u8],
) -> AdiResult<Vec<u8>> {
    let secondary_size = state.secondary.len();
    if !((state.profile == u64::MAX && secondary_size == 272)
        || (state.profile == u64::MAX - 1
            && (secondary_size == 208 || secondary_size == 384 || secondary_size == 400)))
    {
        return Err(invalid("Unsupported ADI profile or secondary size"));
    }
    let area_size = 8
        + 60
        + secondary_size
        + 32
        + 8
        + 5 * 8
        + if state.option.is_some() { 12 } else { 0 };
    let unpadded_size = 12 + area_size;
    if padding.len() != (16 - unpadded_size % 16) % 16 {
        return Err(invalid("Incorrect ADI body padding length"));
    }
    let mut bytes = Vec::with_capacity(unpadded_size + padding.len());
    append_integer(&mut bytes, 1, 4);
    append_integer(&mut bytes, u64::from(parameters.outer_tag), 4);
    append_integer(&mut bytes, area_size as u64, 4);
    append_integer(&mut bytes, u64::from(parameters.record_tags[0]), 4);
    append_integer(&mut bytes, 8, 4);
    append_integer(&mut bytes, state.profile, 8);
    append_record(&mut bytes, parameters, 1, &state.profile_data);
    append_record(&mut bytes, parameters, 2, &state.secondary);
    append_record(&mut bytes, parameters, 3, &state.encrypted_seed);
    if let Some(option) = state.option {
        append_integer(&mut bytes, u64::from(parameters.record_tags[4]), 4);
        append_integer(&mut bytes, 4, 4);
        append_integer(&mut bytes, u64::from(option), 4);
    }
    append_record(&mut bytes, parameters, 5, &state.extra_data);
    bytes.extend_from_slice(padding);
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte ^= parameters.field_mask[index % 16];
    }
    Ok(bytes)
}

pub(crate) fn read_state_body_integer(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for byte in bytes {
        value = (value << 8) | u64::from(*byte);
    }
    value
}

pub(crate) fn parse_state_body(
    encoded: &[u8],
    parameters: &StateBodySchemaParameters,
) -> AdiResult<StateBody> {
    if encoded.len() < 16 || encoded.len() % 16 != 0 {
        return Err(invalid("Invalid ADI body alignment"));
    }
    let mut bytes = Vec::with_capacity(encoded.len());
    for (index, byte) in encoded.iter().enumerate() {
        bytes.push(*byte ^ parameters.field_mask[index % 16]);
    }
    let number = |offset: usize| word_at(&bytes, offset);
    if number(0) != 1 || number(4) != parameters.outer_tag {
        return Err(invalid("Unsupported ADI body header"));
    }
    let area_size = number(8) as usize;
    if area_size > bytes.len() - 12 || bytes.len() - 12 - area_size > 15 {
        return Err(invalid("Invalid ADI body record area"));
    }
    let end = 12 + area_size;
    let mut cursor = 12usize;
    let empty: &[u8] = &[];
    let mut fields = [empty; 6];
    for index in 0..fields.len() {
        if index == 4 && end.saturating_sub(cursor) >= 8 && number(cursor) == parameters.record_tags[5]
        {
            continue;
        }
        if end.saturating_sub(cursor) < 8 || number(cursor) != parameters.record_tags[index] {
            return Err(invalid("Missing or unsupported ADI body record"));
        }
        let size = number(cursor + 4) as usize;
        if index == 4 && size != 4 {
            return Err(invalid("Invalid ADI option record length"));
        }
        cursor += 8;
        if size > end.saturating_sub(cursor) {
            return Err(invalid("ADI body record exceeds its container"));
        }
        fields[index] = &bytes[cursor..cursor + size];
        cursor += size;
    }
    if cursor != end
        || fields[0].len() != 8
        || fields[1].len() != 60
        || fields[3].len() != 32
        || fields[5].len() != 8
    {
        return Err(invalid("Invalid ADI body record lengths"));
    }
    let profile = read_state_body_integer(fields[0]);
    let secondary_size = fields[2].len();
    if !((profile == u64::MAX && secondary_size == 272)
        || (profile == u64::MAX - 1
            && (secondary_size == 208 || secondary_size == 384 || secondary_size == 400)))
    {
        return Err(invalid("Unsupported ADI profile or secondary size"));
    }
    let mut result = StateBody {
        profile,
        profile_data: [0u8; 60],
        secondary: Vec::new(),
        encrypted_seed: [0u8; 32],
        option: None,
        extra_data: [0u8; 8],
    };
    result.profile_data.copy_from_slice(fields[1]);
    result.secondary.extend_from_slice(fields[2]);
    result.encrypted_seed.copy_from_slice(fields[3]);
    if !fields[4].is_empty() {
        result.option = Some(read_state_body_integer(fields[4]) as u32);
    }
    result.extra_data.copy_from_slice(fields[5]);
    Ok(result)
}

pub(crate) fn compute_state_file_tag(file: &[u8], key: &Block) -> AdiResult<Sha1Digest> {
    parse_state_file(file)?;
    const VERSION_SIZE: usize = 4;
    const TAG_SIZE: usize = 20;
    let mut digest = crypto::sha1(&file[VERSION_SIZE..file.len() - TAG_SIZE]);
    let mut block = [0u8; 16];
    block.copy_from_slice(&digest[..16]);
    let encrypted =
        crypto::encrypt_aes128_block(block, &crypto::expand_aes128_key(key));
    digest[..16].copy_from_slice(&encrypted);
    Ok(digest)
}

pub(crate) fn verify_state_file_tag(file: &[u8], key: &Block) -> AdiResult<bool> {
    let envelope = parse_state_file(file)?;
    let expected = compute_state_file_tag(file, key)?;
    let mut difference = 0u8;
    for index in 0..expected.len() {
        difference |= expected[index] ^ envelope.authentication_tag[index];
    }
    Ok(difference == 0)
}

pub(crate) fn decode_state_file_body(
    ciphertext: &[u8],
    key: &Block,
    iv: &Block,
) -> AdiResult<Vec<u8>> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(invalid("State-file body must contain complete AES blocks"));
    }
    let schedule = crypto::expand_aes128_key(key);
    let mut previous = *iv;
    let mut output = vec![0u8; ciphertext.len()];
    for offset in (0..ciphertext.len()).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&ciphertext[offset..offset + 16]);
        let decrypted = crypto::decrypt_aes128_block(block, &schedule);
        for index in 0..block.len() {
            output[offset + index] =
                decrypted[index] ^ previous[index] ^ tables::state_body_output_mask[index];
        }
        previous = block;
    }
    Ok(output)
}

pub(crate) fn encode_state_file_body(
    body: &[u8],
    key: &Block,
    iv: &Block,
) -> AdiResult<Vec<u8>> {
    if body.is_empty() || body.len() % 16 != 0 {
        return Err(invalid("State-file body must contain complete AES blocks"));
    }
    let schedule = crypto::expand_aes128_key(key);
    let mut previous = *iv;
    let mut ciphertext = vec![0u8; body.len()];
    for offset in (0..body.len()).step_by(16) {
        let mut block = [0u8; 16];
        for index in 0..block.len() {
            block[index] =
                body[offset + index] ^ tables::state_body_output_mask[index] ^ previous[index];
        }
        previous = crypto::encrypt_aes128_block(block, &schedule);
        ciphertext[offset..offset + 16].copy_from_slice(&previous);
    }
    Ok(ciphertext)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_bound_state_file(
    version: u32,
    body: &[u8],
    hardware_digest: &[u8; 20],
    prefix: &[u8],
    iv: &Block,
    body_key_parameters: &StateBodyKeyParameters,
    binding_word: Option<u32>,
) -> AdiResult<Vec<u8>> {
    if version != 1 && version != 3 {
        return Err(invalid("Unsupported ADI state file version"));
    }
    let digest = derive_file_key_digest(hardware_digest, prefix, binding_word)?;
    let body_key = derive_state_file_body_key(&digest, body_key_parameters);
    let ciphertext = encode_state_file_body(body, &body_key, iv)?;
    let mut file = Vec::with_capacity(44 + prefix.len() + ciphertext.len());
    let append_word = |file: &mut Vec<u8>, value: u32| {
        for index in 0..4 {
            file.push((value >> (24 - 8 * index)) as u8);
        }
    };
    append_word(&mut file, version);
    append_word(&mut file, prefix.len() as u32);
    file.extend_from_slice(prefix);
    file.extend_from_slice(iv);
    file.extend_from_slice(&ciphertext);
    file.resize(file.len() + 20, 0);
    let authentication_key = derive_state_file_tag_key(&digest);
    let tag = compute_state_file_tag(&file, &authentication_key)?;
    let tag_offset = file.len() - tag.len();
    file[tag_offset..].copy_from_slice(&tag);
    Ok(file)
}

pub(crate) fn decode_bound_state_file(
    file: &[u8],
    hardware_digest: &[u8; 20],
    body_key_parameters: &StateBodyKeyParameters,
    binding_word: Option<u32>,
) -> AdiResult<Vec<u8>> {
    let envelope = parse_state_file(file)?;
    let digest = derive_file_key_digest(hardware_digest, envelope.prefix, binding_word)?;
    let authentication_key = derive_state_file_tag_key(&digest);
    if !verify_state_file_tag(file, &authentication_key)? {
        return Err(invalid("ADI state-file authentication failed"));
    }
    let body_key = derive_state_file_body_key(&digest, body_key_parameters);
    decode_state_file_body(envelope.ciphertext, &body_key, envelope.iv)
}

pub(crate) fn decode_state_seed(
    ciphertext: &[u8; 32],
    parameters: &StateSeedCipherParameters,
) -> [u8; 32] {
    let schedule = crypto::expand_aes128_key(&parameters.key);
    let mut previous = parameters.iv;
    let mut seed = [0u8; 32];
    for offset in (0..seed.len()).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&ciphertext[offset..offset + 16]);
        let plaintext = crypto::decrypt_aes128_block(block, &schedule);
        for index in 0..block.len() {
            seed[offset + index] = plaintext[index] ^ previous[index];
        }
        previous = block;
    }
    seed
}

pub(crate) fn state_file_profile_hash(name: &str) -> AdiResult<Option<u32>> {
    if name == "adi.pb" {
        return Ok(None);
    }
    if name.len() != 15 || !name.starts_with("adi-") || !name.ends_with(".pb") {
        return Err(invalid("Invalid ADI state-file name"));
    }
    let bytes = name.as_bytes();
    let mut hash = 0u32;
    for byte in &bytes[4..12] {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return Err(invalid("Invalid ADI profile hash in state-file name")),
        };
        hash = (hash << 4) | u32::from(digit);
    }
    Ok(Some(hash))
}

pub(crate) fn native_state_binding(profile_hash: u32) -> u32 {
    profile_hash.wrapping_add(0x6D50_370C)
}


/// Caller-supplied hardware inputs (`HardwareInputs` in internal.hpp).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct HardwareInputs<'a> {
    pub volume_serial: Option<u32>,
    pub bios: Option<&'a [u8]>,
    pub processor: Option<&'a [u8]>,
}

pub(crate) fn hash_hardware_inputs(inputs: &HardwareInputs<'_>) -> Sha1Digest {
    const PREAMBLE: &[u8] = b"cache-controlEthernet";
    let mut message = PREAMBLE.to_vec();
    message.reserve(PREAMBLE.len() + 3 * 7);
    let mut append_checksum = |value: &[u8]| {
        let checksum = crypto::md5(value);
        message.extend_from_slice(&checksum[..7]);
    };

    if let Some(serial) = inputs.volume_serial {
        let mut serialized_volume = [0u8; 4];
        for (index, byte) in serialized_volume.iter_mut().enumerate() {
            *byte = (serial >> (index * 8)) as u8;
        }
        append_checksum(&serialized_volume);
    }
    if let Some(bios) = inputs.bios {
        append_checksum(bios);
    }
    if let Some(processor) = inputs.processor {
        append_checksum(processor);
    }
    crypto::sha1(&message)
}
