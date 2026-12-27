// Ported from apple-auth src/adi/provisioning.cpp,
// src/adi/provisioning/mixer.cpp and src/adi/provisioning/seed.cpp (MIT).

use crate::adi::crypto::{
    decrypt_aes128_block, encrypt_aes128_block, expand_aes128_key, sha1, sha256,
};
use crate::adi::parameters::{
    ProvisioningBodyEntropy, ProvisioningChallengeFields, ProvisioningCipherParameters,
    ProvisioningEndPacketParameters, ProvisioningEndParameters, ProvisioningProfileStart,
    ProvisioningRequestParameters, ProvisioningResponseKeyParameters,
    ProvisioningResponseParameters, ProvisioningSelectorEntropy,
    ProvisioningSelectorSourceParameters, ProvisioningSpimParameters, ProvisioningStartParameters,
};
use crate::adi::state::{hash_hardware_inputs, read_state_body_integer, HardwareInputs, StateBody};
use crate::adi::{
    AdiError, AdiResult, Aes128Schedule, Block, LinearByteMap, Sha1Digest, Sha256Digest,
};

fn invalid(message: &str) -> AdiError {
    AdiError::InvalidArgument(message.to_owned())
}

/// Reads a big-endian 32-bit word; callers have already bounded `offset`.
fn word_at(bytes: &[u8], offset: usize) -> u32 {
    let mut word = [0u8; 4];
    word.copy_from_slice(&bytes[offset..offset + 4]);
    read_provisioning_end_word(&word)
}

fn write_be_word(bytes: &mut [u8], offset: usize, value: u32) {
    for byte in 0..4 {
        bytes[offset + byte] = (value >> ((3 - byte) * 8)) as u8;
    }
}

pub(crate) fn invert_provisioning_byte_map(map: &LinearByteMap) -> AdiResult<LinearByteMap> {
    // Gaussian elimination on [matrix | identity], one byte per vector.
    let mut rows = [0u16; 8];
    for row in 0..rows.len() {
        rows[row] = 1u16 << (8 + row);
        for column in 0..rows.len() {
            if (map.basis[column] & (1u8 << row)) != 0 {
                rows[row] |= 1u16 << column;
            }
        }
    }
    for column in 0..rows.len() {
        let mut pivot = column;
        while pivot < rows.len() && (rows[pivot] & (1u16 << column)) == 0 {
            pivot += 1;
        }
        if pivot == rows.len() {
            return Err(invalid("SPIM response input matrix is singular"));
        }
        rows.swap(column, pivot);
        for row in 0..rows.len() {
            if row != column && (rows[row] & (1u16 << column)) != 0 {
                rows[row] ^= rows[column];
            }
        }
    }
    let mut inverse = LinearByteMap::default();
    for column in 0..rows.len() {
        for row in 0..rows.len() {
            if (rows[row] & (1u16 << (8 + column))) != 0 {
                inverse.basis[column] |= 1u8 << row;
            }
        }
    }
    Ok(inverse)
}

pub(crate) fn decode_provisioning_response_input_matrices(
    encoded: &[u8; 64],
    parameters: &ProvisioningResponseKeyParameters,
) -> AdiResult<[LinearByteMap; 4]> {
    let mut result = [LinearByteMap::default(); 4];
    for matrix in 0..result.len() {
        let codec = &parameters.input_matrix_codecs[matrix];
        let basis = &mut result[matrix].basis;
        *basis = codec.basis_offset;
        for column in &codec.columns {
            if column.source_byte >= encoded.len() {
                return Err(invalid("SPIM matrix codec has an invalid source byte"));
            }
            let image = column.column_map.apply(encoded[column.source_byte]);
            for bit in 0..basis.len() {
                if (column.row_mask & (1u8 << bit)) != 0 {
                    basis[bit] ^= image;
                }
            }
        }
    }
    Ok(result)
}

pub(crate) fn decode_provisioning_response_round_keys(
    material: &[u8; 240],
    parameters: &ProvisioningResponseKeyParameters,
) -> AdiResult<Aes128Schedule> {
    let encoded: &[u8; 64] = material[176..240]
        .try_into()
        .map_err(|_| invalid("SPIM response material is truncated"))?;
    let matrices = decode_provisioning_response_input_matrices(encoded, parameters)?;
    let mut inverse_matrices = [LinearByteMap::default(); 4];
    for matrix in 0..matrices.len() {
        inverse_matrices[matrix] = invert_provisioning_byte_map(&matrices[matrix])?;
    }
    let mut schedule = [[0u8; 16]; 11];
    for position in 0..parameters.round_key_masks.len() {
        let row = position % 4;
        let encoded_key = parameters.encoded_key_maps[row].apply(material[position])
            ^ parameters.round_key_masks[position];
        schedule[position / 16][position % 16] =
            parameters.decoded_key_maps[row].apply(inverse_matrices[row].apply(encoded_key));
    }
    if schedule != expand_aes128_key(&schedule[0]) {
        return Err(invalid(
            "SPIM response round keys do not form an AES-128 schedule",
        ));
    }
    Ok(schedule)
}

pub(crate) fn decode_provisioning_response_key(
    material: &[u8; 240],
    parameters: &ProvisioningResponseKeyParameters,
) -> AdiResult<Block> {
    Ok(decode_provisioning_response_round_keys(material, parameters)?[0])
}

pub(crate) fn decode_provisioning_spim_material(
    ciphertext: &[u8; 240],
    parameters: &ProvisioningSpimParameters,
) -> [u8; 240] {
    let schedule = expand_aes128_key(&parameters.key);
    let mut previous = parameters.iv;
    let mut output = [0u8; 240];
    for offset in (0..output.len()).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&ciphertext[offset..offset + 16]);
        let decrypted = decrypt_aes128_block(block, &schedule);
        for index in 0..block.len() {
            output[offset + index] = decrypted[index] ^ previous[index];
        }
        previous = block;
    }
    output
}

pub(crate) fn derive_provisioning_end_payload_key(
    spim_ciphertext: &[u8; 240],
    trust_key: &[u8; 16],
    parameters: &ProvisioningEndParameters,
) -> AdiResult<Block> {
    let material = decode_provisioning_spim_material(spim_ciphertext, &parameters.spim);
    let response_key = decode_provisioning_response_key(&material, &parameters.response_key)?;
    let intermediate = encrypt_aes128_block(*trust_key, &expand_aes128_key(&response_key));
    Ok(encrypt_aes128_block(
        intermediate,
        &expand_aes128_key(&parameters.key_derivation_key),
    ))
}

pub(crate) fn decrypt_provisioning_end_payload(
    ciphertext: &[u8; 256],
    key: &[u8; 16],
    iv: &[u8; 16],
) -> [u8; 256] {
    let schedule = expand_aes128_key(key);
    let mut previous = *iv;
    let mut plaintext = [0u8; 256];
    for offset in (0..plaintext.len()).step_by(previous.len()) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&ciphertext[offset..offset + 16]);
        let decoded = decrypt_aes128_block(block, &schedule);
        for index in 0..block.len() {
            plaintext[offset + index] = decoded[index] ^ previous[index];
        }
        previous = block;
    }
    plaintext
}

pub(crate) fn decrypt_provisioning_end_payload_from_spim(
    spim_ciphertext: &[u8; 240],
    ciphertext: &[u8; 256],
    trust_key: &[u8; 16],
    iv: &[u8; 16],
    parameters: &ProvisioningEndParameters,
) -> AdiResult<[u8; 256]> {
    let key = derive_provisioning_end_payload_key(spim_ciphertext, trust_key, parameters)?;
    Ok(decrypt_provisioning_end_payload(ciphertext, &key, iv))
}

pub(crate) fn read_provisioning_end_word(bytes: &[u8; 4]) -> u32 {
    let mut value = 0u32;
    for &byte in bytes {
        value = (value << 8) | byte as u32;
    }
    value
}

pub(crate) fn transform_provisioning_end_digest(
    mut digest: Sha1Digest,
    key: &Block,
) -> Sha1Digest {
    let mut block = [0u8; 16];
    block.copy_from_slice(&digest[..16]);
    let encrypted = encrypt_aes128_block(block, &expand_aes128_key(key));
    digest[..16].copy_from_slice(&encrypted);
    digest
}

pub(crate) fn has_provisioning_end_packet_format(packet: &[u8]) -> bool {
    if packet.len() != 311
        && packet.len() != 375
        && packet.len() != 487
        && packet.len() != 503
    {
        return false;
    }
    let version = word_at(packet, 0);
    let payload_size = word_at(packet, 20);
    let marker = word_at(packet, packet.len() - 31);
    version == 4 && payload_size == (packet.len() - 55) as u32 && marker == 0xED9281D8
}

pub(crate) fn compute_provisioning_end_packet_tag(
    packet: &[u8],
    key: &Block,
) -> AdiResult<Sha1Digest> {
    if packet.len() != 311
        && packet.len() != 375
        && packet.len() != 487
        && packet.len() != 503
    {
        return Err(invalid("Unsupported PTM version-4 packet length"));
    }
    let digest = sha1(&packet[4..packet.len() - 27]);
    Ok(transform_provisioning_end_digest(digest, key))
}

pub(crate) fn verify_provisioning_end_packet(packet: &[u8], key: &Block) -> bool {
    if !has_provisioning_end_packet_format(packet) {
        return false;
    }
    let expected = match compute_provisioning_end_packet_tag(packet, key) {
        Ok(expected) => expected,
        Err(_) => return false,
    };
    let mut difference = 0u8;
    for index in 0..expected.len() {
        difference |= expected[index] ^ packet[packet.len() - 27 + index];
    }
    difference == 0
}

pub(crate) fn decrypt_authenticated_provisioning_end_packet(
    spim_ciphertext: &[u8; 240],
    packet: &[u8],
    trust_key: &[u8; 16],
    parameters: &ProvisioningEndPacketParameters,
) -> AdiResult<Vec<u8>> {
    if !verify_provisioning_end_packet(packet, &parameters.authentication_key) {
        return Err(invalid("PTM packet framing or authentication is invalid"));
    }
    let key = derive_provisioning_end_payload_key(spim_ciphertext, trust_key, &parameters.payload)?;
    let schedule = expand_aes128_key(&key);
    let mut previous = [0u8; 16];
    previous.copy_from_slice(&packet[4..20]);
    let mut plaintext = vec![0u8; packet.len() - 55];
    for offset in (0..plaintext.len()).step_by(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(&packet[24 + offset..24 + offset + 16]);
        let decoded = decrypt_aes128_block(block, &schedule);
        for index in 0..block.len() {
            plaintext[offset + index] = decoded[index] ^ previous[index];
        }
        previous = block;
    }
    Ok(plaintext)
}

pub(crate) fn make_provisioning_body(
    encrypted_material: &[u8; 32],
    device_tag: &[u8; 20],
    entropy: &ProvisioningBodyEntropy,
    dsid: i64,
    unix_seconds: u32,
    platform: u32,
) -> [u8; 160] {
    let mut body = [0u8; 160];
    write_be_word(&mut body, 0, 32);
    body[4..36].copy_from_slice(encrypted_material);
    write_be_word(&mut body, 36, 32);
    body[40..72].copy_from_slice(&entropy.session_random);
    body[72..92].copy_from_slice(device_tag);
    body[92..112].copy_from_slice(&entropy.first_nonce);
    body[112..132].copy_from_slice(&entropy.second_nonce);
    let dsid_bits = dsid as u64;
    for byte in 0..8 {
        body[132 + byte] = (dsid_bits >> ((7 - byte) * 8)) as u8;
    }
    write_be_word(&mut body, 140, unix_seconds);
    write_be_word(&mut body, 144, platform);
    body[148..160].copy_from_slice(&entropy.padding);
    body
}

pub(crate) fn encrypt_provisioning_input(
    input: &[u8; 32],
    parameters: &ProvisioningCipherParameters,
) -> [u8; 32] {
    let schedule = expand_aes128_key(&parameters.key);
    let mut previous = parameters.iv;
    let mut output = [0u8; 32];
    for offset in (0..input.len()).step_by(16) {
        let mut block = [0u8; 16];
        for index in 0..block.len() {
            block[index] = input[offset + index] ^ parameters.input_mask[index] ^ previous[index];
        }
        previous = encrypt_aes128_block(block, &schedule);
        output[offset..offset + 16].copy_from_slice(&previous);
    }
    output
}

pub(crate) fn assemble_provisioning_cpim(
    nonce: &[u8; 16],
    response: &[u8; 192],
    echoed_server_field: &[u8; 60],
) -> [u8; 276] {
    let mut packet = [0u8; 276];
    packet[3] = 5;
    packet[4..20].copy_from_slice(nonce);
    packet[23] = 160;
    packet[24..216].copy_from_slice(response);
    packet[216..276].copy_from_slice(echoed_server_field);
    packet
}

pub(crate) fn decrypt_provisioning_digest_parameter(
    ciphertext: &[u8; 16],
    key: &[u8; 16],
) -> Block {
    decrypt_aes128_block(*ciphertext, &expand_aes128_key(key))
}

pub(crate) fn mix_provisioning_hardware_seed(
    input: &[u8],
    parameters: &[u8; 128],
) -> AdiResult<Vec<u8>> {
    if input.len() < 80 || input.len() > 256 {
        return Err(invalid(
            "Provisioning hardware seed must contain 80 to 256 bytes",
        ));
    }
    Ok(mix_provisioning_hardware_seed_bytes(input, parameters))
}

fn mix_provisioning_hardware_seed_bytes(input: &[u8], parameters: &[u8; 128]) -> Vec<u8> {
    let mut length_sum = 11u32;
    for index in 0..input.len() + 172 {
        let decoded = input[index % input.len()].wrapping_add(0x92);
        length_sum = (length_sum + 34 * (decoded % 41) as u32) % 41;
    }
    let mut output = vec![0x87u8; 20 + length_sum as usize];
    let mut state = [0u8; 384];
    for index in 0..state.len() {
        state[index] = input[index % input.len()].wrapping_add(0x92);
    }
    let wrapped_index = |index: u32, distance: u32, size: usize| -> usize {
        (index.wrapping_sub(distance) % size as u32) as usize
    };
    for index in 0..1536u32 {
        let first = state[wrapped_index(index, 13, state.len())];
        let second = state[wrapped_index(index, 57, state.len())];
        let third = state[wrapped_index(index, 155, state.len())];
        let slot = index as usize % state.len();
        let value = state[slot];
        state[slot] = (value ^ first.rotate_left(3))
            .wrapping_add(second.rotate_left(5))
            .wrapping_sub(third.rotate_left(7));
    }
    provisioning_mixer_detail::adjust_hardware_mixer(&mut state, &mut output, parameters);
    for index in 0..state.len() {
        let slot = index % output.len();
        output[slot] ^= state[index];
    }
    for index in 0..256u32 {
        let first = output[wrapped_index(index, 7, output.len())];
        let second = output[wrapped_index(index, 37, output.len())];
        let third = output[wrapped_index(index, 177, output.len())];
        let slot = index as usize % output.len();
        output[slot] ^= first.rotate_left(1) ^ second.rotate_left(6) ^ third.rotate_left(5);
    }
    output
}

pub(crate) fn make_provisioning_hardware_seed(
    hardware_hash: &[u8; 20],
    parameters: &[u8; 128],
) -> Vec<u8> {
    let mut length_sum = 43u32;
    for index in 0..146 {
        length_sum =
            (length_sum + 14 * (hardware_hash[index % hardware_hash.len()] as u32 % 177)) % 177;
    }
    let mut output = vec![0xE5u8; 80 + length_sum as usize];
    let mut state = [0u8; 384];
    for index in 0..state.len() {
        state[index] = hardware_hash[index % hardware_hash.len()];
    }
    let previous_index = |index: usize, distance: usize, size: usize| -> usize {
        (index + size - distance % size) % size
    };
    for index in 0..1536usize {
        let first = state[previous_index(index, 13, state.len())];
        let second = state[previous_index(index, 57, state.len())];
        let third = state[previous_index(index, 155, state.len())];
        let slot = index % state.len();
        let value = state[slot];
        state[slot] = (value ^ first.rotate_left(3))
            .wrapping_add(second.rotate_left(5))
            .wrapping_sub(third.rotate_left(7));
    }
    provisioning_seed_detail::adjust_hardware_seed(&mut state, &mut output, parameters);
    for index in 0..state.len() {
        let slot = index % output.len();
        output[slot] ^= state[index];
    }
    for index in 0..256usize {
        let first = output[previous_index(index, 7, output.len())];
        let second = output[previous_index(index, 37, output.len())];
        let third = output[previous_index(index, 177, output.len())];
        let slot = index % output.len();
        output[slot] ^= first.rotate_left(1) ^ second.rotate_left(6) ^ third.rotate_left(5);
    }
    for value in &mut output {
        *value = value.wrapping_sub(0x92);
    }
    output
}

pub(crate) fn make_provisioning_hardware_digest(
    hardware_hash: &[u8; 20],
    parameters: &[u8; 256],
) -> Sha1Digest {
    let mut seed_parameters = [0u8; 128];
    seed_parameters.copy_from_slice(&parameters[..128]);
    let mut mix_parameters = [0u8; 128];
    mix_parameters.copy_from_slice(&parameters[128..256]);
    let seed = make_provisioning_hardware_seed(hardware_hash, &seed_parameters);
    let message = mix_provisioning_hardware_seed_bytes(&seed, &mix_parameters);
    sha1(&message)
}

pub(crate) fn make_provisioning_hardware_digest_from_inputs(
    hardware: &HardwareInputs<'_>,
    parameters: &[u8; 256],
) -> Sha1Digest {
    let hardware_hash = hash_hardware_inputs(hardware);
    make_provisioning_hardware_digest(&hardware_hash, parameters)
}

pub(crate) fn make_provisioning_hardware_tag(
    hardware_hash: &[u8; 20],
    parameters: &[u8; 272],
) -> Sha1Digest {
    let mut digest_parameters = [0u8; 256];
    digest_parameters.copy_from_slice(&parameters[..256]);
    let mut tag = make_provisioning_hardware_digest(hardware_hash, &digest_parameters);
    let mut key = [0u8; 16];
    key.copy_from_slice(&parameters[256..272]);
    let mut block = [0u8; 16];
    block.copy_from_slice(&tag[..16]);
    let encrypted = encrypt_aes128_block(block, &expand_aes128_key(&key));
    tag[..16].copy_from_slice(&encrypted);
    tag
}

pub(crate) fn make_provisioning_hardware_tag_from_inputs(
    hardware: &HardwareInputs<'_>,
    parameters: &[u8; 272],
) -> Sha1Digest {
    let hardware_hash = hash_hardware_inputs(hardware);
    make_provisioning_hardware_tag(&hardware_hash, parameters)
}

pub(crate) fn provisioning_payload_digest(
    ciphertext: &[u8; 160],
    parameter: &[u8; 16],
    suffix: &[u8; 24],
) -> Sha256Digest {
    let mut message = [0u8; 200];
    message[..160].copy_from_slice(ciphertext);
    message[160..176].copy_from_slice(parameter);
    message[176..200].copy_from_slice(suffix);
    sha256(&message)
}

pub(crate) fn make_provisioning_payload(
    ciphertext: &[u8; 160],
    parameter: &[u8; 16],
    suffix: &[u8; 24],
) -> [u8; 192] {
    let mut result = [0u8; 192];
    result[..160].copy_from_slice(ciphertext);
    let digest = provisioning_payload_digest(ciphertext, parameter, suffix);
    result[160..192].copy_from_slice(&digest);
    result
}

pub(crate) fn encrypt_provisioning_response_body(
    plaintext: &[u8; 160],
    key: &[u8; 16],
    nonce: &[u8; 16],
) -> [u8; 160] {
    let schedule = expand_aes128_key(key);
    let mut previous = *nonce;
    let mut ciphertext = [0u8; 160];
    for offset in (0..plaintext.len()).step_by(previous.len()) {
        let mut block = [0u8; 16];
        for index in 0..block.len() {
            block[index] = plaintext[offset + index] ^ previous[index];
        }
        previous = encrypt_aes128_block(block, &schedule);
        ciphertext[offset..offset + 16].copy_from_slice(&previous);
    }
    ciphertext
}

pub(crate) fn encrypt_provisioning_response(
    plaintext: &[u8; 160],
    key: &[u8; 16],
    nonce: &[u8; 16],
    parameter: &[u8; 16],
    suffix: &[u8; 24],
) -> [u8; 192] {
    make_provisioning_payload(
        &encrypt_provisioning_response_body(plaintext, key, nonce),
        parameter,
        suffix,
    )
}

pub(crate) fn make_provisioning_response_from_spim(
    spim_ciphertext: &[u8; 240],
    plaintext: &[u8; 160],
    nonce: &[u8; 16],
    parameter: &[u8; 16],
    parameters: &ProvisioningResponseParameters,
) -> AdiResult<[u8; 192]> {
    let material = decode_provisioning_spim_material(spim_ciphertext, &parameters.spim);
    let key = decode_provisioning_response_key(&material, &parameters.key)?;
    Ok(encrypt_provisioning_response(
        plaintext,
        &key,
        nonce,
        parameter,
        &parameters.hash_suffix,
    ))
}

pub(crate) fn take_provisioning_selector_entropy(
    random_bytes: &[u8],
) -> AdiResult<ProvisioningSelectorEntropy> {
    let mut result = ProvisioningSelectorEntropy::default();
    let mut accepted = 0usize;
    for &value in random_bytes {
        result.consumed += 1;
        if value != 0 {
            result.bytes[accepted] = value;
            accepted += 1;
            if accepted == result.bytes.len() {
                return Ok(result);
            }
        }
    }
    Err(invalid(
        "Provisioning selector needs 32 nonzero random bytes",
    ))
}

pub(crate) fn make_provisioning_selector_input(
    random_bytes: &[u8; 32],
    parameters: &ProvisioningSelectorSourceParameters,
    selector_input_mask: &[u8; 16],
) -> [u8; 32] {
    let cipher = ProvisioningCipherParameters {
        key: parameters.key,
        iv: parameters.iv,
        input_mask: [0u8; 16],
    };
    let mut output = encrypt_provisioning_input(random_bytes, &cipher);
    for index in 0..output.len() {
        output[index] ^= selector_input_mask[index % 16];
    }
    output
}

pub(crate) fn read_provisioning_challenge_fields(
    spim: &[u8],
) -> AdiResult<ProvisioningChallengeFields<'_>> {
    if spim.len() < 324 {
        return Err(invalid("Provisioning challenge is truncated"));
    }
    if word_at(spim, 0) != 4
        || word_at(spim, 4) != 240
        || word_at(spim, 264) != 52
        || word_at(spim, 268) != 4
    {
        return Err(invalid("Unsupported provisioning challenge field layout"));
    }
    Ok(ProvisioningChallengeFields {
        encrypted_material: spim[8..248]
            .try_into()
            .map_err(|_| invalid("Provisioning challenge is truncated"))?,
        encrypted_digest_parameter: spim[248..264]
            .try_into()
            .map_err(|_| invalid("Provisioning challenge is truncated"))?,
        echoed_server_field: spim[264..324]
            .try_into()
            .map_err(|_| invalid("Provisioning challenge is truncated"))?,
    })
}

pub(crate) fn make_provisioning_cpim(
    spim: &[u8],
    body: &[u8; 160],
    nonce: &[u8; 16],
    parameters: &ProvisioningStartParameters,
) -> AdiResult<[u8; 276]> {
    let fields = read_provisioning_challenge_fields(spim)?;
    let digest_parameter = decrypt_provisioning_digest_parameter(
        fields.encrypted_digest_parameter,
        &parameters.digest_key,
    );
    let response = make_provisioning_response_from_spim(
        fields.encrypted_material,
        body,
        nonce,
        &digest_parameter,
        &parameters.response,
    )?;
    Ok(assemble_provisioning_cpim(
        nonce,
        &response,
        fields.echoed_server_field,
    ))
}

pub(crate) fn make_provisioning_start_body(
    selector_input: &[u8; 32],
    hardware_hash: &[u8; 20],
    entropy: &ProvisioningBodyEntropy,
    dsid: i64,
    unix_seconds: u32,
    parameters: &ProvisioningRequestParameters,
    platform: u32,
) -> [u8; 160] {
    let encrypted = encrypt_provisioning_input(selector_input, &parameters.selector);
    let tag = make_provisioning_hardware_tag(hardware_hash, &parameters.hardware);
    make_provisioning_body(
        &encrypted,
        &tag,
        entropy,
        dsid,
        unix_seconds,
        platform,
    )
}

pub(crate) fn verify_provisioning_profile_challenge(
    spim: &[u8],
    authentication_key: &Block,
) -> bool {
    if spim.len() != 347 {
        return false;
    }
    if word_at(spim, 0) != 4
        || word_at(spim, 4) != 240
        || word_at(spim, 264) != 52
        || word_at(spim, 268) != 4
        || word_at(spim, 320) != 0xED9281D8
    {
        return false;
    }
    let tag = transform_provisioning_end_digest(sha1(&spim[4..324]), authentication_key);
    let mut difference = 0u8;
    for index in 0..tag.len() {
        difference |= tag[index] ^ spim[324 + index];
    }
    difference == 0
}

pub(crate) fn begin_provisioning_profile(
    spim: &[u8],
    selector_random: &[u8],
    hardware_hash: &[u8; 20],
    entropy: &ProvisioningBodyEntropy,
    unix_seconds: u32,
    nonce: &[u8; 16],
    source_parameters: &ProvisioningSelectorSourceParameters,
    request_parameters: &ProvisioningRequestParameters,
    authentication_key: &Block,
    platform: u32,
) -> AdiResult<ProvisioningProfileStart> {
    if platform != 1 && platform != 2 && platform != 4 {
        return Err(invalid("Unsupported ADI provisioning platform"));
    }
    if !verify_provisioning_profile_challenge(spim, authentication_key) {
        return Err(invalid(
            "SPIM challenge framing or authentication is invalid",
        ));
    }
    let random = take_provisioning_selector_entropy(selector_random)?;
    let selector_input = make_provisioning_selector_input(
        &random.bytes,
        source_parameters,
        &request_parameters.selector.input_mask,
    );
    let body = make_provisioning_start_body(
        &selector_input,
        hardware_hash,
        entropy,
        -2,
        unix_seconds,
        request_parameters,
        platform,
    );
    let packet = make_provisioning_cpim(spim, &body, nonce, &request_parameters.response)?;
    Ok(ProvisioningProfileStart { packet, body })
}

pub(crate) fn make_provisioned_profile(
    start_body: &[u8; 160],
    payload: &[u8],
) -> AdiResult<StateBody> {
    let platform = word_at(start_body, 144);
    let secondary_size = match platform {
        1 => 400,
        4 => 384,
        _ => 208,
    };
    if (platform != 1 && platform != 2 && platform != 4)
        || payload.len() != secondary_size + 48
        || word_at(start_body, 0) != 32
        || word_at(start_body, 36) != 32
        || read_state_body_integer(&start_body[132..140]) != u64::MAX - 1
        || word_at(payload, 0) as usize != secondary_size
        || word_at(payload, secondary_size + 4) != 32
    {
        return Err(invalid("Unsupported fresh GrandSlam profile fields"));
    }
    let mut nonce_difference = 0u8;
    for index in 0..32 {
        nonce_difference |= start_body[40 + index] ^ payload[secondary_size + 8 + index];
    }
    if nonce_difference != 0 {
        return Err(invalid(
            "Provisioning response belongs to a different start session",
        ));
    }
    let mut profile = StateBody {
        profile: u64::MAX - 1,
        profile_data: [0u8; 60],
        secondary: Vec::new(),
        encrypted_seed: [0u8; 32],
        option: None,
        extra_data: [0u8; 8],
    };
    profile
        .profile_data
        .copy_from_slice(&start_body[72..132]);
    profile
        .encrypted_seed
        .copy_from_slice(&start_body[4..36]);
    profile.secondary = payload[4..4 + secondary_size].to_vec();
    Ok(profile)
}

pub(crate) fn finish_provisioning_profile(
    spim: &[u8],
    start_body: &[u8; 160],
    ptm: &[u8],
    trust_key: &[u8; 16],
    parameters: &ProvisioningEndPacketParameters,
) -> AdiResult<StateBody> {
    if !verify_provisioning_profile_challenge(spim, &parameters.authentication_key) {
        return Err(invalid(
            "SPIM challenge framing or authentication is invalid",
        ));
    }
    let spim_material: &[u8; 240] = spim[8..248]
        .try_into()
        .map_err(|_| invalid("Provisioning challenge is truncated"))?;
    let payload =
        decrypt_authenticated_provisioning_end_packet(spim_material, ptm, trust_key, parameters)?;
    if read_state_body_integer(&start_body[132..140]) == u64::MAX {
        if payload.len() != 320 || word_at(&payload, 0) != 272 || word_at(&payload, 276) != 32 {
            return Err(invalid("Unsupported Store provisioning fields"));
        }
        let mut difference = 0u8;
        for index in 0..32 {
            difference |= start_body[40 + index] ^ payload[280 + index];
        }
        if difference != 0 {
            return Err(invalid(
                "Store response belongs to a different start session",
            ));
        }
        let mut profile = StateBody {
            profile: u64::MAX,
            profile_data: [0u8; 60],
            secondary: Vec::new(),
            encrypted_seed: [0u8; 32],
            option: None,
            extra_data: [0u8; 8],
        };
        profile.profile_data.copy_from_slice(&start_body[72..132]);
        profile.encrypted_seed.copy_from_slice(&start_body[4..36]);
        profile.secondary = payload[4..276].to_vec();
        return Ok(profile);
    }
    make_provisioned_profile(start_body, &payload)
}

/// `provisioning_mixer_detail` in provisioning/mixer.cpp.
pub(crate) mod provisioning_mixer_detail {
    use crate::adi::data_mask;

    pub(super) fn byte(value: u32) -> u8 {
        value as u8
    }

    pub(super) fn word(value: u8) -> u32 {
        value as u32
    }

    pub(super) fn cube_byte(value: u8) -> u8 {
        value.wrapping_mul(value).wrapping_mul(value)
    }

    pub(super) fn xor_shifts(value: u32, left: u32, right: u32) -> u8 {
        ((value << left) ^ (value >> right)) as u8
    }

    pub(super) fn add_wrapped(output: &mut [u8], index: usize, delta: u8) {
        let slot = index % output.len();
        output[slot] = output[slot].wrapping_add(delta);
    }

    pub(super) fn fold_adjustment_tables(output: &mut [u8], working: &[u8; 64], local: &[u8; 64]) {
        for index in 0..working.len() {
            let slot = index % output.len();
            output[slot] ^= working[index] ^ local[index];
        }
    }

    pub(crate) fn adjust_hardware_mixer(
        state: &mut [u8; 384],
        output: &mut [u8],
        parameters: &[u8; 128],
    ) {
        if output.is_empty() {
            return;
        }
        let initial = *state;
        let working_base = data_mask::decode_bytes(
            [
                0x46, 0x33, 0xFD, 0xCE, 0xB9, 0xFD, 0x4F, 0x2F, 0x05, 0xDA, 0x3C, 0x75, 0xB9,
                0x67, 0x3B, 0xAB, 0xCD, 0x39, 0x6E, 0xB1, 0x0F, 0x1F, 0xF6, 0xDF, 0xAA, 0x84,
                0x87, 0xAD, 0x7B, 0x49, 0x20, 0x0E, 0xE9, 0x80, 0xB2, 0x6B, 0x1C, 0xE9, 0x89,
                0xA6, 0xB5, 0xBC, 0x9E, 0xE5, 0x1F, 0x2C, 0x26, 0x55, 0xA3, 0x5E, 0x00, 0x89,
                0xE5, 0x0D, 0x80, 0x29, 0xD3, 0x98, 0x1F, 0xE8, 0x0F, 0xF0, 0xD5, 0xF9,
            ],
            0xE3630E3D,
        );
        let mut working = working_base;
        let mut local = [0u8; 64];
        let mut fixed = [0u8; 64];
        for index in 0..local.len() {
            local[index] = parameters[64 + index] ^ 0x7D;
            fixed[index] = parameters[index].wrapping_add(0xBA);
        }
        working[26] = initial[54] ^ 0x73;
        working[40] = 0xFA;
        local[25] = 0x4B;
        local[47] = (((local[(initial[144] & 0x3F) as usize] & 0xEE) ^ 0xFE).wrapping_add(0x15))
            ^ 0xCA;
        local[58] = 0u8.wrapping_sub(initial[97]).wrapping_add(0xE8);
        state[227] = initial[63];
        let combined = ((0xEDu32 ^ 0xFF) & 0xC9) | (0xED & (initial[148] as u32 + 0x6B));
        local[26] = (((0u32.wrapping_sub(combined).wrapping_add(0x31) ^ 0x7D).wrapping_add(0x80))
            ^ 0x7D) as u8;
        state[34] = working[(initial[28] & 0x3F) as usize]
            .wrapping_add(initial[34])
            .wrapping_add(0x4B);
        local[8] = (!((fixed[(initial[41] & 0x3F) as usize] as u32) | 0xED)
            | ((0x8Eu32 * 0xFD).wrapping_add(0xBA) & 0xEC)) as u8;
        let rotation_source = fixed[(initial[191] & 0x3F) as usize];
        let table_2_left = working[(initial[103] & 0x3F) as usize];
        let table_2_right = working[(initial[24] & 0x3F) as usize];
        working[2] = byte(
            (((word(initial[80]) * word(table_2_left)) & (word(table_2_right) * 0x9A))
                | ((word(table_2_right) * 0x9A) & 0x76))
                | ((word(initial[80]) * word(table_2_left)) & 0x76),
        );
        state[199] = byte(
            (initial[199] as u32).wrapping_sub(
                (initial[178] & 0xA5) as u32 | (word(initial[114]) * 3 & 0x5A),
            ),
        );
        working[38] = 0x41u32.wrapping_add(fixed[(initial[29] & 0x3F) as usize] as u32) as u8;
        state[95] = initial[95].wrapping_sub(local[(initial[5] & 0x3F) as usize]);
        working[15] = byte(
            0xEBu32
                .wrapping_add(2 * word(working[(initial[52] & 0x3F) as usize]))
                .wrapping_sub(cube_byte(initial[54]) as u32),
        );
        working[10] = (initial[148].wrapping_add(0x4D)) ^ 0x80;
        working[50] = 0x42;
        let table_11_lookup = working[(initial[184] & 0x3F) as usize];
        let table_11_shift = working[(initial[65] & 0x3F) as usize];
        let local_14_input = (local[58] & 0x6D) ^ 0x92;
        local[14] = (word(local_14_input) * local_14_input as u32)
            .wrapping_add(0x26) as u8;
        local[28] = ((initial[158] & local[(initial[37] & 0x3F) as usize]).wrapping_sub(initial[51]))
            ^ 0xAD;
        local[11] = xor_shifts(
            (table_11_lookup & 0x81) as u32,
            ((table_11_shift & 4) ^ 5) as u32,
            ((table_11_shift & 4) ^ 3) as u32,
        );
        let output_2_shift = working[(initial[109] & 0x3F) as usize];
        let majority_left = fixed[(initial[245] & 0x3F) as usize];
        let majority_right = fixed[(initial[45] & 0x3F) as usize];
        local[62] = byte(
            (((initial[69].wrapping_add(0x80) & 0x10) as u32)
                | (word(initial[112]) * 2 & 0x6C))
                ^ 0x6B,
        );
        let state_24_mask = local[(initial[24] & 0x3F) as usize];
        let lookup_bias = byte(
            0u32.wrapping_sub(word(rotation_source) >> 1)
                .wrapping_add((rotation_source & 0x36) as u32)
                .wrapping_add(0x64),
        );
        let rotated_bits = byte(
            ((initial[162] & rotation_source.rotate_left(7)) as u32
                | ((initial[162] | lookup_bias) & 0x18) as u32)
                ^ 0x63,
        );
        let state_24_lookup = fixed[(rotated_bits & 0x3F) as usize];
        working[42] = 0x96;
        state[24] = (state_24_lookup | 0xCD) ^ ((state_24_mask ^ 0x7D) & 0x47) ^ 0xE5;
        let state_95_bits = ((initial[95] & 0x16) ^ 0x31).wrapping_add(0x63);
        working[3] = (state_95_bits & 0x8A) ^ 0x64;
        let combined_left = local[(initial[74] & 0x3F) as usize];
        let cubed_bits = cube_byte(state_95_bits | initial[200].wrapping_add(0x80));
        let combined_right =
            local[(0u8.wrapping_sub(cubed_bits).wrapping_add(0x16) & 0x3F) as usize];
        local[40] = cube_byte((initial[245] & 0x18) ^ 0x63).wrapping_add(0xAE);
        state[174] = byte(
            0u32.wrapping_sub(fixed[(working[(initial[92] & 0x3F) as usize] & 0x3F) as usize] as u32)
                .wrapping_sub(fixed[(initial[6] & 0x3F) as usize] as u32)
                .wrapping_add(initial[174] as u32),
        );
        let state_103_lookup = working[(initial[59] & 0x3F) as usize];
        let majority_bits =
            (majority_right & majority_left) | ((majority_right | majority_left) & state_95_bits);
        let table_bits = ((majority_bits & 0x99) | (local[26] & ((majority_bits ^ 0x19) | 0x99)))
            ^ 0xBE;
        let selected_bits = (state_103_lookup & 0x2C)
            | (table_bits & ((state_103_lookup & 0xD3) ^ 0x2C));
        let shift_source = initial[21] | fixed[(state[34] & 0x3F) as usize];
        state[103] = initial[103]
            ^ xor_shifts(
                selected_bits as u32,
                (shift_source & 7) as u32,
                (0u8.wrapping_sub(shift_source) & 7) as u32,
            );
        working[60] = 0x97u32.wrapping_add(4) as u8;
        let state_23_bits =
            (initial[45] & 0xF4) | ((fixed[(initial[173] & 0x3F) as usize] / 3) & 9);
        state[23] = state_23_bits ^ 2;
        let shifted_lookup = xor_shifts(
            fixed[(((0xFD ^ 0x7F) + 0xC6) & 0x3F) as usize] as u32,
            (0u8.wrapping_sub(initial[120]) & 7) as u32,
            (initial[120] & 7) as u32,
        );
        let scaled_bits = ((3u32 * rotated_bits as u32) & 0x3D).wrapping_add(rotated_bits as u32)
            as u8;
        state[235] = initial[235]
            ^ ((shifted_lookup & scaled_bits) | ((shifted_lookup | scaled_bits) & 0xDE));
        working[15] = working[15].wrapping_add(0x32);
        working[53] = (0x13u32
            ^ (((((0xE1u32 & 0xBC) ^ 0xBC) & (working[38] as u32 ^ 0xFF))
                | ((0u32.wrapping_sub(cubed_bits as u32).wrapping_add(0x96))
                    & working[38] as u32)))) as u8;
        state[126] = initial[126]
            ^ (word(local[(initial[74] & 0x3F) as usize].wrapping_add(0x3B)) * 3) as u8;
        state[224] = 0xEE;
        state[253] = initial[146];
        let table_36_left = local[(state[235] & 0x3F) as usize];
        let table_36_right = working[(initial[111] & 0x3F) as usize];
        state[10] = initial[10].wrapping_add(0x7D);
        working[36] = byte(
            ((word(initial[99]) * 2)
                ^ ((((table_36_right ^ 0x5A) & 0xF0) | ((table_36_left ^ 0x7D) & 0x0F)) as u32))
                ^ 0xE1,
        ) ^ 0x5D;
        let output_30_left = working[(initial[9] & 0x3F) as usize];
        let output_30_right = local[(initial[168] & 0x3F) as usize];
        let combined_lookups = ((combined_right ^ 1) & (combined_left ^ 1))
            | (0x2C & ((combined_right ^ 1) | (combined_left ^ 1)));
        let lookup_index = ((word(combined_lookups) >> 1)
            .wrapping_sub((combined_lookups & 0x0C) as u32)
            .wrapping_add(6)) as u8;
        working[13] = 0x0A;
        let table_2_mask = local[(initial[53] & 0x3F) as usize];
        let table_2_bits = fixed[(initial[105] & 0x3F) as usize] | 0x48;
        working[2] = (table_2_bits & (table_2_mask ^ 0xFF))
            | ((table_2_bits | (table_2_mask ^ 0xFF)) & 0xE8);
        let product = (word(local[(initial[22] & 0x3F) as usize])
            * word(fixed[(initial[165] & 0x3F) as usize])) as u8;
        working[55] = word(product).wrapping_mul(product as u32) as u8;
        let output_7_lookup = fixed[(working[(initial[62] & 0x3F) as usize] & 0x3F) as usize];
        state[252] = initial[252] ^ 0x5C;
        working[51] = byte(
            0xFAu32.wrapping_add(
                (initial[210] as u32)
                    | (local[58] as u32
                        + local[((output_7_lookup / 5) ^ 0x34) as usize] as u32),
            ),
        );
        state[33] = byte(
            (initial[33] as u32)
                .wrapping_sub(byte(word(working[(initial[249] & 0x3F) as usize]) * 0xA1 >> 1) as u32),
        );
        local[27] = byte(word(initial[217]) * word(initial[217]) + 0xDC);
        state[172] = initial[172] ^ (initial[40] & 0x51) ^ 0xD5;
        working[56] = (initial[106] & (lookup_index ^ 0x18))
            | ((lookup_index ^ 0xA7) & ((initial[22] & 0x24) ^ 0x8B));
        let table_32_lookup = fixed[(initial[181] & 0x3F) as usize];
        working[32] = byte(
            0xE8u32.wrapping_add(
                ((((local[(initial[130] & 0x3F) as usize] ^ 0x7D) & 0x32)
                    | (fixed[(initial[213] & 0x3F) as usize] & 0xCD))
                    ^ 0x30) as u32
                    & ((table_32_lookup & local[8]) as u32
                        | (0xBA & (table_32_lookup | local[8])) as u32),
            ),
        );
        let output_18_left = working[(initial[165] & 0x3F) as usize];
        local[1] = local[(initial[35] & 0x3F) as usize] ^ 0x3C;
        let output_18_right = local[(initial[85] & 0x3F) as usize];
        let adjustments: [u8; 32] = [
            lookup_index ^ 0xE7,
            0x46,
            xor_shifts(
                byte(
                    word(fixed[(initial[254] & 0x3F) as usize]).wrapping_mul(3),
                ) as u32,
                (output_2_shift & 7) as u32,
                (0u8.wrapping_sub(output_2_shift) & 7) as u32,
            ),
            0xFA,
            0x0F,
            0x2C,
            0x0C,
            (output_7_lookup / 5) ^ 0x74,
            0x26,
            fixed[(initial[136] & 0x3F) as usize].wrapping_add(0x25),
            0xBC,
            0x6B,
            0x48,
            state_95_bits,
            0x48,
            0xA1,
            0xD0,
            scaled_bits,
            byte(
                (((output_18_right ^ 0x7D) & 0x5E) as u32
                    | (word(output_18_left ^ 0x5A) * 2 & 0xA0))
                    ^ 0xFC,
            ),
            0x3A,
            table_bits,
            0x7B,
            0x6B,
            byte(0u32.wrapping_sub(cubed_bits as u32).wrapping_add(0x96)),
            0xEE,
            0x42,
            0x77,
            initial[105],
            0xFA,
            2,
            (((output_30_left & output_30_right) as u32
                | ((((output_30_left ^ 8) | (output_30_right ^ 9)) & 0x76) as u32))
                & 0xD6) as u8,
            0x67,
        ];
        for index in 0..adjustments.len() {
            add_wrapped(output, index, adjustments[index]);
        }

        fold_adjustment_tables(output, &working, &local);
    }
}

/// `provisioning_seed_detail` in provisioning/seed.cpp.
pub(crate) mod provisioning_seed_detail {
    use super::provisioning_mixer_detail::{
        add_wrapped, byte, cube_byte, fold_adjustment_tables, word, xor_shifts,
    };
    use crate::adi::data_mask;

    pub(crate) fn adjust_hardware_seed(
        state: &mut [u8; 384],
        output: &mut [u8],
        parameters: &[u8; 128],
    ) {
        if output.is_empty() {
            return;
        }
        let initial = *state;
        let working_base = data_mask::decode_bytes(
            [
                0xD4, 0xC7, 0xE7, 0x17, 0x96, 0x84, 0xC9, 0xB2, 0x6B, 0xAF, 0x70, 0x82, 0x55,
                0xDA, 0x39, 0x6F, 0xDA, 0xBA, 0xC3, 0x02, 0x6E, 0x48, 0xB9, 0x2C, 0xDB, 0x30,
                0xCF, 0x4B, 0xBB, 0xD7, 0xFF, 0xD9, 0x15, 0xB9, 0x6D, 0xFE, 0x5F, 0xCB, 0x18,
                0x7B, 0x83, 0xD8, 0xB6, 0xC6, 0x3B, 0xB2, 0x3B, 0xB8, 0x4D, 0xF1, 0xD7, 0x1F,
                0x22, 0xF2, 0xD6, 0x1A, 0xF8, 0x73, 0xAC, 0xF1, 0xD2, 0xDE, 0xA9, 0x8D,
            ],
            0x68E4F5EA,
        );
        let mut working = working_base;
        let mut local = [0u8; 64];
        let mut fixed = [0u8; 64];
        for index in 0..local.len() {
            local[index] = parameters[64 + index] ^ 0x78;
            fixed[index] = parameters[index].wrapping_add(0xE9);
        }
        let table_26_lookup = fixed[(initial[90] & 0x3F) as usize];
        let table_26_product = word(initial[75]) * word(table_26_lookup);
        working[26] = (((table_26_product >> 1) as u8 as u32)
            .wrapping_sub(table_26_product & 0xF2)
            .wrapping_add(0x79)
            ^ 0x79) as u8;
        state[197] = initial[69].wrapping_add(initial[197]);
        working[40] = initial[231] ^ 0xF3;
        state[239] = initial[239].wrapping_add(0xE1);
        let state_bits = (initial[153] & 0x1A) | (initial[194] & 0xE4);
        local[23] = ((word(state_bits) >> 1)
            .wrapping_sub((state_bits & 0xF0) as u32)
            .wrapping_add(0x78)
            ^ 0x78) as u8;
        local[6] = 0x28;
        let table_5_lookup = working[(initial[153] & 0x3F) as usize];
        working[5] = ((0x77u32
            .wrapping_add(((table_5_lookup & 0x18) ^ 0xDE) as u32)
            .wrapping_sub(
                (2 * 0x77u32
                    + 0xFE * (((table_5_lookup & 0x18) ^ 0x22) as u32))
                    & 0xF2,
            )
            .wrapping_add(0x79))
            ^ 0x79) as u8;
        local[5] = (2u32 * (fixed[(initial[17] & 0x3F) as usize] / 5) as u32) as u8;
        let shifted_constant = xor_shifts(
            0x77,
            (initial[230] & 7) as u32,
            (0u8.wrapping_sub(initial[230]) & 7) as u32,
        );
        let output_mask = shifted_constant & 0x92;
        working[11] = shifted_constant & 0x10;
        let table_22_lookup = local[(initial[51] & 0x3F) as usize];
        let table_22_shift = working[(initial[112] & 0x3F) as usize];
        state[64] = working[(initial[103] & 0x3F) as usize].wrapping_add(initial[64]);
        state[11] = (word(initial[121]) >> 1) as u8;
        working[32] = ((0x1Au32 + 0x4B) ^ 0x80) as u8;
        working[52] = 0xDC ^ ((0x39u32 & 0xAD) ^ 0x83) as u8 / 5;
        let table_45_lookup = working[(initial[59] & 0x3F) as usize];
        let shifted_lookup = xor_shifts(
            ((table_22_lookup & 0x90) ^ 0x2A) as u32,
            ((table_22_shift & 2) ^ 7) as u32,
            ((table_22_shift & 2) ^ 1) as u32,
        );
        local[22] = shifted_lookup.wrapping_add(0x62);
        working[45] = ((0xFDu32
            .wrapping_add(
                (((word(table_45_lookup ^ 0x79) >> 1) & 0x1C) ^ 0x82) as u32,
            )
            .wrapping_sub(
                (2 * 0xFDu32 + (((table_45_lookup & 0x38) ^ 0x3C) as u32)) & 0xF2,
            )
            .wrapping_add(0x79))
            ^ 0x79) as u8;
        working[53] = 0x5E;
        local[12] = 0x84;
        let output_8_lookup = local[(initial[75] & 0x3F) as usize];
        let table_2_left = fixed[(initial[198] & 0x3F) as usize];
        let table_2_right = fixed[(initial[163] & 0x3F) as usize];
        working[2] = (0x7Cu32.wrapping_add(
            (((initial[65] & 0x33) | ((table_2_right & table_2_left) & 0xCC)) as u32)
                | (((table_2_right | table_2_left) & 0xC8) as u32),
        )) as u8;
        state[81] = (2u32 * state[239] as u32).wrapping_add(0xA4) as u8;
        let difference_left = local[(initial[130] & 0x3F) as usize];
        let difference_right = working[(initial[83] & 0x3F) as usize];
        working[41] = 0xA1
            ^ (word(state[64] ^ 0xFF) * (initial[151] ^ 0x2D) as u32) as u8;
        let state_192_shift = working[(initial[158] & 0x3F) as usize];
        state[192] = (initial[192] ^ ((0x50u32 << (state_192_shift & 7)) as u8))
            ^ ((0x50u32 >> (0u8.wrapping_sub(state_192_shift) & 7)) as u8);
        let combined_left = working[(initial[191] & 0x3F) as usize];
        let combined_right = fixed[(initial[175] & 0x3F) as usize];
        state[76] = ((0xC6u32 & 0xDD) ^ 0x86) as u8;
        working[49] = 0x80u32.wrapping_add(0x43) as u8;
        state[131] = initial[131]
            .wrapping_sub((fixed[(initial[160] & 0x3F) as usize] / 3) & 0x76);
        let state_10_lookup = local[(initial[210] & 0x3F) as usize];
        state[10] = initial[10].wrapping_sub(
            (!(((state_10_lookup & 0x0F) as u32)
                | (0xC5 & (((state_10_lookup & 0xF0) ^ 0x0F) as u32)))) as u8,
        );
        working[22] = byte(
            0xE6u32.wrapping_sub(
                (((working[(initial[72] & 0x3F) as usize] ^ 0xDD) & initial[139]) as u32) & 0xA7,
            ),
        );
        let lookup_difference = (difference_right.wrapping_sub(difference_left) | 8) as u8;
        let lookup_bias = 0u8.wrapping_sub(lookup_difference).wrapping_sub(13);
        local[14] = byte(
            (local[(initial[48] & 0x3F) as usize] as u32)
                .wrapping_sub(
                    ((fixed[(lookup_bias & 0x3F) as usize] & (working[11] ^ 0xFF)) as u32)
                        | (working[11] & 0x94) as u32,
                )
                .wrapping_add(0xDA),
        );
        let combined_lookups = ((combined_left & combined_right)
            | ((combined_left | combined_right) & 0x7D)) as u8;
        let folded_bits = combined_lookups.rotate_left(1);
        working[51] = folded_bits ^ 0xC1;
        let output_9_shift = local[(initial[146] & 0x3F) as usize];
        let square_lookup = working[(initial[247] & 0x3F) as usize];
        working[32] = working[32]
            ^ ((((0xE1u32 & 0xE2) ^ 0xE2) | (initial[203] & 0xE1) as u32)
                .wrapping_add(0xD8)) as u8;
        let output_21_lookup = local[(initial[211] & 0x3F) as usize];
        let state_77_left = fixed[(initial[180] & 0x3F) as usize];
        let state_77_right = fixed[(initial[194] & 0x3F) as usize];
        let state_77_bits = ((initial[23] ^ 0x40) | state_77_left) & 0xB9;
        let state_77_mask = initial[23] & state_77_left;
        let state_77_low = ((state_77_mask | state_77_bits) as u32) & (word(state_77_right) * 3);
        let state_77_high = ((((3u32 * state_77_right as u32) + 0x80)
            | state_77_mask as u32)
            | state_77_bits as u32)
            & 0x75;
        state[77] = (state_77_low | state_77_high) as u8;
        working[57] = lookup_difference.wrapping_add(0x6D).wrapping_add(0x4D);
        local[53] = initial[238];
        local[41] = cube_byte(
            fixed[(lookup_bias & 0x3F) as usize].wrapping_add(0x80) & 0x63,
        );
        working[29] = 0x9Cu8.wrapping_sub(initial[207]);
        local[49] = (!((((initial[115] & 0x75) | (fixed[(initial[113] & 0x3F) as usize] & 0x8A))
            ^ 0x1B) as u32)) as u8
            ^ 0x78;
        let table_36_lookup = working[(initial[185] & 0x3F) as usize];
        let table_36_mask = local[(initial[242] & 0x3F) as usize];
        working[36] = (fixed[(table_36_lookup & 0x3F) as usize] ^ 0xC4)
            ^ ((table_36_mask & 0x43) | (0x39 & (table_36_mask | 0x43)));
        local[46] = ((((0x1Cu32 & 0xC1) ^ 0xC1)
            | (xor_shifts(
                0xF6,
                (0u8.wrapping_sub(initial[128]) & 7) as u32,
                (initial[128] & 7) as u32,
            ) as u32
                & 0x1C))
            ^ 0x8A) as u8;
        local[48] = 0xD4;
        let table_10_lookup = working[(initial[166] & 0x3F) as usize];
        working[10] = (0x59u32
            ^ ((0xA7 & (table_10_lookup ^ 0x88) as u32)
                | ((!(0xA7u32 ^ 0x79) | !((table_10_lookup ^ 0x79) as u32)) & 0x51)))
            as u8;
        let square_input = ((square_lookup & (local[6] ^ 0xFF)) | (local[6] & 0x69)) as u8;
        let squared_lookup = word(square_input).wrapping_mul(square_input as u32) as u8;
        let table_34_lookup = working[((squared_lookup & 0x3F) ^ 0x0B) as usize];
        let table_34_mask = working[(initial[147] & 0x3F) as usize];
        working[34] = 0xD5u32
            .wrapping_add(table_34_lookup as u32)
            .wrapping_add(
                (initial[53] & table_34_mask) as u32
                    | ((initial[53] | table_34_mask) & 0x33) as u32,
            ) as u8;
        let state_163_left = local[(initial[116] & 0x3F) as usize];
        let state_163_right = local[(initial[56] & 0x3F) as usize];
        let state_163_lookup = working[(initial[143] & 0x3F) as usize];
        let square_adjustment = squared_lookup ^ 0xCB;
        state[163] = byte(
            (initial[163] as u32).wrapping_sub(
                ((word(state_163_lookup) * 3) & (0xD9u32 ^ 0xFF))
                    | (0xD9u32
                        & (((state_163_right & (square_adjustment ^ 0xFF)) as u32)
                            | ((square_adjustment & state_163_left) as u32))),
            ),
        );
        local[8] = ((0x8Cu32 & 0xCB) ^ 0xA7) as u8;
        let table_7_lookup = fixed[(state[76] & 0x3F) as usize];
        working[7] = 0xA8u32.wrapping_sub(
            (table_7_lookup & 0x18) as u32
                | (working[51] & (table_7_lookup | 0x18)) as u32,
        ) as u8;
        working[2] = (((((word((lookup_bias | 0xC3) as u8) * 0xCD) & 0xFC00) >> 10) as u8) ^ 0x39)
            .wrapping_add(0x40)
            ^ 0x79;
        working[23] = 0x15u32.wrapping_add(5) as u8;
        let output_0_lookup = fixed[(initial[130] & 0x3F) as usize];
        let table_11_left = local[(initial[32] & 0x3F) as usize];
        let table_11_right = fixed[(state[10] & 0x3F) as usize];
        working[11] = initial[237]
            & ((table_11_left & table_11_right)
                | (((table_11_left ^ 0x20) | table_11_right) & 0xDE));
        state[32] = byte(
            (initial[32] as u32).wrapping_sub(
                ((initial[111] / 5) & (folded_bits ^ 0x3E)) as u32
                    | (working[51] & 0x19) as u32,
            ),
        );
        let output_delta = ((initial[180] & 0xC3) | 0x10) as u8;
        let output_0_bits = (output_0_lookup & 0x88) | 0x17;
        let adjustments: [u8; 32] = [
            byte(0u32
                .wrapping_sub(word(output_0_bits).wrapping_mul(output_0_bits as u32))
                .wrapping_add(0xE7)),
            0x78,
            0xDD,
            0x6F,
            0x79,
            0xB2,
            byte(0u8.wrapping_sub(lookup_difference).wrapping_add(0xB3) as u32),
            0x88,
            byte((output_mask as u32)
                .wrapping_sub(
                    (((output_8_lookup as u32 + 0xCF) & output_delta as u32)
                        | (((output_8_lookup ^ 0x40) as u32 + 0x0F) & 0x2D))
                        | (output_delta as u32 & 0x2D),
                )
                .wrapping_add(0x1D)),
            xor_shifts(
                fixed[(initial[127] & 0x3F) as usize] as u32,
                (output_9_shift as u32 + 0xB6) & 7,
                ((output_9_shift ^ 0xFF) as u32 + 0x53) & 7,
            ),
            0xA7,
            square_adjustment,
            0x3F,
            0x41,
            0xB9,
            6,
            0xE0,
            0xBB,
            working[51],
            0xB1,
            0x63,
            byte(((output_21_lookup ^ 0x18) | 0x9E) as u32
                + fixed[(initial[187] & 0x3F) as usize] as u32
                + 0x2A),
            0xC3,
            0x3B,
            0x7D,
            shifted_lookup.wrapping_add(0x62),
            0xC3,
            0xD3,
            0xA5,
            0x93,
            0x94,
            0xDE,
        ];
        for index in 0..adjustments.len() {
            add_wrapped(output, index, adjustments[index]);
        }

        fold_adjustment_tables(output, &working, &local);
    }
}
