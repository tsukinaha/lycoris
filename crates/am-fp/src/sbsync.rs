//! Apple playback-dispatch SBSync packet generation.
//!
//! The packet layout, key schedule, and parity vector follow the pure-Go
//! protocol reference at
//! <https://github.com/SyngUp/amcore-hiro-go/blob/main/fairplay/sbsync.go>
//! and its `TestSBSyncParity` test. This is an independent, pure-Rust
//! implementation; it neither links to nor runs the Go reference.
//!
//! In particular, the current reference derives `H20` as
//! `SHA1(header || machine_id || dsid_be || context)`, derives the MAC key by
//! XORing `H20` with a fixed 20-byte mask, and derives the AES key as
//! `AES-128-ECB(wb3_master_key, H20[..16])`. It does not use a SHA-256 chain.

use std::time::{SystemTime, UNIX_EPOCH};

use aes::Aes128;
use cbc::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
use cbc::Encryptor as CbcEncryptor;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha1::{Digest, Sha1};

use crate::{cbc_cipher::ecb_encrypt_block, FpError};

/// SBSync packet type for track playback dispatch.
pub const SYNC_TYPE_TRACK: u32 = 302;
/// SBSync packet type for lease playback dispatch.
pub const SYNC_TYPE_LEASE: u32 = 308;
/// Size of a normal (non-bootstrap) SBSync packet.
pub const SBSYNC_PACKET_LEN: usize = 708;

const PLAINTEXT_LEN: usize = 672;
const FSI_EXPIRY_WINDOW_SECONDS: u64 = 30 * 86_400;
const HEADER: [u8; 4] = [0x04, 0x02, 0x00, 0x01];
const MAC_KEY_MASK: [u8; 20] = [
    0x29, 0x8b, 0x81, 0xfb, 0xf2, 0x21, 0x8c, 0xfd, 0xf4, 0xda, 0xfd, 0x4f, 0x09, 0x99,
    0x0e, 0xa5, 0xc6, 0x7a, 0x26, 0xc1,
];
const WB3_MASTER_KEY: [u8; 16] = [
    0x7a, 0x95, 0x7c, 0x7b, 0xca, 0x06, 0xe4, 0x62, 0x2d, 0x6c, 0xea, 0xaa, 0xc9, 0x39,
    0xc6, 0x90,
];
const INNER_IV: [u8; 16] = [
    0x26, 0xec, 0x5a, 0xf1, 0x2f, 0x71, 0xab, 0x6a, 0xd2, 0x94, 0x3e, 0xae, 0x68, 0x4d,
    0xd8, 0xc3,
];
const CONST_42: [u8; 4] = [0, 0, 0, 0x42];
const CONST_0: [u8; 4] = [0; 4];
const VERSION_0149: [u8; 4] = [0x01, 0x49, 0, 0];
const CONST_16: [u8; 16] = [
    0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const CONST_12: [u8; 12] = [0, 0, 0, 1, 0, 0, 0, 0, 5, 0, 0, 2];

struct TlvSpec {
    tag: [u8; 8],
    padded_len: usize,
}

const TLV_SPECS: [TlvSpec; 14] = [
    TlvSpec { tag: [0x0f, 0xce, 0x65, 0x14, 0xf2, 0xff, 0x48, 0x60], padded_len: 16 },
    TlvSpec { tag: [0x8e, 0x33, 0x8e, 0xd8, 0xf2, 0x5c, 0x1c, 0xa1], padded_len: 16 },
    TlvSpec { tag: [0x5f, 0xca, 0xc2, 0xce, 0x0b, 0x03, 0xac, 0x4a], padded_len: 16 },
    TlvSpec { tag: [0x31, 0xae, 0xc4, 0x9c, 0x4e, 0x24, 0xb1, 0x22], padded_len: 16 },
    TlvSpec { tag: [0x99, 0x1c, 0xf0, 0x4a, 0xdd, 0xdb, 0x79, 0x3e], padded_len: 16 },
    TlvSpec { tag: [0x19, 0x12, 0x44, 0xa8, 0x20, 0x46, 0x60, 0x3d], padded_len: 16 },
    TlvSpec { tag: [0x7c, 0xec, 0x55, 0x8d, 0x74, 0x1c, 0xf3, 0xf5], padded_len: 64 },
    TlvSpec { tag: [0x2c, 0x23, 0xca, 0xc3, 0xac, 0x54, 0x1d, 0x05], padded_len: 16 },
    TlvSpec { tag: [0x9c, 0x89, 0xd5, 0x89, 0x22, 0x4c, 0x9b, 0x38], padded_len: 64 },
    TlvSpec { tag: [0x55, 0x81, 0xca, 0xa1, 0xd0, 0xa8, 0x45, 0xb3], padded_len: 32 },
    TlvSpec { tag: [0x8a, 0xe0, 0x76, 0xc3, 0xbc, 0xdf, 0xd5, 0xd8], padded_len: 112 },
    TlvSpec { tag: [0x38, 0xed, 0x59, 0x84, 0xca, 0x76, 0x52, 0x9d], padded_len: 16 },
    TlvSpec { tag: [0xc4, 0x82, 0x73, 0x00, 0x0e, 0x5f, 0x48, 0x95], padded_len: 32 },
    TlvSpec { tag: [0xbd, 0xc3, 0x67, 0x84, 0x3c, 0xf5, 0x68, 0x53], padded_len: 16 },
];

struct Material {
    context: [u8; 12],
    timestamp: u64,
    nonce: [u8; 4],
    token: [u8; 48],
    field_16: [u8; 16],
    provisioning_blob: [u8; 103],
    fsi_expiry: [u8; 8],
}

/// Generate a normal 708-byte SBSync packet for playback dispatch.
///
/// `guid` must be the 111-character, six-segment dotted device GUID. Its
/// first 36 hexadecimal characters supply the 18-byte machine ID. Context,
/// nonce, token, provisioning data, and TLV padding come from [`OsRng`];
/// timestamps come from the system clock.
pub fn generate_sbsync(
    sync_type: u32,
    dsid: u64,
    profile_data: &[u8; 60],
    guid: &str,
) -> Result<[u8; SBSYNC_PACKET_LEN], FpError> {
    if sync_type != SYNC_TYPE_TRACK && sync_type != SYNC_TYPE_LEASE {
        return Err(FpError::Sbsync(format!(
            "unsupported sync type {sync_type}; expected 302 or 308"
        )));
    }
    let machine_id = machine_id_from_guid(guid)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| FpError::Sbsync(format!("system clock is before Unix epoch: {error}")))?
        .as_secs();

    let mut field_16 = [0u8; 16];
    field_16[8..].copy_from_slice(&timestamp.to_be_bytes());
    let mut material = Material {
        context: [0; 12],
        timestamp,
        nonce: [0; 4],
        token: [0; 48],
        field_16,
        provisioning_blob: [0; 103],
        fsi_expiry: (timestamp + FSI_EXPIRY_WINDOW_SECONDS).to_be_bytes(),
    };
    let mut rng = OsRng;
    fill_random(&mut rng, &mut material.context)?;
    fill_random(&mut rng, &mut material.nonce)?;
    fill_random(&mut rng, &mut material.token)?;
    fill_random(&mut rng, &mut material.provisioning_blob)?;

    generate_with_material(
        sync_type,
        dsid,
        profile_data,
        &machine_id,
        &material,
        None,
        &mut rng,
    )
}

fn fill_random(rng: &mut impl RngCore, output: &mut [u8]) -> Result<(), FpError> {
    rng.try_fill_bytes(output)
        .map_err(|error| FpError::Sbsync(format!("OS random source failed: {error}")))
}

fn machine_id_from_guid(guid: &str) -> Result<[u8; 18], FpError> {
    const SEGMENT_LENGTHS: [usize; 6] = [36, 14, 14, 14, 14, 14];

    if guid.len() != 111 {
        return Err(FpError::Sbsync(format!(
            "GUID must be 111 characters in dotted form, got {}",
            guid.len()
        )));
    }
    let mut segments = guid.split('.');
    for expected_len in SEGMENT_LENGTHS {
        let segment = segments.next().ok_or_else(|| {
            FpError::Sbsync("GUID must contain six dot-separated segments".into())
        })?;
        if segment.len() != expected_len || !segment.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(FpError::Sbsync(format!(
                "GUID segment must contain {expected_len} hexadecimal characters"
            )));
        }
    }
    if segments.next().is_some() {
        return Err(FpError::Sbsync(
            "GUID must contain six dot-separated segments".into(),
        ));
    }

    let first = &guid[..36];
    let mut machine_id = [0u8; 18];
    for (index, output) in machine_id.iter_mut().enumerate() {
        let high = hex_nibble(first.as_bytes()[index * 2]);
        let low = hex_nibble(first.as_bytes()[index * 2 + 1]);
        *output = (high << 4) | low;
    }
    Ok(machine_id)
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => unreachable!("GUID was validated as hexadecimal"),
    }
}

fn derive_keys(
    context: &[u8; 12],
    dsid: u64,
    machine_id: &[u8; 18],
) -> ([u8; 20], [u8; 20], [u8; 16]) {
    let mut message = [0u8; 42];
    message[..4].copy_from_slice(&HEADER);
    message[4..22].copy_from_slice(machine_id);
    message[22..30].copy_from_slice(&dsid.to_be_bytes());
    message[30..].copy_from_slice(context);

    let h20: [u8; 20] = Sha1::digest(message).into();
    let mut mac_key = [0u8; 20];
    for index in 0..20 {
        mac_key[index] = h20[index] ^ MAC_KEY_MASK[index];
    }
    let mut first_block = [0u8; 16];
    first_block.copy_from_slice(&h20[..16]);
    let raw_key = ecb_encrypt_block(&WB3_MASTER_KEY, &first_block);
    (h20, mac_key, raw_key)
}

#[allow(clippy::too_many_arguments)]
fn generate_with_material(
    sync_type: u32,
    dsid: u64,
    profile_data: &[u8; 60],
    machine_id: &[u8; 18],
    material: &Material,
    fixed_pads: Option<&[&[u8]; 14]>,
    rng: &mut impl RngCore,
) -> Result<[u8; SBSYNC_PACKET_LEN], FpError> {
    let sync_type = sync_type.to_be_bytes();
    let dsid = dsid.to_be_bytes();
    let timestamp = material.timestamp.to_be_bytes();
    let values: [&[u8]; 14] = [
        &sync_type,
        &dsid,
        &CONST_42,
        &CONST_0,
        &VERSION_0149,
        &timestamp,
        profile_data,
        &material.nonce,
        &material.token,
        &material.field_16,
        &material.provisioning_blob,
        &material.fsi_expiry,
        &CONST_16,
        &CONST_12,
    ];

    let mut plaintext = [0u8; PLAINTEXT_LEN];
    let mut offset = 0;
    for (index, (spec, value)) in TLV_SPECS.iter().zip(values).enumerate() {
        let pad_len = spec.padded_len - value.len();
        plaintext[offset..offset + 8].copy_from_slice(&spec.tag);
        plaintext[offset + 8..offset + 12]
            .copy_from_slice(&(spec.padded_len as u32).to_be_bytes());
        plaintext[offset + 12..offset + 16]
            .copy_from_slice(&(value.len() as u32).to_be_bytes());
        offset += 16;
        plaintext[offset..offset + value.len()].copy_from_slice(value);
        offset += value.len();

        if let Some(pads) = fixed_pads {
            if pads[index].len() != pad_len {
                return Err(FpError::Sbsync(format!(
                    "TLV #{index} padding has length {}, expected {pad_len}",
                    pads[index].len()
                )));
            }
            plaintext[offset..offset + pad_len].copy_from_slice(pads[index]);
        } else {
            fill_random(rng, &mut plaintext[offset..offset + pad_len])?;
        }
        offset += pad_len;
    }
    debug_assert_eq!(offset, PLAINTEXT_LEN);

    let (_, mac_key, raw_key) = derive_keys(&material.context, u64::from_be_bytes(dsid), machine_id);
    let mut packet = [0u8; SBSYNC_PACKET_LEN];
    packet[..4].copy_from_slice(&HEADER);
    packet[4..16].copy_from_slice(&material.context);
    packet[16..16 + PLAINTEXT_LEN].copy_from_slice(&plaintext);
    CbcEncryptor::<Aes128>::new((&raw_key).into(), (&INNER_IV).into())
        .encrypt_padded_mut::<NoPadding>(&mut packet[16..16 + PLAINTEXT_LEN], PLAINTEXT_LEN)
        .map_err(|error| FpError::Sbsync(format!("AES-CBC encryption failed: {error}")))?;

    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&mac_key)
        .expect("HMAC-SHA1 accepts keys of every length");
    mac.update(&packet[..SBSYNC_PACKET_LEN - 20]);
    packet[SBSYNC_PACKET_LEN - 20..].copy_from_slice(&mac.finalize().into_bytes());
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    const VALID_GUID: &str =
        "3b28f739c3319708347dde1836c1ab6eb66a.00000000000000.00000000000000.00000000000000.00000000000000.00000000000000";

    fn decode_hex<const N: usize>(input: &str) -> [u8; N] {
        assert_eq!(input.len(), N * 2);
        let mut output = [0u8; N];
        for (index, byte) in output.iter_mut().enumerate() {
            *byte = (hex_nibble(input.as_bytes()[index * 2]) << 4)
                | hex_nibble(input.as_bytes()[index * 2 + 1]);
        }
        output
    }

    #[test]
    fn reference_parity_derived_keys_and_packet_sha256() {
        let dsid = 0x3_e843_a243;
        let machine_id =
            decode_hex::<18>("3b28f739c3319708347dde1836c1ab6eb66a");
        let profile_data = decode_hex::<60>(
            "dd61854cd4fb516f8730127ea7349bc41117d0ff5ef0b1619a99642e3444fddb9605dad7b298b01a632298e58850b4ea8769dfd0df0e68a010d2cfa3",
        );
        let material = Material {
            context: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            timestamp: 1_700_000_000,
            nonce: [0x11, 0x22, 0x33, 0x44],
            token: std::array::from_fn(|index| (index * 7 + 3) as u8),
            field_16: decode_hex("0000000000000000000000006b14b636"),
            provisioning_blob: decode_hex(
                "0000000432d0d3a3d82c81e42e3a3b6ceef70ceae324099486c37d74dcf3e3c8f612628bf43f4dcd472cd2db2c8ddc4b97a709b5a0dd1d86668d6f41861e33f8676812a8118f612a533f4c9bb9605a7c4173c7b6cce775d14dde661b3fefa97304e35a66290f46",
            ),
            fsi_expiry: decode_hex("000000006b3c4334"),
        };

        let (h20, mac_key, raw_key) =
            derive_keys(&material.context, dsid, &machine_id);
        assert_eq!(
            h20,
            decode_hex("d3d60b98551d0048581e800bd982d39aec6ae5f6")
        );
        assert_eq!(
            mac_key,
            decode_hex("fa5d8a63a73c8cb5acc47d44d01bdd3f2a10c337")
        );
        assert_eq!(raw_key, decode_hex("f49adb7bfe8a0577f8d7b7e9c3a06aa5"));

        let default_value_lengths = [4, 8, 4, 4, 4, 8, 60, 4, 48, 16, 103, 8, 16, 12];
        let pads: Vec<Vec<u8>> = TLV_SPECS
            .iter()
            .zip(default_value_lengths)
            .enumerate()
            .map(|(index, (spec, value_len))| {
                vec![(index + 1) as u8; spec.padded_len - value_len]
            })
            .collect();
        let pad_refs: [&[u8]; 14] = std::array::from_fn(|index| pads[index].as_slice());
        let packet = generate_with_material(
            SYNC_TYPE_TRACK,
            dsid,
            &profile_data,
            &machine_id,
            &material,
            Some(&pad_refs),
            &mut OsRng,
        )
        .unwrap();

        assert_eq!(packet.len(), SBSYNC_PACKET_LEN);
        assert_eq!(&packet[..4], &HEADER);
        assert_eq!(&packet[4..16], &material.context);
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(packet)),
            decode_hex("5b19aceff57ced4eb1b2eb487dd9ba2de150868d6540875451666b39cfe94eb2")
        );
    }

    #[test]
    fn rejects_invalid_sync_types() {
        for sync_type in [0, 301, 303, 309] {
            let error = generate_sbsync(sync_type, 1, &[0; 60], VALID_GUID).unwrap_err();
            assert!(matches!(error, FpError::Sbsync(message) if message.contains("sync type")));
        }
    }

    #[test]
    fn rejects_malformed_guids() {
        let non_hex = format!("{}{}", "z".repeat(36), &VALID_GUID[36..]);
        let bad_separator = format!("{}{}", &VALID_GUID[..36], &VALID_GUID[37..]);
        for guid in ["", "abc", non_hex.as_str(), bad_separator.as_str()] {
            let error = generate_sbsync(SYNC_TYPE_TRACK, 1, &[0; 60], guid).unwrap_err();
            assert!(matches!(error, FpError::Sbsync(message) if message.contains("GUID")));
        }
    }

    #[test]
    fn generates_dynamic_track_and_lease_packets() {
        let profile_data = std::array::from_fn(|index| (index + 1) as u8);
        for sync_type in [SYNC_TYPE_TRACK, SYNC_TYPE_LEASE] {
            let packet = generate_sbsync(sync_type, 1_234_567_890, &profile_data, VALID_GUID)
                .unwrap();
            assert_eq!(packet.len(), 708);
            assert_eq!(&packet[..4], &HEADER);
        }
    }
}
