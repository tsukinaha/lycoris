//! ADI profile container and the SPIM/CPIM/PTM provisioning session.
//!
//! Ported from apple-auth src/adi/core.cpp (MIT).

use base64::Engine;

use crate::adi::crypto::{encrypt_aes128_block, expand_aes128_key, random, sha1, sha256};
use crate::adi::otp::{
    decode_gsa_device_key, decode_store_device_key, decode_store_secondary, generate_gsa_otp,
    generate_store_otp,
};
use crate::adi::parameters;
use crate::adi::state::{
    self, decode_bound_state_file, encode_bound_state_file, parse_state_body, serialize_state_body,
    StateBody,
};
use crate::adi::{android, mac, provisioning};
use crate::adi::{
    AdiError, AdiResult, Block, HardwareId, MachineId, ProfileKind, ProfilePlatform,
    ProvisioningEntropy,
};

pub(crate) fn time_counter(unix_seconds: i64) -> AdiResult<u32> {
    if unix_seconds < 0 {
        return Err(AdiError::InvalidArgument(
            "Time is outside the supported OTP counter range".into(),
        ));
    }
    u32::try_from(unix_seconds / 30).map_err(|_| {
        AdiError::InvalidArgument("Time is outside the supported OTP counter range".into())
    })
}

pub(crate) fn base64(value: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(value)
}

fn random_bytes(size: usize, nonzero: bool) -> Vec<u8> {
    let mut result = vec![0u8; size];
    random(&mut result);
    if nonzero {
        for byte in &mut result {
            while *byte == 0 {
                random(std::slice::from_mut(byte));
            }
        }
    }
    result
}

/// Caller-supplied hardware fields (`HardwareFields` in core.hpp).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct HardwareFields<'a> {
    pub volume_serial: Option<u32>,
    pub bios: Option<&'a [u8]>,
    pub processor: Option<&'a [u8]>,
}

pub(crate) fn hardware_id(fields: &HardwareFields<'_>) -> HardwareId {
    state::hash_hardware_inputs(&state::HardwareInputs {
        volume_serial: fields.volume_serial,
        bios: fields.bios,
        processor: fields.processor,
    })
}

pub(crate) fn local_hardware_id() -> HardwareId {
    const BINDING_DOMAIN: &[u8] = b"apple-auth:hardware:v1:";
    let mut material = BINDING_DOMAIN.to_vec();
    for path in [
        "/etc/machine-id",
        "/sys/class/dmi/id/product_uuid",
        "/sys/class/dmi/id/board_serial",
        "/sys/class/dmi/id/bios_version",
        "/etc/hostid",
    ] {
        if let Ok(contents) = std::fs::read(path) {
            let field = &contents[..contents.len().min(4096)];
            if !field.is_empty() {
                material.extend_from_slice(path.as_bytes());
                material.push(0);
                material.extend_from_slice(field);
                material.push(0);
            }
        }
    }
    if material.len() == BINDING_DOMAIN.len() {
        material.extend_from_slice(&random_bytes(32, false));
    }
    sha1(&material)
}

pub(crate) fn version() -> &'static str {
    "0.1.3"
}

fn checked<T>(result: AdiResult<T>) -> AdiResult<T> {
    result.map_err(|error| match error {
        AdiError::InvalidArgument(message) => AdiError::InvalidData(message),
        other => other,
    })
}

fn binding(filename: &str) -> AdiResult<Option<u32>> {
    Ok(state::state_file_profile_hash(filename)?.map(state::native_state_binding))
}

#[derive(Debug, Clone)]
pub(crate) struct FileEncoding {
    pub version: u32,
    pub prefix: Vec<u8>,
    pub iv: Block,
}

impl Default for FileEncoding {
    fn default() -> Self {
        Self {
            version: 3,
            prefix: Vec::new(),
            iv: [0u8; 16],
        }
    }
}

impl FileEncoding {
    pub(crate) fn random() -> Self {
        let prefix = random_bytes(32, false);
        let mut iv = [0u8; 16];
        random(&mut iv);
        Self {
            version: 3,
            prefix,
            iv,
        }
    }
}

pub(crate) struct Profile {
    state: StateBody,
    seed: [u8; 32],
    key: Block,
}

impl Profile {
    pub(crate) fn from_state(state: StateBody) -> AdiResult<Self> {
        let seed = state::decode_state_seed(&state.encrypted_seed, &parameters::state().seed_cipher);
        let key = if state.profile == u64::MAX - 1 {
            match state.secondary.len() {
                400 => {
                    let secondary: &[u8; 400] = state.secondary.as_slice().try_into().map_err(
                        |_| AdiError::InvalidData("Invalid Mac secondary length".into()),
                    )?;
                    mac::decode_mac_device_key(secondary)?
                }
                384 => {
                    let secondary: &[u8; 384] = state.secondary.as_slice().try_into().map_err(
                        |_| AdiError::InvalidData("Invalid Android secondary length".into()),
                    )?;
                    android::decode_android_device_key(secondary)?
                }
                _ => {
                    let secondary: &[u8; 208] = state.secondary.as_slice().try_into().map_err(
                        |_| AdiError::InvalidData("Invalid GrandSlam secondary length".into()),
                    )?;
                    decode_gsa_device_key(secondary, &parameters::state().key)?
                }
            }
        } else {
            let decoded =
                decode_store_secondary(&state.secondary, &parameters::store().secondary_cipher)?;
            let secondary: &[u8; 272] = decoded.as_slice().try_into().map_err(|_| {
                AdiError::InvalidData("Invalid Store secondary length".into())
            })?;
            decode_store_device_key(secondary)
        };
        Ok(Self { state, seed, key })
    }

    pub(crate) fn import_file(
        file: &[u8],
        hardware: &HardwareId,
        filename: &str,
    ) -> AdiResult<Self> {
        checked((|| {
            let body = decode_bound_state_file(
                file,
                hardware,
                &parameters::state().body_key,
                binding(filename)?,
            )?;
            let state = parse_state_body(&body, &parameters::state().schema)?;
            Self::from_state(state)
        })())
    }

    pub(crate) fn kind(&self) -> ProfileKind {
        if self.state.profile == u64::MAX {
            ProfileKind::Store
        } else {
            ProfileKind::GrandSlam
        }
    }

    pub(crate) fn platform(&self) -> ProfilePlatform {
        match self.state.secondary.len() {
            400 => ProfilePlatform::Mac,
            384 => ProfilePlatform::Android,
            _ => ProfilePlatform::Windows,
        }
    }

    pub(crate) fn machine_id(&self) -> MachineId {
        self.state.profile_data
    }

    pub(crate) fn otp(&self, counter: u32) -> Block {
        if self.platform() == ProfilePlatform::Mac {
            return mac::generate_mac_otp(&self.seed, counter, &self.key);
        }
        if self.platform() == ProfilePlatform::Android {
            return android::generate_android_otp(&self.seed, counter, &self.key);
        }
        if self.kind() == ProfileKind::GrandSlam {
            generate_gsa_otp(&self.seed, counter, &self.key)
        } else {
            generate_store_otp(&self.seed, counter, &self.key)
        }
    }

    pub(crate) fn otp_envelope(&self, counter: u32) -> Vec<u8> {
        // Store uses format version 4 without a GrandSlam ADI platform trailer.
        let mut result = vec![
            0,
            0,
            0,
            if self.kind() == ProfileKind::GrandSlam {
                5
            } else {
                4
            },
            0,
            0,
            0,
            16,
        ];
        result.extend_from_slice(&self.otp(counter));
        if self.kind() == ProfileKind::GrandSlam {
            result.extend_from_slice(&[0, 0, 0, self.platform() as u8]);
        }
        result
    }

    pub(crate) fn otp_header(&self, counter: u32) -> String {
        base64(&self.otp_envelope(counter))
    }

    pub(crate) fn machine_id_header(&self) -> String {
        base64(&self.machine_id())
    }

    pub(crate) fn filename(&self) -> &str {
        "adi.pb"
    }

    pub(crate) fn export_file(
        &self,
        hardware: &HardwareId,
        filename: &str,
        encoding: Option<&FileEncoding>,
    ) -> AdiResult<Vec<u8>> {
        checked((|| {
            let schema = &parameters::state().schema;
            // The observed record sizes leave either zero or four alignment bytes.
            let size = 12
                + 8
                + 60
                + self.state.secondary.len()
                + 32
                + 8
                + 5 * 8
                + if self.state.option.is_some() { 12 } else { 0 };
            let padding = vec![0u8; (16 - size % 16) % 16];
            let body = serialize_state_body(&self.state, schema, &padding)?;
            let encoding = encoding.cloned().unwrap_or_else(FileEncoding::random);
            encode_bound_state_file(
                encoding.version,
                &body,
                hardware,
                &encoding.prefix,
                &encoding.iv,
                &parameters::state().body_key,
                binding(filename)?,
            )
        })())
    }
}

impl ProvisioningEntropy {
    pub(crate) fn random() -> Self {
        let selector = random_bytes(32, true);
        let mut body = [0u8; 84];
        let mut nonce = [0u8; 16];
        let body_random = random_bytes(body.len(), true);
        body.copy_from_slice(&body_random);
        let nonce_random = random_bytes(nonce.len(), true);
        nonce.copy_from_slice(&nonce_random);
        Self {
            selector,
            body,
            nonce,
        }
    }
}

pub(crate) struct ProvisioningSession {
    challenge: Vec<u8>,
    start: parameters::ProvisioningProfileStart,
    store_packet: Vec<u8>,
    finished: bool,
}

impl ProvisioningSession {
    pub(crate) fn new(
        challenge: &[u8],
        hardware: &HardwareId,
        unix_seconds: u32,
        platform: ProfilePlatform,
        entropy: Option<ProvisioningEntropy>,
    ) -> AdiResult<Self> {
        let entropy = entropy.unwrap_or_else(ProvisioningEntropy::random);
        let body = body_entropy(&entropy.body);
        let start = checked(provisioning::begin_provisioning_profile(
            challenge,
            &entropy.selector,
            hardware,
            &body,
            unix_seconds,
            &entropy.nonce,
            &parameters::selector_source(),
            parameters::request(),
            &parameters::end().authentication_key,
            platform as u32,
        ))?;
        Ok(Self {
            challenge: challenge.to_vec(),
            start,
            store_packet: Vec::new(),
            finished: false,
        })
    }

    pub(crate) fn new_store(
        challenge: &[u8],
        hardware: &HardwareId,
        unix_seconds: u32,
        entropy: Option<ProvisioningEntropy>,
    ) -> AdiResult<Self> {
        let entropy = entropy.unwrap_or_else(ProvisioningEntropy::random);
        let mut session = Self::new(
            challenge,
            hardware,
            unix_seconds,
            ProfilePlatform::Windows,
            Some(entropy.clone()),
        )?;
        let (start_body, packet) = checked(Self::store_material(
            challenge,
            hardware,
            unix_seconds,
            &entropy,
        ))?;
        session.start.body = start_body;
        session.store_packet = packet;
        Ok(session)
    }

    fn store_material(
        challenge: &[u8],
        hardware: &HardwareId,
        unix_seconds: u32,
        entropy: &ProvisioningEntropy,
    ) -> AdiResult<([u8; 160], Vec<u8>)> {
        let request = parameters::request();
        let selector_source = parameters::selector_source();
        let selected = provisioning::take_provisioning_selector_entropy(&entropy.selector)?;
        let selector = provisioning::make_provisioning_selector_input(
            &selected.bytes,
            &selector_source,
            &request.selector.input_mask,
        );
        let body_entropy = body_entropy(&entropy.body);
        let start_body = provisioning::make_provisioning_start_body(
            &selector,
            hardware,
            &body_entropy,
            -1,
            unix_seconds,
            request,
            2,
        );
        let response = &request.response;
        let fields = provisioning::read_provisioning_challenge_fields(challenge)?;
        let material = provisioning::decode_provisioning_spim_material(
            fields.encrypted_material,
            &response.response.spim,
        );
        let key = provisioning::decode_provisioning_response_key(
            &material,
            &response.response.key,
        )?;
        let schedule = expand_aes128_key(&key);
        let mut cipher = vec![0u8; 144];
        let mut previous = entropy.nonce;
        let mut offset = 0;
        while offset < 144 {
            for byte in 0..16 {
                previous[byte] ^= start_body[offset + byte];
            }
            previous = encrypt_aes128_block(previous, &schedule);
            cipher[offset..offset + 16].copy_from_slice(&previous);
            offset += 16;
        }
        let parameter = provisioning::decrypt_provisioning_digest_parameter(
            fields.encrypted_digest_parameter,
            &response.digest_key,
        );
        let mut signed_data = cipher.clone();
        signed_data.extend_from_slice(&parameter);
        signed_data.extend_from_slice(&response.response.hash_suffix);
        let tag = sha256(&signed_data);

        let mut packet = vec![0u8; 260];
        packet[3] = 4; // Store CPIM format version, separate from an ADI platform ID.
        packet[4..20].copy_from_slice(&entropy.nonce);
        packet[23] = 144;
        packet[24..168].copy_from_slice(&cipher);
        packet[168..200].copy_from_slice(&tag);
        packet[200..260].copy_from_slice(fields.echoed_server_field);
        Ok((start_body, packet))
    }

    pub(crate) fn request(&self) -> &[u8] {
        if self.store_packet.is_empty() {
            &self.start.packet
        } else {
            &self.store_packet
        }
    }

    pub(crate) fn finish(&mut self, ptm: &[u8], trust_key: &Block) -> AdiResult<Profile> {
        if self.finished {
            return Err(AdiError::InvalidArgument(
                "Provisioning session is already completed or moved".into(),
            ));
        }
        let body = checked(provisioning::finish_provisioning_profile(
            &self.challenge,
            &self.start.body,
            ptm,
            trust_key,
            parameters::end(),
        ))?;
        let profile = checked(Profile::from_state(body))?;
        self.finished = true;
        Ok(profile)
    }
}

fn body_entropy(bytes: &[u8; 84]) -> parameters::ProvisioningBodyEntropy {
    let mut body = parameters::ProvisioningBodyEntropy {
        session_random: [0u8; 32],
        first_nonce: [0u8; 20],
        second_nonce: [0u8; 20],
        padding: [0u8; 12],
    };
    body.session_random.copy_from_slice(&bytes[0..32]);
    body.first_nonce.copy_from_slice(&bytes[32..52]);
    body.second_nonce.copy_from_slice(&bytes[52..72]);
    body.padding.copy_from_slice(&bytes[72..84]);
    body
}
