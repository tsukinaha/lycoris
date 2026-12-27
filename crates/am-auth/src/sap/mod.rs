//! Pure-Rust SAP (Store action signature) session, ported from apple-auth
//! `src/sap/` (MIT).
//!
//! Source: https://github.com/apple-auth/apple-auth. The port is a literal
//! transcription of the C++ reference: RSA-2048 OAEP-SHA1, the masked
//! key-material decoders, the MAC-key recovery tables, AES-128 CBC/-MAC,
//! and the macOS profile certificate permutation. `adi::crypto` supplies
//! the AES/SHA-1/CSPRNG primitives, exactly like the reference's
//! `crypto/backend`.
//!
//! # Caller contract
//!
//! The setup request from [`SapSession::request`] is the value of
//! `sign-sap-setup-buffer` in a property list `POST`ed to the URL bag's
//! `sign-sap-setup` endpoint. The certificate that goes into
//! [`SapSession::new`] is the binary value of `sign-sap-setup-cert` from
//! the URL bag's `sign-sap-setup-cert` endpoint. The reply is the binary
//! `sign-sap-setup-buffer` from the setup response and is passed to
//! [`SapSession::finish`]. Real signatures are
//! `Base64(sign(body))` in the `X-Apple-ActionSignature` header, where
//! `body` is the exact outgoing HTTP body (or empty for a bodyless
//! request).
//!
//! # Panics
//!
//! [`SapSession::new`], [`SapSession::finish`] and the signing methods
//! panic on malformed input, mirroring the reference's thrown
//! `invalid_data`/`invalid_argument` errors. The default API is infallible
//! by design; Apple-supplied material is the only expected input.

mod certificate;
mod crypto;
pub(crate) mod data;
mod initial;
mod key_material;
mod mac_key;
mod macos_certificate;
mod session_blob;
mod session_material;
mod signing;

#[cfg(test)]
mod tests;

use std::fmt;

use crate::adi::crypto::{random, wipe};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SapError(String);

impl SapError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for SapError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

pub(crate) type SapResult<T> = Result<T, SapError>;

/// Entropy for one SAP session, mirroring the reference `SapEntropy`.
///
/// * `initial` — 104 bytes: transport key 16, HMAC key 20, OAEP message 36,
///   OAEP seed 20, loader key 16, setup nonce 16, IV 16.
/// * `profile` — 33 bytes; the last byte selects the 16–32-byte profile.
/// * `certificate` — 78 nonzero bytes for the macOS profile certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SapEntropy {
    pub initial: [u8; 104],
    pub profile: [u8; 33],
    pub certificate: [u8; 78],
}

impl SapEntropy {
    /// Fresh OS entropy, with the reference's nonzero-byte rejection for
    /// the macOS certificate bytes.
    pub fn random() -> Self {
        let mut result = Self {
            initial: [0u8; 104],
            profile: [0u8; 33],
            certificate: [0u8; 78],
        };
        random(&mut result.initial);
        random(&mut result.profile);
        for byte in result.certificate.iter_mut() {
            loop {
                random(std::slice::from_mut(byte));
                if *byte != 0 {
                    break;
                }
            }
        }
        result
    }

    /// Construct from the three fixed-size parts.
    pub fn from_bytes(initial: [u8; 104], profile: [u8; 33], certificate: [u8; 78]) -> Self {
        Self {
            initial,
            profile,
            certificate,
        }
    }
}

impl From<([u8; 104], [u8; 33], [u8; 78])> for SapEntropy {
    fn from(value: ([u8; 104], [u8; 33], [u8; 78])) -> Self {
        Self::from_bytes(value.0, value.1, value.2)
    }
}

/// SAP platform profile, with the reference wire values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SapPlatform {
    Android = 66,
    MacOs = 1,
}

impl SapPlatform {
    fn device_type(self) -> u32 {
        self as u32
    }
}

/// SAP 200 session: request/finish setup, then sign Store bodies.
pub struct SapSession {
    request: Vec<u8>,
    certificate: [u8; 256],
    profile: Vec<u8>,
    blob: Option<Vec<u8>>,
    loader: [u8; 16],
    setup_nonce: [u8; 16],
    mac: [u8; 16],
    device_type: u32,
}

impl SapSession {
    /// Build the setup request. The certificate is the container from the
    /// `sign-sap-setup-cert` endpoint; it is parsed and its chain is
    /// verified before any bytes are produced.
    pub fn new(certificate: &[u8], platform: SapPlatform, entropy: &SapEntropy) -> Self {
        Self::create(certificate, platform, entropy)
            .unwrap_or_else(|error| panic!("SAP session: {error}"))
    }

    fn create(certificate: &[u8], platform: SapPlatform, entropy: &SapEntropy) -> SapResult<Self> {
        let device_type = platform.device_type();
        let profile_certificate = match platform {
            SapPlatform::MacOs => {
                macos_certificate::make_macos_profile_certificate(&entropy.certificate)?
            }
            SapPlatform::Android => session_blob::make_profile_certificate(),
        };
        let parsed = certificate::certificate_parameters(certificate)?;
        let mut loader = [0u8; 16];
        loader.copy_from_slice(&entropy.initial[56..72]);
        let mut setup_nonce = [0u8; 16];
        setup_nonce.copy_from_slice(&entropy.initial[72..88]);
        let profile = session_blob::make_profile_info(&entropy.profile);
        let request = initial::build_request(
            &parsed.modulus,
            &parsed.identifier,
            device_type,
            &loader,
            &setup_nonce,
            &entropy.initial,
        )?;
        Ok(Self {
            request: request.to_vec(),
            certificate: profile_certificate,
            profile,
            blob: None,
            loader,
            setup_nonce,
            mac: [0u8; 16],
            device_type,
        })
    }

    /// The setup request body (`sign-sap-setup-buffer`).
    pub fn request(&self) -> &[u8] {
        &self.request
    }

    /// Consume the setup reply. Panics if the session is already ready or
    /// the reply is malformed.
    pub fn finish(&mut self, reply: &[u8]) {
        if self.blob.is_some() {
            panic!("SAP session: session is already completed");
        }
        let (blob, mac) = self
            .finish_inner(reply)
            .unwrap_or_else(|error| panic!("SAP session: {error}"));
        self.mac = mac;
        self.blob = Some(blob);
        wipe(&mut self.loader);
        wipe(&mut self.setup_nonce);
    }

    fn finish_inner(&mut self, reply: &[u8]) -> SapResult<(Vec<u8>, [u8; 16])> {
        if reply.len() != 1428
            || reply[0] != 2
            || reply[17] != 0
            || reply[18] != 0
            || reply[19] != 4
            || reply[20] != 0xe0
        {
            return Err(SapError::new("Unsupported SAP setup reply framing"));
        }
        let mut loader = key_material::KeyMaterialParameters {
            key: self.loader,
            iv: [0u8; 16],
            input_mask: [0u8; 16],
            output_mask: [0u8; 16],
        };
        loader.iv.copy_from_slice(&reply[1..17]);
        loader
            .input_mask
            .copy_from_slice(&data::decoder_constants[0..16]);
        loader
            .output_mask
            .copy_from_slice(&data::decoder_constants[16..32]);
        let mut position_mask = [0u8; 16];
        position_mask.copy_from_slice(&data::decoder_constants[32..48]);
        let mac_parameters = mac_key::mac_parameters(&data::decoder_constants)?;
        let keys = session_material::decode_session_keys(
            &reply[21..21 + 1248],
            &loader,
            &position_mask,
            &mac_parameters,
            &data::decoder_constants[596..596 + 2304],
            Some(&self.setup_nonce),
        )?;
        let blob = session_blob::make_session_blob(
            &self.certificate,
            &self.profile,
            &keys.profile,
            &reply[1269..1269 + 159],
            self.device_type,
        )?;
        Ok((blob, keys.mac))
    }

    /// Whether [`finish`](Self::finish) has completed successfully.
    pub fn ready(&self) -> bool {
        self.blob.is_some()
    }

    /// Sign an HTTP body with a fresh 16-byte nonce.
    pub fn sign(&self, body: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 16];
        random(&mut nonce);
        self.sign_with_nonce(body, &nonce)
    }

    /// Sign an HTTP body with the caller-supplied nonce.
    pub fn sign_with_nonce(&self, body: &[u8], nonce: &[u8; 16]) -> Vec<u8> {
        let blob = self
            .blob
            .as_deref()
            .unwrap_or_else(|| panic!("SAP session: session is not established"));
        signing::sign_request(&self.mac, nonce, blob, body)
            .unwrap_or_else(|error| panic!("SAP session: {error}"))
    }
}
