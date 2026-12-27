//! `ExtDeviceAuthBlock` (88 B) and compact macOS `DeviceIdentity` (36 B) codecs.
//!
//! Mirrors `kotone/device_auth.py`. The block is an 8-byte big-endian header
//! (`version`, `body_len`) followed by an 80-byte plaintext body encrypted with
//! raw AES-128-CBC under [`EXT_DEVICE_AUTH_AES_KEY`] / [`EXT_DEVICE_AUTH_AES_IV`].
//!
//! The plaintext body layout is:
//!
//! ```text
//! [ 0..16] nonce
//! [16..20] flags            (u32 BE)
//! [20..24] auth_type        (u32 BE)
//! [24..44] cert_sha1        (20 B)
//! [44..48] session_material_len (u32 BE)
//! [48..80] session_material
//! ```

use rand::RngCore;
use sha1::{Digest, Sha1};

use crate::cbc_cipher::{cbc_decrypt, cbc_encrypt};

/// Version stamped into the `ExtDeviceAuthBlock` header.
pub const EXT_DEVICE_AUTH_VERSION: u32 = 2;
/// Plaintext/encrypted body size in bytes.
pub const EXT_DEVICE_AUTH_BODY_LEN: usize = 80;
/// Complete block size in bytes (8-byte header + 80-byte body).
pub const EXT_DEVICE_AUTH_TOTAL_LEN: usize = 88;
/// Alias for the complete block size.
pub const EXT_DEVICE_AUTH_BLOCK_SIZE: usize = EXT_DEVICE_AUTH_TOTAL_LEN;
/// Nonce size in bytes.
pub const EXT_DEVICE_AUTH_NONCE_LEN: usize = 16;
/// Certificate SHA-1 digest size in bytes.
pub const EXT_DEVICE_AUTH_CERT_SHA1_LEN: usize = 20;
/// Session-material size in bytes.
pub const EXT_DEVICE_AUTH_SESSION_MATERIAL_LEN: usize = 32;
/// Default `flags` field value.
pub const EXT_DEVICE_AUTH_FLAGS: u32 = 0x1408_0100;
/// Default `auth_type` (Windows).
pub const EXT_DEVICE_AUTH_TYPE: u32 = 4;
/// macOS `auth_type`.
pub const EXT_DEVICE_AUTH_TYPE_MACOS: u32 = 2;
/// TLLV tag of the `ExtDeviceAuthBlock` (`0x82c2a59e989cd817`).
pub const EXT_DEVICE_AUTH_HEADER_MAGIC: u64 = 0x82c2_a59e_989c_d817;
/// Static AES-128-CBC key for the block payload (`K_EXT`).
pub const EXT_DEVICE_AUTH_AES_KEY: [u8; 16] = [
    0xf7, 0x15, 0xc8, 0xfe, 0xbb, 0x21, 0x24, 0x3c, 0x64, 0xc4, 0x56, 0x13, 0xcf, 0x92, 0x42,
    0xd5,
];
/// Static AES-128-CBC IV for the block payload (`IV_EXT`).
pub const EXT_DEVICE_AUTH_AES_IV: [u8; 16] = [
    0x3a, 0x27, 0xb2, 0x0f, 0xcb, 0x62, 0x67, 0x5a, 0xf4, 0x9a, 0x43, 0xa8, 0x79, 0x17, 0x8f,
    0x67,
];

/// Size of the compact macOS `DeviceIdentity` TLLV value.
pub const MACOS_DEVICE_IDENTITY_LEN: usize = 36;

/// Validate that `value` has exactly `size` bytes.
pub fn require_len<'a>(value: &'a [u8], size: usize, name: &str) -> Result<&'a [u8], String> {
    if value.len() != size {
        return Err(format!("{name} must be {size} bytes, got {}", value.len()));
    }
    Ok(value)
}

/// Resolve the 20-byte leaf-certificate SHA-1 from either an explicit digest or
/// a DER certificate (single or concatenated bundle).
pub fn resolve_ext_device_auth_cert_sha1(
    cert_sha1: Option<&[u8]>,
    cert_der: Option<&[u8]>,
) -> Result<[u8; 20], String> {
    if let Some(digest) = cert_sha1 {
        let raw = require_len(digest, EXT_DEVICE_AUTH_CERT_SHA1_LEN, "cert_sha1")?;
        let mut out = [0u8; 20];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let Some(cert_der) = cert_der else {
        return Err("either cert_sha1 or cert_der is required for ExtDeviceAuthBlock".to_string());
    };
    if cert_der.is_empty() {
        return Err("cert_der must not be empty".to_string());
    }
    crate::kotone::container::cert_sha1_with_fallback(cert_der)
}

/// Encode the 8-byte big-endian `ExtDeviceAuthBlock` header.
pub fn encode_ext_device_auth_header(body_len: u32, version: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&version.to_be_bytes());
    out[4..].copy_from_slice(&body_len.to_be_bytes());
    out
}

/// Decode an 8-byte big-endian `ExtDeviceAuthBlock` header into `(version, body_len)`.
pub fn decode_ext_device_auth_header(raw: &[u8]) -> Result<(u32, u32), String> {
    let header = require_len(raw, 8, "ext_device_auth header")?;
    let version = u32::from_be_bytes(header[..4].try_into().expect("4-byte slice"));
    let body_len = u32::from_be_bytes(header[4..].try_into().expect("4-byte slice"));
    Ok((version, body_len))
}

/// Encode an `ExtDeviceAuthBlock` header + body payload (`version || len(body) || body`).
pub fn encode_ext_device_auth_value(body: &[u8], version: u32) -> Result<Vec<u8>, String> {
    if body.is_empty() {
        return Err("ext_device_auth body must not be empty".to_string());
    }
    let body_len = u32::try_from(body.len())
        .map_err(|_| format!("ext_device_auth body too long: {}", body.len()))?;
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(&encode_ext_device_auth_header(body_len, version));
    out.extend_from_slice(body);
    Ok(out)
}

/// Alias for [`encode_ext_device_auth_value`].
pub fn build_ext_device_auth_value(body: &[u8], version: u32) -> Result<Vec<u8>, String> {
    encode_ext_device_auth_value(body, version)
}

/// Assemble the 80-byte plaintext body for an `ExtDeviceAuthBlock`.
///
/// `nonce` and `session_material` default to OS randomness when `None`.
pub fn encode_ext_device_auth_plaintext(
    cert_sha1: Option<&[u8]>,
    cert_der: Option<&[u8]>,
    nonce: Option<&[u8]>,
    session_material: Option<&[u8]>,
    flags: u32,
    auth_type: u32,
) -> Result<Vec<u8>, String> {
    let nonce_bytes: Vec<u8> = match nonce {
        Some(raw) => require_len(raw, EXT_DEVICE_AUTH_NONCE_LEN, "nonce")?.to_vec(),
        None => {
            let mut out = vec![0u8; EXT_DEVICE_AUTH_NONCE_LEN];
            rand::thread_rng().fill_bytes(&mut out);
            out
        }
    };
    let cert_digest = resolve_ext_device_auth_cert_sha1(cert_sha1, cert_der)?;
    let material_bytes: Vec<u8> = match session_material {
        Some(raw) => {
            require_len(raw, EXT_DEVICE_AUTH_SESSION_MATERIAL_LEN, "session_material")?.to_vec()
        }
        None => {
            let mut out = vec![0u8; EXT_DEVICE_AUTH_SESSION_MATERIAL_LEN];
            rand::thread_rng().fill_bytes(&mut out);
            out
        }
    };

    let mut out = Vec::with_capacity(EXT_DEVICE_AUTH_BODY_LEN);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&auth_type.to_be_bytes());
    out.extend_from_slice(&cert_digest);
    out.extend_from_slice(&(material_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&material_bytes);
    Ok(out)
}

/// Parameters for [`encode_ext_device_auth_block`] / [`encode_ext_device_auth_block_with`].
///
/// `Default` matches the Python defaults: `flags = EXT_DEVICE_AUTH_FLAGS`,
/// `auth_type = EXT_DEVICE_AUTH_TYPE`, `version = EXT_DEVICE_AUTH_VERSION`.
#[derive(Clone, Debug)]
pub struct ExtDeviceAuthBlockParams<'a> {
    pub cert_sha1: Option<&'a [u8]>,
    pub cert_der: Option<&'a [u8]>,
    pub nonce: Option<&'a [u8]>,
    pub session_material: Option<&'a [u8]>,
    /// When set, use this exact 80-byte plaintext instead of assembling one.
    pub plaintext_body: Option<&'a [u8]>,
    pub flags: u32,
    pub auth_type: u32,
    pub version: u32,
}

impl Default for ExtDeviceAuthBlockParams<'_> {
    fn default() -> Self {
        Self {
            cert_sha1: None,
            cert_der: None,
            nonce: None,
            session_material: None,
            plaintext_body: None,
            flags: EXT_DEVICE_AUTH_FLAGS,
            auth_type: EXT_DEVICE_AUTH_TYPE,
            version: EXT_DEVICE_AUTH_VERSION,
        }
    }
}

/// Encode an 88-byte `ExtDeviceAuthBlock` from a parameter struct.
pub fn encode_ext_device_auth_block_with(
    params: &ExtDeviceAuthBlockParams<'_>,
) -> Result<Vec<u8>, String> {
    let body_plain = match params.plaintext_body {
        Some(raw) => {
            require_len(raw, EXT_DEVICE_AUTH_BODY_LEN, "plaintext_body")?.to_vec()
        }
        None => encode_ext_device_auth_plaintext(
            params.cert_sha1,
            params.cert_der,
            params.nonce,
            params.session_material,
            params.flags,
            params.auth_type,
        )?,
    };
    let encrypted_body = cbc_encrypt(
        &EXT_DEVICE_AUTH_AES_KEY,
        &EXT_DEVICE_AUTH_AES_IV,
        &body_plain,
    );
    encode_ext_device_auth_value(&encrypted_body, params.version)
}

/// Encode an 88-byte `ExtDeviceAuthBlock` from a parameter struct.
pub fn encode_ext_device_auth_block(params: ExtDeviceAuthBlockParams<'_>) -> Result<Vec<u8>, String> {
    encode_ext_device_auth_block_with(&params)
}

/// Convenience wrapper for the golden-vector case: encrypt an exact 80-byte body.
pub fn encode_ext_device_auth_block_from_plaintext(
    plaintext_body: &[u8],
) -> Result<Vec<u8>, String> {
    encode_ext_device_auth_block(ExtDeviceAuthBlockParams {
        plaintext_body: Some(plaintext_body),
        ..Default::default()
    })
}

/// Convenience wrapper assembling the plaintext from a certificate and
/// configurable nonce/session material/auth type.
pub fn encode_ext_device_auth_block_from_cert_der(
    cert_der: &[u8],
    nonce: &[u8],
    session_material: &[u8],
    auth_type: u32,
) -> Result<Vec<u8>, String> {
    encode_ext_device_auth_block(ExtDeviceAuthBlockParams {
        cert_der: Some(cert_der),
        nonce: Some(nonce),
        session_material: Some(session_material),
        auth_type,
        ..Default::default()
    })
}

/// Decoded fields of an 88-byte `ExtDeviceAuthBlock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtDeviceAuthDecoded {
    pub version: u32,
    pub body_len: u32,
    pub nonce: [u8; EXT_DEVICE_AUTH_NONCE_LEN],
    pub flags: u32,
    pub auth_type: u32,
    pub cert_sha1: [u8; EXT_DEVICE_AUTH_CERT_SHA1_LEN],
    pub session_material_len: u32,
    pub session_material: [u8; EXT_DEVICE_AUTH_SESSION_MATERIAL_LEN],
    pub plaintext_body: Vec<u8>,
}

/// Decode and decrypt an 88-byte `ExtDeviceAuthBlock` into its structured fields.
pub fn decode_ext_device_auth_block(raw: &[u8]) -> Result<ExtDeviceAuthDecoded, String> {
    if raw.len() != EXT_DEVICE_AUTH_TOTAL_LEN {
        return Err(format!(
            "ExtDeviceAuthBlock must be 88 bytes, got {}",
            raw.len()
        ));
    }
    let (version, body_len) = decode_ext_device_auth_header(&raw[..8])?;
    if body_len != EXT_DEVICE_AUTH_BODY_LEN as u32 {
        return Err(format!(
            "ExtDeviceAuthBlock body length must be 80 bytes, got {body_len}"
        ));
    }
    let body_plain = cbc_decrypt(&EXT_DEVICE_AUTH_AES_KEY, &EXT_DEVICE_AUTH_AES_IV, &raw[8..]);

    let mut nonce = [0u8; EXT_DEVICE_AUTH_NONCE_LEN];
    nonce.copy_from_slice(&body_plain[..16]);
    let flags = u32::from_be_bytes(body_plain[16..20].try_into().expect("4-byte slice"));
    let auth_type = u32::from_be_bytes(body_plain[20..24].try_into().expect("4-byte slice"));
    let mut cert_sha1 = [0u8; EXT_DEVICE_AUTH_CERT_SHA1_LEN];
    cert_sha1.copy_from_slice(&body_plain[24..44]);
    let session_material_len =
        u32::from_be_bytes(body_plain[44..48].try_into().expect("4-byte slice"));
    let mut session_material = [0u8; EXT_DEVICE_AUTH_SESSION_MATERIAL_LEN];
    session_material.copy_from_slice(&body_plain[48..80]);

    Ok(ExtDeviceAuthDecoded {
        version,
        body_len,
        nonce,
        flags,
        auth_type,
        cert_sha1,
        session_material_len,
        session_material,
        plaintext_body: body_plain,
    })
}

/// Encode the 36-byte compact macOS `DeviceIdentity` TLLV value.
pub fn encode_macos_device_identity_value(
    platform_uuid: &[u8],
    version: u32,
    flags: u32,
    os_version: u32,
) -> Result<Vec<u8>, String> {
    let uuid_bytes = require_len(platform_uuid, 16, "platform_uuid")?;
    let mut out = Vec::with_capacity(MACOS_DEVICE_IDENTITY_LEN);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(uuid_bytes);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&os_version.to_be_bytes());
    Ok(out)
}

/// Parse a canonical UUID string into 16 big-endian bytes.
///
/// Accepts the same common forms as CPython's `uuid.UUID`: hyphenated or bare
/// 32-hex-digit strings, optional `urn:uuid:`/`uuid:` prefix, and optional
/// braces. Surrounding whitespace is ignored.
pub fn parse_uuid(input: &str) -> Result<[u8; 16], String> {
    let trimmed = input.trim();
    let replaced = trimmed.replace("urn:", "").replace("uuid:", "");
    let stripped = replaced.trim_matches(|c| c == '{' || c == '}');
    let hex: String = stripped.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid UUID string".to_string());
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let pair = &hex[2 * i..2 * i + 2];
        out[i] = u8::from_str_radix(pair, 16).map_err(|_| "invalid UUID string".to_string())?;
    }
    Ok(out)
}

/// Format 16 bytes as an uppercase canonical hyphenated UUID string.
pub fn format_uuid_upper(bytes: &[u8]) -> Result<String, String> {
    let raw = require_len(bytes, 16, "platform_uuid")?;
    let mut hex = String::with_capacity(36);
    for (i, b) in raw.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            hex.push('-');
        }
        hex.push_str(&format!("{:02X}", b));
    }
    Ok(hex)
}

/// Format 16 bytes as a canonical hyphenated UUID string (uppercase).
pub fn format_uuid(bytes: &[u8]) -> Result<String, String> {
    format_uuid_upper(bytes)
}

/// Parse a canonical `IOPlatformUUID` string and encode the 36-byte macOS
/// `DeviceIdentity` value.
pub fn encode_macos_device_identity_from_uuid(
    io_platform_uuid: &str,
    version: u32,
    flags: u32,
    os_version: u32,
) -> Result<Vec<u8>, String> {
    let parsed = parse_uuid(io_platform_uuid)
        .map_err(|_| "io_platform_uuid must be a valid UUID string".to_string())?;
    encode_macos_device_identity_value(&parsed, version, flags, os_version)
}

/// Decoded fields of the 36-byte compact macOS `DeviceIdentity` value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacosDeviceIdentity {
    pub version: u32,
    pub flags: u32,
    pub platform_uuid: [u8; 16],
    pub platform_uuid_str: String,
    pub reserved: (u32, u32),
    pub os_version: u32,
}

/// Decode a 36-byte compact macOS `DeviceIdentity` TLLV value.
pub fn decode_macos_device_identity_value(raw: &[u8]) -> Result<MacosDeviceIdentity, String> {
    let data = require_len(raw, MACOS_DEVICE_IDENTITY_LEN, "device_identity")?;
    let version = u32::from_be_bytes(data[0..4].try_into().expect("4-byte slice"));
    let flags = u32::from_be_bytes(data[4..8].try_into().expect("4-byte slice"));
    let mut platform_uuid = [0u8; 16];
    platform_uuid.copy_from_slice(&data[8..24]);
    let reserved0 = u32::from_be_bytes(data[24..28].try_into().expect("4-byte slice"));
    let reserved1 = u32::from_be_bytes(data[28..32].try_into().expect("4-byte slice"));
    let os_version = u32::from_be_bytes(data[32..36].try_into().expect("4-byte slice"));
    let platform_uuid_str = format_uuid_upper(&platform_uuid)?;
    Ok(MacosDeviceIdentity {
        version,
        flags,
        platform_uuid,
        platform_uuid_str,
        reserved: (reserved0, reserved1),
        os_version,
    })
}

/// Compute the SHA-1 of a byte slice (helper for callers that only have a raw
/// single-certificate DER).
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn ext_device_auth_block_golden_vectors() {
        let g0_expected = [
            hex("0000000200000050"),
            hex(concat!(
                "1324c4b50303385691aea05f252e8267",
                "010d6d3bb1ea8ab4e55ce566cd0c743e",
                "481bb505a60780a7a30f7c1e4b622062",
                "33738fe21710bcbdde50d7b50d6c0dca",
                "4b005bab277a16c037d333bd7e7a9f42",
            )),
        ]
        .concat();
        let g1_expected = [
            hex("0000000200000050"),
            hex(concat!(
                "e92c2ed8770c3303ccd8a474b1bf1d54",
                "3f5e496ece14006f6f70ee309e227166",
                "8baf0498615a6ba3d9d8b76abdd7640f",
                "ed5a122007bb2efa2d068ce27436b5c2",
                "c3a3ec4739599e7f8c4c71cf8a672dbf",
            )),
        ]
        .concat();
        let zeros = vec![0u8; 80];
        let range: Vec<u8> = (0..80u8).collect();
        let b0 =
            encode_ext_device_auth_block_from_plaintext(&zeros).expect("encode golden vector 0");
        let b1 =
            encode_ext_device_auth_block_from_plaintext(&range).expect("encode golden vector 1");
        assert_eq!(b0, g0_expected);
        assert_eq!(b1, g1_expected);

        let d0 = decode_ext_device_auth_block(&b0).expect("decode golden vector 0");
        assert_eq!(d0.plaintext_body, zeros);
        assert_eq!(d0.version, 2);
        assert_eq!(d0.body_len, 80);
        let d1 = decode_ext_device_auth_block(&b1).expect("decode golden vector 1");
        assert_eq!(d1.plaintext_body, range);

        assert!(encode_ext_device_auth_block_from_plaintext(b"short").is_err());
        assert!(encode_ext_device_auth_block(ExtDeviceAuthBlockParams::default()).is_err());
        assert!(decode_ext_device_auth_block(b"short").is_err());
    }

    #[test]
    fn ext_device_auth_block_structured_windows_and_macos() {
        let der = base64::engine::general_purpose::STANDARD
            .decode(crate::cert::FPS_CERT_B64)
            .expect("valid cert base64");
        let expected_sha1 = hex("ff9fd86d95d8e7bd2c78f5a3f224ed27e3c489cd");
        let nonce = hex("00112233445566778899aabbccddeeff");
        let material: Vec<u8> = (0x20u8..0x40).collect();

        let win_block = encode_ext_device_auth_block_from_cert_der(
            &der,
            &nonce,
            &material,
            EXT_DEVICE_AUTH_TYPE,
        )
        .expect("encode windows block");
        assert_eq!(win_block.len(), 88);
        let decoded = decode_ext_device_auth_block(&win_block).expect("decode windows block");
        assert_eq!(decoded.version, 2);
        assert_eq!(decoded.body_len, 80);
        assert_eq!(&decoded.nonce[..], nonce.as_slice());
        assert_eq!(decoded.flags, EXT_DEVICE_AUTH_FLAGS);
        assert_eq!(decoded.auth_type, EXT_DEVICE_AUTH_TYPE);
        assert_eq!(&decoded.cert_sha1[..], expected_sha1.as_slice());
        assert_eq!(decoded.session_material_len, 32);
        assert_eq!(&decoded.session_material[..], material.as_slice());

        let mac_block = encode_ext_device_auth_block_from_cert_der(
            &der,
            &[0xaa; 16],
            &[0xbb; 32],
            EXT_DEVICE_AUTH_TYPE_MACOS,
        )
        .expect("encode macos block");
        let mac_decoded = decode_ext_device_auth_block(&mac_block).expect("decode macos block");
        assert_eq!(mac_decoded.auth_type, EXT_DEVICE_AUTH_TYPE_MACOS);
    }

    #[test]
    fn ext_device_auth_validation_errors() {
        assert_eq!(
            resolve_ext_device_auth_cert_sha1(None, None).unwrap_err(),
            "either cert_sha1 or cert_der is required for ExtDeviceAuthBlock"
        );
        assert_eq!(
            resolve_ext_device_auth_cert_sha1(None, Some(&[])).unwrap_err(),
            "cert_der must not be empty"
        );
        assert_eq!(
            resolve_ext_device_auth_cert_sha1(Some(&[0u8; 19]), None).unwrap_err(),
            "cert_sha1 must be 20 bytes, got 19"
        );
        assert!(encode_ext_device_auth_value(&[], 2).is_err());
        assert!(encode_ext_device_auth_plaintext(
            Some(&[0u8; 20]),
            None,
            Some(&[0u8; 15]),
            Some(&[0u8; 32]),
            EXT_DEVICE_AUTH_FLAGS,
            EXT_DEVICE_AUTH_TYPE,
        )
        .is_err());
        assert!(encode_ext_device_auth_plaintext(
            Some(&[0u8; 20]),
            None,
            Some(&[0u8; 16]),
            Some(&[0u8; 31]),
            EXT_DEVICE_AUTH_FLAGS,
            EXT_DEVICE_AUTH_TYPE,
        )
        .is_err());
        let mut bad = vec![0u8; 88];
        bad[4..8].copy_from_slice(&79u32.to_be_bytes());
        assert_eq!(
            decode_ext_device_auth_block(&bad).unwrap_err(),
            "ExtDeviceAuthBlock body length must be 80 bytes, got 79"
        );
    }

    #[test]
    fn macos_device_identity_and_io_platform_uuid_roundtrip() {
        let uuid_bytes = hex("0123456789abcdef0123456789abcdef");
        let dev_id = encode_macos_device_identity_value(&uuid_bytes, 1, 2, 0x001A_0703)
            .expect("encode device identity");
        assert_eq!(dev_id.len(), MACOS_DEVICE_IDENTITY_LEN);
        assert_eq!(
            dev_id,
            hex(concat!(
                "0000000100000002",
                "0123456789abcdef0123456789abcdef",
                "0000000000000000001a0703",
            ))
        );
        assert!(encode_macos_device_identity_value(b"short", 1, 0, 0).is_err());

        let uuid_str = "12345678-9ABC-DEF0-1234-56789ABCDEF0";
        let encoded =
            encode_macos_device_identity_from_uuid(&uuid_str.to_lowercase(), 1, 0, 0x001A_0703)
                .expect("encode from uuid");
        let decoded =
            decode_macos_device_identity_value(&encoded).expect("decode device identity");
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.flags, 0);
        assert_eq!(
            &decoded.platform_uuid[..],
            hex("123456789abcdef0123456789abcdef0").as_slice()
        );
        assert_eq!(decoded.platform_uuid_str, uuid_str);
        assert_eq!(decoded.reserved, (0, 0));
        assert_eq!(decoded.os_version, 0x001A_0703);

        assert_eq!(
            encode_macos_device_identity_from_uuid("not-a-uuid", 1, 0, 0).unwrap_err(),
            "io_platform_uuid must be a valid UUID string"
        );
        assert!(decode_macos_device_identity_value(&[0u8; 16]).is_err());
        assert_eq!(
            parse_uuid("{12345678-9ABC-DEF0-1234-56789ABCDEF0}").expect("braced uuid"),
            parse_uuid(uuid_str).expect("plain uuid")
        );
        assert!(parse_uuid("1234").is_err());
    }

    #[test]
    fn sha1_helper_matches_known_digest() {
        assert_eq!(
            sha1_digest(b"abc"),
            hex("a9993e364706816aba3e25717850c26c9cd0d89d").as_slice()
        );
    }
}
