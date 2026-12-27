//! Offline Content Key Context (CKC) container, TLV, and extended video-key
//! parsing helpers.
//!
//! Mirrors the reference Python implementation in `kotone/ckc.py`.

use std::collections::BTreeMap;
use std::fmt;

use crate::kotone::container;
use crate::kotone::session_key::{aes128_ecb_encrypt_block, sha1};

// ---------------------------------------------------------------------------
// Constants (verbatim from ckc.py)
// ---------------------------------------------------------------------------

pub const TAG_R1: u64 = 0xEA74C4645D5EFEE9;
pub const TAG_ENCRYPTED_CK: u64 = 0x58B38165AF0E3D5A;
pub const TAG_EXTENDED_CK: u64 = 0x657F8B8DA628EF83;
pub const TAG_SESSION_KEY_VERSION_USED: u64 = 0x42CA089E8E9FA924;
pub const TAG_DURATION_CK: u64 = 0x47ACF6A418CD091A;
pub const TAG_HDCP: u64 = 0x2E52F1530D8DDB4A;
pub const TAG_SECURITY_LEVEL_REQUIRED: u64 = 0x644CB1DAC0313250;
pub const TAG_OFFLINE_KEY: u64 = 0x6375D9727060218C;

pub const SESSION_KEY_GENERIC: u64 = 0x182B0BB9F37383D1;
pub const SESSION_KEY_VIDEO: u64 = 0x02A69D25F4B94C7C;

pub const HDCP_NOT_REQUIRED: u64 = 0xEF72894CA7895B78;
pub const HDCP_TYPE_0: u64 = 0x40791AC78BD5C571;
pub const HDCP_TYPE_1: u64 = 0x285A0863BBA8E1D3;

pub const SECURITY_LEVEL_AUDIO: u64 = 0x17D99D574EED567D;
pub const SECURITY_LEVEL_BASELINE: u64 = 0x32F0004966A5C4F8;
pub const SECURITY_LEVEL_MAIN: u64 = 0x4E7FD92421D588B4;

pub const EXTENDED_CK_PRIMARY_LEN: u32 = 0x20;
pub const EXTENDED_CK_HEADER_LEN: usize = 32;

pub const HEADER_LEN: usize = 28;
pub const SLAB_HEADER_LEN: usize = 16;
const CKC_VERSION_V1: u32 = 1;

/// Known CKC slab names in the reference declaration order.
pub const KNOWN_SLABS: [(&str, u64); 8] = [
    ("R1", TAG_R1),
    ("EncryptedCK", TAG_ENCRYPTED_CK),
    ("ExtendedCK", TAG_EXTENDED_CK),
    ("SessionKeyVersionUsed", TAG_SESSION_KEY_VERSION_USED),
    ("DurationCK", TAG_DURATION_CK),
    ("HDCPEnforcement", TAG_HDCP),
    ("SecurityLevelRequired", TAG_SECURITY_LEVEL_REQUIRED),
    ("OfflineKey", TAG_OFFLINE_KEY),
];

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Raised when a CKC container or TLV payload is malformed or fails
/// verification. `detail` mirrors the Python exception's keyword detail map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CkcError {
    pub message: String,
    pub detail: BTreeMap<String, String>,
}

impl CkcError {
    /// Create an error with no detail entries.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            detail: BTreeMap::new(),
        }
    }

    /// Create an error with detail entries.
    pub fn with_detail(
        message: impl Into<String>,
        detail: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        Self {
            message: message.into(),
            detail: detail
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }

    /// Convenience accessor for a detail entry.
    pub fn detail_get(&self, key: &str) -> Option<&str> {
        self.detail.get(key).map(|s| s.as_str())
    }
}

impl fmt::Display for CkcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)?;
        if !self.detail.is_empty() {
            write!(f, " (")?;
            for (i, (k, v)) in self.detail.iter().enumerate() {
                if i > 0 {
                    write!(f, ", ")?;
                }
                write!(f, "{k}={v}")?;
            }
            write!(f, ")")?;
        }
        Ok(())
    }
}

impl std::error::Error for CkcError {}

fn validate_ckc_header(version: u32) -> Result<(), CkcError> {
    if version != CKC_VERSION_V1 {
        return Err(CkcError::with_detail(
            "unsupported CKC version",
            [("version", version.to_string())],
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

/// Parsed CKC container header, outer IV, and encrypted payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CkcMessage {
    pub version: u32,
    pub reserved: u32,
    pub iv: Vec<u8>,
    pub payload: Vec<u8>,
}

impl CkcMessage {
    /// Byte length of the encrypted CKC payload.
    pub fn payload_len(&self) -> usize {
        self.payload.len()
    }
}

/// Single tag-length-value (TLV) block extracted from a decrypted CKC payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slab {
    pub tag: u64,
    pub value: Vec<u8>,
    /// Declared value block size (excluding the 16-byte TLV header).
    pub total: u32,
}

impl Slab {
    /// Known slab name for `tag`, or its hexadecimal representation.
    pub fn name(&self) -> String {
        tag_name(self.tag)
    }
}

/// Parsed `SessionKeyVersionUsed` (`0x42ca089e8e9fa924`) CKC TLV block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionKeyVersionInfo {
    pub version: u32,
    pub reserved: u32,
    pub value: u64,
}

impl SessionKeyVersionInfo {
    /// Symbolic session key kind (`generic`, `video`, or hex).
    pub fn kind(&self) -> String {
        session_key_name(self.value)
    }
}

/// Parsed extended video content-key TLV (`0x657f8b8da628ef83`) layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedCkPayload {
    pub primary_len: u32,
    pub extended_len: u32,
    pub content_iv: Vec<u8>,
    pub wrapped_key: Vec<u8>,
    pub header_version: u32,
    pub header_magic: u32,
    pub header_extra: Vec<u8>,
    pub extended_blob: Vec<u8>,
}

/// High-level CKC policy and key-format metadata parsed from decrypted slabs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CkcMetadata {
    pub key_format_tag: Option<u64>,
    pub session_key_version: Option<SessionKeyVersionInfo>,
    pub hdcp_level: Option<String>,
    pub security_level_required: Option<String>,
    pub extended_ck: Option<ExtendedCkPayload>,
}

/// Unwrapped content key, IV, echoed R1 challenge, and parsed TLV slabs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CkcKey {
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub r1: Vec<u8>,
    pub slabs: Vec<Slab>,
}

// ---------------------------------------------------------------------------
// Name helpers
// ---------------------------------------------------------------------------

/// Known slab name for `tag`, or `0x...` when unknown.
pub fn tag_name(tag: u64) -> String {
    for (name, code) in KNOWN_SLABS {
        if code == tag {
            return name.to_string();
        }
    }
    format!("{tag:#x}")
}

/// Symbolic session key kind (`generic`, `video`, or hex).
pub fn session_key_name(value: u64) -> String {
    match value {
        SESSION_KEY_GENERIC => "generic".to_string(),
        SESSION_KEY_VIDEO => "video".to_string(),
        _ => format!("{value:#x}"),
    }
}

/// Symbolic HDCP enforcement level (`none`, `type-0`, `type-1`, or hex).
pub fn hdcp_name(value: u64) -> String {
    match value {
        HDCP_NOT_REQUIRED => "none".to_string(),
        HDCP_TYPE_0 => "type-0".to_string(),
        HDCP_TYPE_1 => "type-1".to_string(),
        _ => format!("{value:#x}"),
    }
}

/// Symbolic security level (`audio`, `baseline`, `main`, or hex).
pub fn security_level_name(value: u64) -> String {
    match value {
        SECURITY_LEVEL_AUDIO => "audio".to_string(),
        SECURITY_LEVEL_BASELINE => "baseline".to_string(),
        SECURITY_LEVEL_MAIN => "main".to_string(),
        _ => format!("{value:#x}"),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn be32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn tags_debug(slabs: &[Slab]) -> String {
    let tags: Vec<String> = slabs.iter().map(|s| format!("'{:#x}'", s.tag)).collect();
    format!("[{}]", tags.join(", "))
}

fn last_by_tag(slabs: &[Slab]) -> BTreeMap<u64, &Slab> {
    let mut by_tag = BTreeMap::new();
    for slab in slabs {
        by_tag.insert(slab.tag, slab);
    }
    by_tag
}

// ---------------------------------------------------------------------------
// Container / TLV parsing
// ---------------------------------------------------------------------------

/// Parse a binary CKC message into a [`CkcMessage`].
pub fn parse_ckc(data: &[u8]) -> Result<CkcMessage, CkcError> {
    if data.len() < HEADER_LEN {
        return Err(CkcError::with_detail(
            "CKC is shorter than its header",
            [("length", data.len().to_string())],
        ));
    }
    let version = be32(data, 0);
    let reserved = be32(data, 4);
    validate_ckc_header(version)?;
    let iv = data[8..24].to_vec();
    let payload_len = be32(data, 24);
    if !payload_len.is_multiple_of(16) {
        return Err(CkcError::with_detail(
            "CKC payload is not 16-byte aligned",
            [("payload_len", payload_len.to_string())],
        ));
    }
    let expected = HEADER_LEN as u64 + payload_len as u64;
    if data.len() as u64 != expected {
        return Err(CkcError::with_detail(
            "CKC length does not match its declared payload",
            [
                ("declared", expected.to_string()),
                ("actual", data.len().to_string()),
            ],
        ));
    }
    Ok(CkcMessage {
        version,
        reserved,
        iv,
        payload: data[HEADER_LEN..].to_vec(),
    })
}

/// Alias for [`parse_ckc`].
pub fn parse_ckc_message(data: &[u8]) -> Result<CkcMessage, CkcError> {
    parse_ckc(data)
}

/// Serialize a [`CkcMessage`] to the binary CKC container layout.
pub fn serialize_ckc(msg: &CkcMessage) -> Result<Vec<u8>, CkcError> {
    if msg.iv.len() != 16 {
        return Err(CkcError::with_detail(
            "CKC IV must be 16 bytes",
            [("length", msg.iv.len().to_string())],
        ));
    }
    if !msg.payload.len().is_multiple_of(16) {
        return Err(CkcError::with_detail(
            "CKC payload is not 16-byte aligned",
            [("payload_len", msg.payload.len().to_string())],
        ));
    }
    if msg.payload.len() > u32::MAX as usize {
        return Err(CkcError::with_detail(
            "CKC payload is too large",
            [("payload_len", msg.payload.len().to_string())],
        ));
    }
    let mut out = Vec::with_capacity(HEADER_LEN + msg.payload.len());
    out.extend_from_slice(&msg.version.to_be_bytes());
    out.extend_from_slice(&msg.reserved.to_be_bytes());
    out.extend_from_slice(&msg.iv);
    out.extend_from_slice(&(msg.payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&msg.payload);
    Ok(out)
}

/// Alias for [`serialize_ckc`].
pub fn serialize_ckc_message(msg: &CkcMessage) -> Result<Vec<u8>, CkcError> {
    serialize_ckc(msg)
}

/// Parse a decrypted CKC payload buffer into a list of [`Slab`] entries.
pub fn parse_ckc_slabs(buffer: &[u8]) -> Result<Vec<Slab>, CkcError> {
    let mut slabs = Vec::new();
    let mut offset = 0usize;
    let total_buffer = buffer.len();
    while offset < total_buffer {
        if total_buffer - offset < SLAB_HEADER_LEN {
            return Err(CkcError::with_detail(
                "truncated TLV header",
                [("offset", offset.to_string())],
            ));
        }
        let tag = u64::from_be_bytes([
            buffer[offset],
            buffer[offset + 1],
            buffer[offset + 2],
            buffer[offset + 3],
            buffer[offset + 4],
            buffer[offset + 5],
            buffer[offset + 6],
            buffer[offset + 7],
        ]);
        let total = be32(buffer, offset + 8);
        let vlen = be32(buffer, offset + 12);
        if !total.is_multiple_of(16) {
            return Err(CkcError::with_detail(
                "TLV total is not 16-byte aligned",
                [("tag", format!("{tag:#x}")), ("total", total.to_string())],
            ));
        }
        if vlen > total {
            return Err(CkcError::with_detail(
                "TLV value is longer than its block",
                [
                    ("tag", format!("{tag:#x}")),
                    ("vlen", vlen.to_string()),
                    ("total", total.to_string()),
                ],
            ));
        }
        let end = offset
            .checked_add(SLAB_HEADER_LEN)
            .and_then(|v| v.checked_add(total as usize))
            .ok_or_else(|| {
                CkcError::with_detail(
                    "TLV overruns the buffer",
                    [("tag", format!("{tag:#x}")), ("offset", offset.to_string())],
                )
            })?;
        if end > total_buffer {
            return Err(CkcError::with_detail(
                "TLV overruns the buffer",
                [("tag", format!("{tag:#x}")), ("offset", offset.to_string())],
            ));
        }
        let value =
            buffer[offset + SLAB_HEADER_LEN..offset + SLAB_HEADER_LEN + vlen as usize].to_vec();
        slabs.push(Slab { tag, value, total });
        offset = end;
    }
    Ok(slabs)
}

/// Alias matching the Python name `parse_slabs`.
pub fn parse_slabs(buffer: &[u8]) -> Result<Vec<Slab>, CkcError> {
    parse_ckc_slabs(buffer)
}

/// Parse a 16-byte `SessionKeyVersionUsed` value.
pub fn parse_session_key_version(value: &[u8]) -> Result<SessionKeyVersionInfo, CkcError> {
    if value.len() != 16 {
        return Err(CkcError::with_detail(
            "SessionKeyVersionUsed must be 16 bytes",
            [("length", value.len().to_string())],
        ));
    }
    let version = be32(value, 0);
    let reserved = be32(value, 4);
    let sk_val = u64::from_be_bytes([
        value[8], value[9], value[10], value[11], value[12], value[13], value[14], value[15],
    ]);
    Ok(SessionKeyVersionInfo {
        version,
        reserved,
        value: sk_val,
    })
}

/// Alias for [`parse_session_key_version`].
pub fn session_key_version_info(value: &[u8]) -> Result<SessionKeyVersionInfo, CkcError> {
    parse_session_key_version(value)
}

/// Parse an extended video key TLV (`0x657f8b8da628ef83`, typically 520 bytes).
pub fn parse_extended_ck(value: &[u8]) -> Result<ExtendedCkPayload, CkcError> {
    let raw = value;
    let min_len = 8 + EXTENDED_CK_PRIMARY_LEN as usize + EXTENDED_CK_HEADER_LEN;
    if raw.len() < min_len {
        return Err(CkcError::with_detail(
            "ExtendedCK block is truncated",
            [("length", raw.len().to_string())],
        ));
    }
    let primary_len = be32(raw, 0);
    let extended_len = be32(raw, 4);
    if primary_len != EXTENDED_CK_PRIMARY_LEN {
        return Err(CkcError::with_detail(
            "ExtendedCK primary block length must be 32 bytes",
            [("primary_len", primary_len.to_string())],
        ));
    }
    let expected_len =
        8u64 + primary_len as u64 + EXTENDED_CK_HEADER_LEN as u64 + extended_len as u64;
    if raw.len() as u64 != expected_len {
        return Err(CkcError::with_detail(
            "ExtendedCK length does not match declared header sizes",
            [
                ("declared", expected_len.to_string()),
                ("actual", raw.len().to_string()),
                ("primary_len", primary_len.to_string()),
                ("extended_len", extended_len.to_string()),
            ],
        ));
    }
    let content_iv = raw[8..24].to_vec();
    let wrapped_key = raw[24..40].to_vec();
    let header_version = be32(raw, 40);
    let header_magic = be32(raw, 44);
    let header_extra = raw[48..72].to_vec();
    let blob_end = 72usize
        .checked_add(extended_len as usize)
        .ok_or_else(|| CkcError::new("ExtendedCK blob length overflow"))?;
    if blob_end > raw.len() {
        return Err(CkcError::with_detail(
            "ExtendedCK block is truncated",
            [("length", raw.len().to_string())],
        ));
    }
    let extended_blob = raw[72..blob_end].to_vec();
    Ok(ExtendedCkPayload {
        primary_len,
        extended_len,
        content_iv,
        wrapped_key,
        header_version,
        header_magic,
        header_extra,
        extended_blob,
    })
}

/// Extract structured key-format, session-key, HDCP, and security-level
/// metadata from CKC slabs.
pub fn inspect_ckc_slabs(slabs: &[Slab]) -> Result<CkcMetadata, CkcError> {
    let by_tag = last_by_tag(slabs);
    let mut key_format_tag: Option<u64> = None;
    let mut extended_ck: Option<ExtendedCkPayload> = None;
    if by_tag.contains_key(&TAG_ENCRYPTED_CK) {
        key_format_tag = Some(TAG_ENCRYPTED_CK);
    } else if let Some(slab) = by_tag.get(&TAG_EXTENDED_CK) {
        key_format_tag = Some(TAG_EXTENDED_CK);
        extended_ck = Some(parse_extended_ck(&slab.value)?);
    }

    let session_key_version = match by_tag.get(&TAG_SESSION_KEY_VERSION_USED) {
        Some(slab) => Some(parse_session_key_version(&slab.value)?),
        None => None,
    };

    let hdcp_level = match by_tag.get(&TAG_HDCP) {
        Some(slab) if slab.value.len() == 16 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&slab.value[0..8]);
            Some(hdcp_name(u64::from_be_bytes(b)))
        }
        _ => None,
    };

    let security_level_required = match by_tag.get(&TAG_SECURITY_LEVEL_REQUIRED) {
        Some(slab) if slab.value.len() == 16 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&slab.value[8..16]);
            Some(security_level_name(u64::from_be_bytes(b)))
        }
        _ => None,
    };

    Ok(CkcMetadata {
        key_format_tag,
        session_key_version,
        hdcp_level,
        security_level_required,
        extended_ck,
    })
}

/// Derive the AES-CBC wrap key from `r1` and the 16-byte `anti_replay_seed`.
pub fn ckc_wrap_key(r1: &[u8], anti_replay_seed: &[u8]) -> Result<[u8; 16], CkcError> {
    if anti_replay_seed.len() != 16 {
        return Err(CkcError::with_detail(
            "anti-replay seed must be 16 bytes",
            [("length", anti_replay_seed.len().to_string())],
        ));
    }
    if r1.is_empty() {
        return Err(CkcError::new("R1 is empty"));
    }
    let digest = sha1(r1);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    let mut seed = [0u8; 16];
    seed.copy_from_slice(anti_replay_seed);
    Ok(aes128_ecb_encrypt_block(&key, &seed))
}

/// Decrypt `ckc` payload with the anti-replay wrap key, verify the R1 echo,
/// and parse slabs.
pub fn decrypt_ckc_slabs(
    ckc: &CkcMessage,
    r1: &[u8],
    anti_replay_seed: &[u8],
) -> Result<Vec<Slab>, CkcError> {
    validate_ckc_header(ckc.version)?;
    let wrap_key = ckc_wrap_key(r1, anti_replay_seed)?;
    let plaintext =
        container::aes128_cbc_decrypt(&wrap_key, &ckc.iv, &ckc.payload).map_err(CkcError::new)?;
    let slabs = parse_ckc_slabs(&plaintext)?;
    let by_tag = last_by_tag(&slabs);
    let r1_slab = by_tag
        .get(&TAG_R1)
        .ok_or_else(|| CkcError::new("CKC is missing required R1 slab"))?;
    if r1_slab.value.as_slice() != r1 {
        return Err(CkcError::new("CKC R1 does not echo the SPC R1"));
    }
    Ok(slabs)
}

/// Decrypt `ckc` and parse its extended video key block
/// (`0x657f8b8da628ef83`) and metadata.
pub fn unwrap_ckc_extended(
    ckc: &CkcMessage,
    r1: &[u8],
    anti_replay_seed: &[u8],
) -> Result<(ExtendedCkPayload, CkcMetadata, Vec<Slab>), CkcError> {
    let slabs = decrypt_ckc_slabs(ckc, r1, anti_replay_seed)?;
    let meta = inspect_ckc_slabs(&slabs)?;
    match &meta.extended_ck {
        Some(ext) => Ok((ext.clone(), meta, slabs)),
        None => Err(CkcError::with_detail(
            "CKC has no ExtendedCK (0x657f8b8da628ef83) block",
            [("tags", tags_debug(&slabs))],
        )),
    }
}

/// Decrypt `ckc` using SPC session material and extract the content key and IV.
pub fn unwrap_ckc(
    ckc: &CkcMessage,
    r1: &[u8],
    anti_replay_seed: &[u8],
    sk: &[u8],
) -> Result<CkcKey, CkcError> {
    if sk.len() != 16 {
        return Err(CkcError::with_detail(
            "session key must be 16 bytes",
            [("length", sk.len().to_string())],
        ));
    }
    let slabs = decrypt_ckc_slabs(ckc, r1, anti_replay_seed)?;
    let by_tag = last_by_tag(&slabs);
    if !by_tag.contains_key(&TAG_ENCRYPTED_CK) {
        if by_tag.contains_key(&TAG_EXTENDED_CK) {
            let meta = inspect_ckc_slabs(&slabs)?;
            let ext = meta.extended_ck.clone();
            let mut detail: BTreeMap<String, String> = BTreeMap::new();
            detail.insert("key_format".into(), format!("{:#x}", TAG_EXTENDED_CK));
            detail.insert(
                "session_key_version".into(),
                meta.session_key_version
                    .as_ref()
                    .map(|v| v.kind())
                    .unwrap_or_else(|| "None".to_string()),
            );
            detail.insert(
                "hdcp_level".into(),
                meta.hdcp_level
                    .clone()
                    .unwrap_or_else(|| "None".to_string()),
            );
            detail.insert(
                "security_level_required".into(),
                meta.security_level_required
                    .clone()
                    .unwrap_or_else(|| "None".to_string()),
            );
            detail.insert(
                "primary_len".into(),
                ext.as_ref()
                    .map(|e| e.primary_len.to_string())
                    .unwrap_or_else(|| "None".to_string()),
            );
            detail.insert(
                "extended_len".into(),
                ext.as_ref()
                    .map(|e| e.extended_len.to_string())
                    .unwrap_or_else(|| "None".to_string()),
            );
            detail.insert(
                "header_magic".into(),
                ext.as_ref()
                    .map(|e| format!("{:#x}", e.header_magic))
                    .unwrap_or_else(|| "None".to_string()),
            );
            detail.insert(
                "content_iv_hex".into(),
                ext.as_ref()
                    .map(|e| hex_lower(&e.content_iv))
                    .unwrap_or_else(|| "None".to_string()),
            );
            return Err(CkcError {
                message: "CKC uses extended video key format (0x657f8b8da628ef83) instead of v1 EncryptedCK".into(),
                detail,
            });
        }
        return Err(CkcError::with_detail(
            "CKC has no EncryptedCK block",
            [("tags", tags_debug(&slabs))],
        ));
    }
    let encrypted = &by_tag
        .get(&TAG_ENCRYPTED_CK)
        .ok_or_else(|| CkcError::new("CKC has no EncryptedCK block"))?
        .value;
    if encrypted.len() != 32 {
        return Err(CkcError::with_detail(
            "EncryptedCK must hold a 16-byte IV and a 16-byte parcel",
            [("length", encrypted.len().to_string())],
        ));
    }
    let content_iv = encrypted[0..16].to_vec();
    let content_key =
        container::aes128_ecb_decrypt(sk, &encrypted[16..32]).map_err(CkcError::new)?;
    Ok(CkcKey {
        key: content_key,
        iv: content_iv,
        r1: r1.to_vec(),
        slabs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn seq(start: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| start.wrapping_add(i as u8)).collect()
    }

    fn pack_slab(tag: u64, value: &[u8]) -> Vec<u8> {
        let total = if value.is_empty() {
            16usize
        } else {
            value.len().div_ceil(16) * 16
        };
        let pad = total - value.len();
        let mut out = Vec::with_capacity(SLAB_HEADER_LEN + total);
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&(total as u32).to_be_bytes());
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
        out.extend(std::iter::repeat_n(0u8, pad));
        out
    }

    fn build_v1_ckc(
        r1: &[u8],
        seed: &[u8],
        sk: &[u8],
        content_key: &[u8],
        content_iv: &[u8],
        r1_echo: Option<&[u8]>,
    ) -> Vec<u8> {
        let enc_key = container::aes128_ecb_encrypt(sk, content_key).unwrap();
        let mut enc_val = content_iv.to_vec();
        enc_val.extend_from_slice(&enc_key);
        let mut plain = Vec::new();
        if let Some(echo) = r1_echo {
            plain.extend_from_slice(&pack_slab(TAG_R1, echo));
        }
        plain.extend_from_slice(&pack_slab(TAG_ENCRYPTED_CK, &enc_val));
        let iv = seq(16, 16);
        let wrap_key = ckc_wrap_key(r1, seed).unwrap();
        let ct = container::aes128_cbc_encrypt(&wrap_key, &iv, &plain).unwrap();
        serialize_ckc(&CkcMessage {
            version: 1,
            reserved: 0,
            iv,
            payload: ct,
        })
        .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_extended_ckc(
        r1: &[u8],
        seed: &[u8],
        content_iv: &[u8],
        wrapped_key: &[u8],
        hdcp_val: u64,
        sec_level: u64,
        session_key_ver: u64,
        extended_blob: Option<&[u8]>,
    ) -> Vec<u8> {
        let default_blob: Vec<u8> = (0u32..256)
            .map(|v| v as u8)
            .chain((0u32..192).map(|v| v as u8))
            .collect();
        let blob = extended_blob.unwrap_or(&default_blob);
        let mut ext_header = Vec::new();
        ext_header.extend_from_slice(&1u32.to_be_bytes());
        ext_header.extend_from_slice(&0xEEAF6EA4u32.to_be_bytes());
        ext_header.extend_from_slice(&[0u8; 4]);
        ext_header.extend((0u32..20).map(|v| v as u8));
        let mut ext_ck_val = Vec::new();
        ext_ck_val.extend_from_slice(&0x20u32.to_be_bytes());
        ext_ck_val.extend_from_slice(&(blob.len() as u32).to_be_bytes());
        ext_ck_val.extend_from_slice(content_iv);
        ext_ck_val.extend_from_slice(wrapped_key);
        ext_ck_val.extend_from_slice(&ext_header);
        ext_ck_val.extend_from_slice(blob);
        let mut sk_ver_val = Vec::new();
        sk_ver_val.extend_from_slice(&1u32.to_be_bytes());
        sk_ver_val.extend_from_slice(&0u32.to_be_bytes());
        sk_ver_val.extend_from_slice(&session_key_ver.to_be_bytes());
        let mut hdcp_bytes = Vec::new();
        hdcp_bytes.extend_from_slice(&hdcp_val.to_be_bytes());
        hdcp_bytes.extend_from_slice(&0u64.to_be_bytes());
        let mut sec_bytes = Vec::new();
        sec_bytes.extend_from_slice(&1u32.to_be_bytes());
        sec_bytes.extend_from_slice(&0u32.to_be_bytes());
        sec_bytes.extend_from_slice(&sec_level.to_be_bytes());
        let mut plain = pack_slab(TAG_R1, r1);
        plain.extend_from_slice(&pack_slab(TAG_EXTENDED_CK, &ext_ck_val));
        plain.extend_from_slice(&pack_slab(TAG_SESSION_KEY_VERSION_USED, &sk_ver_val));
        plain.extend_from_slice(&pack_slab(TAG_HDCP, &hdcp_bytes));
        plain.extend_from_slice(&pack_slab(TAG_SECURITY_LEVEL_REQUIRED, &sec_bytes));
        let iv = seq(16, 16);
        let wrap_key = ckc_wrap_key(r1, seed).unwrap();
        let ct = container::aes128_cbc_encrypt(&wrap_key, &iv, &plain).unwrap();
        serialize_ckc(&CkcMessage {
            version: 1,
            reserved: 0,
            iv,
            payload: ct,
        })
        .unwrap()
    }

    #[test]
    fn v1_roundtrip_and_r1_mismatch() {
        let r1 = seq(0, 44);
        let seed = seq(0, 16);
        let sk = seq(16, 16);
        let content_key = seq(32, 16);
        let content_iv = seq(48, 16);
        let blob = build_v1_ckc(&r1, &seed, &sk, &content_key, &content_iv, Some(&r1));
        let msg = parse_ckc(&blob).unwrap();
        assert_eq!(msg.version, 1);
        assert_eq!(msg.reserved, 0);
        assert_eq!(msg.iv, seq(16, 16));
        assert_eq!(msg.payload_len(), msg.payload.len());
        assert_eq!(serialize_ckc(&msg).unwrap(), blob);

        let res = unwrap_ckc(&msg, &r1, &seed, &sk).unwrap();
        assert_eq!(res.key, content_key);
        assert_eq!(res.iv, content_iv);
        assert_eq!(res.r1, r1);
        assert_eq!(res.slabs.len(), 2);
        assert_eq!(res.slabs[0].name(), "R1");
        assert_eq!(res.slabs[1].name(), "EncryptedCK");

        assert!(unwrap_ckc(&msg, &[0u8; 44], &seed, &sk).is_err());

        // CKC decrypts with the supplied R1 wrap key, but its R1 slab
        // carries a different challenge: reject the mismatch explicitly.
        let other_r1 = seq(1, 44);
        let mismatch = parse_ckc(&build_v1_ckc(
            &other_r1,
            &seed,
            &sk,
            &content_key,
            &content_iv,
            Some(&r1),
        ))
        .unwrap();
        let err = unwrap_ckc(&mismatch, &other_r1, &seed, &sk).unwrap_err();
        assert_eq!(err.message, "CKC R1 does not echo the SPC R1");

        let missing = parse_ckc(&build_v1_ckc(
            &r1,
            &seed,
            &sk,
            &content_key,
            &content_iv,
            None,
        ))
        .unwrap();
        let err = unwrap_ckc(&missing, &r1, &seed, &sk).unwrap_err();
        assert_eq!(err.message, "CKC is missing required R1 slab");

        let mut unknown = msg.clone();
        unknown.version = 2;
        let err = unwrap_ckc(&unknown, &r1, &seed, &sk).unwrap_err();
        assert_eq!(err.message, "unsupported CKC version");
        // Apple responses have been observed with 0x3611 here. It is
        // opaque metadata, not a zero-only correctness or anti-replay field.
        let mut opaque_reserved = blob.clone();
        opaque_reserved[4..8].copy_from_slice(&0x3611u32.to_be_bytes());
        let opaque_reserved = parse_ckc(&opaque_reserved).unwrap();
        assert_eq!(opaque_reserved.reserved, 0x3611);
        let res = unwrap_ckc(&opaque_reserved, &r1, &seed, &sk).unwrap();
        assert_eq!(res.key, content_key);

        assert!(parse_ckc(&blob[..blob.len() - 1]).is_err());
        let err = unwrap_ckc(&msg, &r1, &seed, &sk[..15]).unwrap_err();
        assert_eq!(err.message, "session key must be 16 bytes");
        assert_eq!(err.detail_get("length"), Some("15"));
    }

    #[test]
    fn session_key_version_parsing() {
        let mut gen = Vec::new();
        gen.extend_from_slice(&1u32.to_be_bytes());
        gen.extend_from_slice(&0u32.to_be_bytes());
        gen.extend_from_slice(&SESSION_KEY_GENERIC.to_be_bytes());
        let parsed = parse_session_key_version(&gen).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.reserved, 0);
        assert_eq!(parsed.value, SESSION_KEY_GENERIC);
        assert_eq!(parsed.kind(), "generic");
        assert_eq!(session_key_version_info(&gen).unwrap().kind(), "generic");

        let mut vid = Vec::new();
        vid.extend_from_slice(&1u32.to_be_bytes());
        vid.extend_from_slice(&0u32.to_be_bytes());
        vid.extend_from_slice(&SESSION_KEY_VIDEO.to_be_bytes());
        assert_eq!(parse_session_key_version(&vid).unwrap().kind(), "video");
        assert_eq!(session_key_name(0x1234), "0x1234");

        let err = parse_session_key_version(b"short").unwrap_err();
        assert_eq!(err.message, "SessionKeyVersionUsed must be 16 bytes");
        assert_eq!(err.detail_get("length"), Some("5"));
    }

    #[test]
    fn extended_ck_roundtrip_samples() {
        let r1 = seq(0, 44);
        let seed = seq(0, 16);
        let sk = seq(16, 16);
        let c0_iv = unhex("3ae4f55995491e7afed41100600534a6");
        let c1_iv = unhex("2cbb75542c8edb8dd4fb64a198394825");
        let wrapped_key = seq(0, 16);
        for (iv, hdcp_val, hdcp_name_expected) in [
            (&c0_iv, HDCP_NOT_REQUIRED, "none"),
            (&c1_iv, HDCP_TYPE_0, "type-0"),
        ] {
            let blob = build_extended_ckc(
                &r1,
                &seed,
                iv,
                &wrapped_key,
                hdcp_val,
                SECURITY_LEVEL_BASELINE,
                SESSION_KEY_GENERIC,
                None,
            );
            let msg = parse_ckc(&blob).unwrap();
            assert_eq!(msg.version, 1);
            assert_eq!(msg.reserved, 0);
            let (ext, meta, slabs) = unwrap_ckc_extended(&msg, &r1, &seed).unwrap();
            assert_eq!(ext.primary_len, 0x20);
            assert_eq!(ext.extended_len, 0x1C0);
            assert_eq!(ext.content_iv.as_slice(), iv.as_slice());
            assert_eq!(ext.wrapped_key, wrapped_key);
            assert_eq!(ext.header_version, 1);
            assert_eq!(ext.header_magic, 0xEEAF6EA4);
            assert_eq!(ext.header_extra.len(), 24);
            assert_eq!(ext.extended_blob.len(), 448);
            assert_eq!(meta.key_format_tag, Some(TAG_EXTENDED_CK));
            let sk_ver = meta.session_key_version.unwrap();
            assert_eq!(sk_ver.kind(), "generic");
            assert_eq!(meta.hdcp_level.as_deref(), Some(hdcp_name_expected));
            assert_eq!(meta.security_level_required.as_deref(), Some("baseline"));
            assert_eq!(slabs.len(), 5);

            let err = unwrap_ckc(&msg, &r1, &seed, &sk).unwrap_err();
            assert!(err.to_string().contains("0x657f8b8da628ef83"));
            assert_eq!(err.detail_get("hdcp_level"), Some(hdcp_name_expected));
            let iv_hex = hex(iv);
            assert_eq!(err.detail_get("content_iv_hex"), Some(iv_hex.as_str()));
            assert_eq!(err.detail_get("session_key_version"), Some("generic"));
            assert_eq!(err.detail_get("security_level_required"), Some("baseline"));
            assert_eq!(err.detail_get("primary_len"), Some("32"));
            assert_eq!(err.detail_get("extended_len"), Some("448"));
            assert_eq!(err.detail_get("header_magic"), Some("0xeeaf6ea4"));
        }
    }

    #[test]
    fn parse_extended_ck_rejects_malformed() {
        let e = parse_extended_ck(&[0u8; 16]).unwrap_err();
        assert_eq!(e.message, "ExtendedCK block is truncated");
        assert_eq!(e.detail_get("length"), Some("16"));

        let mut wrong_primary = Vec::new();
        wrong_primary.extend_from_slice(&0x10u32.to_be_bytes());
        wrong_primary.extend_from_slice(&0x1C0u32.to_be_bytes());
        wrong_primary.extend_from_slice(&[0u8; 512]);
        let e = parse_extended_ck(&wrong_primary).unwrap_err();
        assert_eq!(
            e.message,
            "ExtendedCK primary block length must be 32 bytes"
        );
        assert_eq!(e.detail_get("primary_len"), Some("16"));

        let mut truncated = Vec::new();
        truncated.extend_from_slice(&0x20u32.to_be_bytes());
        truncated.extend_from_slice(&0x1C0u32.to_be_bytes());
        truncated.extend_from_slice(&[0u8; 100]);
        let e = parse_extended_ck(&truncated).unwrap_err();
        assert_eq!(
            e.message,
            "ExtendedCK length does not match declared header sizes"
        );
        assert_eq!(e.detail_get("declared"), Some("520"));
        assert_eq!(e.detail_get("actual"), Some("108"));
        assert_eq!(e.detail_get("primary_len"), Some("32"));
        assert_eq!(e.detail_get("extended_len"), Some("448"));
    }

    #[test]
    fn slab_parser_errors_and_inspection() {
        let e = parse_ckc_slabs(&[0u8; 15]).unwrap_err();
        assert_eq!(e.message, "truncated TLV header");
        assert_eq!(e.detail_get("offset"), Some("0"));

        let mut unaligned = Vec::new();
        unaligned.extend_from_slice(&TAG_R1.to_be_bytes());
        unaligned.extend_from_slice(&17u32.to_be_bytes());
        unaligned.extend_from_slice(&0u32.to_be_bytes());
        let e = parse_ckc_slabs(&unaligned).unwrap_err();
        assert_eq!(e.message, "TLV total is not 16-byte aligned");
        assert_eq!(e.detail_get("total"), Some("17"));
        assert_eq!(e.detail_get("tag"), Some("0xea74c4645d5efee9"));

        let mut vlen_bad = Vec::new();
        vlen_bad.extend_from_slice(&TAG_HDCP.to_be_bytes());
        vlen_bad.extend_from_slice(&16u32.to_be_bytes());
        vlen_bad.extend_from_slice(&17u32.to_be_bytes());
        let e = parse_ckc_slabs(&vlen_bad).unwrap_err();
        assert_eq!(e.message, "TLV value is longer than its block");
        assert_eq!(e.detail_get("vlen"), Some("17"));
        assert_eq!(e.detail_get("total"), Some("16"));

        let mut overrun = Vec::new();
        overrun.extend_from_slice(&TAG_HDCP.to_be_bytes());
        overrun.extend_from_slice(&32u32.to_be_bytes());
        overrun.extend_from_slice(&0u32.to_be_bytes());
        let e = parse_ckc_slabs(&overrun).unwrap_err();
        assert_eq!(e.message, "TLV overruns the buffer");
        assert_eq!(e.detail_get("offset"), Some("0"));
        assert_eq!(e.detail_get("tag"), Some("0x2e52f1530d8ddb4a"));

        // Empty slab list inspects to all-None metadata.
        let empty_slabs: &[Slab] = &[];
        let meta = inspect_ckc_slabs(empty_slabs).unwrap();
        assert_eq!(meta.key_format_tag, None);
        assert!(meta.session_key_version.is_none());
        assert!(meta.extended_ck.is_none());

        let r1 = seq(0, 44);
        let slabs = parse_ckc_slabs(&pack_slab(TAG_R1, &r1)).unwrap();
        let meta = inspect_ckc_slabs(&slabs).unwrap();
        assert_eq!(meta.key_format_tag, None);
        assert_eq!(slabs[0].name(), "R1");

        // Short HDCP/security slabs are ignored by inspection.
        let slabs = parse_ckc_slabs(
            &[
                pack_slab(TAG_HDCP, &[1u8; 8]),
                pack_slab(TAG_SECURITY_LEVEL_REQUIRED, &[2u8; 8]),
            ]
            .concat(),
        )
        .unwrap();
        let meta = inspect_ckc_slabs(&slabs).unwrap();
        assert_eq!(meta.hdcp_level, None);
        assert_eq!(meta.security_level_required, None);
    }

    #[test]
    fn parse_ckc_and_serialize_validation() {
        let short = vec![0u8; HEADER_LEN - 1];
        let e = parse_ckc(&short).unwrap_err();
        assert_eq!(e.message, "CKC is shorter than its header");
        assert_eq!(e.detail_get("length"), Some("27"));

        let mut unknown = vec![0u8; HEADER_LEN];
        unknown[0..4].copy_from_slice(&2u32.to_be_bytes());
        let e = parse_ckc(&unknown).unwrap_err();
        assert_eq!(e.message, "unsupported CKC version");
        assert_eq!(e.detail_get("version"), Some("2"));

        let mut reserved = vec![0u8; HEADER_LEN];
        reserved[0..4].copy_from_slice(&1u32.to_be_bytes());
        reserved[4..8].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(parse_ckc(&reserved).unwrap().reserved, 1);

        let mut unaligned = vec![0u8; HEADER_LEN];
        unaligned[0..4].copy_from_slice(&1u32.to_be_bytes());
        unaligned[27] = 17;
        let e = parse_ckc(&unaligned).unwrap_err();
        assert_eq!(e.message, "CKC payload is not 16-byte aligned");
        assert_eq!(e.detail_get("payload_len"), Some("17"));

        let mut mismatch = vec![0u8; HEADER_LEN];
        mismatch[0..4].copy_from_slice(&1u32.to_be_bytes());
        mismatch[27] = 16;
        let e = parse_ckc(&mismatch).unwrap_err();
        assert_eq!(e.message, "CKC length does not match its declared payload");
        assert_eq!(e.detail_get("declared"), Some("44"));
        assert_eq!(e.detail_get("actual"), Some("28"));

        let msg = CkcMessage {
            version: 1,
            reserved: 0,
            iv: vec![0u8; 15],
            payload: vec![0u8; 16],
        };
        let e = serialize_ckc(&msg).unwrap_err();
        assert_eq!(e.message, "CKC IV must be 16 bytes");
        assert_eq!(e.detail_get("length"), Some("15"));

        let msg = CkcMessage {
            version: 1,
            reserved: 0,
            iv: vec![0u8; 16],
            payload: vec![0u8; 15],
        };
        let e = serialize_ckc(&msg).unwrap_err();
        assert_eq!(e.message, "CKC payload is not 16-byte aligned");
        assert_eq!(e.detail_get("payload_len"), Some("15"));
    }

    #[test]
    fn ckc_error_display_includes_detail_and_names() {
        let err = CkcError::with_detail("boom", [("level", "high"), ("code", "7")]);
        let text = err.to_string();
        assert!(text.contains("boom"));
        assert!(text.contains("level=high"));
        assert!(text.contains("code=7"));
        assert!(std::error::Error::source(&err).is_none());

        assert_eq!(tag_name(TAG_R1), "R1");
        assert_eq!(tag_name(TAG_EXTENDED_CK), "ExtendedCK");
        assert_eq!(tag_name(TAG_DURATION_CK), "DurationCK");
        assert_eq!(tag_name(0x1234), "0x1234");
        assert_eq!(hdcp_name(HDCP_NOT_REQUIRED), "none");
        assert_eq!(hdcp_name(HDCP_TYPE_0), "type-0");
        assert_eq!(hdcp_name(HDCP_TYPE_1), "type-1");
        assert_eq!(hdcp_name(0x99), "0x99");
        assert_eq!(security_level_name(SECURITY_LEVEL_AUDIO), "audio");
        assert_eq!(security_level_name(SECURITY_LEVEL_BASELINE), "baseline");
        assert_eq!(security_level_name(SECURITY_LEVEL_MAIN), "main");
        assert_eq!(security_level_name(0x99), "0x99");
    }

    #[test]
    fn unwrap_errors_for_missing_extended_and_encrypted_blocks() {
        let r1 = seq(0, 44);
        let seed = seq(0, 16);
        let iv = seq(16, 16);
        let wrap_key = ckc_wrap_key(&r1, &seed).unwrap();
        let plain = pack_slab(TAG_R1, &r1);
        let ct = container::aes128_cbc_encrypt(&wrap_key, &iv, &plain).unwrap();
        let blob = serialize_ckc(&CkcMessage {
            version: 1,
            reserved: 0,
            iv,
            payload: ct,
        })
        .unwrap();
        let msg = parse_ckc(&blob).unwrap();
        let e = unwrap_ckc_extended(&msg, &r1, &seed).unwrap_err();
        assert_eq!(
            e.message,
            "CKC has no ExtendedCK (0x657f8b8da628ef83) block"
        );
        assert!(e.detail_get("tags").unwrap().contains("0xea74c4645d5efee9"));
        let e = unwrap_ckc(&msg, &r1, &seed, &seq(16, 16)).unwrap_err();
        assert_eq!(e.message, "CKC has no EncryptedCK block");
        assert!(e.detail_get("tags").unwrap().contains("0xea74c4645d5efee9"));

        let e = ckc_wrap_key(&r1, &seed[..15]).unwrap_err();
        assert_eq!(e.message, "anti-replay seed must be 16 bytes");
        assert_eq!(e.detail_get("length"), Some("15"));
        let e = ckc_wrap_key(b"", &seed).unwrap_err();
        assert_eq!(e.message, "R1 is empty");
    }
}
