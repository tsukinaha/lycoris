//! SPC v2 plaintext TLLV stream — serializer and parser.
//!
//! Port of `kotone/tllv.py` from the Python reference implementation. The
//! 19 semantic tags and their emission order were recovered from the SPC
//! generator inside the FPS key-delivery engine (opcode `0x9985b955`,
//! sub-version 4).
//!
//! All RNG consumption order is preserved byte-for-byte against the Python
//! reference so deterministic streams built from `PyRandom::new(seed)` match.

use std::collections::{HashMap, HashSet};

use crate::kotone::rng::RngLike;

// ---------------------------------------------------------------------------
// Tag definitions (64-bit big-endian), in the exact emission order used by the
// client key engine (opcode 0x9985b955, sub-version 4).
// ---------------------------------------------------------------------------

pub const TAG_SECURITY_LEVEL_REPORT: u64 = 0xB18E_E16E_A50F_6C02;
pub const TAG_ANTI_REPLAY_SEED: u64 = 0x89C9_0F12_2041_06B2;
pub const TAG_ASSET_ID: u64 = 0x1BF7_F53F_5D5D_5A1F;
pub const TAG_TRANSACTION_ID: u64 = 0x47AA_7AD3_4405_77DE;
pub const TAG_PROTOCOL_VERSION_USED: u64 = 0x5D81_BCBC_C7F6_1703;
pub const TAG_PROTOCOL_VERSIONS_SUPPORTED: u64 = 0x67B8_FB79_ECCE_1A13;
pub const TAG_EXT_CLIENT_VERSION: u64 = 0x90AC_153D_ACFF_0416;
pub const TAG_EXT_DEVICE_AUTH_BLOCK: u64 = 0x82C2_A59E_989C_D817;
pub const TAG_RETURN_REQUEST: u64 = 0x19F9_D4E5_AB76_09CB;
pub const TAG_STREAMING_INDICATOR: u64 = 0xABB0_256A_3184_3974;
pub const TAG_EXT_BUILD_CAPABILITY: u64 = 0xA8F4_7E43_AF7E_84E8;
pub const TAG_MEDIA_PLAYBACK_STATE: u64 = 0xEB8E_FDF2_B25A_B3A0;
pub const TAG_EXT_SESSION_NONCE: u64 = 0xC392_EC58_91EF_A7D0;
pub const TAG_OFFLINE_SYNC: u64 = 0x7796_6DE1_DC10_83AD;
pub const TAG_CLIENT_CAPABILITIES: u64 = 0x9C02_AF32_53C0_7FB2;
pub const TAG_DEVICE_INFO: u64 = 0xD43F_C6AB_C596_AAE7;
pub const TAG_SESSION_KEY_R1_INTEGRITY: u64 = 0xB349_D480_9E91_0687;
pub const TAG_SESSION_KEY_R1: u64 = 0x3D1A_10B8_BFFA_C2EC;
pub const TAG_R2: u64 = 0x71B5_595A_C152_1133;

// Extended / client-profile semantic tags (not emitted by legacy baseline v2).
pub const TAG_SUPPORTED_KEY_FORMATS: u64 = 0x8D8E_84FA_6CC3_5EB7;
pub const TAG_SUPPORTED_KEY_FORMAT_UNUSED: u64 = TAG_SUPPORTED_KEY_FORMATS;
pub const TAG_KEXT_DENY_LIST: u64 = 0x70EC_A657_3388_E329;
pub const TAG_DEVICE_IDENTITY: u64 = 0x94C1_7CD6_76C6_9B59;
pub const TAG_SKR1_V3: u64 = 0x697A_F621_3858_562F;
pub const TAG_R2_V3: u64 = 0xDB30_B89D_CB58_34B3;
pub const TAG_WINDOWS_EXT_CONTEXT: u64 = 0xC7C6_7FDB_AF10_FB7E;
pub const TAG_WINDOWS_EXT_FLAGS: u64 = 0xCDE1_413E_B749_A58C;
pub const TAG_MACOS_PLATFORM_EXT: u64 = 0x44D4_A37A_8E2A_749E;
pub const TAG_APPLE_SILICON_ATTESTATION: u64 = 0x43EF_AE04_6D54_49A5;
pub const TAG_APPLE_SILICON_CHIP_ID: u64 = 0x7564_40E2_4049_9F70;

pub const EXTENDED_TAGS: &[u64] = &[
    TAG_SUPPORTED_KEY_FORMATS,
    TAG_KEXT_DENY_LIST,
    TAG_DEVICE_IDENTITY,
    TAG_SKR1_V3,
    TAG_R2_V3,
    TAG_WINDOWS_EXT_CONTEXT,
    TAG_WINDOWS_EXT_FLAGS,
    TAG_MACOS_PLATFORM_EXT,
    TAG_APPLE_SILICON_ATTESTATION,
    TAG_APPLE_SILICON_CHIP_ID,
];

pub const SEGMENT1_TAGS: &[u64] = &[
    TAG_SECURITY_LEVEL_REPORT,
    TAG_ANTI_REPLAY_SEED,
    TAG_ASSET_ID,
    TAG_TRANSACTION_ID,
    TAG_PROTOCOL_VERSION_USED,
    TAG_PROTOCOL_VERSIONS_SUPPORTED,
    TAG_EXT_CLIENT_VERSION,
    TAG_EXT_DEVICE_AUTH_BLOCK,
    TAG_RETURN_REQUEST,
    TAG_STREAMING_INDICATOR,
    TAG_EXT_BUILD_CAPABILITY,
    TAG_MEDIA_PLAYBACK_STATE,
    TAG_EXT_SESSION_NONCE,
    TAG_OFFLINE_SYNC,
    TAG_CLIENT_CAPABILITIES,
    TAG_DEVICE_INFO,
];

pub const SEGMENT2_TAGS: &[u64] = &[
    TAG_SESSION_KEY_R1_INTEGRITY,
    TAG_SESSION_KEY_R1,
    TAG_R2,
];

pub const ALL_SEMANTIC_TAGS: &[u64] = &[
    TAG_SECURITY_LEVEL_REPORT,
    TAG_ANTI_REPLAY_SEED,
    TAG_ASSET_ID,
    TAG_TRANSACTION_ID,
    TAG_PROTOCOL_VERSION_USED,
    TAG_PROTOCOL_VERSIONS_SUPPORTED,
    TAG_EXT_CLIENT_VERSION,
    TAG_EXT_DEVICE_AUTH_BLOCK,
    TAG_RETURN_REQUEST,
    TAG_STREAMING_INDICATOR,
    TAG_EXT_BUILD_CAPABILITY,
    TAG_MEDIA_PLAYBACK_STATE,
    TAG_EXT_SESSION_NONCE,
    TAG_OFFLINE_SYNC,
    TAG_CLIENT_CAPABILITIES,
    TAG_DEVICE_INFO,
    TAG_SESSION_KEY_R1_INTEGRITY,
    TAG_SESSION_KEY_R1,
    TAG_R2,
];

/// The base semantic tag set (equivalent to Python's `KNOWN_TAG_SET`).
pub const KNOWN_TAG_SET: &[u64] = ALL_SEMANTIC_TAGS;

/// Return the Python `TAG_NAMES` name for a tag, or `"PaddingDecoy"`.
pub fn tag_name(tag: u64) -> &'static str {
    match tag {
        TAG_SECURITY_LEVEL_REPORT => "SecurityLevelReport",
        TAG_ANTI_REPLAY_SEED => "AntiReplaySeed",
        TAG_ASSET_ID => "AssetID",
        TAG_TRANSACTION_ID => "TransactionID",
        TAG_PROTOCOL_VERSION_USED => "ProtocolVersionUsed",
        TAG_PROTOCOL_VERSIONS_SUPPORTED => "ProtocolVersionsSupported",
        TAG_EXT_CLIENT_VERSION => "ExtClientVersion",
        TAG_EXT_DEVICE_AUTH_BLOCK => "ExtDeviceAuthBlock",
        TAG_RETURN_REQUEST => "ReturnRequest",
        TAG_STREAMING_INDICATOR => "StreamingIndicator",
        TAG_EXT_BUILD_CAPABILITY => "ExtBuildCapability",
        TAG_MEDIA_PLAYBACK_STATE => "MediaPlaybackState",
        TAG_EXT_SESSION_NONCE => "ExtSessionNonce",
        TAG_OFFLINE_SYNC => "OfflineSync",
        TAG_CLIENT_CAPABILITIES => "ClientCapabilities",
        TAG_DEVICE_INFO => "DeviceInfo",
        TAG_SESSION_KEY_R1_INTEGRITY => "SessionKeyR1Integrity",
        TAG_SESSION_KEY_R1 => "SessionKeyR1",
        TAG_R2 => "R2",
        TAG_SUPPORTED_KEY_FORMATS => "SupportedKeyFormats",
        TAG_KEXT_DENY_LIST => "KextDenyList",
        TAG_DEVICE_IDENTITY => "DeviceIdentity",
        TAG_SKR1_V3 => "SessionKeyR1V3",
        TAG_R2_V3 => "R2V3",
        TAG_WINDOWS_EXT_CONTEXT => "WindowsExtContext",
        TAG_WINDOWS_EXT_FLAGS => "WindowsExtFlags",
        TAG_MACOS_PLATFORM_EXT => "MacosPlatformExt",
        TAG_APPLE_SILICON_ATTESTATION => "AppleSiliconAttestation",
        TAG_APPLE_SILICON_CHIP_ID => "AppleSiliconChipId",
        _ => "PaddingDecoy",
    }
}

/// Whether `tag` is one of the 19 baseline semantic tags (`KNOWN_TAG_SET`).
pub fn is_known_tag(tag: u64) -> bool {
    ALL_SEMANTIC_TAGS.contains(&tag)
}

/// Return a fresh set of all baseline semantic tags.
pub fn known_tag_set() -> HashSet<u64> {
    ALL_SEMANTIC_TAGS.iter().copied().collect()
}

// ---------------------------------------------------------------------------
// Verified constant payloads.
// ---------------------------------------------------------------------------

pub const CONST_SECURITY_LEVEL_REPORT: [u8; 20] = [
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x32, 0xf0, 0x00, 0x49, 0x66, 0xa5, 0xc4, 0xf8,
    0x00, 0x00, 0x00, 0x00,
];
pub const CONST_PROTOCOL_VERSION_USED: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
pub const CONST_PROTOCOL_VERSIONS_SUPPORTED: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
pub const CONST_EXT_CLIENT_VERSION: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a,
];
pub const CONST_EXT_DEVICE_AUTH_HEADER: [u8; 8] =
    [0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x50];
pub const CONST_RETURN_REQUEST_FIXED_TAGS: [u8; 24] = [
    0x1b, 0xf7, 0xf5, 0x3f, 0x5d, 0x5d, 0x5a, 0x1f, 0x47, 0xaa, 0x7a, 0xd3, 0x44, 0x05, 0x77, 0xde,
    0xc3, 0x92, 0xec, 0x58, 0x91, 0xef, 0xa7, 0xd0,
];
pub const CONST_EXT_BUILD_CAPABILITY: [u8; 8] =
    [0x00, 0x00, 0x00, 0x01, 0x8a, 0x44, 0x7b, 0x20];
/// Playback state written after `KDGenMovieId` (normal path).
pub const CONST_PLAYBACK_STATE_READY_TO_START: u32 = 0xF4DE_E5A2;
/// Playback state observed when `genSpc` is called without a prior movie-id slot.
pub const CONST_PLAYBACK_STATE_UNREGISTERED: u32 = 0x5991_BF20;
pub const CONST_PLAYBACK_STATE_WORD: u32 = CONST_PLAYBACK_STATE_READY_TO_START;
pub const CONST_OFFLINE_SYNC_VERSION: [u8; 4] = [0x00, 0x00, 0x00, 0x00];
pub const CONST_CLIENT_CAPABILITIES: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5f,
];
pub const CONST_DEVICE_INFO: [u8; 16] = [
    0x61, 0xf5, 0x68, 0xa4, 0x79, 0x9c, 0xef, 0x9b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

// ---------------------------------------------------------------------------
// Layout specs and parsed block shape.
// ---------------------------------------------------------------------------

/// Exact geometry for a single padding/decoy TLLV block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PaddingBlockSpec {
    pub total: usize,
    pub vlen: usize,
    /// `None` draws a random 64-bit tag not colliding with `KNOWN_TAG_SET`.
    pub tag: Option<u64>,
}

/// A gap between semantic blocks: either concrete padding TLLV blocks or raw
/// (unparsed) fill bytes, matching Python's `list[PaddingBlockSpec] | int`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GapSpec {
    Blocks(Vec<PaddingBlockSpec>),
    Raw(usize),
}

impl Default for GapSpec {
    fn default() -> Self {
        GapSpec::Blocks(Vec::new())
    }
}

impl From<Vec<PaddingBlockSpec>> for GapSpec {
    fn from(v: Vec<PaddingBlockSpec>) -> Self {
        GapSpec::Blocks(v)
    }
}

impl From<usize> for GapSpec {
    fn from(n: usize) -> Self {
        GapSpec::Raw(n)
    }
}

/// Optional layout override enabling byte-exact structural alignment against a
/// captured dump. Defaults match Python's `StreamLayout` dataclass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamLayout {
    pub semantic_totals: HashMap<u64, usize>,
    pub gaps_before: Vec<GapSpec>,
    pub tail_gap: GapSpec,
    pub return_request_decoy_count: usize,
    pub include_segment2: bool,
    pub truncate_to_bytes: Option<usize>,
    pub raw_gap_fill_byte: Option<u8>,
}

impl Default for StreamLayout {
    fn default() -> Self {
        Self {
            semantic_totals: HashMap::new(),
            gaps_before: Vec::new(),
            tail_gap: GapSpec::Blocks(Vec::new()),
            return_request_decoy_count: 5,
            include_segment2: true,
            truncate_to_bytes: None,
            raw_gap_fill_byte: None,
        }
    }
}

/// One parsed TLLV block. Mirrors the Python `parse_tllv_stream` dict shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TllvBlock {
    pub index: usize,
    pub offset: usize,
    pub tag: u64,
    pub name: String,
    pub semantic: bool,
    pub total: usize,
    pub value_len: usize,
    pub value: Vec<u8>,
    pub padding: Vec<u8>,
}

impl TllvBlock {
    /// Lowercase `0x`-prefixed 16-hex-digit tag string (Python `tag_hex`).
    pub fn tag_hex(&self) -> String {
        format!("0x{:016x}", self.tag)
    }

    /// Re-encode the block's existing header/value/padding bytes verbatim.
    pub fn raw_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.value.len() + self.padding.len());
        out.extend_from_slice(&self.tag.to_be_bytes());
        let content_len = self.value.len() + self.padding.len();
        out.extend_from_slice(&(content_len as u32).to_be_bytes());
        out.extend_from_slice(&(self.value.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.value);
        out.extend_from_slice(&self.padding);
        out
    }
}

/// Inputs to [`build_tllv_stream`].
///
/// `TllvSpec::new` supplies the Python defaults (`return_request_decoy_count=5`,
/// `playback_state=CONST_PLAYBACK_STATE_READY_TO_START`,
/// `include_segment2=true`, all optional bodies `None`).
#[derive(Clone, Debug)]
pub struct TllvSpec<'a> {
    pub key_uri: &'a str,
    pub adam_id: u64,
    pub movie_id: u64,
    pub now: u64,
    pub layout: Option<&'a StreamLayout>,
    pub return_request_decoy_count: usize,
    pub ext_device_auth_body: Option<&'a [u8]>,
    pub session_key_r1_integrity: Option<&'a [u8]>,
    pub session_key_r1: Option<&'a [u8]>,
    pub r2: Option<&'a [u8]>,
    pub playback_state: u32,
    pub include_segment2: bool,
}

impl<'a> TllvSpec<'a> {
    pub fn new(key_uri: &'a str, adam_id: u64, movie_id: u64, now: u64) -> Self {
        Self {
            key_uri,
            adam_id,
            movie_id,
            now,
            layout: None,
            return_request_decoy_count: 5,
            ext_device_auth_body: None,
            session_key_r1_integrity: None,
            session_key_r1: None,
            r2: None,
            playback_state: CONST_PLAYBACK_STATE_READY_TO_START,
            include_segment2: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Primitives.
// ---------------------------------------------------------------------------

/// Round a value length up to a 16-byte block count, minimum one block.
pub fn align16_min(vlen: usize) -> usize {
    if vlen == 0 {
        16
    } else {
        (vlen + 15) & !15usize
    }
}

fn rand_u32(rng: &mut dyn RngLike) -> Result<u32, String> {
    let bytes = rng.randbytes(4);
    let arr: [u8; 4] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("RNG returned {} bytes, expected 4", bytes.len()))?;
    Ok(u32::from_be_bytes(arr))
}

fn rand_int(rng: &mut dyn RngLike, lo: usize, hi: usize) -> Result<usize, String> {
    if hi < lo {
        return Err(format!("invalid rand_int range [{lo}, {hi}]"));
    }
    let span = hi - lo + 1;
    if span <= 1 {
        return Ok(lo);
    }
    Ok(lo + (rand_u32(rng)? as usize % span))
}

fn rand_decoy_tag(rng: &mut dyn RngLike, used: &mut HashSet<u64>) -> Result<u64, String> {
    for attempt in 0..16u64 {
        let bytes = rng.randbytes(8);
        let arr: [u8; 8] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("RNG returned {} bytes, expected 8", bytes.len()))?;
        let mut t = u64::from_be_bytes(arr);
        if attempt > 0 {
            t ^= attempt.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }
        if !is_known_tag(t) && !used.contains(&t) && t != 0 {
            used.insert(t);
            return Ok(t);
        }
    }
    let mut t = 0x5A5A_5A5A_5A5A_5A5A ^ (used.len() as u64);
    while is_known_tag(t) || used.contains(&t) || t == 0 {
        t = t.wrapping_add(1);
    }
    used.insert(t);
    Ok(t)
}

/// Pack one exact-geometry TLLV block, drawing `total - value.len()` random pad
/// bytes from `rng`. Mirrors Python `_pack_tllv` validation.
fn pack_tllv(tag: u64, value: &[u8], total: usize, rng: &mut dyn RngLike) -> Result<Vec<u8>, String> {
    let vlen = value.len();
    if !total.is_multiple_of(16) {
        return Err(format!(
            "TLLV 0x{tag:016x}: total={total} is not a multiple of 16"
        ));
    }
    if total < vlen {
        return Err(format!("TLLV 0x{tag:016x}: total={total} < vlen={vlen}"));
    }
    if total > u32::MAX as usize || vlen > u32::MAX as usize {
        return Err(format!(
            "TLLV 0x{tag:016x}: length does not fit in u32 (total={total}, vlen={vlen})"
        ));
    }
    let pad_len = total - vlen;
    let pad = if pad_len > 0 {
        rng.randbytes(pad_len)
    } else {
        Vec::new()
    };
    let mut out = Vec::with_capacity(16 + total);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(vlen as u32).to_be_bytes());
    out.extend_from_slice(value);
    out.extend_from_slice(&pad);
    Ok(out)
}

/// Re-encode an existing TLLV block from its header fields, value bytes and
/// padding bytes without drawing new randomness.
pub fn pack_raw_tllv(
    tag: u64,
    value: &[u8],
    padding: &[u8],
    total: usize,
) -> Result<Vec<u8>, String> {
    let vlen = value.len();
    if !total.is_multiple_of(16) {
        return Err(format!(
            "TLLV 0x{tag:016x}: total={total} is not a multiple of 16"
        ));
    }
    if vlen + padding.len() != total {
        return Err(format!(
            "TLLV 0x{tag:016x}: total={total} != vlen+pad={}",
            vlen + padding.len()
        ));
    }
    if total > u32::MAX as usize || vlen > u32::MAX as usize {
        return Err(format!(
            "TLLV 0x{tag:016x}: length does not fit in u32 (total={total}, vlen={vlen})"
        ));
    }
    let mut out = Vec::with_capacity(16 + total);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(vlen as u32).to_be_bytes());
    out.extend_from_slice(value);
    out.extend_from_slice(padding);
    Ok(out)
}

fn generate_default_layout(
    rng: &mut dyn RngLike,
    emitted_tags: &[u64],
    return_request_decoy_count: usize,
) -> Result<StreamLayout, String> {
    let mut gaps_before: Vec<GapSpec> = Vec::new();
    for (i, _tag) in emitted_tags.iter().enumerate() {
        if i == 0 {
            gaps_before.push(GapSpec::Blocks(Vec::new()));
            continue;
        }
        let n_dec = if i <= 8 {
            rand_int(rng, 1, 3)?
        } else {
            rand_int(rng, 0, 3)?
        };
        let mut gap_specs = Vec::new();
        for _ in 0..n_dec {
            let vlen = rand_int(rng, 0, 80)?;
            let extra = rand_int(rng, 0, 6)? * 16;
            let tot = align16_min(vlen) + extra;
            gap_specs.push(PaddingBlockSpec {
                total: tot,
                vlen,
                tag: None,
            });
        }
        gaps_before.push(GapSpec::Blocks(gap_specs));
    }

    let rr_idx = emitted_tags
        .iter()
        .position(|&t| t == TAG_RETURN_REQUEST)
        .map(|i| i as isize)
        .unwrap_or(-1);
    if rr_idx > 0 {
        let rr_idx = rr_idx as usize;
        let mut preceding = 0usize;
        for g in gaps_before.iter().take(rr_idx + 1) {
            if let GapSpec::Blocks(specs) = g {
                preceding += specs.len();
            }
        }
        while preceding < return_request_decoy_count {
            let vlen = rand_int(rng, 4, 48)?;
            let spec = PaddingBlockSpec {
                total: align16_min(vlen) + 16,
                vlen,
                tag: None,
            };
            match gaps_before.get_mut(1) {
                Some(GapSpec::Blocks(specs)) => specs.push(spec),
                _ => return Err("default layout gap[1] is not a padding block list".to_string()),
            }
            preceding += 1;
        }
    }

    let n_tail = rand_int(rng, 1, 3)?;
    let mut tail_specs = Vec::new();
    for _ in 0..n_tail {
        let vl = rand_int(rng, 0, 64)?;
        let extra = rand_int(rng, 0, 4)? * 16;
        tail_specs.push(PaddingBlockSpec {
            total: align16_min(vl) + extra,
            vlen: vl,
            tag: None,
        });
    }

    Ok(StreamLayout {
        semantic_totals: HashMap::new(),
        gaps_before,
        tail_gap: GapSpec::Blocks(tail_specs),
        return_request_decoy_count,
        include_segment2: true,
        truncate_to_bytes: None,
        raw_gap_fill_byte: None,
    })
}

/// Build an SPC plaintext TLLV stream.
///
/// `adam_id` is part of the API contract but is not emitted directly in any
/// TLLV byte (matching the Python reference). Optional bodies default to fresh
/// RNG draws with their fixed protocol lengths (80 / 16 / 112 / 21 bytes).
pub fn build_tllv_stream(spec: &TllvSpec<'_>, rng: &mut dyn RngLike) -> Result<Vec<u8>, String> {
    let _ = spec.adam_id;

    let use_seg2 = match spec.layout {
        Some(layout) => layout.include_segment2,
        None => spec.include_segment2,
    };
    let emitted_tags: &[u64] = if use_seg2 {
        ALL_SEMANTIC_TAGS
    } else {
        SEGMENT1_TAGS
    };
    let rr_decoy_cnt = match spec.layout {
        Some(layout) => layout.return_request_decoy_count,
        None => spec.return_request_decoy_count,
    };

    let generated_layout;
    let layout: &StreamLayout = match spec.layout {
        Some(layout) => layout,
        None => {
            generated_layout = generate_default_layout(rng, emitted_tags, rr_decoy_cnt)?;
            &generated_layout
        }
    };

    let key_uri_bytes = spec.key_uri.as_bytes();
    let movie_u64 = spec.movie_id;
    let now_u32 = (spec.now & 0xFFFF_FFFF) as u32;

    let mut used_tags = known_tag_set();
    let mut rendered_gaps: Vec<Vec<u8>> = Vec::with_capacity(emitted_tags.len());
    let mut decoy_tags_before_rr: Vec<u64> = Vec::new();
    let rr_pos = emitted_tags
        .iter()
        .position(|&t| t == TAG_RETURN_REQUEST)
        .unwrap_or(emitted_tags.len());

    for i in 0..emitted_tags.len() {
        match layout.gaps_before.get(i) {
            Some(GapSpec::Raw(g)) => {
                let g = *g;
                if g > 0 {
                    let fill = match layout.raw_gap_fill_byte {
                        Some(byte) => vec![byte; g],
                        None => rng.randbytes(g),
                    };
                    if fill.len() != g {
                        return Err(format!(
                            "RNG returned {} bytes, expected {g}",
                            fill.len()
                        ));
                    }
                    rendered_gaps.push(fill);
                } else {
                    rendered_gaps.push(Vec::new());
                }
            }
            Some(GapSpec::Blocks(specs)) => {
                let mut buf = Vec::new();
                for block_spec in specs {
                    let dtag = match block_spec.tag {
                        Some(t) => t,
                        None => rand_decoy_tag(rng, &mut used_tags)?,
                    };
                    used_tags.insert(dtag);
                    if i <= rr_pos {
                        decoy_tags_before_rr.push(dtag);
                    }
                    let dval = if block_spec.vlen > 0 {
                        let v = rng.randbytes(block_spec.vlen);
                        if v.len() != block_spec.vlen {
                            return Err(format!(
                                "RNG returned {} bytes, expected {}",
                                v.len(),
                                block_spec.vlen
                            ));
                        }
                        v
                    } else {
                        Vec::new()
                    };
                    buf.extend_from_slice(&pack_tllv(dtag, &dval, block_spec.total, rng)?);
                }
                rendered_gaps.push(buf);
            }
            None => rendered_gaps.push(Vec::new()),
        }
    }

    let mut rr_decoys: Vec<u64> = Vec::new();
    let mut pool = decoy_tags_before_rr;
    while rr_decoys.len() < rr_decoy_cnt && !pool.is_empty() {
        let pick = rand_int(rng, 0, pool.len() - 1)?;
        rr_decoys.push(pool.remove(pick));
    }
    while rr_decoys.len() < rr_decoy_cnt {
        rr_decoys.push(rand_decoy_tag(rng, &mut used_tags)?);
    }

    let ext88_body: Vec<u8> = match spec.ext_device_auth_body {
        Some(body) => body.to_vec(),
        None => rng.randbytes(80),
    };
    if ext88_body.len() != 80 {
        return Err(format!(
            "ext_device_auth_body must be 80 bytes, got {}",
            ext88_body.len()
        ));
    }

    let r1_int_val: Vec<u8> = match spec.session_key_r1_integrity {
        Some(v) => v.to_vec(),
        None => rng.randbytes(16),
    };
    if r1_int_val.len() != 16 {
        return Err(format!(
            "session_key_r1_integrity must be 16 bytes, got {}",
            r1_int_val.len()
        ));
    }

    let r1_val: Vec<u8> = match spec.session_key_r1 {
        Some(v) => v.to_vec(),
        None => rng.randbytes(112),
    };
    if r1_val.len() != 112 {
        return Err(format!(
            "session_key_r1 must be 112 bytes, got {}",
            r1_val.len()
        ));
    }

    let r2_val: Vec<u8> = match spec.r2 {
        Some(v) => v.to_vec(),
        None => rng.randbytes(21),
    };
    if r2_val.len() != 21 {
        return Err(format!("r2 must be 21 bytes, got {}", r2_val.len()));
    }

    let mut semantic_values: HashMap<u64, Vec<u8>> = HashMap::new();
    semantic_values.insert(
        TAG_SECURITY_LEVEL_REPORT,
        CONST_SECURITY_LEVEL_REPORT.to_vec(),
    );
    semantic_values.insert(TAG_ANTI_REPLAY_SEED, rng.randbytes(16));
    semantic_values.insert(TAG_ASSET_ID, key_uri_bytes.to_vec());
    semantic_values.insert(TAG_TRANSACTION_ID, rng.randbytes(8));
    semantic_values.insert(
        TAG_PROTOCOL_VERSION_USED,
        CONST_PROTOCOL_VERSION_USED.to_vec(),
    );
    semantic_values.insert(
        TAG_PROTOCOL_VERSIONS_SUPPORTED,
        CONST_PROTOCOL_VERSIONS_SUPPORTED.to_vec(),
    );
    semantic_values.insert(
        TAG_EXT_CLIENT_VERSION,
        CONST_EXT_CLIENT_VERSION.to_vec(),
    );
    {
        let mut v = CONST_EXT_DEVICE_AUTH_HEADER.to_vec();
        v.extend_from_slice(&ext88_body);
        semantic_values.insert(TAG_EXT_DEVICE_AUTH_BLOCK, v);
    }
    {
        let mut v = CONST_RETURN_REQUEST_FIXED_TAGS.to_vec();
        for t in &rr_decoys {
            v.extend_from_slice(&t.to_be_bytes());
        }
        semantic_values.insert(TAG_RETURN_REQUEST, v);
    }
    semantic_values.insert(TAG_STREAMING_INDICATOR, rng.randbytes(8));
    semantic_values.insert(
        TAG_EXT_BUILD_CAPABILITY,
        CONST_EXT_BUILD_CAPABILITY.to_vec(),
    );
    {
        let mut v = Vec::with_capacity(16);
        v.extend_from_slice(&now_u32.to_be_bytes());
        v.extend_from_slice(&spec.playback_state.to_be_bytes());
        v.extend_from_slice(&movie_u64.to_be_bytes());
        semantic_values.insert(TAG_MEDIA_PLAYBACK_STATE, v);
    }
    semantic_values.insert(TAG_EXT_SESSION_NONCE, rng.randbytes(8));
    {
        let mut v = CONST_OFFLINE_SYNC_VERSION.to_vec();
        v.extend_from_slice(&rng.randbytes(36));
        semantic_values.insert(TAG_OFFLINE_SYNC, v);
    }
    semantic_values.insert(
        TAG_CLIENT_CAPABILITIES,
        CONST_CLIENT_CAPABILITIES.to_vec(),
    );
    semantic_values.insert(TAG_DEVICE_INFO, CONST_DEVICE_INFO.to_vec());
    semantic_values.insert(TAG_SESSION_KEY_R1_INTEGRITY, r1_int_val);
    semantic_values.insert(TAG_SESSION_KEY_R1, r1_val);
    semantic_values.insert(TAG_R2, r2_val);

    let mut out: Vec<u8> = Vec::new();
    for (i, &tag) in emitted_tags.iter().enumerate() {
        out.extend_from_slice(&rendered_gaps[i]);
        let val = semantic_values
            .get(&tag)
            .ok_or_else(|| format!("missing semantic value for tag 0x{tag:016x}"))?;
        let total = match layout.semantic_totals.get(&tag) {
            Some(&total) => total,
            None => {
                let extra_blocks = rand_int(rng, 0, 10)?;
                align16_min(val.len()) + extra_blocks * 16
            }
        };
        out.extend_from_slice(&pack_tllv(tag, val, total, rng)?);
    }

    match &layout.tail_gap {
        GapSpec::Raw(g) => {
            let g = *g;
            if g > 0 {
                let fill = match layout.raw_gap_fill_byte {
                    Some(byte) => vec![byte; g],
                    None => rng.randbytes(g),
                };
                if fill.len() != g {
                    return Err(format!(
                        "RNG returned {} bytes, expected {g}",
                        fill.len()
                    ));
                }
                out.extend_from_slice(&fill);
            }
        }
        GapSpec::Blocks(specs) => {
            for block_spec in specs {
                let dtag = match block_spec.tag {
                    Some(t) => t,
                    None => rand_decoy_tag(rng, &mut used_tags)?,
                };
                used_tags.insert(dtag);
                let dval = if block_spec.vlen > 0 {
                    let v = rng.randbytes(block_spec.vlen);
                    if v.len() != block_spec.vlen {
                        return Err(format!(
                            "RNG returned {} bytes, expected {}",
                            v.len(),
                            block_spec.vlen
                        ));
                    }
                    v
                } else {
                    Vec::new()
                };
                out.extend_from_slice(&pack_tllv(dtag, &dval, block_spec.total, rng)?);
            }
        }
    }

    if let Some(limit) = layout.truncate_to_bytes {
        if out.len() > limit {
            out.truncate(limit);
        }
    }
    Ok(out)
}

/// Parse a complete (non-sparse) plaintext TLLV stream into block records.
///
/// Rejects truncated headers, non-16-byte-aligned totals, `total < vlen`, and
/// blocks extending beyond the input buffer.
pub fn parse_tllv_stream(data: &[u8]) -> Result<Vec<TllvBlock>, String> {
    let mut off = 0usize;
    let mut blocks = Vec::new();
    let mut idx = 0usize;
    while off < data.len() {
        let header_end = match off.checked_add(16) {
            Some(v) if v <= data.len() => v,
            _ => return Err(format!("Truncated TLLV header at offset {off}")),
        };
        let tag = u64::from_be_bytes(
            data[off..off + 8]
                .try_into()
                .map_err(|_| format!("Truncated TLLV header at offset {off}"))?,
        );
        let total = u32::from_be_bytes(
            data[off + 8..off + 12]
                .try_into()
                .map_err(|_| format!("Truncated TLLV header at offset {off}"))?,
        ) as usize;
        let vlen = u32::from_be_bytes(
            data[off + 12..off + 16]
                .try_into()
                .map_err(|_| format!("Truncated TLLV header at offset {off}"))?,
        ) as usize;
        let end = header_end.checked_add(total);
        if !total.is_multiple_of(16) || total < vlen || end.is_none_or(|e| e > data.len()) {
            return Err(format!(
                "Invalid TLLV at offset {off}: tag=0x{tag:016x}, total={total}, vlen={vlen}, len={}",
                data.len()
            ));
        }
        let end = end.expect("checked above");
        let value = data[header_end..header_end + vlen].to_vec();
        let padding = data[header_end + vlen..end].to_vec();
        blocks.push(TllvBlock {
            index: idx,
            offset: off,
            tag,
            name: tag_name(tag).to_string(),
            semantic: is_known_tag(tag),
            total,
            value_len: vlen,
            value,
            padding,
        });
        off = end;
        idx += 1;
    }
    Ok(blocks)
}

/// Return `(start, end, category)` deterministic byte intervals inside a
/// semantic TLLV value (mirrors Python `deterministic_value_ranges`).
pub fn deterministic_value_ranges(tag: u64, vlen: usize) -> Vec<(usize, usize, &'static str)> {
    if matches!(
        tag,
        TAG_SECURITY_LEVEL_REPORT
            | TAG_PROTOCOL_VERSION_USED
            | TAG_PROTOCOL_VERSIONS_SUPPORTED
            | TAG_EXT_CLIENT_VERSION
            | TAG_EXT_BUILD_CAPABILITY
            | TAG_CLIENT_CAPABILITIES
            | TAG_DEVICE_INFO
    ) {
        return vec![(0, vlen, "constant")];
    }
    if tag == TAG_ASSET_ID {
        return vec![(0, vlen, "input:keyUri")];
    }
    if tag == TAG_EXT_DEVICE_AUTH_BLOCK {
        return vec![(0, vlen.min(8), "constant:header")];
    }
    if tag == TAG_RETURN_REQUEST {
        return vec![(0, vlen.min(24), "constant:fixed_3_tags")];
    }
    if tag == TAG_MEDIA_PLAYBACK_STATE {
        return vec![
            (0, vlen.min(4), "time:now_u32"),
            (4, vlen.min(8), "constant:state_word"),
            (8, vlen.min(16), "input:movieId_u64"),
        ];
    }
    if tag == TAG_OFFLINE_SYNC {
        return vec![(0, vlen.min(4), "constant:version_0")];
    }
    Vec::new()
}

/// Build a `StreamLayout` from a complete parsed block list.
pub fn extract_layout_from_full_blocks(blocks: &[TllvBlock]) -> StreamLayout {
    let mut sem_totals = HashMap::new();
    let mut gaps_before: Vec<GapSpec> = Vec::new();
    let mut cur_pads: Vec<PaddingBlockSpec> = Vec::new();
    let mut rr_decoy_count = 5usize;

    for b in blocks {
        let tag = b.tag;
        if is_known_tag(tag) {
            sem_totals.insert(tag, b.total);
            gaps_before.push(GapSpec::Blocks(std::mem::take(&mut cur_pads)));
            if tag == TAG_RETURN_REQUEST {
                rr_decoy_count = b.value_len.saturating_sub(24) / 8;
            }
        } else {
            cur_pads.push(PaddingBlockSpec {
                total: b.total,
                vlen: b.value_len,
                tag: None,
            });
        }
    }

    StreamLayout {
        semantic_totals: sem_totals,
        gaps_before,
        tail_gap: GapSpec::Blocks(cur_pads),
        return_request_decoy_count: rr_decoy_count,
        include_segment2: true,
        truncate_to_bytes: None,
        raw_gap_fill_byte: None,
    }
}

fn json_u64(v: &serde_json::Value, what: &str) -> Result<u64, String> {
    v.as_u64()
        .ok_or_else(|| format!("missing or non-integer JSON field `{what}`"))
}

fn json_tag(v: &serde_json::Value) -> Result<u64, String> {
    if let Some(s) = v.as_str() {
        let s = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s);
        u64::from_str_radix(s, 16)
            .map_err(|e| format!("invalid hex tag string `{v}`: {e}"))
    } else if let Some(n) = v.as_u64() {
        Ok(n)
    } else {
        Err("tag must be a hex string or unsigned integer".to_string())
    }
}

/// Build a `StreamLayout` from a sparse dump JSON description (mirrors
/// Python `extract_layout_from_sparse_dump_json`).
pub fn extract_layout_from_sparse_dump_json(
    dump_doc: &serde_json::Value,
) -> Result<StreamLayout, String> {
    let entries = dump_doc
        .get("blocks")
        .and_then(|b| b.as_array())
        .ok_or_else(|| "dump JSON missing `blocks` array".to_string())?;
    let total_bytes = json_u64(
        dump_doc
            .get("total_bytes")
            .ok_or_else(|| "dump JSON missing `total_bytes`".to_string())?,
        "total_bytes",
    )? as usize;

    let mut sem_totals = HashMap::new();
    let mut gaps_before: Vec<GapSpec> = Vec::new();
    let mut pending_gap = 0usize;
    let mut rr_decoy_count = 5usize;

    for entry in entries {
        let kind = entry
            .get("kind")
            .and_then(|k| k.as_str())
            .ok_or_else(|| "block entry missing `kind`".to_string())?;
        if kind == "padding_gap_uncaptured" {
            let length = json_u64(
                entry
                    .get("length")
                    .ok_or_else(|| "gap entry missing `length`".to_string())?,
                "length",
            )? as usize;
            pending_gap = pending_gap
                .checked_add(length)
                .ok_or_else(|| "padding gap length overflow".to_string())?;
        } else {
            let tag = json_tag(
                entry
                    .get("tag")
                    .ok_or_else(|| "block entry missing `tag`".to_string())?,
            )?;
            let total = json_u64(
                entry
                    .get("total")
                    .ok_or_else(|| "block entry missing `total`".to_string())?,
                "total",
            )? as usize;
            let vlen = json_u64(
                entry
                    .get("vlen")
                    .ok_or_else(|| "block entry missing `vlen`".to_string())?,
                "vlen",
            )? as usize;
            sem_totals.insert(tag, total);
            gaps_before.push(GapSpec::Raw(pending_gap));
            pending_gap = 0;
            if tag == TAG_RETURN_REQUEST {
                rr_decoy_count = vlen.saturating_sub(24) / 8;
            }
        }
    }

    Ok(StreamLayout {
        semantic_totals: sem_totals,
        gaps_before,
        tail_gap: GapSpec::Raw(pending_gap),
        return_request_decoy_count: rr_decoy_count,
        include_segment2: false,
        truncate_to_bytes: Some(total_bytes),
        raw_gap_fill_byte: Some(0xFC),
    })
}

/// Pack one 16-byte-aligned TLLV block with random tail padding.
///
/// `min_total` behaves like Python's keyword `min_total=0`; pass `None` for 0.
pub fn pack_tllv_block(
    tag: u64,
    value: &[u8],
    rng: &mut dyn RngLike,
    min_total: Option<usize>,
) -> Result<Vec<u8>, String> {
    let raw = value;
    let vlen = raw.len();
    let base_total = if vlen > 0 {
        vlen.div_ceil(16) * 16
    } else {
        16
    };
    let min_total = min_total.unwrap_or(0);
    let mut total = base_total.max(min_total);
    if !total.is_multiple_of(16) {
        total = total.div_ceil(16) * 16;
    }
    if total < vlen {
        return Err(format!("total={total} < vlen={vlen}"));
    }
    if total > u32::MAX as usize || vlen > u32::MAX as usize {
        return Err(format!(
            "length does not fit in u32 (total={total}, vlen={vlen})"
        ));
    }
    let pad_len = total - vlen;
    let pad = if pad_len > 0 {
        rng.randbytes(pad_len)
    } else {
        Vec::new()
    };
    if pad.len() != pad_len {
        return Err(format!(
            "RNG returned {} bytes, expected {pad_len}",
            pad.len()
        ));
    }
    let mut out = Vec::with_capacity(16 + total);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(vlen as u32).to_be_bytes());
    out.extend_from_slice(raw);
    out.extend_from_slice(&pad);
    Ok(out)
}

/// Human-readable one-line-per-block description of a parsed stream.
pub fn describe_tllv_stream(blocks: &[TllvBlock]) -> String {
    let mut out = String::new();
    for b in blocks {
        out.push_str(&format!(
            "#{:02} @{:#06x} 0x{:016x} {} semantic={} total={} vlen={}\n",
            b.index, b.offset, b.tag, b.name, b.semantic, b.total, b.value_len
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kotone::rng::{FixedByteRng, PyRandom};
    use sha2::{Digest, Sha256};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        hex(&h.finalize())
    }

    fn build_seed123(key_uri: &str, include_segment2: bool) -> Vec<u8> {
        let mut rng = PyRandom::new(123);
        let mut spec = TllvSpec::new(key_uri, 42, 0x1122_3344_5566_7788, 1_700_000_000);
        spec.include_segment2 = include_segment2;
        build_tllv_stream(&spec, &mut rng).unwrap()
    }

    #[test]
    fn tag_names_and_known_set() {
        assert_eq!(tag_name(TAG_SECURITY_LEVEL_REPORT), "SecurityLevelReport");
        assert_eq!(tag_name(TAG_R2), "R2");
        assert_eq!(tag_name(TAG_APPLE_SILICON_CHIP_ID), "AppleSiliconChipId");
        assert_eq!(tag_name(0x1234), "PaddingDecoy");
        assert_eq!(ALL_SEMANTIC_TAGS.len(), 19);
        assert_eq!(SEGMENT1_TAGS.len(), 16);
        assert_eq!(SEGMENT2_TAGS.len(), 3);
        assert_eq!(EXTENDED_TAGS.len(), 10);
        assert_eq!(TAG_SUPPORTED_KEY_FORMAT_UNUSED, TAG_SUPPORTED_KEY_FORMATS);
        assert!(is_known_tag(TAG_RETURN_REQUEST));
        assert!(!is_known_tag(TAG_SUPPORTED_KEY_FORMATS));
        assert_eq!(known_tag_set().len(), 19);
        assert_eq!(KNOWN_TAG_SET.len(), 19);
    }

    #[test]
    fn roundtrip_and_semantic_order() {
        let data = build_seed123("skd://example.invalid/p42/c7", true);
        assert_eq!(
            sha256_hex(&data),
            "2460f01db55610fe6f9db33a76ebc8e81ee775e6896b273091b7b28c049894e7"
        );
        assert_eq!(data.len(), 5392);
        let blocks = parse_tllv_stream(&data).unwrap();
        assert_eq!(blocks.len(), 46);
        let semantic: Vec<&TllvBlock> = blocks.iter().filter(|b| b.semantic).collect();
        assert_eq!(semantic.len(), 19);
        let tags: Vec<u64> = semantic.iter().map(|b| b.tag).collect();
        assert_eq!(tags, ALL_SEMANTIC_TAGS.to_vec());
        assert_eq!(blocks[0].name, "SecurityLevelReport");
        assert_eq!(blocks[0].tag, TAG_SECURITY_LEVEL_REPORT);
        assert_eq!(blocks[0].total, 176);
        assert_eq!(blocks[0].value_len, 20);
        assert_eq!(blocks[0].value.as_slice(), &CONST_SECURITY_LEVEL_REPORT[..]);
        assert_eq!(blocks[0].value.len() + blocks[0].padding.len(), blocks[0].total);
        assert_eq!(blocks[0].tag_hex(), "0xb18ee16ea50f6c02");
        assert_eq!(blocks[0].raw_bytes().len(), 16 + blocks[0].total);
        assert!(describe_tllv_stream(&blocks).lines().count() == 46);
    }

    #[test]
    fn layout_invariants() {
        let data = build_seed123("skd://abc/def", true);
        let mut off = 0usize;
        for b in parse_tllv_stream(&data).unwrap() {
            assert_eq!(b.offset, off);
            assert_eq!(b.total % 16, 0);
            assert!(b.value_len <= b.total);
            assert_eq!(b.value.len(), b.value_len);
            off += 16 + b.total;
        }
        assert_eq!(off, data.len());
    }

    #[test]
    fn deterministic_with_fixed_rng() {
        let mut rng_a = FixedByteRng::new(0x5A);
        let mut spec_a = TllvSpec::new("skd://k", 1, 2, 3);
        spec_a.adam_id = 1;
        let a = build_tllv_stream(&spec_a, &mut rng_a).unwrap();
        let mut rng_b = FixedByteRng::new(0x5A);
        let b = build_tllv_stream(&spec_a, &mut rng_b).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 6336);
        assert_eq!(
            sha256_hex(&a),
            "8a782225364abed479636e784981fd7452db12ba9f2e2fcdebca564dca2ac0c8"
        );
        let blocks = parse_tllv_stream(&a).unwrap();
        assert_eq!(blocks.len(), 48);
        // Every padding/random byte comes from the fixed 0x5A source.
        let asset = blocks
            .iter()
            .find(|b| b.tag == TAG_ASSET_ID)
            .expect("asset block");
        assert_eq!(asset.value, b"skd://k".to_vec());
        assert!(asset.padding.iter().all(|&x| x == 0x5A));
    }

    #[test]
    fn segment1_only() {
        let data = build_seed123("skd://example.invalid/p42/c7", false);
        assert_eq!(
            sha256_hex(&data),
            "b4ad3ff6c5a741921ab6421b1c08d9d9a2564c54b07e4a0310e6d32838717fde"
        );
        let blocks = parse_tllv_stream(&data).unwrap();
        assert_eq!(blocks.iter().filter(|b| b.semantic).count(), 16);
        assert!(blocks.iter().all(|b| !SEGMENT2_TAGS.contains(&b.tag)));
    }

    #[test]
    fn media_playback_state_layout() {
        let data = build_seed123("skd://q", true);
        let blocks = parse_tllv_stream(&data).unwrap();
        let mps = blocks
            .iter()
            .find(|b| b.tag == TAG_MEDIA_PLAYBACK_STATE)
            .expect("MediaPlaybackState");
        let now = u32::from_be_bytes(mps.value[0..4].try_into().unwrap());
        let state = u32::from_be_bytes(mps.value[4..8].try_into().unwrap());
        let movie = u64::from_be_bytes(mps.value[8..16].try_into().unwrap());
        assert_eq!(now, 1_700_000_000);
        assert_eq!(state, CONST_PLAYBACK_STATE_READY_TO_START);
        assert_eq!(movie, 0x1122_3344_5566_7788);
    }

    #[test]
    fn explicit_bodies_and_playback_state_are_embedded() {
        let ext = vec![0x11u8; 80];
        let r1_int = vec![0x22u8; 16];
        let r1 = vec![0x33u8; 112];
        let r2 = vec![0x44u8; 21];
        let layout = StreamLayout {
            return_request_decoy_count: 2,
            ..Default::default()
        };
        let mut spec = TllvSpec::new("skd://custom", 7, 0x0102_0304_0506_0708, 1234);
        spec.layout = Some(&layout);
        spec.return_request_decoy_count = 2;
        spec.ext_device_auth_body = Some(&ext);
        spec.session_key_r1_integrity = Some(&r1_int);
        spec.session_key_r1 = Some(&r1);
        spec.r2 = Some(&r2);
        spec.playback_state = CONST_PLAYBACK_STATE_UNREGISTERED;
        let mut rng = PyRandom::new(5);
        let data = build_tllv_stream(&spec, &mut rng).unwrap();
        let blocks = parse_tllv_stream(&data).unwrap();
        let get = |tag: u64| {
            blocks
                .iter()
                .find(|b| b.tag == tag)
                .unwrap_or_else(|| panic!("missing tag 0x{tag:016x}"))
        };
        assert_eq!(get(TAG_ASSET_ID).value, b"skd://custom".to_vec());
        assert_eq!(
            &get(TAG_EXT_DEVICE_AUTH_BLOCK).value[..8],
            &CONST_EXT_DEVICE_AUTH_HEADER[..]
        );
        assert_eq!(&get(TAG_EXT_DEVICE_AUTH_BLOCK).value[8..], ext.as_slice());
        assert_eq!(&get(TAG_SESSION_KEY_R1_INTEGRITY).value, &r1_int);
        assert_eq!(&get(TAG_SESSION_KEY_R1).value, &r1);
        assert_eq!(&get(TAG_R2).value, &r2);
        let mps = &get(TAG_MEDIA_PLAYBACK_STATE).value;
        assert_eq!(u32::from_be_bytes(mps[0..4].try_into().unwrap()), 1234);
        assert_eq!(
            u32::from_be_bytes(mps[4..8].try_into().unwrap()),
            CONST_PLAYBACK_STATE_UNREGISTERED
        );
        assert_eq!(
            u64::from_be_bytes(mps[8..16].try_into().unwrap()),
            0x0102_0304_0506_0708
        );
        let rr = &get(TAG_RETURN_REQUEST);
        assert_eq!(rr.value_len, 24 + 2 * 8);
        assert!(rr.value.starts_with(&CONST_RETURN_REQUEST_FIXED_TAGS[..]));
    }

    #[test]
    fn invalid_optional_body_lengths_error() {
        let bad = vec![0u8; 79];
        let mut spec = TllvSpec::new("skd://k", 0, 0, 0);
        spec.ext_device_auth_body = Some(&bad);
        let mut rng = FixedByteRng::new(0);
        let err = build_tllv_stream(&spec, &mut rng).unwrap_err();
        assert!(err.contains("ext_device_auth_body must be 80 bytes"), "{err}");

        let bad_r1 = vec![0u8; 111];
        let mut spec = TllvSpec::new("skd://k", 0, 0, 0);
        spec.session_key_r1 = Some(&bad_r1);
        let mut rng = FixedByteRng::new(0);
        let err = build_tllv_stream(&spec, &mut rng).unwrap_err();
        assert!(err.contains("session_key_r1 must be 112 bytes"), "{err}");

        let bad_r2 = vec![0u8; 20];
        let mut spec = TllvSpec::new("skd://k", 0, 0, 0);
        spec.r2 = Some(&bad_r2);
        let mut rng = FixedByteRng::new(0);
        let err = build_tllv_stream(&spec, &mut rng).unwrap_err();
        assert!(err.contains("r2 must be 21 bytes"), "{err}");
    }

    #[test]
    fn custom_layout_raw_gap_truncate_and_fill_byte() {
        let mut layout = StreamLayout::default();
        // Fixed totals for every semantic tag so padding draws are deterministic.
        for &tag in ALL_SEMANTIC_TAGS {
            layout.semantic_totals.insert(tag, 128);
        }
        layout.gaps_before = vec![GapSpec::Blocks(Vec::new()), GapSpec::Raw(4)];
        layout.gaps_before.resize(ALL_SEMANTIC_TAGS.len(), GapSpec::Blocks(Vec::new()));
        layout.tail_gap = GapSpec::Blocks(Vec::new());
        layout.raw_gap_fill_byte = Some(0xFC);
        let data = {
            let mut spec = TllvSpec::new("skd://raw", 0, 0, 0);
            spec.layout = Some(&layout);
            let mut rng = FixedByteRng::new(0xAA);
            build_tllv_stream(&spec, &mut rng).unwrap()
        };
        // First block: 16-byte header + 128-byte total = 144 bytes.
        assert_eq!(&data[144..148], &[0xFCu8; 4][..]);
        let first = &parse_tllv_stream(&data[..144]).unwrap()[0];
        assert_eq!(first.tag, TAG_SECURITY_LEVEL_REPORT);
        assert_eq!(first.total, 128);

        // Raw gap breaks parsing of the whole stream, matching Python.
        assert!(parse_tllv_stream(&data).is_err());

        // Truncating to exactly the first block yields a parseable prefix.
        layout.truncate_to_bytes = Some(144);
        let truncated = {
            let mut spec = TllvSpec::new("skd://raw", 0, 0, 0);
            spec.layout = Some(&layout);
            let mut rng = FixedByteRng::new(0xAA);
            build_tllv_stream(&spec, &mut rng).unwrap()
        };
        assert_eq!(truncated.len(), 144);
        assert_eq!(parse_tllv_stream(&truncated).unwrap().len(), 1);

        // Invalid semantic total (< vlen or unaligned) is rejected.
        layout.truncate_to_bytes = None;
        layout.semantic_totals.insert(TAG_SECURITY_LEVEL_REPORT, 12);
        {
            let mut spec = TllvSpec::new("skd://raw", 0, 0, 0);
            spec.layout = Some(&layout);
            let mut rng = FixedByteRng::new(0xAA);
            assert!(build_tllv_stream(&spec, &mut rng).is_err());
        }
        layout.semantic_totals.insert(TAG_SECURITY_LEVEL_REPORT, 17);
        {
            let mut spec = TllvSpec::new("skd://raw", 0, 0, 0);
            spec.layout = Some(&layout);
            let mut rng = FixedByteRng::new(0xAA);
            let err = build_tllv_stream(&spec, &mut rng).unwrap_err();
            assert!(err.contains("not a multiple of 16"), "{err}");
        }
    }

    #[test]
    fn explicit_blocks_layout_with_explicit_tag() {
        let mut layout = StreamLayout::default();
        for &tag in ALL_SEMANTIC_TAGS {
            layout.semantic_totals.insert(tag, 128);
        }
        layout.gaps_before = vec![
            GapSpec::Blocks(vec![]),
            GapSpec::Blocks(vec![PaddingBlockSpec {
                total: 32,
                vlen: 5,
                tag: Some(0x1122_3344_5566_7788),
            }]),
        ];
        layout.gaps_before.resize(ALL_SEMANTIC_TAGS.len(), GapSpec::Blocks(vec![]));
        layout.tail_gap = GapSpec::Blocks(vec![]);
        let mut spec = TllvSpec::new("skd://k", 0, 0, 0);
        spec.layout = Some(&layout);
        let mut rng = FixedByteRng::new(0xBB);
        let data = build_tllv_stream(&spec, &mut rng).unwrap();
        let blocks = parse_tllv_stream(&data).unwrap();
        assert_eq!(blocks[1].tag, 0x1122_3344_5566_7788);
        assert!(!blocks[1].semantic);
        assert_eq!(blocks[1].name, "PaddingDecoy");
        assert_eq!(blocks[1].total, 32);
        assert_eq!(blocks[1].value_len, 5);
        assert_eq!(blocks[1].value, vec![0xBB; 5]);
    }

    #[test]
    fn pack_tllv_block_semantics() {
        let mut rng = FixedByteRng::new(0xAA);
        let block = pack_tllv_block(1, &[0x11; 17], &mut rng, None).unwrap();
        assert_eq!(block.len(), 16 + 32);
        let total = u32::from_be_bytes(block[8..12].try_into().unwrap()) as usize;
        let vlen = u32::from_be_bytes(block[12..16].try_into().unwrap()) as usize;
        assert_eq!((total, vlen), (32, 17));
        assert_eq!(&block[16 + 17..], &[0xAAu8; 15][..]);

        let mut rng = FixedByteRng::new(0xAA);
        let block = pack_tllv_block(2, &[0x11; 17], &mut rng, Some(48)).unwrap();
        assert_eq!(block.len(), 16 + 48);
        assert_eq!(&block[16 + 17..], &[0xAAu8; 31][..]);

        // Aligned value with min_total=None gets no padding.
        let mut rng = FixedByteRng::new(0xAA);
        let block = pack_tllv_block(3, &[0x22; 16], &mut rng, None).unwrap();
        assert_eq!(block.len(), 16 + 16);
        let total = u32::from_be_bytes(block[8..12].try_into().unwrap()) as usize;
        assert_eq!(total, 16);

        // Empty value gets a minimum total of 16.
        let mut rng = FixedByteRng::new(0xAA);
        let block = pack_tllv_block(4, &[], &mut rng, None).unwrap();
        assert_eq!(block.len(), 32);
        let total = u32::from_be_bytes(block[8..12].try_into().unwrap()) as usize;
        assert_eq!(total, 16);

        // Unaligned min_total rounds up to the next 16-byte multiple.
        let mut rng = FixedByteRng::new(0xAA);
        let block = pack_tllv_block(5, &[0x33; 4], &mut rng, Some(17)).unwrap();
        let total = u32::from_be_bytes(block[8..12].try_into().unwrap()) as usize;
        assert_eq!(total, 32);
    }

    #[test]
    fn parse_errors_and_empty_input() {
        assert!(parse_tllv_stream(&[]).unwrap().is_empty());
        let err = parse_tllv_stream(&[0u8; 10]).unwrap_err();
        assert_eq!(err, "Truncated TLLV header at offset 0");

        let mut bad_total = Vec::new();
        bad_total.extend_from_slice(&1u64.to_be_bytes());
        bad_total.extend_from_slice(&17u32.to_be_bytes());
        bad_total.extend_from_slice(&0u32.to_be_bytes());
        bad_total.extend_from_slice(&[0u8; 17]);
        let err = parse_tllv_stream(&bad_total).unwrap_err();
        assert!(err.starts_with("Invalid TLLV at offset 0"), "{err}");

        let mut short_total = Vec::new();
        short_total.extend_from_slice(&1u64.to_be_bytes());
        short_total.extend_from_slice(&16u32.to_be_bytes());
        short_total.extend_from_slice(&20u32.to_be_bytes());
        short_total.extend_from_slice(&[0u8; 16]);
        let err = parse_tllv_stream(&short_total).unwrap_err();
        assert!(err.contains("total=16, vlen=20"), "{err}");

        let mut truncated_body = Vec::new();
        truncated_body.extend_from_slice(&1u64.to_be_bytes());
        truncated_body.extend_from_slice(&32u32.to_be_bytes());
        truncated_body.extend_from_slice(&4u32.to_be_bytes());
        truncated_body.extend_from_slice(&[0u8; 16]);
        let err = parse_tllv_stream(&truncated_body).unwrap_err();
        assert!(err.starts_with("Invalid TLLV at offset 0"), "{err}");
    }

    #[test]
    fn deterministic_value_ranges_match_reference() {
        assert_eq!(
            deterministic_value_ranges(TAG_SECURITY_LEVEL_REPORT, 20),
            vec![(0, 20, "constant")]
        );
        assert_eq!(
            deterministic_value_ranges(TAG_ASSET_ID, 12),
            vec![(0, 12, "input:keyUri")]
        );
        assert_eq!(
            deterministic_value_ranges(TAG_EXT_DEVICE_AUTH_BLOCK, 88),
            vec![(0, 8, "constant:header")]
        );
        assert_eq!(
            deterministic_value_ranges(TAG_RETURN_REQUEST, 64),
            vec![(0, 24, "constant:fixed_3_tags")]
        );
        assert_eq!(
            deterministic_value_ranges(TAG_MEDIA_PLAYBACK_STATE, 16),
            vec![
                (0, 4, "time:now_u32"),
                (4, 8, "constant:state_word"),
                (8, 16, "input:movieId_u64"),
            ]
        );
        assert_eq!(
            deterministic_value_ranges(TAG_OFFLINE_SYNC, 40),
            vec![(0, 4, "constant:version_0")]
        );
        assert!(deterministic_value_ranges(TAG_R2, 21).is_empty());
        assert!(deterministic_value_ranges(0x1234, 16).is_empty());
    }

    #[test]
    fn extract_layout_from_full_blocks_matches_parsed_geometry() {
        let data = build_seed123("skd://example.invalid/p42/c7", true);
        let blocks = parse_tllv_stream(&data).unwrap();
        let layout = extract_layout_from_full_blocks(&blocks);
        assert_eq!(layout.semantic_totals.len(), 19);
        assert_eq!(layout.gaps_before.len(), 19);
        assert_eq!(layout.return_request_decoy_count, 5);
        assert!(layout.include_segment2);
        assert_eq!(layout.truncate_to_bytes, None);
        assert_eq!(layout.raw_gap_fill_byte, None);
        for b in blocks.iter().filter(|b| b.semantic) {
            assert_eq!(layout.semantic_totals.get(&b.tag), Some(&b.total));
        }
        match &layout.tail_gap {
            GapSpec::Blocks(specs) => {
                let tail_blocks: Vec<&TllvBlock> = blocks
                    .iter()
                    .rev()
                    .take_while(|b| !b.semantic)
                    .collect();
                assert_eq!(specs.len(), tail_blocks.len());
                for (spec, b) in specs.iter().rev().zip(tail_blocks.iter()) {
                    assert_eq!(spec.total, b.total);
                    assert_eq!(spec.vlen, b.value_len);
                    assert_eq!(spec.tag, None);
                }
            }
            GapSpec::Raw(_) => panic!("expected block tail gap"),
        }
    }

    #[test]
    fn extract_layout_from_sparse_dump_json_matches_reference() {
        let doc: serde_json::Value = serde_json::json!({
            "total_bytes": 1234,
            "blocks": [
                {"kind": "padding_gap_uncaptured", "length": 16},
                {"kind": "block", "tag": "0xb18ee16ea50f6c02", "total": 64, "vlen": 20},
                {"kind": "padding_gap_uncaptured", "length": 32},
                {"kind": "block", "tag": "19f9d4e5ab7609cb", "total": 112, "vlen": 64}
            ]
        });
        let layout = extract_layout_from_sparse_dump_json(&doc).unwrap();
        assert_eq!(layout.semantic_totals.len(), 2);
        assert_eq!(layout.semantic_totals.get(&TAG_SECURITY_LEVEL_REPORT), Some(&64));
        assert_eq!(layout.semantic_totals.get(&TAG_RETURN_REQUEST), Some(&112));
        assert_eq!(
            layout.gaps_before,
            vec![GapSpec::Raw(16), GapSpec::Raw(32)]
        );
        assert_eq!(layout.tail_gap, GapSpec::Raw(0));
        assert_eq!(layout.return_request_decoy_count, 5);
        assert!(!layout.include_segment2);
        assert_eq!(layout.truncate_to_bytes, Some(1234));
        assert_eq!(layout.raw_gap_fill_byte, Some(0xFC));

        assert!(extract_layout_from_sparse_dump_json(&serde_json::json!({})).is_err());
        assert!(extract_layout_from_sparse_dump_json(&serde_json::json!({
            "total_bytes": 1,
            "blocks": [{"kind": "block", "tag": "zz", "total": 16, "vlen": 0}]
        }))
        .is_err());
    }

    #[test]
    fn layout_default_and_gap_conversions() {
        let layout = StreamLayout::default();
        assert_eq!(layout.return_request_decoy_count, 5);
        assert!(layout.include_segment2);
        assert_eq!(layout.tail_gap, GapSpec::Blocks(vec![]));
        assert_eq!(GapSpec::from(12usize), GapSpec::Raw(12));
        let spec = PaddingBlockSpec {
            total: 32,
            vlen: 3,
            tag: None,
        };
        assert_eq!(GapSpec::from(vec![spec.clone()]), GapSpec::Blocks(vec![spec]));
    }
}


