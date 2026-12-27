//! Configurable SPC TLLV options, client presets, and offline TLLV stream alignment.
//!
//! Mirrors `kotone/options.py`. The struct carries every option from the
//! reference `SpcTllvOptions` dataclass; all encoders validate lengths and
//! numeric ranges and return `Result<_, String>` where the Python reference can
//! raise `ValueError`.

use std::collections::{BTreeMap, HashSet};

use serde_json::{json, Value};

use crate::kotone::device_auth::{self, MacosDeviceIdentity};
use crate::kotone::rng::{OsRng, PyRandom, RngLike};
use crate::kotone::tllv::{self, TllvBlock, TllvSpec};

/// Override blocks keyed by anchor tag, and the blocks to insert under each.
pub type TllvInsertions = BTreeMap<u64, Vec<(u64, Vec<u8>)>>;

/// Version UUID prefix of the SPC v3 `SK_R1_v3` block.
pub const SKR1_V3_VERSION_UUID: [u8; 16] = [
    0x6d, 0xe8, 0x4b, 0x4d, 0xcb, 0xe4, 0x28, 0xb1, 0xc3, 0xd5, 0xa6, 0xcc, 0x0d, 0xcf, 0xaa,
    0x34,
];
pub const SKR1_V3_MAX_LEN: usize = 256;
pub const SKR1_V3_STD_LEN: usize = 96;
pub const R2_V3_MAX_LEN: usize = 64;
pub const R2_V3_STD_LEN: usize = 21;

pub const MACOS_PROTOCOL_VERSIONS_SUPPORTED: [u64; 3] = [1, 2, 4];
pub const MACOS_DEVICE_IDENTITY_LEN: usize = device_auth::MACOS_DEVICE_IDENTITY_LEN;
pub const MACOS_PLATFORM_EXT_LEN: usize = 8;
pub const APPLE_SILICON_CHIP_ID_LEN: usize = 28;

pub const SECURITY_LEVEL_AUDIO: u64 = 0x17D9_9D57_4EED_567D;
pub const SECURITY_LEVEL_BASELINE: u64 = 0x32F0_0049_66A5_C4F8;
pub const SECURITY_LEVEL_MAIN: u64 = 0x4E7F_D924_21D5_88B4;

pub const CAPABILITIES_BASELINE: u64 = 0x5F;
pub const CAPABILITIES_MAIN: u64 = 0x7F;

pub const DEVICE_TYPE_ANDROID: u64 = 0x61F5_68A4_799C_EF9B;
pub const DEVICE_TYPE_MAC: u64 = 0x358C_41B1_EC78_F599;
pub const DEVICE_TYPE_IOS: u64 = 0x8551_FD5E_31F4_79B3;
pub const DEVICE_TYPE_TV: u64 = 0xC150_0767_C86C_1FAE;
pub const DEVICE_TYPE_WINDOWS: u64 = 0xFFFF_FFFF_F183_2AC9;

pub const KEY_FORMAT_V1_ENCRYPTED_CK: u64 = 0x58B3_8165_AF0E_3D5A;
pub const KEY_FORMAT_EXTENDED_ALT: u64 = 0xC548_FE97_476B_5220;
pub const KEY_FORMAT_VIDEO_EXTENDED: u64 = 0x657F_8B8D_A628_EF83;
pub const DEFAULT_SUPPORTED_KEY_FORMATS: [u64; 3] = [
    KEY_FORMAT_V1_ENCRYPTED_CK,
    KEY_FORMAT_EXTENDED_ALT,
    KEY_FORMAT_VIDEO_EXTENDED,
];
pub const MACOS_SUPPORTED_KEY_FORMATS: [u64; 3] = DEFAULT_SUPPORTED_KEY_FORMATS;

pub const KEY_FORMAT_V1_ENCRYPTED_CK_WINDOWS: u64 = 0xFFFF_FFFF_AF0E_3D5A;
pub const KEY_FORMAT_EXTENDED_ALT_WINDOWS: u64 = 0x0000_0000_476B_5220;
pub const KEY_FORMAT_VIDEO_EXTENDED_WINDOWS: u64 = 0xFFFF_FFFF_A628_EF83;
pub const WINDOWS_SUPPORTED_KEY_FORMATS: [u64; 3] = [
    KEY_FORMAT_V1_ENCRYPTED_CK_WINDOWS,
    KEY_FORMAT_EXTENDED_ALT_WINDOWS,
    KEY_FORMAT_VIDEO_EXTENDED_WINDOWS,
];
pub const WINDOWS_PROTOCOL_VERSIONS_SUPPORTED: [u64; 3] = [1, 2, 4];

pub const STREAMING_INDICATOR_DEFAULT: u64 = 0xABB0_256A_3184_3974;
pub const STREAMING_INDICATOR_ALT: u64 = 0xB25E_8ADB_EE01_F4D5;
pub const STREAMING_INDICATOR_AIRPLAY: u64 = STREAMING_INDICATOR_DEFAULT;
pub const STREAMING_INDICATOR_AV_ADAPTER: u64 = STREAMING_INDICATOR_ALT;
pub const WINDOWS_EXT_CONTEXT_MAGIC: u64 = 0x87E5_AC08;

/// Key generation constant used by the reference generator's default TLLV RNG.
const SEED_TLLV: u64 = 0x544C_4C56;
/// Domain constant used by [`transform_tllv_stream`] when seeded.
const SEED_OPTIONS: u64 = 0x1357_2468;

/// Override tag order matching Python dict insertion order in `to_overrides`.
const OVERRIDE_TAG_ORDER: [u64; 7] = [
    tllv::TAG_SECURITY_LEVEL_REPORT,
    tllv::TAG_CLIENT_CAPABILITIES,
    tllv::TAG_PROTOCOL_VERSION_USED,
    tllv::TAG_PROTOCOL_VERSIONS_SUPPORTED,
    tllv::TAG_DEVICE_INFO,
    tllv::TAG_STREAMING_INDICATOR,
    tllv::TAG_EXT_DEVICE_AUTH_BLOCK,
];

/// Anchor tag order matching Python dict insertion order in `to_insertions`.
const INSERTION_ANCHOR_ORDER: [u64; 4] = [
    tllv::TAG_SECURITY_LEVEL_REPORT,
    tllv::TAG_OFFLINE_SYNC,
    tllv::TAG_DEVICE_INFO,
    tllv::TAG_R2,
];

/// Configurable SPC TLLV field alignment options matching reference clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpcTllvOptions {
    pub security_level: u64,
    pub security_level_kdl: u64,
    pub capabilities_low: u64,
    pub capabilities_high: u64,
    pub protocol_version_used: u64,
    pub protocol_versions_supported: Vec<u64>,
    pub supported_key_formats: Option<Vec<u64>>,
    pub device_type: Option<u64>,
    pub device_os_version: u64,
    pub device_class: u64,
    pub kext_deny_list_version: Option<u64>,
    pub streaming_indicator: Option<u64>,
    pub windows_ext_flags: Option<u64>,
    pub windows_ext_context: Option<Vec<u8>>,
    pub ext_device_auth: Option<Vec<u8>>,
    pub device_identity: Option<Vec<u8>>,
    pub r2_v3: Option<Vec<u8>>,
    pub sk_r1_v3: Option<Vec<u8>>,
    pub macos_platform_ext: Option<Vec<u8>>,
    pub apple_silicon_attestation: Option<Vec<u8>>,
    pub apple_silicon_chip_id: Option<Vec<u8>>,
}

impl Default for SpcTllvOptions {
    fn default() -> Self {
        Self {
            security_level: SECURITY_LEVEL_MAIN,
            security_level_kdl: 0,
            capabilities_low: CAPABILITIES_MAIN,
            capabilities_high: 0,
            protocol_version_used: 1,
            protocol_versions_supported: vec![1, 2],
            supported_key_formats: Some(DEFAULT_SUPPORTED_KEY_FORMATS.to_vec()),
            device_type: None,
            device_os_version: 0x000F_0000,
            device_class: 1,
            kext_deny_list_version: None,
            streaming_indicator: None,
            windows_ext_flags: None,
            windows_ext_context: None,
            ext_device_auth: None,
            device_identity: None,
            r2_v3: None,
            sk_r1_v3: None,
            macos_platform_ext: None,
            apple_silicon_attestation: None,
            apple_silicon_chip_id: None,
        }
    }
}

impl SpcTllvOptions {
    /// Return default options aligned with the reference macOS/Main client profile.
    pub fn reference_client() -> Self {
        Self {
            security_level: SECURITY_LEVEL_MAIN,
            capabilities_low: CAPABILITIES_MAIN,
            protocol_version_used: 1,
            protocol_versions_supported: vec![1, 2],
            supported_key_formats: Some(DEFAULT_SUPPORTED_KEY_FORMATS.to_vec()),
            device_type: Some(DEVICE_TYPE_MAC),
            ..Default::default()
        }
    }

    /// Return options aligned with the Windows desktop client SPC TLLV profile.
    pub fn windows_client() -> Self {
        Self {
            security_level: SECURITY_LEVEL_MAIN,
            security_level_kdl: 0,
            capabilities_low: CAPABILITIES_MAIN,
            capabilities_high: 0,
            protocol_version_used: 1,
            protocol_versions_supported: WINDOWS_PROTOCOL_VERSIONS_SUPPORTED.to_vec(),
            supported_key_formats: Some(WINDOWS_SUPPORTED_KEY_FORMATS.to_vec()),
            device_type: Some(DEVICE_TYPE_WINDOWS),
            device_os_version: 0,
            device_class: 1,
            streaming_indicator: None,
            windows_ext_flags: Some(0),
            ..Default::default()
        }
    }

    /// Windows Main/4K options paired with no extra v3 video fields
    /// (`protocol_version_used = 2`).
    pub fn windows_v3_video() -> Self {
        Self::windows_v3_video_with(2, None, None, None, None, None)
    }

    /// Windows Main/4K options paired with optional SPC v3 video fields.
    pub fn windows_v3_video_with(
        protocol_version_used: u64,
        ext_device_auth: Option<Vec<u8>>,
        device_identity: Option<Vec<u8>>,
        r2_v3: Option<Vec<u8>>,
        sk_r1_v3: Option<Vec<u8>>,
        windows_ext_context: Option<Vec<u8>>,
    ) -> Self {
        let mut opts = Self::windows_client();
        opts.protocol_version_used = protocol_version_used;
        opts.ext_device_auth = ext_device_auth;
        opts.device_identity = device_identity;
        opts.r2_v3 = r2_v3;
        opts.sk_r1_v3 = sk_r1_v3;
        opts.windows_ext_context = windows_ext_context;
        opts
    }

    /// Options aligned with the macOS desktop client SPC TLLV profile
    /// (`main = true`, `device_os_version = 0x001A0703`, `kext_deny_list_version = 0`,
    /// `protocol_version_used = 1`).
    pub fn macos_client() -> Self {
        Self::macos_client_with(
            true,
            0x001A_0703,
            Some(0),
            1,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    }

    /// macOS desktop client options with all Python keyword options explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn macos_client_with(
        main: bool,
        device_os_version: u64,
        kext_deny_list_version: Option<u64>,
        protocol_version_used: u64,
        ext_device_auth: Option<Vec<u8>>,
        device_identity: Option<Vec<u8>>,
        windows_ext_context: Option<Vec<u8>>,
        macos_platform_ext: Option<Vec<u8>>,
        apple_silicon_attestation: Option<Vec<u8>>,
        apple_silicon_chip_id: Option<Vec<u8>>,
        r2_v3: Option<Vec<u8>>,
        sk_r1_v3: Option<Vec<u8>>,
    ) -> Self {
        Self {
            security_level: if main {
                SECURITY_LEVEL_MAIN
            } else {
                SECURITY_LEVEL_BASELINE
            },
            security_level_kdl: 0,
            capabilities_low: if main {
                CAPABILITIES_MAIN
            } else {
                CAPABILITIES_BASELINE
            },
            capabilities_high: 0,
            protocol_version_used,
            protocol_versions_supported: MACOS_PROTOCOL_VERSIONS_SUPPORTED.to_vec(),
            supported_key_formats: Some(MACOS_SUPPORTED_KEY_FORMATS.to_vec()),
            device_type: Some(DEVICE_TYPE_MAC),
            device_os_version,
            device_class: 1,
            kext_deny_list_version,
            streaming_indicator: None,
            windows_ext_flags: None,
            windows_ext_context,
            ext_device_auth,
            device_identity,
            r2_v3,
            sk_r1_v3,
            macos_platform_ext,
            apple_silicon_attestation,
            apple_silicon_chip_id,
        }
    }

    /// macOS Main/4K options paired with no extra v3 video fields
    /// (`protocol_version_used = 2`).
    pub fn macos_v3_video() -> Self {
        let mut opts = Self::macos_client();
        opts.protocol_version_used = 2;
        opts
    }

    /// macOS Main/4K options paired with optional SPC v3 video fields.
    #[allow(clippy::too_many_arguments)]
    pub fn macos_v3_video_with(
        main: bool,
        device_os_version: u64,
        kext_deny_list_version: Option<u64>,
        protocol_version_used: u64,
        ext_device_auth: Option<Vec<u8>>,
        device_identity: Option<Vec<u8>>,
        windows_ext_context: Option<Vec<u8>>,
        macos_platform_ext: Option<Vec<u8>>,
        apple_silicon_attestation: Option<Vec<u8>>,
        apple_silicon_chip_id: Option<Vec<u8>>,
        r2_v3: Option<Vec<u8>>,
        sk_r1_v3: Option<Vec<u8>>,
    ) -> Self {
        Self::macos_client_with(
            main,
            device_os_version,
            kext_deny_list_version,
            protocol_version_used,
            ext_device_auth,
            device_identity,
            windows_ext_context,
            macos_platform_ext,
            apple_silicon_attestation,
            apple_silicon_chip_id,
            r2_v3,
            sk_r1_v3,
        )
    }

    /// Baseline options matching legacy kotone defaults.
    pub fn baseline() -> Self {
        Self {
            security_level: SECURITY_LEVEL_BASELINE,
            capabilities_low: CAPABILITIES_BASELINE,
            protocol_version_used: 1,
            protocol_versions_supported: vec![1],
            supported_key_formats: None,
            device_type: None,
            ..Default::default()
        }
    }
    /// Encode the 20-byte `SecurityLevelReport` (`0xb18ee16ea50f6c02`) TLLV value.
    pub fn encode_security_level_report(&self) -> Result<Vec<u8>, String> {
        let kdl = u32_of(self.security_level_kdl, "security_level_kdl")?;
        let mut out = Vec::with_capacity(20);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&self.security_level.to_be_bytes());
        out.extend_from_slice(&kdl.to_be_bytes());
        Ok(out)
    }

    /// Encode the 16-byte `Capabilities` (`0x9c02af3253c07fb2`) TLLV value.
    pub fn encode_capabilities(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&self.capabilities_high.to_be_bytes());
        out.extend_from_slice(&self.capabilities_low.to_be_bytes());
        Ok(out)
    }

    /// Encode the 4-byte `ProtocolVersionUsed` (`0x5d81bcbcc7f61703`) TLLV value.
    pub fn encode_protocol_version_used(&self) -> Result<Vec<u8>, String> {
        let version = self.protocol_version_used;
        if version == 0 {
            return Err("protocol_version_used must be positive (version=0)".to_string());
        }
        let v = u32_of(version, "protocol_version_used")?;
        Ok(v.to_be_bytes().to_vec())
    }

    /// Encode the `ProtocolVersionsSupported` (`0x67b8fb79ecce1a13`) TLLV value.
    pub fn encode_protocol_versions_supported(&self) -> Result<Vec<u8>, String> {
        if self.protocol_versions_supported.is_empty() {
            return Err("protocol_versions_supported must not be empty".to_string());
        }
        let mut out = Vec::with_capacity(self.protocol_versions_supported.len() * 4);
        for version in &self.protocol_versions_supported {
            let v = u32_of(*version, "protocol_versions_supported")?;
            out.extend_from_slice(&v.to_be_bytes());
        }
        Ok(out)
    }

    /// Encode the `SupportedKeyFormats` (`0x8d8e84fa6cc35eb7`) TLLV value,
    /// or `None` if omitted (matching Python's falsy check for `None`/empty).
    pub fn encode_supported_key_formats(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(formats) = self.supported_key_formats.as_ref() else {
            return Ok(None);
        };
        if formats.is_empty() {
            return Ok(None);
        }
        let count = u32::try_from(formats.len())
            .map_err(|_| format!("supported_key_formats too many entries: {}", formats.len()))?;
        let mut out = Vec::with_capacity(12 + formats.len() * 8);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        for tag in formats {
            out.extend_from_slice(&tag.to_be_bytes());
        }
        Ok(Some(out))
    }

    /// Encode the 16-byte `DeviceInfo` (`0xd43fc6abc596aae7`) TLLV value if configured.
    pub fn encode_device_info(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(device_type) = self.device_type else {
            return Ok(None);
        };
        let os_version = u32_of(self.device_os_version, "device_os_version")?;
        let device_class = u32_of(self.device_class, "device_class")?;
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&device_type.to_be_bytes());
        out.extend_from_slice(&os_version.to_be_bytes());
        out.extend_from_slice(&device_class.to_be_bytes());
        Ok(Some(out))
    }

    /// Encode the 4-byte `KextDenyList` (`0x70eca6573388e329`) TLLV value if configured.
    pub fn encode_kext_deny_list(&self) -> Result<Option<Vec<u8>>, String> {
        match self.kext_deny_list_version {
            Some(v) => Ok(Some(u32_of(v, "kext_deny_list_version")?.to_be_bytes().to_vec())),
            None => Ok(None),
        }
    }

    /// Encode the 8-byte `StreamingIndicator` (`0xabb0256a31843974`) TLLV value if configured.
    pub fn encode_streaming_indicator(&self) -> Result<Option<Vec<u8>>, String> {
        Ok(self.streaming_indicator.map(|v| v.to_be_bytes().to_vec()))
    }

    /// Encode the 4-byte Windows extension flags (`0xcde1413eb749a58c`) TLLV value if configured.
    pub fn encode_windows_ext_flags(&self) -> Result<Option<Vec<u8>>, String> {
        match self.windows_ext_flags {
            Some(v) => Ok(Some(u32_of(v, "windows_ext_flags")?.to_be_bytes().to_vec())),
            None => Ok(None),
        }
    }

    /// Encode the Windows extension context (`0xc7c67fdbaf10fb7e`) TLLV value
    /// using the default magic and no trailing bytes.
    pub fn encode_windows_ext_context_value(value_u64: u64) -> Vec<u8> {
        Self::encode_windows_ext_context_value_full(
            value_u64,
            WINDOWS_EXT_CONTEXT_MAGIC,
            0,
            &[],
        )
        .expect("default windows extension context fits in its wire fields")
    }

    /// Encode the Windows extension context value with explicit magic, reserved
    /// field, and trailing bytes.
    pub fn encode_windows_ext_context_value_full(
        value_u64: u64,
        magic: u64,
        reserved: u64,
        trailing: &[u8],
    ) -> Result<Vec<u8>, String> {
        let magic_u32 = u32_of(magic, "magic")?;
        let reserved_u32 = u32_of(reserved, "reserved")?;
        let tail_len =
            u32::try_from(trailing.len()).map_err(|_| "windows_ext_context trailing too long".to_string())?;
        let mut out = Vec::with_capacity(20 + trailing.len());
        out.extend_from_slice(&magic_u32.to_be_bytes());
        out.extend_from_slice(&reserved_u32.to_be_bytes());
        out.extend_from_slice(&value_u64.to_be_bytes());
        out.extend_from_slice(&tail_len.to_be_bytes());
        out.extend_from_slice(trailing);
        Ok(out)
    }

    /// Return the configured Windows extension context (`0xc7c67fdbaf10fb7e`) bytes if set.
    pub fn encode_windows_ext_context(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(raw) = self.windows_ext_context.as_ref() else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Err("windows_ext_context must not be empty when configured".to_string());
        }
        Ok(Some(raw.clone()))
    }
    /// Encode an `ExtDeviceAuthBlock` (`0x82c2a59e989cd817`) header + body payload.
    pub fn encode_ext_device_auth_value(body: &[u8], version: u32) -> Result<Vec<u8>, String> {
        device_auth::encode_ext_device_auth_value(body, version)
    }

    /// Return the configured `ExtDeviceAuthBlock` bytes if set.
    pub fn encode_ext_device_auth(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(raw) = self.ext_device_auth.as_ref() else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Err("ext_device_auth must not be empty when configured".to_string());
        }
        Ok(Some(raw.clone()))
    }

    /// Return the configured `DeviceIdentity` (`0x94c17cd676c69b59`) bytes if set.
    pub fn encode_device_identity(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(raw) = self.device_identity.as_ref() else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Err("device_identity must not be empty when configured".to_string());
        }
        Ok(Some(raw.clone()))
    }

    /// Encode the 36-byte compact macOS `DeviceIdentity` (`0x94c17cd676c69b59`) TLLV value.
    pub fn encode_macos_device_identity_value(
        platform_uuid: &[u8],
        version: u32,
        flags: u32,
        os_version: u32,
    ) -> Result<Vec<u8>, String> {
        device_auth::encode_macos_device_identity_value(platform_uuid, version, flags, os_version)
    }

    /// Parse a canonical `IOPlatformUUID` string and encode the 36-byte macOS
    /// `DeviceIdentity` value.
    pub fn encode_macos_device_identity_from_uuid(
        io_platform_uuid: &str,
        version: u32,
        flags: u32,
        os_version: u32,
    ) -> Result<Vec<u8>, String> {
        device_auth::encode_macos_device_identity_from_uuid(
            io_platform_uuid,
            version,
            flags,
            os_version,
        )
    }

    /// Decode a 36-byte compact macOS `DeviceIdentity` TLLV value.
    pub fn decode_macos_device_identity_value(raw: &[u8]) -> Result<MacosDeviceIdentity, String> {
        device_auth::decode_macos_device_identity_value(raw)
    }

    /// Return the configured 8-byte macOS platform extension
    /// (`0x44d4a37a8e2a749e`) bytes if set.
    pub fn encode_macos_platform_ext(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(raw) = self.macos_platform_ext.as_ref() else {
            return Ok(None);
        };
        if raw.len() != MACOS_PLATFORM_EXT_LEN {
            return Err(format!("macos_platform_ext must be {MACOS_PLATFORM_EXT_LEN} bytes"));
        }
        Ok(Some(raw.clone()))
    }

    /// Return the configured Apple Silicon attestation
    /// (`0x43efae046d5449a5`) bytes if set.
    pub fn encode_apple_silicon_attestation(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(raw) = self.apple_silicon_attestation.as_ref() else {
            return Ok(None);
        };
        if raw.is_empty() {
            return Err("apple_silicon_attestation must not be empty when configured".to_string());
        }
        Ok(Some(raw.clone()))
    }

    /// Return the configured 28-byte Apple Silicon chip identity
    /// (`0x756440e240499f70`) bytes if set.
    pub fn encode_apple_silicon_chip_id(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(raw) = self.apple_silicon_chip_id.as_ref() else {
            return Ok(None);
        };
        if raw.len() != APPLE_SILICON_CHIP_ID_LEN {
            return Err(format!("apple_silicon_chip_id must be {APPLE_SILICON_CHIP_ID_LEN} bytes"));
        }
        Ok(Some(raw.clone()))
    }

    /// Return the configured `R2_v3` (`0xdb30b89dcb5834b3`) bytes if set.
    pub fn encode_r2_v3(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(raw) = self.r2_v3.as_ref() else {
            return Ok(None);
        };
        if raw.is_empty() || raw.len() > R2_V3_MAX_LEN {
            return Err(format!(
                "r2_v3 length must be between 1 and {R2_V3_MAX_LEN} bytes (length={})",
                raw.len()
            ));
        }
        Ok(Some(raw.clone()))
    }

    /// Return the configured `SK_R1_v3` (`0x697af6213858562f`) bytes if set.
    pub fn encode_sk_r1_v3(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(raw) = self.sk_r1_v3.as_ref() else {
            return Ok(None);
        };
        if raw.is_empty() || raw.len() > SKR1_V3_MAX_LEN {
            return Err(format!(
                "sk_r1_v3 length must be between 1 and {SKR1_V3_MAX_LEN} bytes (length={})",
                raw.len()
            ));
        }
        Ok(Some(raw.clone()))
    }

    /// Build the tag-to-value mapping for all configured TLLV overrides.
    pub fn to_overrides(&self) -> Result<BTreeMap<u64, Vec<u8>>, String> {
        let mut overrides = BTreeMap::new();
        overrides.insert(tllv::TAG_SECURITY_LEVEL_REPORT, self.encode_security_level_report()?);
        overrides.insert(tllv::TAG_CLIENT_CAPABILITIES, self.encode_capabilities()?);
        overrides.insert(tllv::TAG_PROTOCOL_VERSION_USED, self.encode_protocol_version_used()?);
        overrides.insert(
            tllv::TAG_PROTOCOL_VERSIONS_SUPPORTED,
            self.encode_protocol_versions_supported()?,
        );
        if let Some(dev_info) = self.encode_device_info()? {
            overrides.insert(tllv::TAG_DEVICE_INFO, dev_info);
        }
        if let Some(streaming) = self.encode_streaming_indicator()? {
            overrides.insert(tllv::TAG_STREAMING_INDICATOR, streaming);
        }
        if let Some(ext_auth) = self.encode_ext_device_auth()? {
            overrides.insert(tllv::TAG_EXT_DEVICE_AUTH_BLOCK, ext_auth);
        }
        Ok(overrides)
    }

    /// Build optional TLLV blocks inserted after anchor tags when absent from
    /// the base stream.
    pub fn to_insertions(&self) -> Result<TllvInsertions, String> {
        let mut insertions: TllvInsertions = BTreeMap::new();
        if let Some(skf) = self.encode_supported_key_formats()? {
            insertions
                .entry(tllv::TAG_SECURITY_LEVEL_REPORT)
                .or_default()
                .push((tllv::TAG_SUPPORTED_KEY_FORMATS, skf));
        }
        if let Some(ext_ctx) = self.encode_windows_ext_context()? {
            insertions
                .entry(tllv::TAG_OFFLINE_SYNC)
                .or_default()
                .push((tllv::TAG_WINDOWS_EXT_CONTEXT, ext_ctx));
        }
        if let Some(dev_id) = self.encode_device_identity()? {
            insertions
                .entry(tllv::TAG_DEVICE_INFO)
                .or_default()
                .push((tllv::TAG_DEVICE_IDENTITY, dev_id));
        }
        if let Some(kdl) = self.encode_kext_deny_list()? {
            insertions
                .entry(tllv::TAG_DEVICE_INFO)
                .or_default()
                .push((tllv::TAG_KEXT_DENY_LIST, kdl));
        }
        if let Some(ext_flags) = self.encode_windows_ext_flags()? {
            insertions
                .entry(tllv::TAG_DEVICE_INFO)
                .or_default()
                .push((tllv::TAG_WINDOWS_EXT_FLAGS, ext_flags));
        }
        if let Some(mac_ext) = self.encode_macos_platform_ext()? {
            insertions
                .entry(tllv::TAG_DEVICE_INFO)
                .or_default()
                .push((tllv::TAG_MACOS_PLATFORM_EXT, mac_ext));
        }
        if let Some(as_attest) = self.encode_apple_silicon_attestation()? {
            insertions
                .entry(tllv::TAG_DEVICE_INFO)
                .or_default()
                .push((tllv::TAG_APPLE_SILICON_ATTESTATION, as_attest));
        }
        if let Some(as_chip) = self.encode_apple_silicon_chip_id()? {
            insertions
                .entry(tllv::TAG_DEVICE_INFO)
                .or_default()
                .push((tllv::TAG_APPLE_SILICON_CHIP_ID, as_chip));
        }
        if let Some(r2_v3) = self.encode_r2_v3()? {
            insertions
                .entry(tllv::TAG_R2)
                .or_default()
                .push((tllv::TAG_R2_V3, r2_v3));
        }
        if let Some(sk_r1_v3) = self.encode_sk_r1_v3()? {
            insertions
                .entry(tllv::TAG_R2)
                .or_default()
                .push((tllv::TAG_SKR1_V3, sk_r1_v3));
        }
        Ok(insertions)
    }

    /// Return a non-secret summary map of the configured TLLV alignment fields.
    pub fn describe(&self) -> BTreeMap<String, Value> {
        let mut out = BTreeMap::new();
        out.insert("security_level".to_string(), json!(hex_u64(self.security_level)));
        let capabilities =
            ((self.capabilities_high as u128) << 64) | (self.capabilities_low as u128);
        out.insert("capabilities".to_string(), json!(format!("0x{capabilities:x}")));
        out.insert("protocol_version_used".to_string(), json!(self.protocol_version_used));
        out.insert(
            "protocol_versions_supported".to_string(),
            json!(self.protocol_versions_supported),
        );
        let skf_value = match self.supported_key_formats.as_ref() {
            Some(formats) if !formats.is_empty() => {
                json!(formats.iter().map(|t| hex_u64(*t)).collect::<Vec<_>>())
            }
            _ => Value::Null,
        };
        out.insert("supported_key_formats".to_string(), skf_value);
        out.insert(
            "device_type".to_string(),
            self.device_type.map_or(Value::Null, |v| json!(hex_u64(v))),
        );
        out.insert(
            "device_os_version".to_string(),
            self.device_type
                .map_or(Value::Null, |_| json!(hex_u64(self.device_os_version))),
        );
        out.insert(
            "device_class".to_string(),
            self.device_type
                .map_or(Value::Null, |_| json!(self.device_class)),
        );
        out.insert(
            "kext_deny_list_version".to_string(),
            self.kext_deny_list_version.map_or(Value::Null, |v| json!(v)),
        );
        out.insert(
            "streaming_indicator".to_string(),
            self.streaming_indicator
                .map_or(Value::Null, |v| json!(hex_u64(v))),
        );
        out.insert(
            "windows_ext_flags".to_string(),
            self.windows_ext_flags
                .map_or(Value::Null, |v| json!(hex_u64(v))),
        );
        out.insert(
            "windows_ext_context_len".to_string(),
            self.windows_ext_context
                .as_ref()
                .map_or(Value::Null, |v| json!(v.len() as u64)),
        );
        out.insert(
            "ext_device_auth_len".to_string(),
            self.ext_device_auth
                .as_ref()
                .map_or(Value::Null, |v| json!(v.len() as u64)),
        );
        out.insert(
            "device_identity_len".to_string(),
            self.device_identity
                .as_ref()
                .map_or(Value::Null, |v| json!(v.len() as u64)),
        );
        out.insert(
            "r2_v3_len".to_string(),
            self.r2_v3
                .as_ref()
                .map_or(Value::Null, |v| json!(v.len() as u64)),
        );
        out.insert(
            "sk_r1_v3_len".to_string(),
            self.sk_r1_v3
                .as_ref()
                .map_or(Value::Null, |v| json!(v.len() as u64)),
        );
        out.insert(
            "macos_platform_ext_len".to_string(),
            self.macos_platform_ext
                .as_ref()
                .map_or(Value::Null, |v| json!(v.len() as u64)),
        );
        out.insert(
            "apple_silicon_attestation_len".to_string(),
            self.apple_silicon_attestation
                .as_ref()
                .map_or(Value::Null, |v| json!(v.len() as u64)),
        );
        out.insert(
            "apple_silicon_chip_id_len".to_string(),
            self.apple_silicon_chip_id
                .as_ref()
                .map_or(Value::Null, |v| json!(v.len() as u64)),
        );
        out
    }
}
fn u32_of(value: u64, name: &str) -> Result<u32, String> {
    u32::try_from(value).map_err(|_| format!("{name} must fit in 32 bits (value={value})"))
}

fn hex_u64(value: u64) -> String {
    format!("0x{value:x}")
}

/// Rewrite a plaintext TLLV stream by applying `options` overrides and insertions.
///
/// When `seed` is `Some`, the RNG is `PyRandom::new(seed ^ 0x13572468)`
/// matching Python `random.Random(int(seed) ^ 0x13572468)`. When `None`, OS
/// randomness is used.
pub fn transform_tllv_stream(
    plaintext_tllv: &[u8],
    options: &SpcTllvOptions,
    seed: Option<u64>,
) -> Result<Vec<u8>, String> {
    let blocks: Vec<TllvBlock> = tllv::parse_tllv_stream(plaintext_tllv)?;
    let mut rng: Box<dyn RngLike> = match seed {
        Some(value) => Box::new(PyRandom::new(value ^ SEED_OPTIONS)),
        None => Box::new(OsRng),
    };
    let overrides = options.to_overrides()?;
    let insertions = options.to_insertions()?;

    let mut out = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    for block in &blocks {
        let tag = block.tag;
        seen.insert(tag);
        if let Some(value) = overrides.get(&tag) {
            let packed = tllv::pack_tllv_block(tag, value, rng.as_mut(), Some(block.total))?;
            out.extend_from_slice(&packed);
        } else {
            let total = u32::try_from(block.total)
                .map_err(|_| format!("TLLV block total out of range: {}", block.total))?;
            let vlen = u32::try_from(block.value_len)
                .map_err(|_| format!("TLLV block vlen out of range: {}", block.value_len))?;
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&total.to_be_bytes());
            out.extend_from_slice(&vlen.to_be_bytes());
            out.extend_from_slice(&block.value);
            out.extend_from_slice(&block.padding);
        }
        if let Some(entries) = insertions.get(&tag) {
            for (insert_tag, insert_value) in entries {
                if !seen.contains(insert_tag) {
                    let packed =
                        tllv::pack_tllv_block(*insert_tag, insert_value, rng.as_mut(), None)?;
                    out.extend_from_slice(&packed);
                    seen.insert(*insert_tag);
                }
            }
        }
    }
    for tag in OVERRIDE_TAG_ORDER {
        if let Some(value) = overrides.get(&tag) {
            if !seen.contains(&tag) {
                let packed = tllv::pack_tllv_block(tag, value, rng.as_mut(), None)?;
                out.extend_from_slice(&packed);
                seen.insert(tag);
            }
        }
    }
    for anchor in INSERTION_ANCHOR_ORDER {
        if let Some(entries) = insertions.get(&anchor) {
            for (insert_tag, insert_value) in entries {
                if !seen.contains(insert_tag) {
                    let packed =
                        tllv::pack_tllv_block(*insert_tag, insert_value, rng.as_mut(), None)?;
                    out.extend_from_slice(&packed);
                    seen.insert(*insert_tag);
                }
            }
        }
    }
    Ok(out)
}

/// Build a default SPC plaintext TLLV stream and then align it with `options`.
///
/// The base stream is generated with the reference generator's TLLV seed
/// constant (`seed ^ 0x544C4C56`), matching `generator.generate` followed by
/// `options.transform_tllv_stream(..., seed=seed)`.
pub fn build_tllv_from_options(
    key_uri: &str,
    adam_id: u64,
    movie_id: u64,
    now: u64,
    options: &SpcTllvOptions,
    seed: Option<u64>,
) -> Result<Vec<u8>, String> {
    let spec = TllvSpec::new(key_uri, adam_id, movie_id, now);
    let base = match seed {
        Some(value) => {
            let mut rng = PyRandom::new(value ^ SEED_TLLV);
            tllv::build_tllv_stream(&spec, &mut rng)?
        }
        None => {
            let mut rng = OsRng;
            tllv::build_tllv_stream(&spec, &mut rng)?
        }
    };
    transform_tllv_stream(&base, options, seed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kotone::tllv::{
        TAG_CLIENT_CAPABILITIES, TAG_DEVICE_IDENTITY, TAG_DEVICE_INFO, TAG_EXT_DEVICE_AUTH_BLOCK,
        TAG_KEXT_DENY_LIST, TAG_MACOS_PLATFORM_EXT, TAG_OFFLINE_SYNC, TAG_PROTOCOL_VERSION_USED,
        TAG_PROTOCOL_VERSIONS_SUPPORTED, TAG_R2, TAG_R2_V3, TAG_SECURITY_LEVEL_REPORT,
        TAG_SKR1_V3, TAG_SUPPORTED_KEY_FORMATS, TAG_WINDOWS_EXT_CONTEXT, TAG_WINDOWS_EXT_FLAGS,
        TAG_APPLE_SILICON_ATTESTATION, TAG_APPLE_SILICON_CHIP_ID,
    };

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn baseline_reference_and_windows_preset_golden_encodings() {
        let base = SpcTllvOptions::baseline();
        assert_eq!(base.security_level, SECURITY_LEVEL_BASELINE);
        assert_eq!(base.capabilities_low, CAPABILITIES_BASELINE);
        assert_eq!(base.protocol_versions_supported, vec![1]);
        assert_eq!(base.encode_supported_key_formats(), Ok(None));

        let reference = SpcTllvOptions::reference_client();
        assert_eq!(reference.security_level, SECURITY_LEVEL_MAIN);
        assert_eq!(reference.device_type, Some(DEVICE_TYPE_MAC));
        assert_eq!(
            reference.encode_supported_key_formats().expect("encode skf"),
            Some(hex(concat!(
                "000000010000000000000003",
                "58b38165af0e3d5a",
                "c548fe97476b5220",
                "657f8b8da628ef83",
            )))
        );

        let win = SpcTllvOptions::windows_client();
        assert_eq!(
            win.encode_security_level_report().expect("security").as_slice(),
            hex("00000001000000004e7fd92421d588b400000000").as_slice()
        );
        assert_eq!(
            win.encode_capabilities().expect("capabilities").as_slice(),
            hex("0000000000000000000000000000007f").as_slice()
        );
        assert_eq!(
            win.encode_protocol_version_used().expect("pv used").as_slice(),
            hex("00000001").as_slice()
        );
        assert_eq!(
            win.encode_protocol_versions_supported().expect("pv supported").as_slice(),
            hex("000000010000000200000004").as_slice()
        );
        assert_eq!(
            win.encode_supported_key_formats().expect("win skf"),
            Some(hex(concat!(
                "000000010000000000000003",
                "ffffffffaf0e3d5a",
                "00000000476b5220",
                "ffffffffa628ef83",
            )))
        );
        assert_eq!(
            win.encode_device_info().expect("device info"),
            Some(hex("fffffffff1832ac90000000000000001"))
        );
        assert_eq!(win.encode_streaming_indicator(), Ok(None));

        let airplay = SpcTllvOptions {
            streaming_indicator: Some(STREAMING_INDICATOR_AIRPLAY),
            ..Default::default()
        }
        .encode_streaming_indicator()
        .expect("airplay");
        assert_eq!(airplay, Some(hex("abb0256a31843974")));
        let av_adapter = SpcTllvOptions {
            streaming_indicator: Some(STREAMING_INDICATOR_AV_ADAPTER),
            ..Default::default()
        }
        .encode_streaming_indicator()
        .expect("av adapter");
        assert_eq!(av_adapter, Some(hex("b25e8adbee01f4d5")));

        assert_eq!(
            win.encode_windows_ext_flags().expect("ext flags"),
            Some(vec![0, 0, 0, 0])
        );
        assert_eq!(
            SpcTllvOptions::encode_windows_ext_context_value(0x0102_0304_0506_0708),
            hex("87e5ac0800000000010203040506070800000000")
        );
    }

    #[test]
    fn macos_presets_and_supported_key_formats_full_64bit() {
        let mac_main = SpcTllvOptions::macos_client();
        assert_eq!(mac_main.security_level, SECURITY_LEVEL_MAIN);
        assert_eq!(mac_main.capabilities_low, CAPABILITIES_MAIN);
        assert_eq!(mac_main.device_type, Some(DEVICE_TYPE_MAC));
        assert_eq!(mac_main.protocol_versions_supported, vec![1, 2, 4]);
        assert_eq!(mac_main.kext_deny_list_version, Some(0));
        assert_eq!(mac_main.windows_ext_flags, None);

        let mac_kf = mac_main.encode_supported_key_formats().expect("mac skf");
        let win_kf = SpcTllvOptions::windows_client()
            .encode_supported_key_formats()
            .expect("win skf");
        assert_eq!(
            mac_kf,
            Some(hex(concat!(
                "000000010000000000000003",
                "58b38165af0e3d5a",
                "c548fe97476b5220",
                "657f8b8da628ef83",
            )))
        );
        assert_ne!(mac_kf, win_kf);

        let mac_sw = SpcTllvOptions::macos_client_with(
            false,
            0x001A_0703,
            Some(0),
            1,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(mac_sw.security_level, SECURITY_LEVEL_BASELINE);
        assert_eq!(mac_sw.capabilities_low, CAPABILITIES_BASELINE);

        let win_v3 = SpcTllvOptions::windows_v3_video();
        assert_eq!(win_v3.protocol_version_used, 2);
        assert_eq!(win_v3.device_type, Some(DEVICE_TYPE_WINDOWS));
        let win_v3_with = SpcTllvOptions::windows_v3_video_with(
            4,
            Some(vec![1]),
            Some(vec![2]),
            Some(vec![3]),
            Some(vec![4]),
            Some(vec![5]),
        );
        assert_eq!(win_v3_with.protocol_version_used, 4);
        assert_eq!(win_v3_with.ext_device_auth, Some(vec![1]));
        assert_eq!(win_v3_with.device_identity, Some(vec![2]));
        assert_eq!(win_v3_with.r2_v3, Some(vec![3]));
        assert_eq!(win_v3_with.sk_r1_v3, Some(vec![4]));
        assert_eq!(win_v3_with.windows_ext_context, Some(vec![5]));

        let mac_v3 = SpcTllvOptions::macos_v3_video();
        assert_eq!(mac_v3.protocol_version_used, 2);
        assert_eq!(mac_v3.security_level, SECURITY_LEVEL_MAIN);
    }

    #[test]
    fn validation_errors_match_reference() {
        let mut opts = SpcTllvOptions {
            protocol_version_used: 0,
            ..Default::default()
        };
        assert_eq!(
            opts.encode_protocol_version_used().unwrap_err(),
            "protocol_version_used must be positive (version=0)"
        );
        opts.protocol_versions_supported.clear();
        assert_eq!(
            opts.encode_protocol_versions_supported().unwrap_err(),
            "protocol_versions_supported must not be empty"
        );

        let mut opts = SpcTllvOptions {
            windows_ext_context: Some(Vec::new()),
            ..Default::default()
        };
        assert_eq!(
            opts.encode_windows_ext_context().unwrap_err(),
            "windows_ext_context must not be empty when configured"
        );
        opts.ext_device_auth = Some(Vec::new());
        assert_eq!(
            opts.encode_ext_device_auth().unwrap_err(),
            "ext_device_auth must not be empty when configured"
        );
        opts.device_identity = Some(Vec::new());
        assert_eq!(
            opts.encode_device_identity().unwrap_err(),
            "device_identity must not be empty when configured"
        );
        opts.macos_platform_ext = Some(vec![0; 7]);
        assert_eq!(
            opts.encode_macos_platform_ext().unwrap_err(),
            "macos_platform_ext must be 8 bytes"
        );
        opts.apple_silicon_attestation = Some(Vec::new());
        assert_eq!(
            opts.encode_apple_silicon_attestation().unwrap_err(),
            "apple_silicon_attestation must not be empty when configured"
        );
        opts.apple_silicon_chip_id = Some(vec![0; 27]);
        assert_eq!(
            opts.encode_apple_silicon_chip_id().unwrap_err(),
            "apple_silicon_chip_id must be 28 bytes"
        );
        opts.r2_v3 = Some(vec![0; 65]);
        assert_eq!(
            opts.encode_r2_v3().unwrap_err(),
            "r2_v3 length must be between 1 and 64 bytes (length=65)"
        );
        opts.sk_r1_v3 = Some(vec![0; 257]);
        assert_eq!(
            opts.encode_sk_r1_v3().unwrap_err(),
            "sk_r1_v3 length must be between 1 and 256 bytes (length=257)"
        );
    }

    #[test]
    fn overrides_insertions_and_describe_match_reference() {
        let win = SpcTllvOptions::windows_client();
        let overrides = win.to_overrides().expect("win overrides");
        assert_eq!(overrides.len(), 5);
        assert_eq!(
            overrides.get(&TAG_PROTOCOL_VERSION_USED).map(Vec::as_slice),
            Some(hex("00000001").as_slice())
        );
        assert_eq!(
            overrides.get(&TAG_DEVICE_INFO).map(Vec::as_slice),
            Some(hex("fffffffff1832ac90000000000000001").as_slice())
        );
        let insertions = win.to_insertions().expect("win insertions");
        assert_eq!(insertions.len(), 2);
        assert_eq!(insertions[&TAG_SECURITY_LEVEL_REPORT].len(), 1);
        assert_eq!(
            insertions[&TAG_SECURITY_LEVEL_REPORT][0].0,
            TAG_SUPPORTED_KEY_FORMATS
        );
        assert_eq!(insertions[&TAG_DEVICE_INFO][0].1, vec![0, 0, 0, 0]);

        let describe = win.describe();
        assert_eq!(describe["security_level"], json!("0x4e7fd92421d588b4"));
        assert_eq!(describe["capabilities"], json!("0x7f"));
        assert_eq!(describe["protocol_version_used"], json!(1));
        assert_eq!(describe["protocol_versions_supported"], json!([1, 2, 4]));
        assert_eq!(describe["device_type"], json!("0xfffffffff1832ac9"));
        assert_eq!(describe["device_os_version"], json!("0x0"));
        assert_eq!(describe["device_class"], json!(1));
        assert_eq!(describe["kext_deny_list_version"], Value::Null);
        assert_eq!(describe["windows_ext_flags"], json!("0x0"));
        assert_eq!(
            describe["supported_key_formats"],
            json!([
                "0xffffffffaf0e3d5a",
                "0x476b5220",
                "0xffffffffa628ef83"
            ])
        );

        let mac = SpcTllvOptions::macos_client();
        let mac_describe = mac.describe();
        assert_eq!(mac_describe["device_type"], json!("0x358c41b1ec78f599"));
        assert_eq!(mac_describe["device_os_version"], json!("0x1a0703"));
        assert_eq!(mac_describe["kext_deny_list_version"], json!(0));
        assert_eq!(mac_describe["windows_ext_flags"], Value::Null);

        let base_describe = SpcTllvOptions::baseline().describe();
        assert_eq!(base_describe["supported_key_formats"], Value::Null);
        assert_eq!(base_describe["device_type"], Value::Null);
        assert_eq!(base_describe["device_os_version"], Value::Null);
        assert_eq!(base_describe["device_class"], Value::Null);

        let full = SpcTllvOptions {
            windows_ext_context: Some(hex("87e5ac0800000000010203040506070800000000")),
            ext_device_auth: Some(vec![0x77; 88]),
            device_identity: Some(vec![0x88; 36]),
            r2_v3: Some(vec![0x01; 21]),
            sk_r1_v3: Some(vec![0x44; 96]),
            macos_platform_ext: Some(vec![0x01; 8]),
            apple_silicon_attestation: Some(vec![0x30, 0x82, 0, 0x20]),
            apple_silicon_chip_id: Some(vec![0x55; 28]),
            ..mac.clone()
        };
        let full_insertions = full.to_insertions().expect("full insertions");
        let device_info_entries = &full_insertions[&TAG_DEVICE_INFO];
        let tags: Vec<u64> = device_info_entries.iter().map(|(tag, _)| *tag).collect();
        assert_eq!(
            tags,
            vec![
                TAG_DEVICE_IDENTITY,
                TAG_KEXT_DENY_LIST,
                TAG_MACOS_PLATFORM_EXT,
                TAG_APPLE_SILICON_ATTESTATION,
                TAG_APPLE_SILICON_CHIP_ID
            ]
        );
        assert_eq!(
            full_insertions[&TAG_OFFLINE_SYNC][0].0,
            TAG_WINDOWS_EXT_CONTEXT
        );
        let r2_tags: Vec<u64> = full_insertions[&TAG_R2]
            .iter()
            .map(|(tag, _)| *tag)
            .collect();
        assert_eq!(r2_tags, vec![TAG_R2_V3, TAG_SKR1_V3]);
        assert!(full.to_overrides().expect("full overrides").contains_key(&TAG_EXT_DEVICE_AUTH_BLOCK));
        let full_describe = full.describe();
        assert_eq!(full_describe["r2_v3_len"], json!(21));
        assert_eq!(full_describe["sk_r1_v3_len"], json!(96));
    }

    const BASE1_HEX: &[&str] = &[
        "b18ee16ea50f6c0200000030000000141111111111111111111111111111111111111111aaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad43fc6abc596aae7000000200000001022222222222222222222222222222222",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa71b5595ac1521133000000200000001533333333333333333333333333333333",
        "3333333333aaaaaaaaaaaaaaaaaaaaaa",
    ];
    const OUT1_HEX: &[&str] = &[
        "b18ee16ea50f6c02000000300000001400000001000000004e7fd92421d588b400000000f2f9107f1240d08c072bdcd9294b",
        "03d277a4559f8861e14b5014a6f08d8e84fa6cc35eb70000003000000024000000010000000000000003ffffffffaf0e3d5a",
        "00000000476b5220ffffffffa628ef830a785750d8de0253a87f7cbbd43fc6abc596aae70000002000000010fffffffff183",
        "2ac9000000000000000188596ff86f9f0192484754975a4d98b594c17cd676c69b5900000030000000240000000100000002",
        "000102030405060708090a0b0c0d0e0f0000000000000000001a0703ce3846e300c9d73c43be39c5cde1413eb749a58c0000",
        "001000000004000000007d07183e32d5dc188c92593b71b5595ac15211330000002000000015333333333333333333333333",
        "333333333333333333aaaaaaaaaaaaaaaaaaaaaadb30b89dcb5834b300000020000000150133333333333333333333333333",
        "33333333333333e229e84cc96f09cb8c90fe697af6213858562f00000060000000606de84b4dcbe428b1c3d5a6cc0dcfaa34",
        "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444",
        "4444444444444444444444444444444444444444444444444444444444449c02af3253c07fb2000000100000001000000000",
        "00000000000000000000007f5d81bcbcc7f61703000000100000000400000001381002bfad06ca09a4683dc267b8fb79ecce",
        "1a13000000100000000c000000010000000200000004e6ab415c82c2a59e989cd81700000060000000587777777777777777",
        "7777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777",
        "7777777777777777777777777777777777777777777777777777777777776faa14e4d1d6fd5bc7c67fdbaf10fb7e00000020",
        "0000001487e5ac0800000000010203040506070800000000d4a3a2acdb6613a44b5322d3",
    ];
    const BASE2_HEX: &[&str] = &[
        "1bf7f53f5d5d5a1f0000002000000007736b643a2f2f78bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    ];
    const OUT2_HEX: &[&str] = &[
        "1bf7f53f5d5d5a1f0000002000000007736b643a2f2f78bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "b18ee16ea50f6c02000000200000001400000001000000004e7fd92421d588b40000000073c918d6bd53443d5ee85218",
        "9c02af3253c07fb200000010000000100000000000000000000000000000007f5d81bcbcc7f617030000001000000004",
        "00000001a79ab4db268dafc87b3b054b67b8fb79ecce1a13000000100000000c0000000100000002000000044fee2d6a",
        "d43fc6abc596aae70000001000000010fffffffff1832ac900000000000000018d8e84fa6cc35eb70000003000000024",
        "000000010000000000000003ffffffffaf0e3d5a00000000476b5220ffffffffa628ef832b5619f2a35dd954f131a8cc",
        "cde1413eb749a58c00000010000000040000000098956af2a102bc8a04f891ba",
    ];

    fn join_hex(parts: &[&str]) -> Vec<u8> {
        hex(&parts.concat())
    }

    #[test]
    fn transform_tllv_stream_matches_reference_with_all_v3_fields() {
        let base = join_hex(BASE1_HEX);
        let mut opts = SpcTllvOptions::windows_client();
        opts.windows_ext_context = Some(hex("87e5ac0800000000010203040506070800000000"));
        opts.ext_device_auth = Some(vec![0x77; 88]);
        opts.device_identity = Some(
            SpcTllvOptions::encode_macos_device_identity_value(
                &hex("000102030405060708090a0b0c0d0e0f"),
                1,
                2,
                0x001A_0703,
            )
            .expect("encode device identity"),
        );
        opts.r2_v3 = Some([&[0x01u8][..], &[0x33u8; 20][..]].concat());
        opts.sk_r1_v3 = Some(
            [&SKR1_V3_VERSION_UUID[..], &[0x44u8; 80][..]]
                .concat(),
        );
        let out = transform_tllv_stream(&base, &opts, Some(42)).expect("transform");
        assert_eq!(out, join_hex(OUT1_HEX));
        let again = transform_tllv_stream(&base, &opts, Some(42)).expect("transform again");
        assert_eq!(out, again);

        let parsed = tllv::parse_tllv_stream(&out).expect("parse transformed");
        let tags: Vec<u64> = parsed.iter().map(|b| b.tag).collect();
        assert_eq!(
            tags,
            vec![
                TAG_SECURITY_LEVEL_REPORT,
                TAG_SUPPORTED_KEY_FORMATS,
                TAG_DEVICE_INFO,
                TAG_DEVICE_IDENTITY,
                TAG_WINDOWS_EXT_FLAGS,
                TAG_R2,
                TAG_R2_V3,
                TAG_SKR1_V3,
                TAG_CLIENT_CAPABILITIES,
                TAG_PROTOCOL_VERSION_USED,
                TAG_PROTOCOL_VERSIONS_SUPPORTED,
                TAG_EXT_DEVICE_AUTH_BLOCK,
                TAG_WINDOWS_EXT_CONTEXT,
            ]
        );
    }

    #[test]
    fn transform_tllv_stream_inserts_missing_anchors_in_reference_order() {
        let base = join_hex(BASE2_HEX);
        let opts = SpcTllvOptions::windows_client();
        let out = transform_tllv_stream(&base, &opts, Some(7)).expect("transform");
        assert_eq!(out, join_hex(OUT2_HEX));
        let parsed = tllv::parse_tllv_stream(&out).expect("parse");
        let tags: Vec<u64> = parsed.iter().map(|b| b.tag).collect();
        assert_eq!(
            tags,
            vec![
                tllv::TAG_ASSET_ID,
                TAG_SECURITY_LEVEL_REPORT,
                TAG_CLIENT_CAPABILITIES,
                TAG_PROTOCOL_VERSION_USED,
                TAG_PROTOCOL_VERSIONS_SUPPORTED,
                TAG_DEVICE_INFO,
                TAG_SUPPORTED_KEY_FORMATS,
                TAG_WINDOWS_EXT_FLAGS,
            ]
        );
    }

    #[test]
    fn transform_tllv_stream_matches_reference_when_insertion_tag_precedes_anchor() {
        let base = hex(concat!(
            "b18ee16ea50f6c0200000020000000140000000000000000000000000000000000000000cccccccccccccccccccccccc",
            "8d8e84fa6cc35eb7000000100000000100ccccccccccccccccccccccccccccccd43fc6abc596aae70000001000000010",
            "00000000000000000000000000000000",
        ));
        let out = transform_tllv_stream(&base, &SpcTllvOptions::windows_client(), Some(5))
            .expect("transform");
        let parsed = tllv::parse_tllv_stream(&out).expect("parse");
        let tags: Vec<u64> = parsed.iter().map(|b| b.tag).collect();
        // The insertion is emitted after the anchor when the tag was not yet
        // seen, even though the base stream contains it immediately after.
        assert_eq!(tags.iter().filter(|t| **t == TAG_SUPPORTED_KEY_FORMATS).count(), 2);
        assert_eq!(tags.iter().filter(|t| **t == TAG_WINDOWS_EXT_FLAGS).count(), 1);
        assert_eq!(
            out,
            hex(concat!(
                "b18ee16ea50f6c02000000200000001400000001000000004e7fd92421d588b400000000788cd704b8a29bc05da41e08",
                "8d8e84fa6cc35eb70000003000000024000000010000000000000003ffffffffaf0e3d5a00000000476b5220ffffffff",
                "a628ef833cec359587761363328e139d8d8e84fa6cc35eb7000000100000000100cccccccccccccccccccccccccccccc",
                "d43fc6abc596aae70000001000000010fffffffff1832ac90000000000000001cde1413eb749a58c0000001000000004",
                "0000000032d6126fc3004fe2338b747c9c02af3253c07fb200000010000000100000000000000000000000000000007f",
                "5d81bcbcc7f61703000000100000000400000001252a322d477f2de37d104c6667b8fb79ecce1a13000000100000000c",
                "000000010000000200000004857688e4",
            ))
        );
    }

    #[test]
    fn transform_tllv_stream_errors_on_invalid_stream() {
        assert!(transform_tllv_stream(b"short", &SpcTllvOptions::default(), Some(1)).is_err());
    }

    #[test]
    fn build_tllv_from_options_is_deterministic_and_aligned() {
        let opts = SpcTllvOptions::windows_client();
        let a = build_tllv_from_options(
            "skd://example.invalid/p1/c2",
            42,
            123456789,
            1_700_000_000,
            &opts,
            Some(23),
        )
        .expect("build a");
        let b = build_tllv_from_options(
            "skd://example.invalid/p1/c2",
            42,
            123456789,
            1_700_000_000,
            &opts,
            Some(23),
        )
        .expect("build b");
        assert_eq!(a, b);
        let parsed = tllv::parse_tllv_stream(&a).expect("parse");
        let by_tag: BTreeMap<u64, &Vec<u8>> =
            parsed.iter().map(|b| (b.tag, &b.value)).collect();
        assert_eq!(by_tag[&TAG_PROTOCOL_VERSION_USED], &vec![0, 0, 0, 1]);
        assert!(by_tag.contains_key(&TAG_SUPPORTED_KEY_FORMATS));
        assert_eq!(by_tag[&TAG_WINDOWS_EXT_FLAGS], &vec![0, 0, 0, 0]);
    }
}
