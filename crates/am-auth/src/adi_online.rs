//! Native anisette + AMD: ADI provisioning and per-request headers.
//!
//! Literal port of apple-auth's provisioning flows (MIT):
//!
//! * GSA/Mac profile: `identity.json` (version 3, Mac) + `adi.pb` in
//!   `data/adi/mac`. GrandSlam `GsService2/lookup` + midStart/midFinish
//!   produce a GrandSlam profile; every later request derives
//!   `X-Apple-I-MD` / `X-Apple-I-MD-M` (28-byte envelope).
//! * Store/AMD profile: `identity.json` (version 1, store GUID) +
//!   `adi.pb` in `data/adi/store`. The URL bag's
//!   `amd-finish-provisioning` endpoint finishes a `ProfileKind::store`
//!   session; the pair is sent as `X-Apple-AMD` / `X-Apple-AMD-M`
//!   (24-byte envelope, createMusicToken).
//!
//! No Apple binary, no anisette server: both profiles are produced and
//! used in-process.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::adi::profile::{Profile, ProvisioningSession};
use crate::adi::{ProfileKind, ProfilePlatform};
use crate::bag::{store_bag, STORE_AGENT, STORE_LANGUAGE};
use crate::gsa::Anisette;

const LOOKUP_URL: &str = "https://gsa.apple.com/grandslam/GsService2/lookup";
const MAC_MODEL: &str = "MacBookAir10,1";
const MAC_VERSION: &str = "27.3";
const MAC_BUILD: &str = "26C5035r";
const WINDOWS_CLIENT_INFO: &str =
    "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/1 (com.apple.iCloud/7.21)>";
const USER_AGENT: &str = "akd/1.0";
const APP_NAME: &str = "akd";
const STORE_CONTENT_TYPE: &str = "application/x-apple-plist";
const PROFILE_NAME: &str = "adi.pb";
const IDENTITY_NAME: &str = "identity.json";

/// Target ADI platform for native GrandSlam provisioning.
///
/// Defaults to `Windows` (`<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/1
/// (com.apple.iCloud/7.21)>`), because since 2026-12-20 Apple rejects most newly
/// provisioned synthetic `Mac` ADI profiles at `GsService2` with `-29004`
/// ("possible environment mismatch"), whereas `Windows` profiles are accepted.
/// Set `AM_GSA_ADI_PLATFORM=mac` to opt back into Mac provisioning.
fn desired_gsa_platform() -> ProfilePlatform {
    match std::env::var("AM_GSA_ADI_PLATFORM")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("mac") => ProfilePlatform::Mac,
        _ => ProfilePlatform::Windows,
    }
}

fn platform_name(platform: ProfilePlatform) -> &'static str {
    match platform {
        ProfilePlatform::Mac => "mac",
        ProfilePlatform::Windows => "windows",
        ProfilePlatform::Android => "android",
    }
}

// ---------------------------------------------------------------------------
// GSA (GrandSlam / X-Apple-I-MD) — Windows / Mac profile
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MacDevice {
    model: String,
    macos_version: String,
    macos_build: String,
}

impl Default for MacDevice {
    fn default() -> Self {
        Self {
            model: MAC_MODEL.into(),
            macos_version: MAC_VERSION.into(),
            macos_build: MAC_BUILD.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Identity {
    version: u32,
    platform: String,
    device_id: String,
    local_user_hash: String,
    hardware_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    serial_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac_device: Option<MacDevice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    routing_info: Option<String>,
}

impl Identity {
    fn new(platform: ProfilePlatform) -> Self {
        let device_id = random_device_id();
        let local_user_hash =
            base64::engine::general_purpose::STANDARD.encode(device_id.as_bytes());
        let hardware = rand::random::<[u8; 20]>();
        Self {
            version: 3,
            platform: platform_name(platform).into(),
            device_id,
            local_user_hash,
            hardware_hash: hex::encode(hardware),
            serial_number: None,
            mac_device: (platform == ProfilePlatform::Mac).then(MacDevice::default),
            routing_info: None,
        }
    }

    fn profile_platform(&self) -> Result<ProfilePlatform, String> {
        match self.platform.as_str() {
            "mac" => Ok(ProfilePlatform::Mac),
            "windows" => Ok(ProfilePlatform::Windows),
            other => Err(format!(
                "unsupported device identity (version {}, platform {other})",
                self.version
            )),
        }
    }

    fn hardware(&self) -> Result<[u8; 20], String> {
        if self.version != 3 {
            return Err(format!(
                "unsupported device identity (version {}, platform {})",
                self.version, self.platform
            ));
        }
        let _ = self.profile_platform()?;
        if self.device_id.len() != 36 {
            return Err("invalid device_id".into());
        }
        let expected = base64::engine::general_purpose::STANDARD.encode(self.device_id.as_bytes());
        if self.local_user_hash != expected {
            return Err("local_user_hash does not match device_id".into());
        }
        let bytes = hex::decode(&self.hardware_hash).map_err(|e| format!("hardware_hash: {e}"))?;
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| "hardware_hash must be 20 bytes".to_string())
    }

    fn client_info(&self) -> String {
        if let Ok(override_ci) = std::env::var("AM_GSA_CLIENT_INFO") {
            let trimmed = override_ci.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        match self.platform.as_str() {
            "windows" => WINDOWS_CLIENT_INFO.to_string(),
            _ => {
                let d = self.mac_device.as_ref();
                let (model, version, build) = d
                    .map(|d| {
                        (
                            d.model.as_str(),
                            d.macos_version.as_str(),
                            d.macos_build.as_str(),
                        )
                    })
                    .unwrap_or((MAC_MODEL, MAC_VERSION, MAC_BUILD));
                format!(
                    "<{model}> <Mac OS X;{version};{build}> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
                )
            }
        }
    }
}

/// Remove a persisted GSA ADI profile so the next call re-provisions a fresh
/// machine identity (recovery for Apple's `-29004` / `-22410` identity refusal).
pub(crate) fn reset(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(IDENTITY_NAME));
    let _ = std::fs::remove_file(dir.join(PROFILE_NAME));
}

/// Fresh GSA anisette for one GrandSlam request: load (or once create)
/// the GSA ADI profile and derive a time-bound OTP pair.
pub(crate) fn anisette(dir: &Path) -> Result<Anisette, String> {
    let (profile, identity) = load_or_provision(dir)?;
    let now = unix_now()?;
    // GrandSlam wants the current slot: the same OTP shape minted for
    // the store action edges two minutes back is refused here with
    // -22421.
    let counter = u32::try_from(now / 30).map_err(|_| "clock exceeds protocol range")?;
    let rinfo = identity
        .routing_info
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or("provisioning metadata is incomplete (routing_info)")?;
    if profile.kind() != ProfileKind::GrandSlam {
        return Err("state file is not a GrandSlam profile".into());
    }
    let expected_platform = identity.profile_platform()?;
    if profile.platform() != expected_platform {
        return Err(format!(
            "state profile platform {:?} does not match identity {:?}",
            profile.platform(),
            expected_platform
        ));
    }
    Ok(Anisette {
        md: profile.otp_header(counter),
        md_m: profile.machine_id_header(),
        rinfo,
        local_user: Some(identity.local_user_hash.clone()),
        device_id: Some(identity.device_id.clone()),
        // Relay the exact client-info this profile was provisioned with so
        // GrandSlam sees a consistent machine identity across provisioning
        // and login.
        client_info: Some(identity.client_info()),
    })
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

fn load_or_provision(dir: &Path) -> Result<(Profile, Identity), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let identity_path = dir.join(IDENTITY_NAME);
    let profile_path = dir.join(PROFILE_NAME);
    let saved_identity = match read_optional(&identity_path)? {
        Some(raw) => Some(
            serde_json::from_slice::<Identity>(&raw).map_err(|e| format!("identity.json: {e}"))?,
        ),
        None => None,
    };
    let profile_bytes = read_optional(&profile_path)?;
    match (saved_identity, profile_bytes) {
        (Some(identity), Some(profile_bytes)) => {
            let expected_platform = identity.profile_platform()?;
            let hardware = identity.hardware()?;
            let profile = Profile::import_file(&profile_bytes, &hardware, PROFILE_NAME)
                .map_err(|e| e.to_string())?;
            if profile.kind() != ProfileKind::GrandSlam {
                return Err("state file is not a GrandSlam profile".into());
            }
            if profile.platform() != expected_platform {
                return Err("state profile platform does not match identity".into());
            }
            if identity.routing_info.as_deref().unwrap_or("").is_empty() {
                return Err("provisioning metadata is incomplete (routing_info)".into());
            }
            Ok((profile, identity))
        }
        (Some(identity), None) => provision(dir, Some(identity)),
        (None, Some(_)) => Err("adi.pb exists without identity.json".into()),
        (None, None) => {
            let preferred = desired_gsa_platform();
            match provision(dir, Some(Identity::new(preferred))) {
                Ok(result) => Ok(result),
                Err(err)
                    if std::env::var_os("AM_GSA_ADI_PLATFORM").is_none()
                        && preferred == ProfilePlatform::Windows
                        && err.contains("HTTP 503") =>
                {
                    provision(dir, Some(Identity::new(ProfilePlatform::Mac))).map_err(|mac_err| {
                        format!("{err} (mac fallback also failed: {mac_err})")
                    })
                }
                Err(err) => Err(err),
            }
        }
    }
}

fn provision(dir: &Path, identity: Option<Identity>) -> Result<(Profile, Identity), String> {
    let mut identity = identity.unwrap_or_else(|| Identity::new(desired_gsa_platform()));
    let platform = identity.profile_platform()?;
    let hardware = identity.hardware()?;
    let now = unix_now()?;
    let seconds = u32::try_from(now).map_err(|_| "clock exceeds protocol range")?;
    let agent = crate::https::apple_agent();

    let lookup = gsa_request(&agent, LOOKUP_URL, None, &identity, now)?;
    let lookup = lookup
        .as_dictionary()
        .ok_or("invalid provisioning lookup")?;
    let urls = lookup
        .get("urls")
        .and_then(plist::Value::as_dictionary)
        .ok_or("invalid provisioning lookup (urls)")?;
    let start_url = urls
        .get("midStartProvisioning")
        .and_then(plist::Value::as_string)
        .ok_or("lookup: missing midStartProvisioning")?;
    let finish_url = urls
        .get("midFinishProvisioning")
        .and_then(plist::Value::as_string)
        .ok_or("lookup: missing midFinishProvisioning")?;

    let start_body = envelope(plist::Dictionary::new());
    let started = response(gsa_request(
        &agent,
        start_url,
        Some(&start_body),
        &identity,
        now,
    )?)?;
    check_status(&started)?;
    let spim = binary_field(&started, "spim")?;

    let mut session = ProvisioningSession::new(&spim, &hardware, seconds, platform, None)
        .map_err(|e| e.to_string())?;
    let cpim = base64::engine::general_purpose::STANDARD.encode(session.request());
    let mut finish_request = plist::Dictionary::new();
    finish_request.insert("cpim".into(), plist::Value::String(cpim));
    let finish_body = envelope(finish_request);
    let finished = response(gsa_request(
        &agent,
        finish_url,
        Some(&finish_body),
        &identity,
        now,
    )?)?;
    check_status(&finished)?;
    let ptm = binary_field(&finished, "ptm")?;
    let trust = binary_field(&finished, "tk")?;
    let trust_key: [u8; 16] = trust
        .as_slice()
        .try_into()
        .map_err(|_| "invalid trust-key length")?;
    let profile = session
        .finish(&ptm, &trust_key)
        .map_err(|e| e.to_string())?;
    let rinfo = finished
        .get("X-Apple-I-MD-RINFO")
        .and_then(plist::Value::as_string)
        .filter(|s| !s.is_empty())
        .ok_or("missing routing information")?;
    identity.routing_info = Some(rinfo.to_string());

    write_private(&dir.join(IDENTITY_NAME), &identity_json(&identity))?;
    let encoded = profile
        .export_file(&hardware, PROFILE_NAME, None)
        .map_err(|e| e.to_string())?;
    write_private(&dir.join(PROFILE_NAME), &encoded)?;
    Ok((profile, identity))
}

fn identity_json(identity: &Identity) -> Vec<u8> {
    let mut out = serde_json::to_vec_pretty(identity).expect("identity serialize");
    out.push(b'\n');
    out
}

// ---------------------------------------------------------------------------
// Store (X-Apple-AMD) — ProfileKind::Store profile
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoreIdentity {
    version: u32,
    guid: String,
    device_id: String,
    hardware_hash: String,
}

impl StoreIdentity {
    fn new() -> Self {
        Self {
            version: 1,
            guid: hex::encode(rand::random::<[u8; 6]>()).to_uppercase(),
            device_id: uuid_with_hyphens(),
            hardware_hash: hex::encode(rand::random::<[u8; 20]>()),
        }
    }

    fn hardware(&self) -> Result<[u8; 20], String> {
        if self.version != 1 || self.guid.len() != 12 || self.device_id.len() != 36 {
            return Err("invalid store identity".into());
        }
        if hex::decode(&self.guid).map(|b| b.len()).unwrap_or(0) != 6 {
            return Err("invalid store GUID".into());
        }
        let bytes = hex::decode(&self.hardware_hash).map_err(|e| format!("hardware_hash: {e}"))?;
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| "hardware_hash must be 20 bytes".to_string())
    }
}

/// AMD headers for the Music action edges (`createMusicToken`,
/// `apiToken`). Both validate the current 30-second counter: live probes
/// against the account session accepted the current slot and the next
/// two, while counters three or more slots back answer
/// `AMD-Action:createMusicToken:SM`.
pub fn amd_action_headers() -> Result<Vec<(&'static str, String)>, String> {
    amd_auth_headers_at(0)
}

/// The 12-character Android store GUID from the Store profile identity.
/// Store login bodies and `createMusicToken` use this GUID; it is a
/// different namespace from the wrapper's 16-character device GUID.
pub(crate) fn store_device_guid() -> Result<String, String> {
    let dir = store_dir();
    let (_profile, identity) = load_or_provision_store(&dir)?;
    Ok(identity.guid)
}

/// Raw Store profile bytes for FairPlay SBSync. The profile remains in the
/// native Store ADI directory; only an in-memory copy crosses the API.
pub(crate) fn store_profile_data() -> Result<[u8; 60], String> {
    let dir = store_dir();
    let (profile, _identity) = load_or_provision_store(&dir)?;
    if profile.kind() != ProfileKind::Store {
        return Err("state file is not a store profile".into());
    }
    Ok(profile.machine_id())
}

/// The Android store `BaseHeaders` set for sign-in and PET sign-in:
/// User-Agent, Accept-Language, `X-Apple-Store-Front` and the current
/// Store/AMD pair (the reference clients send no other identity headers
/// on `authenticateAccount`).
pub(crate) fn store_login_headers(storefront: &str) -> Result<Vec<(&'static str, String)>, String> {
    let dir = store_dir();
    let (profile, _identity) = load_or_provision_store(&dir)?;
    if profile.kind() != ProfileKind::Store {
        return Err("state file is not a store profile".into());
    }
    let now = unix_now()?;
    let counter = u32::try_from(now / 30).map_err(|_| "clock exceeds protocol range")?;
    Ok(vec![
        ("User-Agent", STORE_AGENT.to_string()),
        ("Accept-Language", STORE_LANGUAGE.to_string()),
        ("X-Apple-Store-Front", storefront.to_string()),
        ("X-Apple-AMD", profile.otp_header(counter)),
        ("X-Apple-AMD-M", profile.machine_id_header()),
    ])
}

fn amd_auth_headers_at(back_slots: u32) -> Result<Vec<(&'static str, String)>, String> {
    let dir = store_dir();
    let (profile, identity) = load_or_provision_store(&dir)?;
    if profile.kind() != ProfileKind::Store {
        return Err("state file is not a store profile".into());
    }
    let now = unix_now()?;
    let counter = u32::try_from(now / 30)
        .map_err(|_| "clock exceeds protocol range")?
        .saturating_sub(back_slots);
    use base64::Engine as _;
    Ok(vec![
        ("User-Agent", STORE_AGENT.to_string()),
        ("Accept-Language", "en-US".to_string()),
        ("X-Mme-Device-Id", identity.device_id.clone()),
        (
            "X-Apple-I-MD-LU",
            base64::engine::general_purpose::STANDARD.encode(identity.device_id.as_bytes()),
        ),
        ("X-Apple-Client-App-Name", APP_NAME.to_string()),
        ("X-Apple-I-Client-Time", iso8601_utc(now)),
        ("X-Apple-I-TimeZone", "UTC".to_string()),
        ("X-Apple-Locale", "en_US".to_string()),
        ("X-MMe-Client-Info", STORE_CLIENT_INFO.to_string()),
        ("X-Apple-AMD", profile.otp_header(counter)),
        ("X-Apple-AMD-M", profile.machine_id_header()),
    ])
}

fn load_or_provision_store(dir: &Path) -> Result<(Profile, StoreIdentity), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let identity_path = dir.join(IDENTITY_NAME);
    let profile_path = dir.join(PROFILE_NAME);
    let identity = match read_optional(&identity_path)? {
        Some(raw) => Some(
            serde_json::from_slice::<StoreIdentity>(&raw)
                .map_err(|e| format!("identity.json: {e}"))?,
        ),
        None => None,
    };
    let profile_bytes = read_optional(&profile_path)?;
    match (identity, profile_bytes) {
        (Some(identity), Some(profile_bytes)) => {
            let hardware = identity.hardware()?;
            let profile = Profile::import_file(&profile_bytes, &hardware, PROFILE_NAME)
                .map_err(|e| e.to_string())?;
            if profile.kind() != ProfileKind::Store {
                return Err("state file is not a store profile".into());
            }
            Ok((profile, identity))
        }
        (Some(identity), None) => {
            let profile = provision_store(dir, identity.clone())?;
            Ok((profile, identity))
        }
        (None, Some(_)) => Err("adi.pb exists without identity.json".into()),
        (None, None) => {
            let identity = StoreIdentity::new();
            let profile = provision_store(dir, identity.clone())?;
            Ok((profile, identity))
        }
    }
}

fn provision_store(dir: &Path, identity: StoreIdentity) -> Result<Profile, String> {
    let hardware = identity.hardware()?;
    let now = unix_now()?;
    let seconds = u32::try_from(now).map_err(|_| "clock exceeds protocol range")?;
    let agent = crate::https::apple_agent();
    // Persist the identity before the network so a retry reuses it.
    write_private(&dir.join(IDENTITY_NAME), &store_identity_json(&identity))?;

    let bag = store_bag()?;
    let finish_url = bag
        .amd_finish_provisioning
        .clone()
        .ok_or("store URL bag lacks amd-finish-provisioning")?;

    let control = store_control_headers(&identity, now);
    let lookup = http_plist(&agent, LOOKUP_URL, None, &control)?;
    let lookup = lookup
        .as_dictionary()
        .ok_or("invalid provisioning lookup")?;
    let urls = lookup
        .get("urls")
        .and_then(plist::Value::as_dictionary)
        .ok_or("invalid provisioning lookup (urls)")?;
    let start_url = urls
        .get("midStartProvisioning")
        .and_then(plist::Value::as_string)
        .ok_or("lookup: missing midStartProvisioning")?
        .to_string();
    let start_body = envelope(plist::Dictionary::new());
    let started = response(http_plist(&agent, &start_url, Some(&start_body), &control)?)?;
    check_status(&started)?;
    let spim = binary_field(&started, "spim")?;

    let mut session = ProvisioningSession::new_store(&spim, &hardware, seconds, None)
        .map_err(|e| e.to_string())?;
    let mut finish_request = plist::Dictionary::new();
    finish_request.insert(
        "clientData".into(),
        plist::Value::String(base64::engine::general_purpose::STANDARD.encode(session.request())),
    );
    finish_request.insert("guid".into(), plist::Value::String(identity.guid.clone()));
    let finish_body = encode_plist(&plist::Value::Dictionary(finish_request));
    // The finish request is an ADI-header request (Android Music UA,
    // plist content type, Accept-Language); it carries no control identity
    // headers, matching the reference `_finish_store_session`.
    let finish_headers = store_headers();
    let finished = store_request(&agent, &finish_url, Some(&finish_body), &finish_headers)?;
    let finished = finished
        .as_dictionary()
        .ok_or("invalid store provisioning response")?;
    let trust = binary_field(finished, "transportKey")?;
    let trust_key: [u8; 16] = trust
        .as_slice()
        .try_into()
        .map_err(|_| "invalid trust-key length")?;
    let setting = binary_field(finished, "settingInfo")?;
    let profile = session
        .finish(&setting, &trust_key)
        .map_err(|e| e.to_string())?;
    let encoded = profile
        .export_file(&hardware, PROFILE_NAME, None)
        .map_err(|e| e.to_string())?;
    write_private(&dir.join(PROFILE_NAME), &encoded)?;
    Ok(profile)
}

fn store_identity_json(identity: &StoreIdentity) -> Vec<u8> {
    let mut out = serde_json::to_vec_pretty(identity).expect("identity serialize");
    out.push(b'\n');
    out
}

fn store_headers() -> Vec<(&'static str, String)> {
    vec![
        ("User-Agent", STORE_AGENT.to_string()),
        ("Content-Type", STORE_CONTENT_TYPE.to_string()),
        ("Accept-Language", STORE_LANGUAGE.to_string()),
    ]
}

/// Android Music control identity for the store provisioning lookup and
/// start steps (`AppleMusic/6.0`, Android AuthKit client info, SHA-256
/// local-user hash, US storefront timezone).
const STORE_CONTROL_AGENT: &str = "AppleMusic/6.0";
const STORE_CLIENT_INFO: &str =
    "<Pixel 8> <Android;14;UQ1A.240205.004> <com.apple.AuthKit/1 (com.apple.android.music/6.0)>";

fn store_control_headers(identity: &StoreIdentity, now: u64) -> Vec<(&'static str, String)> {
    let local_user = hex::encode(Sha256::digest(identity.device_id.as_bytes()));
    vec![
        ("User-Agent", STORE_CONTROL_AGENT.to_string()),
        (
            "Content-Type",
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("X-Mme-Device-Id", identity.device_id.clone()),
        ("X-Apple-I-MD-LU", local_user),
        ("X-Apple-Client-App-Name", "Music".to_string()),
        ("X-Apple-I-Client-Time", iso8601_utc(now)),
        ("X-Apple-I-TimeZone", "America/Los_Angeles".to_string()),
        ("X-Apple-Locale", "en_US".to_string()),
        ("X-MMe-Client-Info", STORE_CLIENT_INFO.to_string()),
    ]
}

// ---------------------------------------------------------------------------
// HTTP + plist helpers
// ---------------------------------------------------------------------------

/// GSA requests carry the anisette identity; store requests only the
/// client identity (the AMD profile is bound by the provisioning body).
fn gsa_headers(identity: &Identity, now: u64) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("User-Agent", USER_AGENT.to_string()),
        (
            "Content-Type",
            "application/x-www-form-urlencoded".to_string(),
        ),
        ("X-Mme-Device-Id", identity.device_id.clone()),
        ("X-Apple-I-MD-LU", identity.local_user_hash.clone()),
        ("X-MMe-Client-Info", identity.client_info()),
        ("X-Apple-Client-App-Name", APP_NAME.to_string()),
        ("X-Apple-I-Client-Time", iso8601_utc(now)),
        ("X-Apple-I-TimeZone", "UTC".to_string()),
        ("X-Apple-Locale", "en_US".to_string()),
    ];
    if let Some(serial) = identity.serial_number.as_ref().filter(|s| !s.is_empty()) {
        headers.push(("X-Apple-I-SRL-NO", serial.clone()));
    }
    headers
}

fn gsa_request(
    agent: &ureq::Agent,
    url: &str,
    body: Option<&[u8]>,
    identity: &Identity,
    now: u64,
) -> Result<plist::Value, String> {
    http_plist(agent, url, body, &gsa_headers(identity, now))
}

fn store_request(
    agent: &ureq::Agent,
    url: &str,
    body: Option<&[u8]>,
    headers: &[(&'static str, String)],
) -> Result<plist::Value, String> {
    http_plist(agent, url, body, headers)
}

fn summarize_http_error_body(raw: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    let mut last_space = true;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                if !last_space {
                    out.push(' ');
                    last_space = true;
                }
            }
            c if in_tag => {
                let _ = c;
            }
            c if c.is_whitespace() => {
                if !last_space {
                    out.push(' ');
                    last_space = true;
                }
            }
            c => {
                out.push(c);
                last_space = false;
            }
        }
        if out.len() >= 140 {
            break;
        }
    }
    out.trim().to_owned()
}

fn http_plist(
    agent: &ureq::Agent,
    url: &str,
    body: Option<&[u8]>,
    headers: &[(&'static str, String)],
) -> Result<plist::Value, String> {
    check_apple_url(url)?;
    const RETRY_DELAYS_MS: &[u64] = &[400, 900];
    let mut attempt = 0usize;
    loop {
        let mut req = if body.is_some() {
            agent.post(url)
        } else {
            agent.get(url)
        };
        for (name, value) in headers {
            req = req.set(name, value);
        }
        let response = match body {
            Some(body) => req.send_bytes(body),
            None => req.call(),
        };
        let response = match response {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                if matches!(code, 502 | 503 | 504) && attempt < RETRY_DELAYS_MS.len() {
                    std::thread::sleep(std::time::Duration::from_millis(RETRY_DELAYS_MS[attempt]));
                    attempt += 1;
                    continue;
                }
                let mut text = String::new();
                let _ = r.into_reader().take(512).read_to_string(&mut text);
                let summary = summarize_http_error_body(&text);
                if summary.is_empty() {
                    return Err(format!("provisioning HTTP {code}"));
                }
                return Err(format!("provisioning HTTP {code}: {summary}"));
            }
            Err(e) => return Err(format!("provisioning transport: {e}")),
        };
        if response.status() != 200 {
            return Err(format!("provisioning HTTP {}", response.status()));
        }
        let mut bytes = Vec::new();
        response
            .into_reader()
            .read_to_end(&mut bytes)
            .map_err(|e| format!("provisioning read: {e}"))?;
        return store_decode(&bytes);
    }
}

/// The reference accepts only HTTPS hosts under `apple.com` without
/// userinfo, port or query separators (lookup URLs are used verbatim).
fn check_apple_url(url: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("Apple endpoint must use HTTPS")?;
    let authority = rest.split('/').next().unwrap_or("");
    if !authority.ends_with(".apple.com")
        || authority.contains(['@', ':', '?', '#', '\\', '\r', '\n'])
    {
        return Err("lookup returned an invalid Apple endpoint".into());
    }
    Ok(())
}

fn envelope(request: plist::Dictionary) -> Vec<u8> {
    let mut root = plist::Dictionary::new();
    root.insert(
        "Header".into(),
        plist::Value::Dictionary(plist::Dictionary::new()),
    );
    root.insert("Request".into(), plist::Value::Dictionary(request));
    encode_plist(&plist::Value::Dictionary(root))
}

fn encode_plist(value: &plist::Value) -> Vec<u8> {
    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, value).expect("plist encode");
    out
}

fn response(value: plist::Value) -> Result<plist::Dictionary, String> {
    let mut root = value
        .into_dictionary()
        .ok_or("provisioning response is not a dict")?;
    match root.remove("Response") {
        Some(plist::Value::Dictionary(d)) => Ok(d),
        _ => Err("provisioning response has no Response dict".into()),
    }
}

/// Store responses may be plist (XML/binary) or JSON; the reference
/// accepts both.
fn store_decode(bytes: &[u8]) -> Result<plist::Value, String> {
    let first = bytes.iter().find(|b| !b.is_ascii_whitespace());
    if matches!(first, Some(b'{') | Some(b'[')) {
        let json: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|e| format!("store JSON: {e}"))?;
        Ok(json_to_plist(json))
    } else {
        plist::from_bytes(bytes).map_err(|e| format!("store plist: {e}"))
    }
}

fn json_to_plist(value: serde_json::Value) -> plist::Value {
    match value {
        serde_json::Value::Null => plist::Value::String(String::new()),
        serde_json::Value::Bool(b) => plist::Value::Boolean(b),
        serde_json::Value::Number(n) => plist::Value::String(n.to_string()),
        serde_json::Value::String(s) => plist::Value::String(s),
        serde_json::Value::Array(a) => {
            plist::Value::Array(a.into_iter().map(json_to_plist).collect())
        }
        serde_json::Value::Object(o) => {
            plist::Value::Dictionary(o.into_iter().map(|(k, v)| (k, json_to_plist(v))).collect())
        }
    }
}

fn check_status(response: &plist::Dictionary) -> Result<(), String> {
    let status = response
        .get("Status")
        .and_then(plist::Value::as_dictionary)
        .ok_or("missing provisioning result code")?;
    let code = status
        .get("ec")
        .and_then(|v| {
            v.as_signed_integer()
                .or_else(|| v.as_unsigned_integer().map(|u| u as i64))
        })
        .ok_or("missing provisioning result code")?;
    if code == 0 {
        Ok(())
    } else {
        Err(format!("device provisioning rejected (code {code})"))
    }
}

fn binary_field(dict: &plist::Dictionary, key: &str) -> Result<Vec<u8>, String> {
    match dict.get(key) {
        Some(plist::Value::Data(bytes)) => Ok(bytes.clone()),
        Some(plist::Value::String(text)) => base64::engine::general_purpose::STANDARD
            .decode(text)
            .map_err(|e| format!("{key}: invalid base64: {e}")),
        _ => Err(format!("missing {key}")),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::private_file::write_atomic(path, bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

pub(crate) fn unix_now() -> Result<u64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("clock: {e}"))
}

fn random_device_id() -> String {
    let mut b = rand::random::<[u8; 16]>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn uuid_with_hyphens() -> String {
    let hex = hex::encode(rand::random::<[u8; 16]>());
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn iso8601_utc(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's `civil_from_days` (days since 1970-01-01 → y/m/d).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn data_root() -> PathBuf {
    crate::gsettings::data_dir()
        .map(|d| d.join("adi"))
        .unwrap_or_else(|_| PathBuf::from("amdc-adi"))
}

/// Default GSA profile directory in the amdc data home.
pub(crate) fn default_dir() -> PathBuf {
    data_root().join(platform_name(desired_gsa_platform()))
}

fn store_dir() -> PathBuf {
    data_root().join("store")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gsa_identity_read_and_parse_errors_do_not_provision() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(IDENTITY_NAME)).unwrap();
        assert!(load_or_provision(dir.path()).is_err());

        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join(IDENTITY_NAME), b"").unwrap();
        assert!(load_or_provision(other.path()).is_err());

        let profile_error = tempfile::tempdir().unwrap();
        let identity = Identity::new(ProfilePlatform::Mac);
        std::fs::write(
            profile_error.path().join(IDENTITY_NAME),
            identity_json(&identity),
        )
        .unwrap();
        std::fs::create_dir(profile_error.path().join(PROFILE_NAME)).unwrap();
        assert!(load_or_provision(profile_error.path()).is_err());
    }

    #[test]
    fn store_identity_read_and_parse_errors_do_not_provision() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(IDENTITY_NAME)).unwrap();
        assert!(load_or_provision_store(dir.path()).is_err());

        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join(IDENTITY_NAME), b"").unwrap();
        assert!(load_or_provision_store(other.path()).is_err());

        let profile_error = tempfile::tempdir().unwrap();
        let identity = StoreIdentity::new();
        std::fs::write(
            profile_error.path().join(IDENTITY_NAME),
            store_identity_json(&identity),
        )
        .unwrap();
        std::fs::create_dir(profile_error.path().join(PROFILE_NAME)).unwrap();
        assert!(load_or_provision_store(profile_error.path()).is_err());
    }

    #[test]
    fn private_write_replaces_the_whole_profile_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PROFILE_NAME);
        write_private(&path, b"first").unwrap();
        write_private(&path, b"second-complete").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second-complete");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn summarize_http_error_body_strips_html_tags() {
        let html = "<html>\n<head><title>503 Service Temporarily Unavailable</title></head>\n<body>\n<center><h1>503 Service Temporarily Unavailable</h1></center>\n<hr><center>Apple</center>\n</body>\n</html>";
        let summary = summarize_http_error_body(html);
        assert!(!summary.contains('<'));
        assert!(summary.contains("503 Service Temporarily Unavailable"));
    }
}
