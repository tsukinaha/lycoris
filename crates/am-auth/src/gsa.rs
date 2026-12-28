//! GrandSlam (GSA) SRP-6a login — pure Rust, Apple's variant.
//!
//! Apple's `akd`/`AuthenticateFlow` (what the closed wrapper borrowed from
//! `libstoreservicescore.so`) speaks this protocol to
//! `POST https://gsa.apple.com/grandslam/GsService2`: an XML plist
//! `{"Header": {"Version": "1.0.1"}, "Request": {...}}` whose `o` field
//! selects the step.
//!
//! 1. **init** — `{"u": appleId, "A2k": A, "ps": ["s2k", "s2k_fo"], "o":
//!    "init", "cpd": {...}}` → `{"sp": "s2k"|"s2k_fo", "s": salt, "i":
//!    iterations, "B": serverPublic, "c": challenge}`.
//! 2. **complete** — `{"u": appleId, "c": challenge, "M1": M1, "o":
//!    "complete", "cpd": {...}}` → `{"M2": M2, "spd": encrypted}`.
//!    `M2` is verified (mutual authentication) and `spd` is decrypted
//!    into the account payload: `DsPrsId`, `adsid`, `GsIdmsToken`, and
//!    the app-token table `t` (the PET lives at
//!    `t["com.apple.gs.idms.pet"]["token"]`).
//! 3. **second factor** (only when the account requires it and no PET was
//!    issued): `GET /auth/verify/trusteddevice` pushes a prompt to the
//!    user's trusted devices, `GET /grandslam/GsService2/validate` with
//!    `Security-Code: <code>` consumes it, then step 1–2 run once more
//!    and the new `spd` carries the PET. The Android `AuthenticateFlow`
//!    shape (password followed by the code, resubmitted through SRP) is
//!    kept as the fallback when the validate route is unavailable.
//!
//! ## SRP variant (bit-exact with the server)
//!
//! The server accepts the RFC 5054 shape with SHA-256, the 2048-bit
//! group, `k = H(PAD(N) | PAD(g))` — **not** the `H(N) ⊕ H(g)` form —
//! and the Apple deviation `x = H(s | H(":" | p))` (no username; the
//! colon stays). `A`/`B` are hashed in their minimal big-endian form
//! inside `M1`/`M2` but left-padded to 256 bytes for `u`. The password
//! `p` is never the raw secret: it is `PBKDF2-HMAC-SHA256(SHA256(pwd)
//! [or its hex for s2k_fo], salt, iterations, 32)` (the "s2k key").
//! `K = SHA256(S)`, `spd` key/iv = `HMAC-SHA256(K, "extra data key:" /
//! "extra data iv:")` with AES-256-CBC + PKCS#7.
//!
//! These choices mirror the reference clients the server is known to
//! accept (pysrp configured `rfc5054_enable()` + `no_username_in_x()`),
//! not a guess; every encoding rule above is pinned by a unit test.
//!
//! ## Device data (`cpd`) and anisette
//!
//! `cpd` carries the client's device/locale material. The anisette pair
//! (`X-Apple-I-MD` / `X-Apple-I-MD-M`, a time-bound OTP derived from an
//! ADI profile) is now derived in-process: [`AnisetteSource::Adi`]
//! (the default) provisions and keeps a Mac GrandSlam profile in the
//! data home and reads the pair from it, with no server, binary, or FFI.
//! Fixed values (`AM_ANISETTE_MD`, `AM_ANISETTE_M`) and an explicit
//! user-run anisette server (`AM_ANISETTE_URL`) remain as overrides.
//! The pair is fetched fresh before every request because the OTP is
//! short-lived; nothing is spawned, mounted or loaded.

use crate::store::AnisetteIdentity;
use crate::AuthError;
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// GrandSlam endpoint (one URL; `o` selects the step).
pub const GSA_URL: &str = "https://gsa.apple.com/grandslam/GsService2";
/// Trusted-device second-factor trigger.
const TRUSTED_DEVICE_URL: &str = "https://gsa.apple.com/auth/verify/trusteddevice";
/// Second-factor code submission.
const VALIDATE_URL: &str = "https://gsa.apple.com/grandslam/GsService2/validate";

/// The client identity every GrandSlam and `/auth` request presents:
/// a **current** Mac running `akd`. The two strings are a matched pair
/// — Apple's GSA edge answers 503 to a `User-Agent` that disagrees with
/// the client info (AltStore #1851) — and both are overridable
/// (`AM_GSA_USER_AGENT`, `AM_GSA_CLIENT_INFO`) for a different host.
///
/// Why a current identity and never the anisette server's own: Apple
/// answers the SRP leg for any well-formed identity, but **refuses the
/// 2FA round for an old one**. With the public servers' `<Mac OS
/// X;10.12.6;16G29>` (what `new.ani.sidestore.io` still sends), the
/// trusted-device push is dropped — the request answers the generic
/// 401 page and no prompt ever reaches the devices (observed here
/// 2026-12-02; iloader #1203 §2, AltStore #1772). A current `Mac OS
/// X` identity ends the loop. `<macOS;…>` is 503 at the edge since
/// 2026-11-19; `Mac OS X` is what akd itself sends.
fn gsa_user_agent() -> String {
    std::env::var("AM_GSA_USER_AGENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "akd/1.0 CFNetwork/3896.300.31 Darwin/27.3.0".to_string())
}

/// See [`gsa_user_agent`].
fn gsa_client_info() -> String {
    std::env::var("AM_GSA_CLIENT_INFO")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            "<MacBookAir10,1> <Mac OS X;27.3;26C5035r> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
                .to_string()
        })
}
const XCODE_APP_INFO: &str = "com.apple.gs.xcode.auth";
/// Current Xcode, matching the identity above (the 2FA endpoints
/// identify as Xcode; an 11.2 version next to a 27.x identity is the
/// mismatch Apple keeps asking for a new code on — iloader #1203 §2).
const XCODE_VERSION: &str = "27.0 (27A5218g)";

/// RFC 5054 2048-bit group.
const N_HEX: &str = "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB694B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";
const G: u32 = 2;

/// Decrypted `spd`: the account identity + tokens GrandSlam issues.
#[derive(Clone, Default)]
pub struct Spd {
    /// Numeric DS ID (`DsPrsId`).
    pub dsid: String,
    /// Account DS ID GUID (`adsid`).
    pub adsid: String,
    /// Long-lived identity token (`GsIdmsToken`) — the `t` family.
    pub gs_idms_token: String,
    /// The PET (`com.apple.gs.idms.pet`); absent until any required
    /// second factor is satisfied.
    pub pet: Option<String>,
    /// Every service token the `spd` carries: service id → token string.
    /// The post-2FA `spd` names ~21 services, not only the PET.
    pub tokens: Vec<(String, String)>,
    /// 32-byte application-token key and its challenge: the `apptokens`
    /// exchange is keyed on `sk` (HMAC), not on the PET.
    pub sk: Vec<u8>,
    pub c: Vec<u8>,
}

/// Anisette pair (device attestation headers) plus the identity it was
/// provisioned for.
///
/// Every field the provider sends is relayed **verbatim**: GrandSlam
/// checks `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`, `X-Mme-Device-Id`
/// and `X-MMe-Client-Info` against the pair it minted (since
/// 2026-11-21), so substituting a constant of our own is what buys
/// `-22410` / `-29004`.
#[derive(Debug, Clone)]
pub struct Anisette {
    pub md: String,
    pub md_m: String,
    /// `X-Apple-I-MD-RINFO` as provisioned (a provider's value is never
    /// rewritten; a static pair defaults to `17106176`).
    pub rinfo: String,
    /// `X-Apple-I-MD-LU` / `X-Mme-Device-Id` as provisioned alongside the
    /// pair (V3 servers: `hex(SHA256(keychain identifier))` + a UUID).
    /// Since 2026-11-21 GrandSlam checks both against the pair it mints
    /// and answers `-22410` when a client substitutes its own, so a
    /// provider's values override the locally derived [`DeviceIdentity`];
    /// `None` keeps the legacy local shape.
    pub local_user: Option<String>,
    pub device_id: Option<String>,
    /// `X-MMe-Client-Info` the pair was provisioned with (the anisette
    /// server's own `<MODEL> <OS;…;build> <bundle>` string). Relayed as
    /// the request's client identity so the whole machine picture is one
    /// consistent device; `None` (a static pair) keeps the built-in
    /// akd/iOS default.
    pub client_info: Option<String>,
}

impl Anisette {
    /// The stable machine identity of this pair, as it is persisted with
    /// a session: `device_id`, `local_user`, `client_info` and `rinfo`
    /// stay the same for the life of the provisioned machine, while the
    /// one-time passwords are fetched fresh for every request.
    pub fn identity(&self) -> AnisetteIdentity {
        AnisetteIdentity {
            device_id: self.device_id.clone(),
            local_user: self.local_user.clone(),
            client_info: self.client_info.clone(),
            rinfo: self.rinfo.clone(),
        }
    }
}

/// Device identity derived from the persistent account `guid` — the
/// same bytes every time, so GrandSlam sees one machine.
#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    /// `X-Mme-Device-Id` (upper-case UUID).
    pub udid: String,
    /// `X-Apple-I-MD-LU` (base64 of the upper-case local-user UUID).
    pub local_user_b64: String,
    /// `X-Apple-I-SRL-NO`.
    pub serial: String,
    pub locale: String,
}

impl DeviceIdentity {
    /// Deterministic identity from the 16-hex `guid` (two SHA-256
    /// derived UUIDs; no new state fields). The serial matches the
    /// known-accepted client shape (`"0"`).
    pub fn from_guid(guid: &str) -> Self {
        let udid = uuid_from_seed(format!("amdc:udid:{guid}"));
        let lu = uuid_from_seed(format!("amdc:lu:{guid}"));
        use base64::Engine as _;
        Self {
            udid: udid.to_string(),
            local_user_b64: base64::engine::general_purpose::STANDARD
                .encode(lu.to_string().as_bytes()),
            serial: "0".into(),
            locale: "en_US".into(),
        }
    }
}

/// A UUID (version-4 shape) from a SHA-256 seed.
fn uuid_from_seed(seed: String) -> Uuid {
    let h = Sha256::digest(seed.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid(b)
}

/// A fresh random v4 UUID — `X-Apple-I-Request-UUID`, one per SRP
/// exchange and identical in its `init` and `complete` (a different
/// value per round breaks the server-side correlation).
fn random_uuid() -> Uuid {
    let mut b = rand::random::<[u8; 16]>();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid(b)
}

struct Uuid([u8; 16]);

impl Uuid {
    fn simple(&self) -> String {
        self.0.iter().map(|x| format!("{x:02X}")).collect()
    }
}

impl std::fmt::Display for Uuid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let h = self.simple();
        write!(
            f,
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }
}

// ---------------------------------------------------------------------------
// Anisette (injectable; the native ADI derivation is the open item)
// ---------------------------------------------------------------------------

/// Where the anisette pair comes from.
///
/// `X-Apple-I-MD-M` is a **time-bound OTP**: a pair is only valid for a
/// short window, so a source is consulted before *every* GrandSlam
/// request (a 2FA round trip can take minutes while the user reads a
/// code off their phone). Nothing here spawns, mounts or loads
/// anything — [`AnisetteSource::Url`] only performs HTTP GETs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AnisetteSource {
    /// No pair. GrandSlam refuses Music clients with `-29004` without
    /// it, but the exchange still runs end to end (protocol-level
    /// testing, error mapping, 2FA plumbing).
    #[default]
    None,
    /// Fixed values (`AM_ANISETTE_MD` + `AM_ANISETTE_M`) — a single
    /// OTP pasted in for a scripted login. `AM_ANISETTE_LU` /
    /// `AM_ANISETTE_DEVICE_ID` optionally carry the identity the pair
    /// was minted for.
    Static {
        md: String,
        md_m: String,
        rinfo: &'static str,
        lu: Option<String>,
        device_id: Option<String>,
    },
    /// An anisette server base URL (`AM_ANISETTE_URL`); fetched fresh
    /// for each protocol stage. Only the V1 route (`GET <url>/`) is used; it must
    /// answer JSON with `X-Apple-I-MD` / `X-Apple-I-MD-M` (optionally
    /// `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`, `X-Mme-Device-Id` and
    /// `X-MMe-Client-Info`, flat or under a `headers` object). The
    /// identity fields are relayed verbatim — see [`Anisette`].
    Url(String),
    /// Native ADI: the in-process Mac profile in this directory
    /// (`identity.json` + `adi.pb`), provisioned on first use and then
    /// used to derive the pair locally. No server, no external binary.
    Adi(std::path::PathBuf),
}

impl AnisetteSource {
    /// Build the source from the environment (see the variants).
    ///
    /// Precedence: static pair → `AM_ANISETTE_URL` (the literal `none`
    /// disables anisette entirely) → native ADI in the amdc data home.
    pub fn from_env() -> Self {
        let rinfo: &'static str = match std::env::var("AM_ANISETTE_RINFO").as_deref() {
            Ok("50660608") => "50660608",
            _ => "17106176",
        };
        let lu = non_empty_env("AM_ANISETTE_LU");
        let device_id = non_empty_env("AM_ANISETTE_DEVICE_ID");
        if let (Ok(md), Ok(md_m)) = (
            std::env::var("AM_ANISETTE_MD"),
            std::env::var("AM_ANISETTE_M"),
        ) {
            if !md.is_empty() && !md_m.is_empty() {
                return Self::Static {
                    md,
                    md_m,
                    rinfo,
                    lu,
                    device_id,
                };
            }
        }
        match std::env::var("AM_ANISETTE_URL")
            .ok()
            .map(|u| u.trim().to_string())
        {
            Some(u) if u.eq_ignore_ascii_case("none") => Self::None,
            Some(u) if !u.is_empty() => Self::Url(u.trim_end_matches('/').to_string()),
            _ => Self::Adi(crate::adi_online::default_dir()),
        }
    }

    /// A fresh pair for one request.
    pub fn get(&self) -> Option<Anisette> {
        match self.get_checked() {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("amdc: anisette unavailable: {e}");
                None
            }
        }
    }

    /// A fresh pair for one request, surfacing remote anisette server errors
    /// explicitly so callers can show actionable diagnostics instead of falling
    /// back to a headerless login that Apple rejects with an opaque code.
    pub fn get_checked(&self) -> Result<Option<Anisette>, AuthError> {
        match self {
            Self::None => Ok(None),
            Self::Static {
                md,
                md_m,
                rinfo,
                lu,
                device_id,
            } => Ok(Some(Anisette {
                md: md.clone(),
                md_m: md_m.clone(),
                rinfo: (*rinfo).to_string(),
                local_user: lu.clone(),
                device_id: device_id.clone(),
                client_info: None,
            })),
            Self::Url(base) => fetch_anisette_checked(base)
                .map(Some)
                .map_err(|e| AuthError::Protocol(format!("Anisette 服务器 ({base}) 不可用：{e}"))),
            Self::Adi(dir) => match crate::adi_online::anisette(dir) {
                Ok(pair) => Ok(Some(pair)),
                Err(e) => {
                    eprintln!("amdc: native ADI anisette unavailable: {e}");
                    Ok(None)
                }
            },
        }
    }
}

/// One HTTP fetch from an anisette server's root route (`GET <base>/`).
fn fetch_anisette_checked(base: &str) -> Result<Anisette, String> {
    let agent = crate::https::apple_agent();
    let url = format!("{}/", base.trim_end_matches('/'));
    let resp = match agent
        .get(&url)
        .set("User-Agent", concat!("Lycoris/", env!("CARGO_PKG_VERSION")))
        .set("Accept", "application/json")
        .call()
    {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => return Err(format!("HTTP {code}")),
        Err(e) => return Err(e.to_string()),
    };
    let body = resp.into_string().map_err(|e| e.to_string())?;
    parse_anisette_json(&body).ok_or_else(|| "响应缺少有效的 X-Apple-I-MD / X-Apple-I-MD-M 字段".into())
}

fn same_machine(original: &Anisette, refreshed: &Anisette) -> bool {
    original.md_m == refreshed.md_m
        && original.rinfo == refreshed.rinfo
        && original.local_user == refreshed.local_user
        && original.device_id == refreshed.device_id
        && original.client_info == refreshed.client_info
}

fn validate_anisette_refresh(
    original: &Anisette,
    refreshed: Anisette,
) -> Result<Anisette, AuthError> {
    if !same_machine(original, &refreshed) {
        return Err(AuthError::Protocol(
            "anisette provider changed machine identity during login".into(),
        ));
    }
    Ok(refreshed)
}

fn refresh_anisette_with(
    source: &AnisetteSource,
    current: Option<&Anisette>,
    fetch: impl FnOnce() -> Option<Anisette>,
) -> Result<Option<Anisette>, AuthError> {
    match source {
        AnisetteSource::None => Ok(None),
        AnisetteSource::Static { .. } => Err(AuthError::Protocol(
            "static anisette cannot refresh the OTP required by 2FA".into(),
        )),
        AnisetteSource::Adi(_) => {
            let refreshed = fetch().ok_or_else(|| {
                AuthError::Protocol("could not refresh anisette OTP for 2FA".into())
            })?;
            match current {
                Some(current) => validate_anisette_refresh(current, refreshed).map(Some),
                None => Ok(Some(refreshed)),
            }
        }
        AnisetteSource::Url(_) => {
            // 负载均衡的远端 Anisette 池（例如 SideStore New）每次 `GET /` 可能路由到不同后端，
            // 返回不同的 `X-Apple-I-MD-M` / `X-Mme-Device-Id`。若仍是同一台机器则采纳新 OTP；
            // 若后端切换了机器身份（或刷新临时失败），保留本次登录初始绑定的机器身份与 OTP，
            // 避免 2FA 阶段因机器身份变化被直接中断。
            match (current, fetch()) {
                (Some(current), Some(refreshed)) if same_machine(current, &refreshed) => {
                    Ok(Some(refreshed))
                }
                (Some(current), _) => Ok(Some(current.clone())),
                (None, Some(refreshed)) => Ok(Some(refreshed)),
                (None, None) => Err(AuthError::Protocol(
                    "could not refresh anisette OTP for 2FA".into(),
                )),
            }
        }
    }
}

fn refresh_anisette(
    source: &AnisetteSource,
    current: Option<&Anisette>,
) -> Result<Option<Anisette>, AuthError> {
    refresh_anisette_with(source, current, || source.get())
}

fn login_identity(anisette: Option<&Anisette>) -> AnisetteIdentity {
    anisette
        .map(Anisette::identity)
        .unwrap_or_else(|| AnisetteIdentity {
            device_id: None,
            local_user: None,
            client_info: None,
            rinfo: "17106176".into(),
        })
}

/// Parse an anisette server's JSON answer (flat or under `headers`).
pub fn parse_anisette_json(body: &str) -> Option<Anisette> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let root = v.get("headers").unwrap_or(&v);
    let md = root.get("X-Apple-I-MD")?.as_str()?.trim().to_string();
    let md_m = root.get("X-Apple-I-MD-M")?.as_str()?.trim().to_string();
    if md.is_empty() || md_m.is_empty() {
        return None;
    }
    // RINFO is part of the provisioned identity: relayed verbatim when
    // the server sends one, the legacy iOS default otherwise.
    let rinfo = field(root, "X-Apple-I-MD-RINFO").unwrap_or_else(|| "17106176".to_string());
    Some(Anisette {
        md,
        md_m,
        rinfo,
        local_user: field(root, "X-Apple-I-MD-LU"),
        device_id: field(root, "X-Mme-Device-Id"),
        client_info: field(root, "X-MMe-Client-Info"),
    })
}

/// A trimmed, non-empty string field of a JSON object.
fn field(root: &serde_json::Value, key: &str) -> Option<String> {
    root.get(key)
        .and_then(|r| r.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// A trimmed, non-empty environment value.
fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

// ---------------------------------------------------------------------------
// SRP-6a, Apple's shape
// ---------------------------------------------------------------------------

fn n() -> BigUint {
    BigUint::parse_bytes(N_HEX.as_bytes(), 16).expect("group modulus")
}

/** `long_to_bytes`: minimal big-endian (no leading zeros; 0 → empty,
 * matching the reference client's encoding).
 */
fn be(v: &BigUint) -> Vec<u8> {
    if *v == BigUint::from(0u8) {
        Vec::new()
    } else {
        v.to_bytes_be()
    }
}

/// Left-pad to `width` bytes (RFC 5054 `PAD`).
fn pad(v: &BigUint, width: usize) -> Vec<u8> {
    let b = be(v);
    let mut out = vec![0u8; width - b.len()];
    out.extend_from_slice(&b);
    out
}

fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().to_vec()
}

/// `k = H(PAD(N) | PAD(g))` (the server's RFC 5054 form).
fn calculate_k(n: &BigUint, g: &BigUint) -> BigUint {
    BigUint::from_bytes_be(&sha256(&[&pad(n, 256), &pad(g, 256)]))
}

/// `HNxor`: `H(N) ⊕ H(PAD(g))` — the first term of `M1`.
fn hn_xor_g(n: &BigUint, g: &BigUint) -> Vec<u8> {
    let hn = sha256(&[&pad(n, 256)]);
    let hg = sha256(&[&pad(g, 256)]);
    hn.iter().zip(hg.iter()).map(|(a, b)| a ^ b).collect()
}

/// `x = H(salt | H(":" | p))` — Apple's no-username form (colon kept).
fn calculate_x(salt: &[u8], p: &[u8]) -> BigUint {
    let inner = sha256(&[b":", p]);
    BigUint::from_bytes_be(&sha256(&[salt, &inner]))
}

/// The s2k password: `PBKDF2-HMAC-SHA256(SHA256(pwd) [hex for s2k_fo], salt, iters, 32)`.
fn s2k_password(password: &str, salt: &[u8], iterations: u32, scheme: S2kScheme) -> Vec<u8> {
    let digest = sha256(&[password.as_bytes()]);
    let input: Vec<u8> = match scheme {
        S2kScheme::S2k => digest,
        S2kScheme::S2kFo => digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into_bytes(),
    };
    let mut out = vec![0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(&input, salt, iterations, &mut out);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S2kScheme {
    S2k,
    S2kFo,
}

impl S2kScheme {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "s2k" => Some(Self::S2k),
            "s2k_fo" => Some(Self::S2kFo),
            _ => None,
        }
    }
}

/// The client half of one SRP exchange.
struct SrpClient {
    n: BigUint,
    g: BigUint,
    k: BigUint,
    a: BigUint,
    a_pub: BigUint,
    username: String,
}

struct SrpProof {
    m1: Vec<u8>,
    /// Session key `K` (32 bytes) — `spd` and `M2` derive from it.
    k: Vec<u8>,
}

impl SrpClient {
    fn new(username: &str) -> Self {
        let n = n();
        let g = BigUint::from(G);
        let k = calculate_k(&n, &g);
        // 32 random bytes with the top bit set → a 2048-bit exponent.
        let mut raw = rand::random::<[u8; 32]>();
        raw[0] |= 0x80;
        let a = BigUint::from_bytes_be(&raw);
        let a_pub = g.modpow(&a, &n);
        Self {
            n,
            g,
            k,
            a,
            a_pub,
            username: username.to_string(),
        }
    }

    /// `process_challenge`: the two SRP-6a safety checks, then the
    /// shared secret, the session key and `M1`.
    fn process_challenge(
        &self,
        salt: &[u8],
        b_bytes: &[u8],
        password: &[u8],
    ) -> Result<SrpProof, AuthError> {
        let b = BigUint::from_bytes_be(b_bytes);
        if (&b % &self.n) == BigUint::from(0u8) {
            return Err(AuthError::SrpSafetyCheck);
        }
        // `u = H(A ‖ B)` over the *natural-length* big-endian bytes —
        // server-observed (2026-08): only `k`/`M1`'s `g` is padded; a
        // padded `u` here disagrees with the server in the ~1-in-256
        // case where A or B starts with a zero byte.
        let u = BigUint::from_bytes_be(&sha256(&[&be(&self.a_pub), &be(&b)]));
        if u == BigUint::from(0u8) {
            return Err(AuthError::SrpSafetyCheck);
        }
        let x = calculate_x(salt, password);
        let v = self.g.modpow(&x, &self.n);
        // S = (B - k·v)^(a + u·x) mod N, with the base reduced into [0, N).
        let base = (&b + &self.n - (&self.k * &v % &self.n)) % &self.n;
        let exp = &self.a + &u * &x;
        let s = base.modpow(&exp, &self.n);
        let k = sha256(&[&be(&s)]);
        let m1 = sha256(&[
            &hn_xor_g(&self.n, &self.g),
            &sha256(&[self.username.as_bytes()]),
            salt,
            &be(&self.a_pub),
            &be(&b),
            &k,
        ]);
        Ok(SrpProof { m1, k })
    }

    /// `M2 = H(A | M1 | K)` — what the server must answer with.
    fn expected_m2(&self, proof: &SrpProof) -> Vec<u8> {
        sha256(&[&be(&self.a_pub), &proof.m1, &proof.k])
    }
}

/// `spd` key/iv: `HMAC-SHA256(K, label)`, iv truncated to 16 bytes.
fn hmac_sha256(key: &[u8], label: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(label);
    mac.finalize().into_bytes().to_vec()
}

/// AES-256-CBC (PKCS#7) over the `spd` blob — the raw `aes` block
/// cipher with the chaining done here, so no CBC-wrapper features
/// are needed.
fn decrypt_spd(k: &[u8], data: &[u8]) -> Result<Vec<u8>, AuthError> {
    use aes::cipher::{BlockDecrypt, KeyInit};
    let key = hmac_sha256(k, b"extra data key:");
    let iv = &hmac_sha256(k, b"extra data iv:")[..16];
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(AuthError::SpdDecrypt);
    }
    let cipher = aes::Aes256::new_from_slice(&key).map_err(|_| AuthError::SpdDecrypt)?;
    let mut prev = iv.to_vec();
    let mut out = Vec::with_capacity(data.len());
    let (chunks, _) = data.as_chunks::<16>();
    for chunk in chunks {
        let mut block = *chunk;
        cipher.decrypt_block((&mut block[..]).into());
        for i in 0..16 {
            out.push(block[i] ^ prev[i]);
        }
        prev = chunk.to_vec();
    }
    // PKCS#7: the last byte is the pad length (1..=16), all pad bytes equal.
    let pad = *out.last().ok_or(AuthError::SpdDecrypt)? as usize;
    if !(1..=16).contains(&pad)
        || out.len() < pad
        || !out[out.len() - pad..].iter().all(|&b| b as usize == pad)
    {
        return Err(AuthError::SpdDecrypt);
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

// ---------------------------------------------------------------------------
// plist transport
// ---------------------------------------------------------------------------

fn envelope(request: plist::Dictionary) -> Vec<u8> {
    let mut header = plist::Dictionary::new();
    header.insert("Version".into(), plist::Value::String("1.0.1".into()));
    let mut root = plist::Dictionary::new();
    root.insert("Header".into(), plist::Value::Dictionary(header));
    root.insert("Request".into(), plist::Value::Dictionary(request));
    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &plist::Value::Dictionary(root)).expect("plist encode");
    out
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

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The `cpd` client-provided-data dict (device/locale + anisette + the
/// per-exchange request UUID).
fn cpd(
    device: &DeviceIdentity,
    anisette: Option<&Anisette>,
    request_uuid: &Uuid,
) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    let b = |v: &str| plist::Value::String(v.to_string());
    d.insert("bootstrap".into(), plist::Value::Boolean(true));
    d.insert("icscrec".into(), plist::Value::Boolean(true));
    d.insert("pbe".into(), plist::Value::Boolean(false));
    d.insert("prkgen".into(), plist::Value::Boolean(true));
    d.insert("svct".into(), b("iCloud"));
    d.insert("X-Apple-I-Client-Time".into(), b(&iso8601_utc(now_unix())));
    d.insert("X-Apple-I-TimeZone".into(), b("UTC"));
    d.insert(
        "X-Apple-I-Request-UUID".into(),
        b(&request_uuid.to_string()),
    );
    d.insert("loc".into(), b(&device.locale));
    d.insert("X-Apple-Locale".into(), b(&device.locale));
    d.insert(
        "X-Apple-I-MD-RINFO".into(),
        b(anisette.map(|a| a.rinfo.as_str()).unwrap_or("17106176")),
    );
    let (lu, udid) = identity_fields(device, anisette);
    d.insert(
        "X-Apple-I-MD-LU".into(),
        b(lu.unwrap_or(&device.local_user_b64)),
    );
    d.insert("X-Mme-Device-Id".into(), b(udid));
    d.insert("X-Apple-I-SRL-NO".into(), b(&device.serial));
    if let Some(a) = anisette {
        d.insert("X-Apple-I-MD".into(), b(&a.md));
        d.insert("X-Apple-I-MD-M".into(), b(&a.md_m));
    }
    d
}

/// (`X-Apple-I-MD-LU`, `X-Mme-Device-Id`) for one request: the identity
/// the anisette was provisioned with when its provider ships one (V3
/// servers do), else the locally derived [`DeviceIdentity`]. The `cpd`
/// dict and the headers must carry the same values.
fn identity_fields<'a>(
    device: &'a DeviceIdentity,
    anisette: Option<&'a Anisette>,
) -> (Option<&'a str>, &'a str) {
    (
        anisette.and_then(|a| a.local_user.as_deref()),
        anisette
            .and_then(|a| a.device_id.as_deref())
            .unwrap_or(&device.udid),
    )
}

/// The HTTP header set shared by every GrandSlam call.
fn apply_headers(
    req: ureq::Request,
    device: &DeviceIdentity,
    anisette: Option<&Anisette>,
) -> ureq::Request {
    let (lu, udid) = identity_fields(device, anisette);
    // The client identity follows the pair when the provider names one:
    // its anisette was provisioned under *that* machine, and GrandSlam
    // checks the pair against the picture the headers paint.
    // `None` (a static pair) keeps ours.
    let own_client_info = gsa_client_info();
    let client_info = anisette
        .and_then(|a| a.client_info.as_deref())
        .unwrap_or(own_client_info.as_str());
    let mut req = req
        .set("Content-Type", "text/x-xml-plist")
        .set("Accept", "*/*")
        .set("User-Agent", &gsa_user_agent())
        .set("Accept-Language", "en-us")
        .set("X-Apple-Client-App-Name", "akd")
        .set("X-MMe-Client-Info", client_info)
        .set("X-Mme-Device-Id", udid);
    if let Some(a) = anisette {
        req = req
            .set("X-Apple-I-MD", &a.md)
            .set("X-Apple-I-MD-M", &a.md_m)
            .set("X-Apple-I-MD-RINFO", &a.rinfo);
    }
    if let Some(lu) = lu {
        req = req.set("X-Apple-I-MD-LU", lu);
    }
    req
}

/// POST the plist envelope; return the `Response` dict. `anisette` is
/// the pair the caller fetched once for the whole exchange.
fn gsa_post(
    agent: &ureq::Agent,
    request: plist::Dictionary,
    device: &DeviceIdentity,
    anisette: Option<&Anisette>,
) -> Result<plist::Dictionary, AuthError> {
    let body = envelope(request);
    // GrandSlam answers several error classes with a non-2xx status but
    // a well-formed plist body (Status.ec/em); take the body either way
    // and let the Status mapping below speak.
    let resp = match apply_headers(agent.post(GSA_URL), device, anisette).send_bytes(&body) {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(AuthError::Http(Box::new(e))),
    };
    let bytes = resp
        .into_string()
        .map_err(|e| AuthError::HttpRead(std::io::Error::other(e.to_string())))?
        .into_bytes();
    response_dict(&bytes, "gsa")
}

/// Parse a GrandSlam answer body into its `Response` dict, turning the
/// error envelope (`Status.{ec,em}`) into [`AuthError::Apple`]. A
/// non-plist reply surfaces Apple's own body (never our credentials) so
/// it is diagnosable from the error alone; `what` names the operation.
fn response_dict(bytes: &[u8], what: &str) -> Result<plist::Dictionary, AuthError> {
    let v: plist::Value = plist::from_bytes(bytes).map_err(|e| {
        let snippet: String = String::from_utf8_lossy(bytes).chars().take(300).collect();
        AuthError::Protocol(format!(
            "{what}: non-plist response ({e}); body: {snippet:?}"
        ))
    })?;
    let root = v
        .into_dictionary()
        .ok_or_else(|| AuthError::Protocol(format!("{what}: root is not a dict")))?;
    let response = root
        .get("Response")
        .ok_or_else(|| AuthError::Protocol(format!("{what}: no Response")))?
        .as_dictionary()
        .ok_or_else(|| AuthError::Protocol(format!("{what}: Response is not a dict")))?
        .clone();
    // Error envelope: Status.{ec,em} (ec may also be present on success
    // with a non-zero code only on failure; 0 is not treated as error).
    if let Some(status) = response.get("Status").and_then(|s| s.as_dictionary()) {
        let ec = status
            .get("ec")
            .and_then(|c| {
                c.as_signed_integer()
                    .or_else(|| c.as_unsigned_integer().map(|u| u as i64))
            })
            .unwrap_or(0);
        if ec != 0 {
            let em = status
                .get("em")
                .and_then(|m| m.as_string())
                .unwrap_or("")
                .to_string();
            return Err(AuthError::Apple(ec, em));
        }
    }
    Ok(response)
}

// ---------------------------------------------------------------------------
// apptokens (application-token exchange on an authenticated session)
// ---------------------------------------------------------------------------

/// Decrypt the `apptokens` answer `et`: `"XYZ" | IV(16) | ciphertext |
/// tag(16)`, AES-256-GCM under `sk` with the 3-byte `XYZ` header as
/// additional authenticated data. A wrong key or a tampered envelope
/// fails the tag check ([`AuthError::AppTokenDecrypt`]) rather than
/// yielding plaintext.
///
/// Apple's envelope carries a **16-byte** IV, not GCM's usual 12-byte
/// nonce, so the cipher is instantiated with `U16` as its nonce size
/// (the reference client passes the same length to its GCM library).
/// Instantiating the 12-byte `Aes256Gcm` alias instead would panic on
/// the nonce slice's length.
fn decrypt_et(sk: &[u8], et: &[u8]) -> Result<Vec<u8>, AuthError> {
    use aes::cipher::consts::U16;
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{AesGcm, KeyInit, Nonce};

    if et.len() <= 35 || &et[..3] != b"XYZ" {
        return Err(AuthError::AppTokenDecrypt);
    }
    type Gcm16 = AesGcm<aes::Aes256, U16>;
    let cipher = Gcm16::new_from_slice(sk).map_err(|_| AuthError::AppTokenDecrypt)?;
    let nonce = Nonce::<U16>::from_slice(&et[3..19]);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &et[19..],
                aad: &et[..3],
            },
        )
        .map_err(|_| AuthError::AppTokenDecrypt)
}

/// The stored session an `apptokens` exchange is made on: the login's
/// account id, identity token, and the key/challenge pair the exchange
/// is keyed on. Borrowed from the persisted state for one call.
pub struct AppTokenSession<'a> {
    /// Account DS ID GUID (`spd` adsid) — the `u` of the request.
    pub adsid: &'a str,
    /// `GsIdmsToken` as the login `spd` carried it — the `t` of the
    /// request.
    pub idms_token: &'a str,
    /// 32-byte application-token key (`spd` sk).
    pub sk: &'a [u8],
    /// The challenge it answers (`spd` c).
    pub challenge: &'a [u8],
}

/// Exchange the authenticated session for one application token (the
/// GrandSlam `o = apptokens` operation).
///
/// GrandSlam binds the session to the machine it was authenticated as,
/// so `identity` is the login's own [`AnisetteIdentity`] and the
/// one-time passwords are fetched fresh; a request from any other
/// machine is refused with `-22411`. `headers` are added on top of the
/// GrandSlam set: a service may require its own identifying headers
/// (`X-Apple-App-Info` and the like), which are the caller's to name.
/// Returns the token and its expiry in milliseconds since the epoch
/// (`0` when Apple names none).
pub fn fetch_app_token(
    device: &DeviceIdentity,
    anisette: &AnisetteSource,
    identity: &AnisetteIdentity,
    session: &AppTokenSession<'_>,
    app: &str,
    headers: &[(&str, &str)],
) -> Result<(String, u64), AuthError> {
    let AppTokenSession {
        adsid,
        idms_token,
        sk,
        challenge,
    } = *session;
    if sk.len() != 32 || challenge.is_empty() || challenge.len() > 4096 {
        return Err(AuthError::Protocol(format!(
            "apptokens: invalid session key ({} bytes) or challenge ({} bytes)",
            sk.len(),
            challenge.len()
        )));
    }
    let agent = crate::https::apple_agent();
    // The pair is fresh; the machine it speaks for is the login's.
    let otp = anisette.get();
    let pair = otp.map(|fresh| Anisette {
        md: fresh.md,
        md_m: fresh.md_m,
        rinfo: identity.rinfo.clone(),
        local_user: identity.local_user.clone(),
        device_id: identity.device_id.clone(),
        client_info: identity.client_info.clone(),
    });
    let pair = pair.as_ref();

    let s = |v: &str| plist::Value::String(v.to_string());
    let mut request = plist::Dictionary::new();
    request.insert("o".into(), s("apptokens"));
    request.insert("u".into(), s(adsid));
    request.insert("app".into(), plist::Value::Array(vec![s(app)]));
    request.insert("c".into(), plist::Value::Data(challenge.to_vec()));
    request.insert("t".into(), s(idms_token));
    let checksum = hmac_sha256(
        sk,
        &[b"apptokens", adsid.as_bytes(), app.as_bytes()].concat(),
    );
    request.insert("checksum".into(), plist::Value::Data(checksum));
    // `cpd` rides as a nested dict beside the operation fields.
    request.insert(
        "cpd".into(),
        plist::Value::Dictionary(cpd(device, pair, &random_uuid())),
    );
    let body = envelope(request);
    let mut req = apply_headers(agent.post(GSA_URL), device, pair);
    for (k, v) in headers {
        req = req.set(k, v);
    }
    let resp = match req.send_bytes(&body) {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(AuthError::Http(Box::new(e))),
    };
    let bytes = resp
        .into_string()
        .map_err(|e| AuthError::HttpRead(std::io::Error::other(e.to_string())))?
        .into_bytes();
    let response = response_dict(&bytes, "apptokens")?;
    let et = response
        .get("et")
        .and_then(|e| e.as_data())
        .ok_or_else(|| AuthError::Protocol("apptokens: no et in Response".into()))?;
    let clear = decrypt_et(sk, et)?;
    let parsed: plist::Value = plist::from_bytes(&clear).map_err(AuthError::Plist)?;
    let session = parsed
        .into_dictionary()
        .ok_or_else(|| AuthError::Protocol("apptokens: decrypted blob is not a dict".into()))?;
    let token = session
        .get("t")
        .and_then(|t| t.as_dictionary())
        .and_then(|t| t.get(app))
        .and_then(|e| e.as_dictionary())
        .ok_or_else(|| AuthError::Protocol(format!("apptokens: no token for {app}")))?;
    let value = token
        .get("token")
        .and_then(|t| t.as_string())
        .ok_or_else(|| AuthError::Protocol(format!("apptokens: {app} token is not a string")))?
        .to_string();
    let expiry = token
        .get("expiry")
        .and_then(|e| e.as_unsigned_integer())
        .unwrap_or(0);
    Ok((value, expiry))
}

// ---------------------------------------------------------------------------
// The login exchange
// ---------------------------------------------------------------------------

/// One full SRP login (init + complete) → the decrypted `spd`.
fn authenticate(
    agent: &ureq::Agent,
    username: &str,
    password: &str,
    device: &DeviceIdentity,
    anisette: Option<&Anisette>,
) -> Result<Spd, AuthError> {
    let srp = SrpClient::new(username);
    let request_uuid = random_uuid();

    // init
    let mut init = plist::Dictionary::new();
    init.insert(
        "cpd".into(),
        plist::Value::Dictionary(cpd(device, anisette, &request_uuid)),
    );
    init.insert("u".into(), plist::Value::String(username.to_string()));
    init.insert("A2k".into(), plist::Value::Data(be(&srp.a_pub)));
    init.insert(
        "ps".into(),
        plist::Value::Array(vec![
            plist::Value::String("s2k".into()),
            plist::Value::String("s2k_fo".into()),
        ]),
    );
    init.insert("o".into(), plist::Value::String("init".into()));
    let r = gsa_post(agent, init, device, anisette)?;

    let scheme = r
        .get("sp")
        .and_then(|s| s.as_string())
        .and_then(S2kScheme::parse)
        .ok_or_else(|| AuthError::Protocol("gsa: unsupported password scheme".into()))?;
    let salt = r
        .get("s")
        .and_then(|s| s.as_data())
        .ok_or_else(|| AuthError::Protocol("gsa: init has no salt".into()))?
        .to_vec();
    let iterations = r
        .get("i")
        .and_then(|i| {
            i.as_unsigned_integer()
                .or_else(|| i.as_signed_integer().map(|s| s as u64))
        })
        .ok_or_else(|| AuthError::Protocol("gsa: init has no iteration count".into()))?;
    let iterations = u32::try_from(iterations)
        .map_err(|_| AuthError::Protocol("gsa: bad iteration count".into()))?;
    let b = r
        .get("B")
        .and_then(|b| b.as_data())
        .ok_or_else(|| AuthError::Protocol("gsa: init has no B".into()))?
        .to_vec();
    let c = r
        .get("c")
        .and_then(|c| c.as_string())
        .ok_or_else(|| AuthError::Protocol("gsa: init has no challenge".into()))?
        .to_string();

    // complete
    let p = s2k_password(password, &salt, iterations, scheme);
    let proof = srp.process_challenge(&salt, &b, &p)?;
    let mut done = plist::Dictionary::new();
    done.insert(
        "cpd".into(),
        plist::Value::Dictionary(cpd(device, anisette, &request_uuid)),
    );
    done.insert("u".into(), plist::Value::String(username.to_string()));
    done.insert("c".into(), plist::Value::String(c));
    done.insert("M1".into(), plist::Value::Data(proof.m1.clone()));
    done.insert("o".into(), plist::Value::String("complete".into()));
    let r = gsa_post(agent, done, device, anisette)?;
    let m2 = r
        .get("M2")
        .and_then(|m| m.as_data())
        .ok_or_else(|| AuthError::Protocol("gsa: complete has no M2".into()))?;
    if m2 != srp.expected_m2(&proof).as_slice() {
        return Err(AuthError::SrpSafetyCheck);
    }
    let spd_enc = r
        .get("spd")
        .and_then(|s| s.as_data())
        .ok_or_else(|| AuthError::Protocol("gsa: complete has no spd".into()))?
        .to_vec();
    let spd_plist = decrypt_spd(&proof.k, &spd_enc)?;
    parse_spd(&spd_plist)
}

/// Pull the identity/token fields out of a decrypted `spd` plist.
fn parse_spd(bytes: &[u8]) -> Result<Spd, AuthError> {
    let v: plist::Value = plist::from_bytes(bytes).map_err(AuthError::Plist)?;
    let d = v
        .as_dictionary()
        .ok_or_else(|| AuthError::Protocol("spd: not a dict".into()))?;
    let s = |k: &str| d.get(k).and_then(|v| v.as_string()).map(str::to_string);
    let dsid = d
        .get("DsPrsId")
        .and_then(|v| {
            v.as_unsigned_integer()
                .map(|u| u.to_string())
                .or_else(|| v.as_signed_integer().map(|s| s.to_string()))
        })
        .or_else(|| s("DsPrsId"))
        .unwrap_or_default();
    let t = d.get("t").and_then(|t| t.as_dictionary());
    let service_token = |name: &str| {
        t.and_then(|t| t.get(name))
            .and_then(|p| p.as_dictionary())
            .and_then(|p| p.get("token"))
            .and_then(|v| v.as_string())
            .map(str::to_string)
    };
    let pet = service_token("com.apple.gs.idms.pet");
    let mut tokens: Vec<(String, String)> = t
        .into_iter()
        .flat_map(|t| t.iter())
        .filter_map(|(service, entry)| {
            let token = entry
                .as_dictionary()
                .and_then(|p| p.get("token"))
                .and_then(|v| v.as_string())?;
            Some((service.to_string(), token.to_string()))
        })
        .collect();
    tokens.sort();
    let bytes = |k: &str| d.get(k).and_then(|v| v.as_data()).map(<[u8]>::to_vec);
    let out = Spd {
        dsid,
        adsid: s("adsid").unwrap_or_default(),
        gs_idms_token: s("GsIdmsToken").unwrap_or_default(),
        pet,
        tokens,
        sk: bytes("sk").unwrap_or_default(),
        c: bytes("c").unwrap_or_default(),
    };
    if out.gs_idms_token.is_empty() {
        return Err(AuthError::Protocol("spd: no GsIdmsToken".into()));
    }
    Ok(out)
}

impl std::fmt::Debug for Spd {
    /// Names and presence only: `sk` and every token stay out of logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spd")
            .field("dsid", &self.dsid)
            .field("adsid", &self.adsid)
            .field("pet", &self.pet.is_some())
            .field("services", &self.services().collect::<Vec<_>>())
            .field("sk_len", &self.sk.len())
            .field("c_len", &self.c.len())
            .finish()
    }
}

impl Spd {
    /// The service ids the `spd` issued, sorted — never the tokens.
    pub fn services(&self) -> impl Iterator<Item = &str> {
        self.tokens.iter().map(|(service, _)| service.as_str())
    }

    /// The token issued for one service, if the `spd` carries it.
    pub fn service_token(&self, service: &str) -> Option<&str> {
        self.tokens
            .iter()
            .find(|(s, _)| s == service)
            .map(|(_, token)| token.as_str())
    }
}

/// `X-Apple-Identity-Token: base64(adsid:GsIdmsToken)` — the session
/// the second-factor endpoints authenticate. The **`adsid`**, not the
/// numeric `DsPrsId`: with the latter `/validate` answers 401 for a
/// correct code (observed against the reference run; both live in the
/// spd).
fn identity_token(spd: &Spd) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", spd.adsid, spd.gs_idms_token))
}

/// The request shape both 2FA endpoints share (AltSign's
/// `requestTwoFactorCodeForDSID`): a **GET** with Xcode's identity on
/// top of the GrandSlam header set, answered in `text/x-xml-plist`.
/// AltSign sends this as a GET; a POST with an empty body is answered
/// 500 (observed 2026-12-02).
fn xcode_2fa_request(
    agent: &ureq::Agent,
    url: &str,
    spd: &Spd,
    device: &DeviceIdentity,
    anisette: Option<&Anisette>,
) -> ureq::Request {
    apply_headers(agent.get(url), device, anisette)
        .set("Accept", "text/x-xml-plist")
        .set("User-Agent", "Xcode")
        .set("X-Apple-Identity-Token", &identity_token(spd))
        .set("X-Apple-App-Info", XCODE_APP_INFO)
        .set("X-Xcode-Version", XCODE_VERSION)
        .set("X-Apple-I-Client-Time", iso8601_utc(now_unix()).as_str())
        .set("X-Apple-Locale", "en_US")
        .set("X-Apple-I-TimeZone", "UTC")
}

/// Push a trusted-device prompt (`GET /auth/verify/trusteddevice`).
///
/// The answer is an HTML page we never use. A 2xx is the push going
/// out; Apple's 401 page ("enter the password") is what it serves when
/// it did not take the session, and the reference flow keeps going
/// anyway because the prompt is raised server-side by the SRP `complete`
/// answer (`Status.au = trustedDeviceSecondaryAuth`) — the real verdict
/// is the later [`submit_security_code`]. Anything else (403 from the
/// GSA edge, 5xx) means the request never reached the handler, and is
/// surfaced so the caller does not wait for a code. Returns the HTTP
/// status for diagnostics.
fn trigger_trusted_device(
    agent: &ureq::Agent,
    spd: &Spd,
    device: &DeviceIdentity,
    anisette: Option<&Anisette>,
) -> Result<u16, AuthError> {
    let req = xcode_2fa_request(agent, TRUSTED_DEVICE_URL, spd, device, anisette);
    let status = match req.call() {
        Ok(r) => r.status(),
        Err(ureq::Error::Status(c, _)) => c,
        Err(e) => return Err(AuthError::Http(Box::new(e))),
    };
    if status == 401 || (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(AuthError::Protocol(format!(
            "2fa push refused: status {status}"
        )))
    }
}

/// Submit the six-digit code (`GET /grandslam/GsService2/validate`).
/// A 2xx whose body carries `ec = 0` means accepted; a 2xx with any
/// other code is a rejected/expired code (`验证码不正确`). A 401 is
/// neither: the session itself was refused (see [`identity_token`]).
fn submit_security_code(
    agent: &ureq::Agent,
    spd: &Spd,
    code: &str,
    device: &DeviceIdentity,
    anisette: Option<&Anisette>,
) -> Result<bool, AuthError> {
    let req =
        xcode_2fa_request(agent, VALIDATE_URL, spd, device, anisette).set("security-code", code);
    match req.call() {
        Ok(r) => {
            let body = r.into_string().unwrap_or_default();
            Ok(validate_ec(&body) == Some(0))
        }
        // A 401 is the session refused, never a wrong code (a wrong
        // code is a 2xx with `ec != 0`); anything else 4xx/5xx is the
        // endpoint's own "rejected".
        Err(ureq::Error::Status(401, _)) => Err(AuthError::Protocol(
            "2fa validate: session refused (401) — the identity token was not accepted".into(),
        )),
        Err(ureq::Error::Status(..)) => Ok(false),
        Err(e) => Err(AuthError::Http(Box::new(e))),
    }
}

/// `ec` out of the validate answer — a plist (`<key>ec</key><integer>`)
/// in the reference, read leniently as text so an `<integer>` in any
/// wrapping is understood.
fn validate_ec(body: &str) -> Option<i64> {
    let v: plist::Value = plist::from_bytes(body.as_bytes()).ok()?;
    let d = v.as_dictionary()?;
    let ec = d.get("ec")?;
    ec.as_unsigned_integer()
        .map(|u| u as i64)
        .or_else(|| ec.as_signed_integer())
        .or_else(|| ec.as_string().and_then(|s| s.trim().parse().ok()))
}

/// Apple IDs are case-insensitive and GrandSlam keys the account (and the
/// SRP identity `I` hashed into M1) on the lower-cased form; a mixed-case
/// `u` is refused with `-22406` (community reports, 2026-11/12). Trim and
/// lowercase once, at the entry, so every exchange and the stored
/// identity agree.
fn normalize_apple_id(username: &str) -> String {
    username.trim().to_lowercase()
}

/// Pure-Rust Apple ID login → `spd` (with PET when satisfied).
///
/// `two_fa` is consulted once per attempt when the account demands a
/// second factor; a rejected code makes the caller try again by
/// re-invoking this function.
///
/// Native ADI derives a fresh time-bound OTP from the same persisted
/// profile before every 2FA stage. An online provider is queried again
/// too, but its refreshed pair must retain the original MD-M and machine
/// identity fields. A V1 provider that provisions a different machine on
/// every GET is rejected explicitly rather than either reusing an expired
/// OTP or presenting GrandSlam with two machines.
///
/// `two_fa` receives the HTTP status the trusted-device push came
/// back with (401 is Apple's "pushed"), for the caller to show.
///
/// Returns the `spd` together with the **machine identity** the login was
/// authenticated as. GrandSlam binds the session to that machine: a
/// later exchange on the same session (`apptokens`) that presents a
/// different one is refused with `-22411`. The identity is what the
/// caller must persist; the one-time passwords are not part of it.
pub fn login<F>(
    username: &str,
    password: &str,
    device: &DeviceIdentity,
    anisette: &AnisetteSource,
    mut two_fa: F,
) -> Result<Login, AuthError>
where
    F: FnMut(u16) -> Result<String, AuthError>,
{
    let username = normalize_apple_id(username);
    let username = username.as_str();
    let agent: Arc<ureq::Agent> = Arc::new(crate::https::apple_agent());
    let mut anisette_pair = anisette.get_checked()?;
    let mut spd = match authenticate(&agent, username, password, device, anisette_pair.as_ref()) {
        Ok(spd) => spd,
        Err(AuthError::Apple(ec @ (-29004 | -22410), _))
            if matches!(anisette, AnisetteSource::Adi(_)) =>
        {
            // Apple rejected the provisioned machine identity before checking
            // credentials; wipe and re-provision a fresh ADI profile once.
            if let AnisetteSource::Adi(dir) = anisette {
                eprintln!(
                    "amdc: GrandSlam refused ADI identity ({ec}); re-provisioning fresh profile"
                );
                crate::adi_online::reset(dir);
            }
            anisette_pair = anisette.get();
            authenticate(&agent, username, password, device, anisette_pair.as_ref())?
        }
        Err(e) => return Err(e),
    };
    if spd.pet.is_some() {
        return Ok(Login {
            anisette: login_identity(anisette_pair.as_ref()),
            spd,
        });
    }
    // Refresh around the user wait and before every later protocol stage.
    anisette_pair = refresh_anisette(anisette, anisette_pair.as_ref())?;
    let push_status = trigger_trusted_device(&agent, &spd, device, anisette_pair.as_ref())?;
    let code = two_fa(push_status)?;
    anisette_pair = refresh_anisette(anisette, anisette_pair.as_ref())?;
    if !submit_security_code(&agent, &spd, &code, device, anisette_pair.as_ref())? {
        return Err(AuthError::TwoFaRequired);
    }
    anisette_pair = refresh_anisette(anisette, anisette_pair.as_ref())?;
    spd = authenticate(&agent, username, password, device, anisette_pair.as_ref())?;
    if spd.pet.is_none() {
        // Fallback: the Android AuthenticateFlow shape — the code rides
        // on the password and the whole SRP exchange is redone.
        anisette_pair = refresh_anisette(anisette, anisette_pair.as_ref())?;
        spd = authenticate(
            &agent,
            username,
            &format!("{password}{code}"),
            device,
            anisette_pair.as_ref(),
        )?;
    }
    if spd.pet.is_none() {
        return Err(AuthError::TwoFaRequired);
    }
    Ok(Login {
        anisette: login_identity(anisette_pair.as_ref()),
        spd,
    })
}

/// What [`login`] hands back: the `spd` and the machine it belongs to.
#[derive(Debug)]
pub struct Login {
    pub spd: Spd,
    /// The identity to persist with the session (see [`login`]).
    pub anisette: AnisetteIdentity,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn big(hex: &str) -> BigUint {
        BigUint::parse_bytes(hex.as_bytes(), 16).unwrap()
    }

    #[test]
    fn group_is_rfc5054_2048() {
        let n = n();
        assert_eq!(be(&n).len(), 256);
        assert_eq!(&be(&n)[..4], &[0xAC, 0x6B, 0xDB, 0x41]);
        assert!(be(&n).last().unwrap() & 1 == 1);
    }

    #[test]
    fn apple_id_is_normalized() {
        assert_eq!(
            normalize_apple_id("  Alice@iCloud.com "),
            "alice@icloud.com"
        );
        assert_eq!(
            normalize_apple_id("bob@example.invalid"),
            "bob@example.invalid"
        );
    }

    #[test]
    fn minimal_and_padded_encodings() {
        assert_eq!(be(&BigUint::from(0u8)), Vec::<u8>::new());
        assert_eq!(be(&BigUint::from(0x01FFu16)), vec![1, 0xFF]);
        assert_eq!(pad(&BigUint::from(2u8), 4), vec![0, 0, 0, 2]);
        assert_eq!(pad(&BigUint::from(0u8), 3), vec![0, 0, 0]);
    }

    /// Server-side check of the client proof: given (salt, B, b), the
    /// verifier's K, M1 and M2 must match what `SrpClient` produced —
    /// the bit-exactness proof for every encoding rule in this module.
    #[test]
    fn srp_client_matches_an_independent_verifier() {
        let n = n();
        let g = BigUint::from(2u8);
        let k = calculate_k(&n, &g);
        let username = "user@example.com";
        let password = b"derived-password-bytes";
        let salt = [7u8; 16];

        // verifier (pysrp Verifier shape)
        let x = calculate_x(&salt, password);
        let v = g.modpow(&x, &n);
        let b_exp = big("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF");
        let bb = (&k * &v + g.modpow(&b_exp, &n)) % &n;
        let b_bytes = be(&bb);

        let client = SrpClient::new(username);
        let proof = client.process_challenge(&salt, &b_bytes, password).unwrap();

        let u = BigUint::from_bytes_be(&sha256(&[&pad(&client.a_pub, 256), &pad(&bb, 256)]));
        let s = (client.a_pub.clone() * v.modpow(&u, &n)).modpow(&b_exp, &n);
        let k_sess = sha256(&[&be(&s)]);
        let m1 = sha256(&[
            &hn_xor_g(&n, &g),
            &sha256(&[username.as_bytes()]),
            &salt,
            &be(&client.a_pub),
            &b_bytes,
            &k_sess,
        ]);
        let m2 = sha256(&[&be(&client.a_pub), &m1, &k_sess]);
        assert_eq!(proof.k, k_sess);
        assert_eq!(proof.m1, m1);
        assert_eq!(client.expected_m2(&proof), m2);
    }

    #[test]
    fn safety_checks_fire() {
        let client = SrpClient::new("u");
        let n_bytes = be(&n());
        assert!(matches!(
            client.process_challenge(&[1; 8], &n_bytes, b"p"),
            Err(AuthError::SrpSafetyCheck)
        ));
        // B = 0 → B % N == 0.
        assert!(matches!(
            client.process_challenge(&[1; 8], &[0u8], b"p"),
            Err(AuthError::SrpSafetyCheck)
        ));
    }

    #[test]
    fn x_is_sha256_salt_colon_form() {
        // x = H(salt | H(":" | p)) — pinned by hand.
        let salt = [0x0Au8; 4];
        let p = b"pw";
        let inner = Sha256::digest(b":pw");
        let want = Sha256::digest([salt.as_slice(), inner.as_slice()].concat());
        assert_eq!(be(&calculate_x(&salt, p)), want.to_vec());
    }

    #[test]
    fn s2k_variants_differ_only_by_hex_input() {
        let salt = [1u8; 8];
        let a = s2k_password("secret", &salt, 1000, S2kScheme::S2k);
        let b = s2k_password("secret", &salt, 1000, S2kScheme::S2kFo);
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        // Deterministic given the same inputs.
        assert_eq!(a, s2k_password("secret", &salt, 1000, S2kScheme::S2k));
    }

    #[test]
    fn spd_round_trips_through_cbc() {
        use aes::cipher::{BlockEncrypt, KeyInit};
        let k = [9u8; 32];
        let key = hmac_sha256(&k, b"extra data key:");
        let iv = &hmac_sha256(&k, b"extra data iv:")[..16];
        let plain = b"<plist version=\"1.0\"><dict/></plist>";
        // PKCS#7 + CBC encrypt (the server's side of the wire).
        let pad = 16 - plain.len() % 16;
        let mut buf = plain.to_vec();
        buf.extend(std::iter::repeat_n(pad as u8, pad));
        let cipher = aes::Aes256::new_from_slice(&key).unwrap();
        let mut prev = iv.to_vec();
        let mut ct = Vec::with_capacity(buf.len());
        let (chunks, _) = buf.as_chunks::<16>();
        for chunk in chunks {
            let mut block: Vec<u8> = chunk.iter().zip(prev.iter()).map(|(x, y)| x ^ y).collect();
            cipher.encrypt_block((&mut block[..]).into());
            prev = block.clone();
            ct.extend_from_slice(&block);
        }
        assert_ne!(&ct, &plain[..]);
        assert_eq!(decrypt_spd(&k, &ct).unwrap(), plain.to_vec());
        assert!(matches!(
            decrypt_spd(&k, &[1, 2, 3]),
            Err(AuthError::SpdDecrypt)
        ));
        assert!(matches!(
            decrypt_spd(&[3u8; 32], &ct),
            Err(AuthError::SpdDecrypt)
        ));
        // A valid-size blob whose padding is garbage is rejected.
        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(matches!(decrypt_spd(&k, &bad), Err(AuthError::SpdDecrypt)));
    }

    #[test]
    fn spd_parses_fields() {
        let xml = br#"<plist version="1.0"><dict>
<key>DsPrsId</key><integer>123456789</integer>
<key>adsid</key><string>abcdef</string>
<key>GsIdmsToken</key><string>TOKEN==</string>
<key>sk</key><data>AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=</data>
<key>c</key><data>Y2hhbGxlbmdl</data>
<key>t</key><dict><key>com.apple.gs.idms.pet</key><dict>
<key>token</key><string>PET</string><key>expiry</key><integer>1</integer></dict>
<key>com.apple.gs.idms.hb</key><dict>
<key>token</key><string>HB-TOKEN</string><key>expiry</key><integer>1</integer></dict>
<key>com.apple.gs.idms.natok</key><dict>
<key>no-token-here</key><string>x</string></dict></dict>
</dict></plist>"#;
        let s = parse_spd(xml).unwrap();
        assert_eq!(s.dsid, "123456789");
        assert_eq!(s.adsid, "abcdef");
        assert_eq!(s.gs_idms_token, "TOKEN==");
        assert_eq!(s.pet.as_deref(), Some("PET"));
        // Every service token is kept, sorted by service id; an entry
        // without a `token` is not a token.
        assert_eq!(
            s.services().collect::<Vec<_>>(),
            ["com.apple.gs.idms.hb", "com.apple.gs.idms.pet"]
        );
        assert_eq!(s.service_token("com.apple.gs.idms.hb"), Some("HB-TOKEN"));
        assert_eq!(s.service_token("com.apple.gs.idms.natok"), None);
        assert_eq!(s.sk, (0u8..32).collect::<Vec<_>>());
        assert_eq!(s.c, b"challenge");
    }

    /// `Spd` holds `sk` and every service token: its `Debug` must name
    /// the services, never the secrets.
    #[test]
    fn spd_debug_never_prints_tokens_or_sk() {
        let s = Spd {
            pet: Some("SECRET-PET".into()),
            tokens: vec![("com.apple.gs.idms.hb".into(), "SECRET-HB".into())],
            sk: vec![0xAB; 32],
            c: b"SECRET-CHALLENGE".to_vec(),
            ..Spd::default()
        };
        let dbg = format!("{s:?}");
        assert!(dbg.contains("com.apple.gs.idms.hb"), "{dbg}");
        for secret in ["SECRET-PET", "SECRET-HB", "SECRET-CHALLENGE"] {
            assert!(!dbg.contains(secret), "{dbg}");
        }
        // Whatever form Rust renders `sk`/`c` in (decimal bytes for
        // `Vec<u8>`), that exact rendering must be absent.
        for rendered in [format!("{:?}", s.sk), format!("{:?}", s.c)] {
            assert!(!dbg.contains(&rendered), "{dbg}");
        }
    }

    fn refresh_fixture(md: &str, md_m: &str, device_id: &str) -> Anisette {
        Anisette {
            md: md.into(),
            md_m: md_m.into(),
            rinfo: "17106176".into(),
            local_user: Some("local-user".into()),
            device_id: Some(device_id.into()),
            client_info: Some("client-info".into()),
        }
    }

    #[test]
    fn native_otp_refresh_keeps_the_provisioned_machine() {
        let original = refresh_fixture("otp-old", "machine-stable", "device-stable");
        let source = AnisetteSource::Adi(std::path::PathBuf::new());
        let refreshed = refresh_anisette_with(&source, Some(&original), || {
            Some(refresh_fixture(
                "otp-new",
                "machine-stable",
                "device-stable",
            ))
        })
        .unwrap()
        .unwrap();
        assert_eq!(refreshed.md, "otp-new");
        assert_eq!(refreshed.md_m, original.md_m);
        assert_eq!(refreshed.identity(), original.identity());
    }

    #[test]
    fn online_otp_refresh_updates_same_machine_and_preserves_identity_on_pool_rotation() {
        let original = refresh_fixture("otp-old", "machine-stable", "device-stable");
        let source = AnisetteSource::Url("https://anisette.invalid".into());
        let same = refresh_anisette_with(&source, Some(&original), || {
            Some(refresh_fixture(
                "otp-new",
                "machine-stable",
                "device-stable",
            ))
        })
        .unwrap()
        .unwrap();
        assert_eq!(same.md, "otp-new");
        assert_eq!(same.md_m, original.md_m);

        // 负载均衡池（如 SideStore New）返回另一台后端机器时，保持初始机器身份与 OTP，不中断 2FA。
        let rotated = refresh_anisette_with(&source, Some(&original), || {
            Some(refresh_fixture("otp-new", "machine-other", "device-other"))
        })
        .unwrap()
        .unwrap();
        assert_eq!(rotated.md, original.md);
        assert_eq!(rotated.md_m, original.md_m);
        assert_eq!(rotated.identity(), original.identity());
    }

    #[test]
    fn static_anisette_cannot_silently_reuse_otp_for_2fa() {
        let source = AnisetteSource::Static {
            md: "otp".into(),
            md_m: "machine".into(),
            rinfo: "17106176",
            lu: None,
            device_id: None,
        };
        let current = source.get();
        assert!(matches!(
            refresh_anisette(&source, current.as_ref()),
            Err(AuthError::Protocol(_))
        ));
    }

    #[test]
    fn provisioned_identity_wins_over_the_local_one() {
        let a = parse_anisette_json(
            r#"{"X-Apple-I-MD":"MD","X-Apple-I-MD-M":"M","X-Apple-I-MD-LU":" 156F94E1F447E7884E86F163ABCD ","X-Mme-Device-Id":"8ABE1294-3529-4841-A4B7-1C2D3E4F5A6B"}"#,
        )
        .unwrap();
        assert_eq!(
            a.local_user.as_deref(),
            Some("156F94E1F447E7884E86F163ABCD")
        );
        assert_eq!(
            a.device_id.as_deref(),
            Some("8ABE1294-3529-4841-A4B7-1C2D3E4F5A6B")
        );
        let dev = DeviceIdentity::from_guid("0123456789abcdef");
        let (lu, udid) = identity_fields(&dev, Some(&a));
        assert_eq!(lu, Some("156F94E1F447E7884E86F163ABCD"));
        assert_eq!(udid, "8ABE1294-3529-4841-A4B7-1C2D3E4F5A6B");
        // Without a provisioned identity (or a pair at all) the local one stays.
        let plain = Anisette {
            md: "MD".into(),
            md_m: "M".into(),
            rinfo: "17106176".into(),
            local_user: None,
            device_id: None,
            client_info: None,
        };
        assert_eq!(
            identity_fields(&dev, Some(&plain)),
            (None, dev.udid.as_str())
        );
        assert_eq!(identity_fields(&dev, None), (None, dev.udid.as_str()));
    }

    #[test]
    fn envelope_is_xml_plist_with_header_and_request() {
        let mut req = plist::Dictionary::new();
        req.insert("o".into(), plist::Value::String("init".into()));
        let bytes = envelope(req);
        let s = String::from_utf8(bytes).unwrap();
        assert!(s.contains("<key>Header</key>") && s.contains("1.0.1"));
        assert!(s.contains("<key>Request</key>") && s.contains("<string>init</string>"));
    }

    #[test]
    fn civil_dates_are_exact() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(1_704_067_200), "2024-01-01T00:00:00Z");
    }

    #[test]
    fn device_identity_is_deterministic_uuid_shaped() {
        let a = DeviceIdentity::from_guid("A1B2C3D4E5F60718");
        let b = DeviceIdentity::from_guid("A1B2C3D4E5F60718");
        let c = DeviceIdentity::from_guid("0000000000000000");
        assert_eq!(a.udid, b.udid);
        assert_ne!(a.udid, c.udid);
        let u = &a.udid;
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert!(matches!(&u[19..20], "8" | "9" | "A" | "B"));
        assert_eq!(a.serial, "0");
        assert!(!a.local_user_b64.is_empty());
        assert_ne!(a.local_user_b64, c.local_user_b64);
    }

    /// `/validate` only accepts the identity token built from the
    /// `adsid`; the numeric `DsPrsId` is answered 401 for a correct code.
    #[test]
    fn identity_token_is_base64_adsid_colon_token() {
        let s = Spd {
            dsid: "123".into(),
            adsid: "abc".into(),
            gs_idms_token: "T".into(),
            ..Spd::default()
        };
        assert_eq!(identity_token(&s), "YWJjOlQ=");
    }

    #[test]
    fn anisette_json_flat_and_nested() {
        let flat =
            r#"{"X-Apple-I-MD":"MD==","X-Apple-I-MD-M":"M==","X-Apple-I-MD-RINFO":"50660608"}"#;
        let a = parse_anisette_json(flat).unwrap();
        assert_eq!(
            (a.md.as_str(), a.md_m.as_str(), a.rinfo.as_str()),
            ("MD==", "M==", "50660608")
        );
        let nested = r#"{"headers":{"X-Apple-I-MD":"MD2","X-Apple-I-MD-M":"M2"}}"#;
        let b = parse_anisette_json(nested).unwrap();
        assert_eq!((b.md.as_str(), b.rinfo.as_str()), ("MD2", "17106176"));
        assert!(parse_anisette_json(r#"{"X-Apple-I-MD":"only"}"#).is_none());
        assert!(parse_anisette_json("not json").is_none());
        assert!(parse_anisette_json(r#"{"X-Apple-I-MD":"","X-Apple-I-MD-M":"x"}"#).is_none());
    }

    /// A provider's RINFO and client-info are part of the provisioned
    /// machine identity and must reach GrandSlam untouched — rewriting
    /// either to a constant of ours is what buys `-22410` / `-29004`.
    #[test]
    fn anisette_identity_fields_are_relayed_verbatim() {
        let body = r#"{"X-Apple-I-MD":"MD==","X-Apple-I-MD-M":"M==","X-Apple-I-MD-RINFO":"67437824",
            "X-MMe-Client-Info":"<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"}"#;
        let a = parse_anisette_json(body).unwrap();
        assert_eq!(a.rinfo, "67437824");
        assert_eq!(
            a.client_info.as_deref(),
            Some("<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
        );
        // The header set and the cpd dict carry the same values.
        let dev = DeviceIdentity::from_guid("0000000000000000");
        let req = apply_headers(crate::https::apple_agent().post(GSA_URL), &dev, Some(&a));
        assert_eq!(req.header("X-Apple-I-MD-RINFO"), Some("67437824"));
        assert_eq!(
            req.header("X-MMe-Client-Info"),
            Some("<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
        );
        let d = cpd(&dev, Some(&a), &random_uuid());
        assert_eq!(
            d.get("X-Apple-I-MD-RINFO"),
            Some(&plist::Value::String("67437824".into()))
        );
    }

    #[test]
    fn anisette_source_static_get_and_none() {
        let s = AnisetteSource::Static {
            md: "a".into(),
            md_m: "b".into(),
            rinfo: "17106176",
            lu: None,
            device_id: None,
        };
        let a = s.get().unwrap();
        assert_eq!(
            (a.md.as_str(), a.md_m.as_str(), a.rinfo.as_str()),
            ("a", "b", "17106176")
        );
        assert!(AnisetteSource::None.get().is_none());
        assert_eq!(AnisetteSource::default(), AnisetteSource::None);
    }

    /// Live wire-format probe (network; run with `--ignored`). One
    /// `init` + `complete` with a bogus account must be answered *in
    /// kind* by GrandSlam: a `Status` (any code — `-29004` without
    /// anisette, `-20101` for a bad password, …) or an M2 mismatch.
    /// Anything else (transport, non-plist body, missing fields) means
    /// our envelope/encoding is wrong — the one thing unit tests cannot
    /// prove. Prints the server's answer for the record.
    ///
    /// Edge caveat (observed 2026-12): the GSA *edge* answers a
    /// malformed `X-MMe-Client-Info` (no `<MODEL> <OS;…> <bundle>`
    /// grammar) with an HTML `503` before GrandSlam is reached — the
    /// former `<MacBookPro18,3> <com.apple.AOSKit/…>` default did
    /// exactly that, and every `<macOS;…>` token does too
    /// (ad/go-findmy#3, 2026-11). The default is now a well-formed
    /// akd/iOS pair; `AM_GSA_CLIENT_INFO` overrides it.
    ///
    /// With anisette configured (`AM_ANISETTE_URL`, or the pair
    /// `AM_ANISETTE_MD` / `AM_ANISETTE_M`) the same test goes further:
    /// GrandSlam issues a real challenge, so the init parsing, the SRP
    /// `complete` round and the error mapping are exercised too —
    /// expected then is a wrong-password / unknown-account `Status` (or
    /// an M2 mismatch).
    #[test]
    #[ignore = "network: sends one bogus GrandSlam init/complete to gsa.apple.com"]
    fn live_init_is_answered_in_kind() {
        let device = DeviceIdentity::from_guid("0000000000000000");
        let agent = crate::https::apple_agent();
        let err = authenticate(
            &agent,
            "amdc-probe-not-an-account@example.invalid",
            "not-a-password",
            &device,
            AnisetteSource::from_env().get().as_ref(),
        )
        .expect_err("a bogus login must fail");
        match err {
            AuthError::Apple(ec, em) => eprintln!("GrandSlam answered: ec={ec} em={em:?}"),
            AuthError::SrpSafetyCheck => {
                eprintln!("GrandSlam answered: M2 mismatch (bogus account)")
            }
            AuthError::Http(e) => {
                // Surface transport-level status + body for diagnosis.
                let mut body = String::new();
                let msg = match *e {
                    ureq::Error::Status(c, r) => {
                        let _ = r.into_string().map(|s| body = s);
                        format!("status {c}")
                    }
                    other => other.to_string(),
                };
                let tail: String = body.chars().take(600).collect();
                panic!("transport-level failure: {msg}; body: {tail:?}");
            }
            other => panic!("expected an Apple status or M2 mismatch, got {other:?}"),
        }
    }

    /// Throwaway probe: real SRP (credentials from `AM_PROBE_CREDS`,
    /// a file `user\npass`), then the trusted-device push and a
    /// `validate` with a deliberately wrong code. The push must answer
    /// 2xx/401 and the validate 2xx with `验证码不正确` — a 401 on
    /// validate means the identity token was rejected, not the code.
    #[test]
    #[ignore = "network + real credentials"]
    fn probe_trusted_device_body() {
        let path = std::env::var("AM_PROBE_CREDS").expect("AM_PROBE_CREDS");
        let creds: Vec<String> = std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        let device = DeviceIdentity::from_guid("0000000000000000");
        let anisette = AnisetteSource::from_env();
        let anisette = anisette.get();
        let agent = crate::https::apple_agent();
        let spd =
            authenticate(&agent, &creds[0], &creds[1], &device, anisette.as_ref()).expect("srp");
        eprintln!(
            "spd dsid={} token_len={}",
            spd.dsid,
            spd.gs_idms_token.len()
        );
        let push = xcode_2fa_request(&agent, TRUSTED_DEVICE_URL, &spd, &device, anisette.as_ref());
        match push.call() {
            Ok(r) => eprintln!("trusteddevice: status={}", r.status()),
            Err(ureq::Error::Status(c, _)) => {
                eprintln!("trusteddevice: STATUS {c} (401 = pushed, per reference)")
            }
            Err(e) => eprintln!("trusteddevice: transport: {e}"),
        }
        // A wrong code must be *rejected as a code*, not as a session:
        // 401 here means the identity token itself was not accepted.
        let req = xcode_2fa_request(&agent, VALIDATE_URL, &spd, &device, anisette.as_ref())
            .set("security-code", "000000");
        match req.call() {
            Ok(r) => eprintln!(
                "validate(adsid, fake code): status={} body={:?}",
                r.status(),
                r.into_string().unwrap_or_default()
            ),
            Err(ureq::Error::Status(c, r)) => {
                let b = r.into_string().unwrap_or_default();
                eprintln!(
                    "validate(adsid, fake code): STATUS {c} len={} body={b:?}",
                    b.len()
                );
            }
            Err(e) => eprintln!("validate: transport: {e}"),
        }
    }

    /// `decrypt_et` must undo an independently produced AES-256-GCM
    /// envelope (`XYZ` header as AAD) and must reject one whose key,
    /// header or tag was altered — never by returning wrong plaintext.
    #[test]
    fn decrypt_et_round_trips_and_rejects_tampering() {
        use aes::cipher::consts::U16;
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{AesGcm, Nonce};

        let sk = [7u8; 32];
        let iv = [9u8; 16];
        let clear = br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>t</key><dict><key>com.apple.gs.xcode.auth</key><dict><key>token</key><string>synthetic</string></dict></dict></dict></plist>"#;
        let cipher = AesGcm::<aes::Aes256, U16>::new_from_slice(&sk).unwrap();
        let sealed = cipher
            .encrypt(
                Nonce::<U16>::from_slice(&iv),
                Payload {
                    msg: clear,
                    aad: b"XYZ",
                },
            )
            .unwrap();
        let mut et = Vec::with_capacity(sealed.len() + 19);
        et.extend_from_slice(b"XYZ");
        et.extend_from_slice(&iv);
        et.extend_from_slice(&sealed);

        assert_eq!(decrypt_et(&sk, &et).unwrap(), clear);

        // Wrong session key.
        assert!(matches!(
            decrypt_et(&[8u8; 32], &et),
            Err(AuthError::AppTokenDecrypt)
        ));
        // Wrong magic: rejected before any decryption is attempted.
        let mut other = et.clone();
        other[..3].copy_from_slice(b"ABC");
        assert!(matches!(
            decrypt_et(&sk, &other),
            Err(AuthError::AppTokenDecrypt)
        ));
        // Altered ciphertext byte.
        let mut other = et.clone();
        let last = other.len() - 17;
        other[last] ^= 0x01;
        assert!(matches!(
            decrypt_et(&sk, &other),
            Err(AuthError::AppTokenDecrypt)
        ));
        // An envelope too short to hold IV + tag.
        assert!(matches!(
            decrypt_et(&sk, &et[..35]),
            Err(AuthError::AppTokenDecrypt)
        ));
    }
}
