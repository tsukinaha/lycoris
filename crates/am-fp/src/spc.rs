//! SPC — Server Playback Context (client → server message).
//!
//! Wire layout, per `/tmp/am-ref/FairPlay-KSM/sources/Entities/SPCMessage.cs`:
//!
//! ```text
//! offset  size  field
//! 0       4     version (u32 BE)
//! 4       4     reserved (u32 BE, zero)
//! 8       16    IV (AES-128-CBC IV for the TLLV stream)
//! 24      128   RSA-OAEP-SHA1 ciphertext wrapping the 16-byte AES key
//! 152     20    provider hash (SHA1 of the server-side provider cert,
//!               i.e. SHA1(FPS cert DER))
//! 172     4     content_len (u32 BE, multiple of 16)
//! 176     …     AES-128-CBC(key, IV) over the concatenated TLLV slabs
//! ```
//!
//! ## Provider hash semantics
//!
//! `FPProvider.Hash` in the C# is `X509Certificate.GetCertHash()` ==
//! SHA-1 over the full certificate DER. As a client we place
//! `SHA1(fps_cert_der)` in the slot — that is what an Apple fpsac
//! server would use to identify the provider whose cert we pass in the
//! request envelope.
//!
//! ## RSA wrap
//!
//! The 128-byte key slot is RSA-2048-OAEP(SHA-1) over the 16-byte AES
//! session key, using the FPS certificate's public key (the only RSA
//! key the client plausibly holds; the C# server decrypts with its
//! provider private key — for Apple's hosted fpsac the "provider" is
//! Apple's FPS service whose cert is `FPS_CERT_B64`).

use std::fmt;

use crate::cbc_cipher::{cbc_decrypt, cbc_encrypt};
use crate::dfunction::derive_bytes;
use crate::tllv::{slabs_to_bytes, TllvSlab, TllvTag};
use base64::Engine;
use rand::RngCore;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, RsaPublicKey};
use sha1::{Digest, Sha1};
use x509_cert::der::Decode;

/// Random-generation failure during SPC build.
#[derive(Debug, thiserror::Error)]
pub enum SpcBuildError {
    #[error("RSA wrap of the SPC AES key failed: {0}")]
    RsaWrap(String),
}

/// The 16-byte AES session key chosen by the client for this SPC, plus
/// everything needed to later unwrap the returned CKC.
///
/// The client keeps SK (inside the SKR1 parcel) and R1/AR for the CKC
/// unwrap chain (`FPExtractor.FetchKey`).
#[derive(Clone)]
pub struct SpcSession {
    /// AES-128 key encrypting the SPC TLLV stream (RSA-wrapped inside
    /// the SPC).
    pub spc_key: [u8; 16],
    /// Session key (SK) for the content key wrap — carried inside the
    /// SKR1 parcel, DFunction-scrambled.
    pub sk: [u8; 16],
    /// HU (20B) from the SKR1 parcel.
    pub hu: [u8; 20],
    /// R1 (44B) random from the SKR1 parcel; the CKC echoes it and the
    /// unwrap key is derived from it.
    pub r1: [u8; 44],
    /// AR (16B) seed; part of the CKC unwrap key derivation input.
    pub ar: [u8; 16],
    /// SPC IV.
    pub spc_iv: [u8; 16],
    /// SKR1 parcel IV.
    pub skr1_iv: [u8; 16],
}

impl Default for SpcSession {
    fn default() -> Self {
        // §583d: raw-replay sessions carry no usable material; the
        // all-zero placeholder exists only to satisfy the return type.
        Self {
            spc_key: [0; 16],
            sk: [0; 16],
            hu: [0; 20],
            r1: [0; 44],
            ar: [0; 16],
            spc_iv: [0; 16],
            skr1_iv: [0; 16],
        }
    }
}

impl fmt::Debug for SpcSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print key material.
        f.debug_struct("SpcSession").finish()
    }
}

/// A parsed SPC message (server side of the wire format).
#[derive(Debug, Clone)]
pub struct SpcMessage {
    pub version: u32,
    pub iv: [u8; 16],
    /// Raw 128-byte RSA-OAEP-SHA1 wrapped key slot.
    pub wrapped_key: Vec<u8>,
    pub provider_hash: [u8; 20],
    pub content_payload: Vec<u8>,
}

impl SpcMessage {
    /// V1 wire header: 176B (128B RSA-1024 wrap slot).
    pub const HEADER_LEN_V1: usize = 176;
    /// V2 wire header: 304B (256B RSA-2048 wrap slot).
    pub const HEADER_LEN_V2: usize = 304;

    /// Parse, validating exactly like `SPCMessage.cs` (header size,
    /// 16-alignment of content length, exact total length).
    pub fn parse(buf: &[u8]) -> Result<Self, String> {
        // §583ar: the wire header layout is version-dependent.
        //   V1: [ver][res][16 iv][128 wrap][20 SHA1 PH][clen] = 176B
        //   V2: [ver][res][16 iv][256 wrap][20 SHA1 PH][clen] = 304B
        // The old parser assumed the V1 layout unconditionally and
        // read garbage (e.g. clen 0xd1000028 from the wrap tail) on
        // every V2 SPC — including the app-captured material.
        if buf.len() < 4 {
            return Err(format!(
                "SPC too short: {} bytes, need at least 4 for the version",
                buf.len()
            ));
        }
        let version = u32::from_be_bytes(buf[0..4].try_into().unwrap());
        let (header_len, wrap_len) = match version {
            1 => (Self::HEADER_LEN_V1, 128usize),
            2 => (Self::HEADER_LEN_V2, 256usize),
            other => return Err(format!("unsupported SPC version {other}")),
        };
        if buf.len() < header_len {
            return Err(format!(
                "SPC too short: {} bytes, need at least {header_len}",
                buf.len()
            ));
        }
        let iv = buf[8..24].try_into().unwrap();
        let wrapped_key = buf[24..24 + wrap_len].to_vec();
        let ph_off = 24 + wrap_len;
        let provider_hash = buf[ph_off..ph_off + 20].try_into().unwrap();
        let clen_off = ph_off + 20;
        let content_len =
            u32::from_be_bytes(buf[clen_off..clen_off + 4].try_into().unwrap()) as usize;
        if !content_len.is_multiple_of(16) {
            return Err(format!("SPC content length {content_len} not 16-aligned"));
        }
        let total = header_len + content_len;
        if buf.len() != total {
            return Err(format!(
                "SPC length mismatch: {} bytes, header implies {}",
                buf.len(),
                total
            ));
        }
        Ok(Self {
            version,
            iv,
            wrapped_key,
            provider_hash,
            content_payload: buf[header_len..].to_vec(),
        })
    }

    /// Decrypt the TLLV stream with a known session key (used by the
    /// round-trip test and any SPC consumer that already recovered the
    /// key).
    pub fn decrypt_slabs(&self, spc_key: &[u8; 16]) -> Result<Vec<TllvSlab>, String> {
        let plain = cbc_decrypt(spc_key, &self.iv, &self.content_payload);
        TllvSlab::parse_stream(&plain).map_err(|e| e.to_string())
    }
}

/// Pluggable SPC generator.
///
/// The default (and only current) implementation builds the full SPC
/// per the Apple layout; the ASK used to scramble SKR1 is injectable so
/// a recovered client ASK (or one extracted from a captured SPC) can be
/// dropped in without touching the rest of the crate.
pub trait SpcProvider {
    /// Build an SPC for `key_uri` (the asset identifier carried in the
    /// Asset TLLV). Returns the raw SPC bytes and the session state
    /// needed to unwrap the eventual CKC.
    fn build_spc(&self, key_uri: &str) -> Result<(Vec<u8>, SpcSession), SpcBuildError>;
}

/// Standard SPC builder.
pub struct AppleSpcBuilder {
    /// FPS certificate DER chain (two concatenated certificates).
    cert_der: Vec<u8>,
    rsa: RsaPublicKey,
    /// SPC wire version this builder emits (cert selection + header).
    version: SpcVersion,
    /// Client ASK (legacy codec field; the production path uses `kotone`).
    ask: Option<[u8; 16]>,
}

/// Which certificate in the FPS chain an SPC targets, and the wire
/// format version that goes with it.
///
/// Live-fire findings (2026-09-23, interme/STATUS.md §81-83): Apple's
/// production `MZPlay.woa/music/fps` endpoint runs the skdtool_2021
/// protocol — a **version 2** SPC whose RSA wrap targets the chain's
/// **second** certificate (RSA-2048) rather than the first (RSA-1024),
/// and whose provider hash is SHA1 over that second certificate's DER.
/// A version 1 SPC riding the wrapper's real envelope gets HTTP 500.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpcVersion {
    /// Legacy layout: version=1, RSA-1024 wrap to cert[0], SHA1(cert[0]).
    V1,
    /// skdtool_2021 layout: version=2, RSA-2048 wrap to cert[1],
    /// SHA1(cert[1]).
    V2,
}

impl AppleSpcBuilder {
    /// Construct from a DER certificate chain for a specific SPC
    /// version. `V1` wraps to the first certificate (RSA-1024),
    /// `V2` to the second (RSA-2048) — matching the wire format
    /// each Apple endpoint generation expects.
    pub fn from_cert_der_versioned(
        cert_der: Vec<u8>,
        version: SpcVersion,
        ask: Option<[u8; 16]>,
    ) -> Result<Self, String> {
        // Split the chain: `from_der_partial` returns (cert, rest-of-DER).
        // Materialize the selected certificate's SPKI by position —
        // borrow the parsed value, don't return a reference to a local.
        let (cert0, rest) = x509_cert::Certificate::from_der_partial(&cert_der[..])
            .map_err(|e| format!("not X.509: {e}"))?;
        let spki_der: Vec<u8> = match version {
            SpcVersion::V1 => {
                use x509_cert::der::Encode;
                cert0
                    .tbs_certificate()
                    .subject_public_key_info()
                    .to_der()
                    .map_err(|e| format!("SPKI encode failed: {e}"))?
            }
            SpcVersion::V2 => {
                let (cert1, _rest1) = x509_cert::Certificate::from_der_partial(rest)
                    .map_err(|e| format!("chain lacks a second cert: {e}"))?;
                use x509_cert::der::Encode;
                cert1
                    .tbs_certificate()
                    .subject_public_key_info()
                    .to_der()
                    .map_err(|e| format!("SPKI encode failed: {e}"))?
            }
        };
        // x509-cert 0.3 and rsa 0.9 are built against different spki
        // major versions, so bridge via raw SPKI DER bytes:
        // `RsaPublicKey::from_public_key_der` parses SubjectPublicKeyInfo.
        let rsa = RsaPublicKey::from_public_key_der(&spki_der)
            .map_err(|e| format!("not an RSA cert: {e}"))?;
        Ok(Self {
            cert_der,
            rsa,
            version,
            ask,
        })
    }

    /// Construct from a DER certificate. Defaults to the legacy V1
    /// wire format; use [`Self::from_cert_der_versioned`] or
    /// [`Self::with_version`] for the skdtool_2021 V2 format.
    pub fn from_cert_der(cert_der: Vec<u8>, ask: Option<[u8; 16]>) -> Result<Self, String> {
        Self::from_cert_der_versioned(cert_der, SpcVersion::V1, ask)
    }

    /// Construct from `FPS_CERT_B64`-style base64 DER.
    pub fn from_cert_b64(cert_b64: &str, ask: Option<[u8; 16]>) -> Result<Self, String> {
        let der = base64::engine::general_purpose::STANDARD
            .decode(cert_b64.trim())
            .map_err(|e| format!("bad base64 cert: {e}"))?;
        Self::from_cert_der(der, ask)
    }

    /// Construct from `FPS_CERT_B64`-style base64 DER for a specific
    /// wire version.
    pub fn from_cert_b64_versioned(
        cert_b64: &str,
        version: SpcVersion,
        ask: Option<[u8; 16]>,
    ) -> Result<Self, String> {
        let der = base64::engine::general_purpose::STANDARD
            .decode(cert_b64.trim())
            .map_err(|e| format!("bad base64 cert: {e}"))?;
        Self::from_cert_der_versioned(der, version, ask)
    }
}

impl AppleSpcBuilder {
    /// Replace the ASK (builder-style).
    pub fn with_ask(mut self, ask: Option<[u8; 16]>) -> Self {
        self.ask = ask;
        self
    }

    /// Whether a client ASK is available for SPC generation.
    pub fn has_ask(&self) -> bool {
        self.ask.is_some()
    }

    /// Switch the SPC wire version (builder-style). Re-selects the
    /// target certificate from the stored chain.
    pub fn with_version(self, version: SpcVersion) -> Result<Self, String> {
        if self.version == version {
            return Ok(self);
        }
        let Self { cert_der, ask, .. } = self;
        Self::from_cert_der_versioned(cert_der, version, ask)
    }
}

impl SpcProvider for AppleSpcBuilder {
    fn build_spc(&self, key_uri: &str) -> Result<(Vec<u8>, SpcSession), SpcBuildError> {
        let ask = self
            .ask
            .ok_or(SpcBuildError::RsaWrap("missing client ASK".into()))?;
        // §583d live-oracle knob: AM_SPC_RAW=<path> replays an entire
        // SPC blob verbatim (e.g. the app-captured 4704B v2 SPC from
        // MainHook getSPC ret). Session materials are unknown in that
        // case, so the eventual CKC cannot be unwrapped — the purpose
        // is purely to bisect the server verdict: replayed-app SPC
        // must answer status:0, matching the golden-control behavior.
        if let Ok(path) = std::env::var("AM_SPC_RAW") {
            let raw = std::fs::read(path.trim())
                .map_err(|e| SpcBuildError::RsaWrap(format!("AM_SPC_RAW read: {e}")))?;
            return Ok((raw, SpcSession::default()));
        }

        let mut rng = rand::thread_rng();

        // One-shot random material for this session.
        let mut spc_key = [0u8; 16];
        let mut spc_iv = [0u8; 16];
        let mut sk = [0u8; 16];
        let mut hu = [0u8; 20];
        let mut r1 = [0u8; 44];
        let mut ar = [0u8; 16];
        let mut r2 = [0u8; 21];
        let mut skr1_iv = [0u8; 16];
        let mut integrity = [0u8; 16];
        rng.fill_bytes(&mut spc_key);
        rng.fill_bytes(&mut spc_iv);
        rng.fill_bytes(&mut sk);
        rng.fill_bytes(&mut hu);
        rng.fill_bytes(&mut r1);
        rng.fill_bytes(&mut ar);
        rng.fill_bytes(&mut r2);
        rng.fill_bytes(&mut skr1_iv);
        rng.fill_bytes(&mut integrity);

        // SKR1 parcel: SK(16) + HU(20) + R1(44) + Integrity(16) = 96.
        let mut parcel = Vec::with_capacity(96);
        parcel.extend_from_slice(&sk);
        parcel.extend_from_slice(&hu);
        parcel.extend_from_slice(&r1);
        parcel.extend_from_slice(&integrity);

        // DFunction(ASK)(R2) → AES key scrambling the parcel.
        let dask = derive_bytes(&ask, &r2)
            .map_err(|e| SpcBuildError::RsaWrap(format!("DFunction: {e}")))?;
        let scrambled = cbc_encrypt(&dask, &skr1_iv, &parcel);
        let mut skr1_payload = Vec::with_capacity(112);
        skr1_payload.extend_from_slice(&skr1_iv);
        skr1_payload.extend_from_slice(&scrambled);

        // TLLV slabs — full client set per the FairPlay-KSM reference
        // (SpcTag.java) plus the skdtool protocol block: the golden
        // captures (§80, §128) carry a far larger payload than the
        // minimal 5-slab set the server rejects with 500.
        let mut slabs = vec![
            TllvSlab::new(TllvTag::ASSET, key_uri.as_bytes()),
            TllvSlab::new(TllvTag::R2, r2),
            TllvSlab::new(TllvTag::SKR1, skr1_payload),
            TllvSlab::new(TllvTag::SKR1_INTEGRITY, integrity),
            TllvSlab::new(TllvTag::AR, ar),
            // §579: AM_SPC_PROTOCOL=n overrides the PROTOCOL_USED value
            // (live bisect knob — "simplified" keyServerProtocolType in
            // persistentKey.nfo metadata hints the protocol family is
            // negotiated here; wrapper-era captures rode 1).
            TllvSlab::new(
                TllvTag::PROTOCOL_USED,
                std::env::var("AM_SPC_PROTOCOL")
                    .ok()
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .unwrap_or(1)
                    .to_be_bytes(),
            ),
            TllvSlab::new(
                TllvTag::PROTOCOL_SUPPORTED,
                std::env::var("AM_SPC_PROTOCOL")
                    .ok()
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .unwrap_or(1)
                    .to_be_bytes(),
            ),
            // MEDIA_PLAYBACK (rental/lease playback state): lease
            // hypothesis — the Apple endpoint answers
            // MissingRequiredTag (-42583) with the standard set
            // present; the lease flow may ride here.
            TllvSlab::new(TllvTag::MEDIA_PLAYBACK, [0u8; 16]),
            TllvSlab::new(TllvTag::TRANSACTION, 0x1122_3344_5566_7788u64.to_be_bytes()),
            // STREAM_INDICATOR: single 8-byte value — ON_DEVICE
            // (StreamingIndicator.from: any value that is not the
            // two AirPlay tags means ON_DEVICE).
            TllvSlab::new(TllvTag::STREAM_INDICATOR, 0u64.to_be_bytes()),
            // CAPABILITIES: two BE u64s — (hdcp_enforcement,
            // offline_key). Offline-capable client per the
            // protocol docs (DefaultKsmTemplate reads two longs).
            {
                let mut caps = Vec::with_capacity(16);
                caps.extend_from_slice(&1u64.to_be_bytes()); // hdcp capable
                caps.extend_from_slice(&1u64.to_be_bytes()); // offline key capable
                TllvSlab::new(TllvTag::CAPABILITIES, caps)
            },
            // RETURN_REQUEST (TRR): 8-byte tag values the client
            // asks the server to echo back inside the CKC
            // (TllvBlockIndex.findReturnRequestBlocks). The skdtool
            // client requests the playback lease blocks; without a
            // TRR slab the Apple endpoint answers -42583
            // MissingRequiredTag (§238 live bisect).
            {
                // §544 live-bisect knob: AM_SPC_TRR_FULL=1 requests
                // the FULL tag set back (16 tags) - probes whether the
                // -42583 gap is the TRR breadth.
                let mut trr = Vec::new();
                if std::env::var("AM_SPC_TRR_FULL").is_ok() {
                    for t in [
                        TllvTag::DURATION_CK,
                        TllvTag::HDCP_ENFORCEMENT,
                        TllvTag::ENCRYPTED_CK,
                        TllvTag::R1,
                        TllvTag::AR,
                        TllvTag::ASSET,
                        TllvTag::CAPABILITIES,
                        TllvTag::MEDIA_PLAYBACK,
                        TllvTag::PROTOCOL_SUPPORTED,
                        TllvTag::PROTOCOL_USED,
                        TllvTag::R2,
                        TllvTag::SKR1,
                        TllvTag::SKR1_INTEGRITY,
                        TllvTag::STREAM_INDICATOR,
                        TllvTag::TRANSACTION,
                        TllvTag::TRR,
                    ] {
                        trr.extend_from_slice(&t.0.to_be_bytes());
                    }
                } else {
                    trr.extend_from_slice(&TllvTag::DURATION_CK.0.to_be_bytes());
                    trr.extend_from_slice(&TllvTag::HDCP_ENFORCEMENT.0.to_be_bytes());
                }
                TllvSlab::new(TllvTag::TRR, trr)
            },
        ];
        // §242 live-bisect knob: AM_SPC_DROP="MEDIA_PLAYBACK,TRR"
        // omits the named slabs so the server verdict isolates which
        // tag absence changes the error code.
        if let Ok(drop) = std::env::var("AM_SPC_DROP") {
            let names: Vec<String> = drop
                .split(',')
                .map(|s| s.trim().to_ascii_uppercase())
                .collect();
            slabs.retain(|s| {
                let t = s.tag().0;
                let n = match t {
                    x if x == TllvTag::ASSET.0 => "ASSET",
                    x if x == TllvTag::R2.0 => "R2",
                    x if x == TllvTag::SKR1.0 => "SKR1",
                    x if x == TllvTag::SKR1_INTEGRITY.0 => "SKR1_INTEGRITY",
                    x if x == TllvTag::AR.0 => "AR",
                    x if x == TllvTag::PROTOCOL_USED.0 => "PROTOCOL_USED",
                    x if x == TllvTag::PROTOCOL_SUPPORTED.0 => "PROTOCOL_SUPPORTED",
                    x if x == TllvTag::MEDIA_PLAYBACK.0 => "MEDIA_PLAYBACK",
                    x if x == TllvTag::TRANSACTION.0 => "TRANSACTION",
                    x if x == TllvTag::STREAM_INDICATOR.0 => "STREAM_INDICATOR",
                    x if x == TllvTag::CAPABILITIES.0 => "CAPABILITIES",
                    x if x == TllvTag::TRR.0 => "TRR",
                    _ => "UNKNOWN",
                };
                !names.iter().any(|w| w == n)
            });
        }
        // §583: AM_SPC_FILE=<path>[,tag_hex] appends one slab carrying the
        // file bytes (raw live-bisect for candidate slab payloads: the
        // subscription storage blob, SAP buffers, etc).
        if let Ok(spec) = std::env::var("AM_SPC_FILE") {
            let (path, tag_hex) = match spec.split_once(',') {
                Some((p, t)) => (
                    p.to_string(),
                    Some(t.trim().trim_start_matches("0x").to_string()),
                ),
                None => (spec.trim().to_string(), None),
            };
            if let Ok(data) = std::fs::read(&path) {
                let tag = tag_hex
                    .and_then(|t| u64::from_str_radix(&t, 16).ok())
                    .unwrap_or(0x5355_4253_4342_4c4f); // "SQSCBLO"-ish custom
                slabs.push(TllvSlab::new(TllvTag(tag), data));
            }
        }
        // §582: AM_SPC_DEV16=1 appends the device-constant 16B material
        // harvested from the SPC assembler's heap workarea (4214/10384
        // crashdumps, cross-session constant 454ab9a1..9e55f5) as a
        // custom slab — the wrapper-family clients carry device-bound
        // material in their SPC and this is the strongest candidate.
        if std::env::var("AM_SPC_DEV16").is_ok() {
            const DEV16: [u8; 16] = [
                0x45, 0x4a, 0xb9, 0xa1, 0xab, 0x6a, 0xad, 0x42, 0xa7, 0x8c, 0xfa, 0x4c, 0x53, 0x9e,
                0x55, 0xf5,
            ];
            slabs.push(TllvSlab::new(
                TllvTag(0x5a4d_4556_4445_5631), // "DEVICEV1"-ish custom tag
                DEV16.as_slice(),
            ));
        }
        // §242 live-bisect knob: append an unknown "reserved" tag
        // with a configurable payload so the -42583 verdict can be
        // probed for size/tag-space sensitivity. AM_SPC_PAD=<bytes>
        // appends tag 0x1a2b3c4d5e6f7081 (not in the public enum;
        // per SpcTag.java reserved blocks must be IGNORED by a KSM).
        if let Ok(pad) = std::env::var("AM_SPC_PAD") {
            if let Ok(n) = pad.trim().parse::<usize>() {
                if n > 0 {
                    slabs.push(TllvSlab::new(TllvTag(0x1a2b_3c4d_5e6f_7081), vec![0u8; n]));
                }
            }
        }
        let content = cbc_encrypt(&spc_key, &spc_iv, &slabs_to_bytes(&slabs));

        // RSA-OAEP wrap of the SPC AES key under the selected
        // version's target certificate key (V1 → 128-byte RSA-1024
        // block, V2 → 256-byte RSA-2048 block — the golden capture
        // confirmed both sizes on the wire).
        // §583al: OAEP hash = SHA256, NOT SHA1 — live bisect proof
        // (E22/E24a): with SHA1 the server cannot unwrap our key and
        // answers invalidCertificateErr (-42605); with SHA256 it
        // unwraps, decrypts the CBC content and the verdict advances
        // to MissingRequiredTag (-42583). The C# KSM reference's
        // "OAEP-SHA1" does not match the MZPlay production endpoint.
        let wrapped_key = self
            .rsa
            .encrypt(&mut rng, Oaep::new::<sha2::Sha256>(), &spc_key)
            .map_err(|e| SpcBuildError::RsaWrap(e.to_string()))?;
        let expected_wrap = match self.version {
            SpcVersion::V1 => 128,
            SpcVersion::V2 => 256,
        };
        debug_assert_eq!(wrapped_key.len(), expected_wrap);

        // Provider hash = SHA1 over the target certificate's DER
        // (V1: first cert — C# FPProvider GetCertHash; V2: the
        // chain's second cert — live-verified against the golden
        // capture's provider-hash field, interme/golden_spc_v2.bin).
        let (cert0, rest) = x509_cert::Certificate::from_der_partial(&self.cert_der)
            .map_err(|e| SpcBuildError::RsaWrap(format!("cert re-parse: {e}")))?;
        use x509_cert::der::Encode;
        let target_der: Vec<u8> = match self.version {
            SpcVersion::V1 => cert0
                .to_der()
                .map_err(|e| SpcBuildError::RsaWrap(format!("cert encode: {e}")))?,
            SpcVersion::V2 => {
                let (cert1, _) = x509_cert::Certificate::from_der_partial(rest)
                    .map_err(|e| SpcBuildError::RsaWrap(format!("cert re-parse: {e}")))?;
                cert1
                    .to_der()
                    .map_err(|e| SpcBuildError::RsaWrap(format!("cert encode: {e}")))?
            }
        };
        let provider_hash: [u8; 20] = Sha1::digest(&target_der).into();

        let header_len = match self.version {
            SpcVersion::V1 => SpcMessage::HEADER_LEN_V1,
            SpcVersion::V2 => SpcMessage::HEADER_LEN_V2,
        };
        let mut spc = Vec::with_capacity(header_len + content.len());
        let wire_version = match self.version {
            SpcVersion::V1 => 1u32,
            SpcVersion::V2 => 2u32,
        };
        spc.extend_from_slice(&wire_version.to_be_bytes()); // version
        spc.extend_from_slice(&0u32.to_be_bytes()); // reserved
        spc.extend_from_slice(&spc_iv);
        spc.extend_from_slice(&wrapped_key);
        spc.extend_from_slice(&provider_hash);
        spc.extend_from_slice(&(content.len() as u32).to_be_bytes());
        spc.extend_from_slice(&content);

        Ok((
            spc,
            SpcSession {
                spc_key,
                sk,
                hu,
                r1,
                ar,
                spc_iv,
                skr1_iv,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FPS_CERT_B64;

    #[test]
    fn spc_parse_checks_short_inputs_and_accepts_valid_message() {
        for len in 0..4 {
            let error = SpcMessage::parse(&vec![0u8; len]).unwrap_err();
            assert!(error.contains("need at least 4"), "{error}");
        }
        let error = SpcMessage::parse(&1u32.to_be_bytes()).unwrap_err();
        assert!(error.contains("need at least 176"), "{error}");

        let builder = AppleSpcBuilder::from_cert_b64(FPS_CERT_B64, Some([0x42u8; 16])).unwrap();
        let (spc, _) = builder.build_spc("skd://foo/bar").unwrap();
        let parsed = SpcMessage::parse(&spc).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(
            parsed.content_payload.len() + SpcMessage::HEADER_LEN_V1,
            spc.len()
        );
    }

    #[test]
    fn spc_round_trip_structure() {
        let builder = AppleSpcBuilder::from_cert_b64(FPS_CERT_B64, Some([0x42u8; 16])).unwrap();
        let (spc, session) = builder.build_spc("skd://foo/bar").unwrap();

        // Layout snapshot.
        assert_eq!(
            u32::from_be_bytes(spc[0..4].try_into().unwrap()),
            1,
            "version"
        );
        assert_eq!(&spc[4..8], &[0; 4], "reserved");
        assert_eq!(session.spc_iv, spc[8..24], "IV slot");
        let content_len = u32::from_be_bytes(spc[172..176].try_into().unwrap()) as usize;
        assert_eq!(spc.len(), 176 + content_len, "total size");
        assert_eq!(content_len % 16, 0, "content aligned");

        let msg = SpcMessage::parse(&spc).unwrap();
        let der = base64::engine::general_purpose::STANDARD
            .decode(FPS_CERT_B64)
            .unwrap();
        // Provider hash covers only the first certificate of the chain.
        let (first_cert, _) = x509_cert::Certificate::from_der_partial(&der).unwrap();
        use x509_cert::der::Encode;
        let expected_hash: [u8; 20] = Sha1::digest(first_cert.to_der().unwrap()).into();
        assert_eq!(
            msg.provider_hash, expected_hash,
            "provider hash = SHA1(first cert DER)"
        );

        let slabs = msg.decrypt_slabs(&session.spc_key).unwrap();
        assert_eq!(slabs[0].payload(), b"skd://foo/bar");
        assert_eq!(slabs[1].tag(), TllvTag::R2);
        assert_eq!(slabs[2].tag(), TllvTag::SKR1);
        assert_eq!(slabs[3].tag(), TllvTag::SKR1_INTEGRITY);
        assert_eq!(slabs[4].tag(), TllvTag::AR);
        assert_eq!(slabs[5].tag(), TllvTag::PROTOCOL_USED);
        assert_eq!(slabs[5].payload(), 1u32.to_be_bytes());
    }

    /// skdtool_2021 (V2) layout, verified against the live golden
    /// capture (interme/golden_spc_v2.bin, STATUS §81): version=2 on
    /// the wire, RSA wrap = 256 bytes (RSA-2048 = the chain's SECOND
    /// cert), and provider hash = SHA1(that second cert's DER) —
    /// ff9fd86d95d8e7bd2c78f5a3f224ed27e3c489cd at capture time.
    #[test]
    fn spc_v2_layout_matches_golden_capture() {
        let builder = AppleSpcBuilder::from_cert_b64_versioned(
            FPS_CERT_B64,
            SpcVersion::V2,
            Some([0x42u8; 16]),
        )
        .unwrap();
        let (spc, _session) = builder
            .build_spc("skd://itunes.apple.com/P000000000/s1/e1")
            .unwrap();

        // Wire version is 2, not the enum discriminant.
        assert_eq!(
            u32::from_be_bytes(spc[0..4].try_into().unwrap()),
            2,
            "wire version"
        );
        assert_eq!(&spc[4..8], &[0; 4], "reserved");
        // RSA-2048 OAEP block: 256 bytes between the IV and the hash.
        let wrapped = &spc[24..24 + 256];
        assert_ne!(&wrapped[..16], &[0u8; 16], "wrap not all-zero");
        // Provider hash = SHA1 over the SECOND certificate in the chain.
        let der = base64::engine::general_purpose::STANDARD
            .decode(FPS_CERT_B64)
            .unwrap();
        let (_c0, rest) = x509_cert::Certificate::from_der_partial(&der).unwrap();
        use x509_cert::der::Encode;
        let (c1, _) = x509_cert::Certificate::from_der_partial(rest).unwrap();
        let c1_der = c1.to_der().unwrap();
        let sha: [u8; 20] = Sha1::digest(&c1_der).into();
        assert_eq!(
            &spc[24 + 256..24 + 256 + 20],
            &sha,
            "provider hash = SHA1(cert[1])"
        );
        assert_eq!(
            hex(&sha),
            "ff9fd86d95d8e7bd2c78f5a3f224ed27e3c489cd",
            "golden-capture hash value"
        );
        // Content length field at 24+256+20, then content.
        let clen_at = 24 + 256 + 20;
        let content_len =
            u32::from_be_bytes(spc[clen_at..clen_at + 4].try_into().unwrap()) as usize;
        assert_eq!(spc.len(), clen_at + 4 + content_len, "total size");
        assert_eq!(content_len % 16, 0, "content aligned");
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn missing_ask_is_rejected() {
        let builder = AppleSpcBuilder::from_cert_b64(FPS_CERT_B64, None).unwrap();
        assert!(builder.build_spc("skd://x/y").is_err());
    }

    #[test]
    fn bad_cert_rejected() {
        assert!(AppleSpcBuilder::from_cert_b64("not base64!", None).is_err());
        let b64 = base64::engine::general_purpose::STANDARD.encode([1u8, 2, 3]);
        assert!(AppleSpcBuilder::from_cert_b64(&b64, None).is_err());
    }
}
