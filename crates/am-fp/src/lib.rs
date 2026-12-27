//! # am-fp — Apple FairPlay Streaming (SAP) content key client.
//!
//! Pure-Rust implementation of the client half of the Apple FairPlay
//! Streaming key delivery protocol ("fpsac"):
//!
//! * [`crate::spc`] — SPC message construction (the client → server
//!   "Server Playback Context" blob), byte layout per
//!   `/tmp/am-ref/FairPlay-KSM/sources/Entities/SPCMessage.cs`.
//! * [`crate::tllv`] — TLLV slab codec (tag u64 BE / length / content
//!   length / payload, 16-byte alignment) per
//!   `/tmp/am-ref/FairPlay-KSM/sources/Entities/TLLVSlab.cs`.
//! * [`crate::dfunction`] — the obfuscated "DFunction" derivation used to
//!   scramble the SKR1 parcel, per
//!   `/tmp/am-ref/FairPlay-KSM/sources/Crypto/DFunction.cs`.
//! * [`crate::ckc`] — CKC message parsing and content key unwrapping, per
//!   `/tmp/am-ref/FairPlay-KSM/sources/Entities/CKCMessage.cs` +
//!   `FPExtractor.FetchKey` key-derivation chain.
//!
//! ## Client key engine
//!
//! [`kotone`] implements the portable client-side FairPlay key engine in
//! pure Rust: SPC v2/v3 generation, session-key derivation (D(R2) output
//! wrapped under `DFunction`, no client ASK needed), TLLV layouts, and
//! CKC parsing/unwrapping. [`FpsClient`] uses this engine directly.
//!
//! The older [`spc`]/[`ckc`]/[`dfunction`] modules remain as the legacy
//! FairPlay-KSM-shaped protocol codec used by the interoperability tests.
//!
//! ## HTTP shape
//!
//! `POST https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps`
//! with JSON body `{"guid": ..., "adamId": "<id>", "spc": "<b64 SPC>",
//! "keyUri": "skd://..."}` (online playback omits `offline`; the
//! `"offline": "true"` lease form is refused with status `-1004`; error
//! bodies are passed through verbatim for live-fire debugging).

#![forbid(unsafe_code)]

pub mod abi;
pub mod adi;
pub mod adi_setup_gen;
pub mod cbc_cipher;
pub mod dfunction;
pub mod ckc;
pub mod kotone;
pub mod sap;
pub mod sbsync;
pub mod spc;
pub mod tllv;

mod cert;
mod fpsac;

pub use cert::FPS_CERT_B64;
pub use ckc::{CkcMessage, ContentKey};
pub use fpsac::{FpsClient, FPSAC_URL};
pub use sbsync::{generate_sbsync, SBSYNC_PACKET_LEN, SYNC_TYPE_LEASE, SYNC_TYPE_TRACK};
pub use spc::{SpcBuildError, SpcMessage, SpcProvider};
pub use tllv::{TllvSlab, TllvTag};

/// Errors surfaced by `am-fp`.
///
/// Root causes are preserved via `#[source]` (thiserror) — HTTP failures
/// keep the ureq error, crypto failures name the failing step.
#[derive(Debug, thiserror::Error)]
pub enum FpError {
    /// A malformed FairPlay certificate was supplied (not DER-decodable,
    /// not RSA, wrong key size).
    #[error("invalid FairPlay certificate: {0}")]
    BadCert(String),

    /// The SPC message could not be built (random source or layout
    /// failure).
    #[error("SPC construction failed: {0}")]
    SpcBuild(#[from] SpcBuildError),

    /// The pure-Rust Kotone SPC generator failed.
    #[error("SPC generation failed: {0}")]
    SpcGenerate(String),

    /// The SBSync packet could not be generated.
    #[error("SBSync generation failed: {0}")]
    Sbsync(String),

    /// The fpsac HTTP request failed at the transport level.
    #[error("fpsac request failed: {0}")]
    Http(#[source] Box<ureq::Error>),

    /// The fpsac endpoint returned a non-2xx status. The body is passed
    /// through verbatim for live-fire debugging.
    #[error("fpsac server error {status}: {body}")]
    Server {
        /// HTTP status code.
        status: u16,
        /// Raw response body (truncated to 4 KiB).
        body: String,
    },

    /// The fpsac response was not the expected JSON envelope or the `ckc`
    /// field was missing/not base64.
    #[error("fpsac response unusable: {0}")]
    BadResponse(String),

    /// The CKC blob could not be parsed.
    #[error("CKC parse failed: {0}")]
    CkcParse(String),

    /// The CKC decrypted payload did not contain the expected TLLV slabs
    /// (missing R1 / EncryptedCK).
    #[error("CKC content incomplete: {0}")]
    CkcContent(String),
}
