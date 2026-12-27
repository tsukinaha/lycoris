//! Portable FairPlay client key engine (port of the Kotone reference).
//!
//! Generates SPC v2/v3 messages in pure Rust using the client's own
//! session-key derivation (no Apple client ASK and no native library):
//!
//! * [`rng`] — CPython-compatible deterministic RNG used by fixed vectors.
//! * [`session_key`] — D(R2) derivation, SessionKeyR1 build/verify.
//! * [`movieid`] — KDGenMovieId PRNG.
//! * [`tllv`] / [`fields`] — plaintext TLLV stream and field builders.
//! * [`device_auth`] / [`options`] — ExtDeviceAuthBlock, macOS identity,
//!   and reference client TLLV profiles (SPC v2/v3 video alignment).
//! * [`container`] — SPC v2 and v3 container builders/parsers.
//! * [`ckc`] — CKC message parsing, v1 unwrap, extended video-key decode.
//! * [`guid`] — Android ID → F1/F2/F3/F4 GUID derivation.
//! * [`generator`] — high-level SPC generation, inspection, option rewrite.

pub mod ckc;
pub mod container;
pub mod device_auth;
pub mod fields;
pub mod generator;
pub mod guid;
mod guid_f1;
mod guid_f2;
pub mod movieid;
pub mod options;
pub mod rng;
pub mod session_key;
pub mod tllv;
