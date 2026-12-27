//! Pure-Rust ADI (Apple device identity), ported from apple-auth (MIT).
//!
//! Source: https://github.com/apple-auth/apple-auth (MIT, see
//! `docs/formats.md` for the container/OTP layouts). The port is a
//! literal transcription of the C++ reference in `/tmp/apple-auth`:
//! crypto primitives, masked parameter tables, ADI state container,
//! key derivation, OTP, and the SPIM/CPIM/PTM provisioning protocol.
//!
//! No Apple binary, no FFI, no emulator: the protocol is reproduced
//! from the published reference implementation.

#![allow(dead_code)]
// Expression-for-expression port of apple-auth's C++ (MIT). Loop indices,
// precedence-revealing parentheses, masked constants that fold to their
// identity, and long protocol signatures are kept so the byte-for-byte
// differential against the C++ reference stays reviewable.
#![allow(
    clippy::assign_op_pattern,
    clippy::derivable_impls,
    clippy::double_parens,
    clippy::identity_op,
    clippy::manual_is_multiple_of,
    clippy::needless_range_loop,
    clippy::precedence,
    clippy::too_many_arguments,
    clippy::unnecessary_cast
)]

pub(crate) mod android;
pub(crate) mod crypto;
pub(crate) mod data_mask;
pub(crate) mod file_key;
pub(crate) mod key_derivation;
pub(crate) mod mac;
pub(crate) mod otp;
pub(crate) mod parameters;
pub(crate) mod profile;
pub(crate) mod provisioning;
pub(crate) mod state;
pub(crate) mod tables;

/// 128-bit AES block / generic 16-byte value.
pub(crate) type Block = [u8; 16];
/// 20-byte synthetic hardware binding (`hardware_hash` in identity.json).
pub(crate) type HardwareId = [u8; 20];
/// 60-byte ADI machine ID (`X-Apple-I-MD-M` / `X-Apple-AMD-M`).
pub(crate) type MachineId = [u8; 60];
pub(crate) type Sha1Digest = [u8; 20];
pub(crate) type Sha256Digest = [u8; 32];
pub(crate) type Md5Digest = [u8; 16];
pub(crate) type Aes128Schedule = [[u8; 16]; 11];

/// Errors mirroring `apple_auth::ErrorCode`; the port returns these
/// instead of throwing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AdiError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("invalid data: {0}")]
    InvalidData(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("authentication: {0}")]
    Authentication(String),
    #[error("network: {0}")]
    Network(String),
    #[error("internal: {0}")]
    Internal(String),
}

pub(crate) type AdiResult<T> = Result<T, AdiError>;

/// Linear map over GF(2)^8 (`LinearByteMap` in internal.hpp).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LinearByteMap {
    pub basis: [u8; 8],
}

impl LinearByteMap {
    pub(crate) fn apply(&self, value: u8) -> u8 {
        let mut result = 0u8;
        for (bit, basis) in self.basis.iter().enumerate() {
            if value & (1u8 << bit) != 0 {
                result ^= *basis;
            }
        }
        result
    }
}

/// Affine byte map (`AffineByteMap`): offset ⊕ linear(value).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AffineByteMap {
    pub offset: u8,
    pub linear: LinearByteMap,
}

impl AffineByteMap {
    pub(crate) fn apply(&self, value: u8) -> u8 {
        self.offset ^ self.linear.apply(value)
    }
}

/// One column of an SPIM response input-matrix codec.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct MatrixColumn {
    pub source_byte: usize,
    pub row_mask: u8,
    pub column_map: LinearByteMap,
}

/// SPIM response input-matrix codec (`MatrixCodec` in internal.hpp).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MatrixCodec {
    pub offset: u8,
    pub basis_offset: [u8; 8],
    pub columns: [MatrixColumn; 8],
}

impl Default for MatrixCodec {
    fn default() -> Self {
        Self {
            offset: 0,
            basis_offset: [0; 8],
            columns: [MatrixColumn::default(); 8],
        }
    }
}

/// Profile kind; the body stores it as `u64` (`-1` store, `-2` GrandSlam).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum ProfileKind {
    Store = -1,
    GrandSlam = -2,
}

/// ADI platform; the OTP envelope trailer and secondary-key layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum ProfilePlatform {
    Mac = 1,
    Windows = 2,
    Android = 4,
}

/// Caller-supplied provisioning entropy (`ProvisioningEntropy` in core.hpp).
#[derive(Debug, Clone)]
pub(crate) struct ProvisioningEntropy {
    pub selector: Vec<u8>,
    pub body: [u8; 84],
    pub nonce: Block,
}
