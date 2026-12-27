//! Closed-form builders for the remaining SPC TLLV fields and the padding layout.
//!
//! Port of `kotone/fields.py` from the Python reference implementation:
//!
//! 1. `ExtDeviceAuthBlock` body (80 B):
//!    `AES-128-CBC(K_EXT, IV_EXT, nonce16 | const8 | certHash20 | len32 | tail32)`
//! 2. `OfflineSync` value (40 B, version 0): u32 version = 0 + 36 random bytes
//! 3. Padding / decoy sampling for semantic tails and inter-semantic gaps

use std::collections::HashMap;

use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use sha1::{Digest, Sha1};
use x509_cert::der::{Decode, Encode};

use crate::cbc_cipher::{cbc_decrypt, cbc_encrypt};
use crate::kotone::rng::{OsRng, PyRandom, RngLike};
use crate::kotone::tllv::{self, GapSpec, PaddingBlockSpec, StreamLayout};

// ---------------------------------------------------------------------------
// 1. ExtDeviceAuthBlock[8:88] static AES-128-CBC key, IV, and constants
// ---------------------------------------------------------------------------

pub const K_EXT: [u8; 16] = [
    0xf7, 0x15, 0xc8, 0xfe, 0xbb, 0x21, 0x24, 0x3c, 0x64, 0xc4, 0x56, 0x13, 0xcf, 0x92, 0x42, 0xd5,
];
pub const IV_EXT: [u8; 16] = [
    0x3a, 0x27, 0xb2, 0x0f, 0xcb, 0x62, 0x67, 0x5a, 0xf4, 0x9a, 0x43, 0xa8, 0x79, 0x17, 0x8f, 0x67,
];
pub const RK10_EXT: [u8; 16] = [
    0xd9, 0x26, 0x3c, 0x66, 0x8e, 0xa6, 0x05, 0xad, 0x5a, 0x28, 0xca, 0x07, 0x68, 0xa4, 0xcd, 0x41,
];

pub const EXT_AUTH_CONST8: [u8; 8] = [0x0a, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06];
pub const EXT_AUTH_TAIL_LEN_BE: [u8; 4] = [0x00, 0x00, 0x00, 0x20];

fn sha1_bytes(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

/// Split one or more concatenated X.509 DER certificates, mirroring
/// `container.split_der_certs`.
fn split_der_certs(cert_bundle: &[u8]) -> Result<Vec<(usize, &[u8])>, String> {
    if cert_bundle.is_empty() {
        return Err("Empty certificate buffer".to_string());
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    let total_len = cert_bundle.len();
    while off < total_len {
        if off + 2 > total_len || cert_bundle[off] != 0x30 {
            return Err(format!("Expected ASN.1 SEQUENCE (0x30) at offset {off}"));
        }
        let len_byte = cert_bundle[off + 1];
        let elem_len = if len_byte & 0x80 != 0 {
            let num_octets = (len_byte & 0x7F) as usize;
            if num_octets == 0 || off + 2 + num_octets > total_len {
                return Err(format!(
                    "Invalid DER indefinite/truncated length at offset {off}"
                ));
            }
            let mut body_len = 0usize;
            for &b in &cert_bundle[off + 2..off + 2 + num_octets] {
                body_len = body_len
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(b as usize))
                    .ok_or_else(|| format!("DER length overflow at offset {off}"))?;
            }
            2 + num_octets + body_len
        } else {
            2 + len_byte as usize
        };
        let end = off
            .checked_add(elem_len)
            .ok_or_else(|| format!("DER certificate length overflow at offset {off}"))?;
        if end > total_len {
            return Err(format!(
                "DER certificate at offset {off} extends beyond buffer ({end} > {total_len})"
            ));
        }
        out.push((off, &cert_bundle[off..end]));
        off = end;
    }
    Ok(out)
}

/// Select the last RSA-2048 leaf certificate DER from a single DER or
/// concatenated DER bundle, mirroring `container.select_leaf_cert`.
fn select_leaf_cert_der(cert_bundle: &[u8]) -> Result<Vec<u8>, String> {
    let entries = split_der_certs(cert_bundle)?;
    let mut selected: Option<Vec<u8>> = None;
    let mut sizes: Vec<(usize, usize)> = Vec::new();
    for (idx, (_off, raw)) in entries.iter().enumerate() {
        let cert = x509_cert::Certificate::from_der(raw)
            .map_err(|e| format!("Failed to parse DER certificate #{idx}: {e}"))?;
        let spki = cert.tbs_certificate().subject_public_key_info();
        let spki_der = spki
            .to_der()
            .map_err(|e| format!("Failed to encode SPKI of certificate #{idx}: {e}"))?;
        match rsa::RsaPublicKey::from_public_key_der(&spki_der) {
            Ok(key) => {
                // `size()` is the modulus size in bytes: 256 for RSA-2048.
                let key_size = key.size();
                sizes.push((idx, key_size));
                if key_size == 256 {
                    selected = Some(raw.to_vec());
                }
            }
            Err(_) => sizes.push((idx, 0)),
        }
    }
    selected.ok_or_else(|| format!("No RSA-2048 leaf certificate found in bundle: {sizes:?}"))
}

/// Build the 80-byte encrypted `ExtDeviceAuthBlock[8:88]` body.
///
/// Plaintext layout (80 B = 5 x 16 B):
/// - `[0:16]`  nonce16 — 16 B session random
/// - `[16:24]` const8 — `0a0e0000 00000006`
/// - `[24:44]` certHash — 20 B SHA-1(leaf certificate DER)
/// - `[44:48]` tail_len — `00000020` (u32 BE = 32)
/// - `[48:80]` tail32 — 32 B session random token
///
/// `nonce16` / `tail32` default to `rng.randbytes(16)` / `rng.randbytes(32)`
/// when `None`, matching the Python keyword defaults. The certificate bundle
/// may contain one DER cert or the concatenated FPS chain; the RSA-2048 leaf
/// is selected automatically.
pub fn build_ext_device_auth_body(
    cert_der: &[u8],
    nonce16: Option<&[u8]>,
    tail32: Option<&[u8]>,
    rng: &mut dyn RngLike,
) -> Result<Vec<u8>, String> {
    let leaf = select_leaf_cert_der(cert_der)?;
    let cert_hash = sha1_bytes(&leaf);
    let nonce = match nonce16 {
        Some(v) => v.to_vec(),
        None => rng.randbytes(16),
    };
    let tail = match tail32 {
        Some(v) => v.to_vec(),
        None => rng.randbytes(32),
    };
    if nonce.len() != 16 {
        return Err(format!("nonce16 must be 16 bytes, got {}", nonce.len()));
    }
    if tail.len() != 32 {
        return Err(format!("tail32 must be 32 bytes, got {}", tail.len()));
    }
    let mut pt80 = Vec::with_capacity(80);
    pt80.extend_from_slice(&nonce);
    pt80.extend_from_slice(&EXT_AUTH_CONST8);
    pt80.extend_from_slice(&cert_hash);
    pt80.extend_from_slice(&EXT_AUTH_TAIL_LEN_BE);
    pt80.extend_from_slice(&tail);
    if pt80.len() != 80 {
        return Err(format!("plaintext length {} != 80", pt80.len()));
    }
    Ok(cbc_encrypt(&K_EXT, &IV_EXT, &pt80))
}

/// Convenience wrapper for [`build_ext_device_auth_body`] using OS randomness
/// when `nonce16`/`tail32` are `None` (Python's `rng=None` behavior).
pub fn build_ext_device_auth_body_random(
    cert_der: &[u8],
    nonce16: Option<&[u8]>,
    tail32: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let mut rng = OsRng;
    build_ext_device_auth_body(cert_der, nonce16, tail32, &mut rng)
}

/// Decrypt an 80-byte `ExtDeviceAuthBlock[8:88]` body and return the 80-byte
/// plaintext (`nonce16 | const8 | cert_hash | tail_len | tail32`).
///
/// For the Python `dict`-shaped validation result (const8/tail_len/cert_hash
/// checks and parsed fields), use [`decrypt_ext_device_auth_body_checked`].
pub fn decrypt_ext_device_auth_body(ext_body: &[u8]) -> Result<Vec<u8>, String> {
    if ext_body.len() != 80 {
        return Err(format!(
            "ExtDeviceAuthBlock body must be 80 bytes, got {}",
            ext_body.len()
        ));
    }
    Ok(cbc_decrypt(&K_EXT, &IV_EXT, ext_body))
}

/// Parsed validation result from [`decrypt_ext_device_auth_body_checked`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtDeviceAuthCheck {
    pub valid: bool,
    pub const8_ok: bool,
    pub tail_len_ok: bool,
    /// `None` when no expected certificate was supplied.
    pub cert_hash_ok: Option<bool>,
    pub nonce16: Vec<u8>,
    pub const8: Vec<u8>,
    pub cert_hash: Vec<u8>,
    pub tail_len: u32,
    pub tail32: Vec<u8>,
}

/// Decrypt and validate an 80-byte `ExtDeviceAuthBlock[8:88]` body, mirroring
/// Python's `decrypt_ext_device_auth_body(body80, expected_cert_der=...)`.
pub fn decrypt_ext_device_auth_body_checked(
    ext_body: &[u8],
    expected_cert_der: Option<&[u8]>,
) -> Result<ExtDeviceAuthCheck, String> {
    let pt80 = decrypt_ext_device_auth_body(ext_body)?;
    let nonce16 = pt80[0..16].to_vec();
    let const8 = pt80[16..24].to_vec();
    let cert_hash = pt80[24..44].to_vec();
    let tail_len = u32::from_be_bytes(
        pt80[44..48]
            .try_into()
            .map_err(|_| "plaintext too short for tail_len".to_string())?,
    );
    let tail32 = pt80[48..80].to_vec();

    let const8_ok = const8.as_slice() == EXT_AUTH_CONST8.as_slice();
    let tail_len_ok = tail_len == 32;
    let mut cert_hash_ok = None;
    if let Some(expected_der) = expected_cert_der {
        let leaf = select_leaf_cert_der(expected_der)?;
        let expected_hash = sha1_bytes(&leaf);
        cert_hash_ok = Some(cert_hash.as_slice() == expected_hash.as_slice());
    }
    let valid = const8_ok && tail_len_ok && cert_hash_ok.unwrap_or(true);
    Ok(ExtDeviceAuthCheck {
        valid,
        const8_ok,
        tail_len_ok,
        cert_hash_ok,
        nonce16,
        const8,
        cert_hash,
        tail_len,
        tail32,
    })
}

// ---------------------------------------------------------------------------
// 2. OfflineSync[4:40] (36 B, version=0)
// ---------------------------------------------------------------------------

/// Build the 40-byte `OfflineSync` (`0x77966de1dc1083ad`) value under version=0.
///
/// `body36` defaults to `rng.randbytes(36)` when `None`.
pub fn build_offline_sync_value(
    body36: Option<&[u8]>,
    rng: &mut dyn RngLike,
) -> Result<Vec<u8>, String> {
    let body = match body36 {
        Some(b) => b.to_vec(),
        None => rng.randbytes(36),
    };
    if body.len() != 36 {
        return Err(format!("OfflineSync[4:40] must be 36 bytes, got {}", body.len()));
    }
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&tllv::CONST_OFFLINE_SYNC_VERSION);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Convenience wrapper for [`build_offline_sync_value`] using OS randomness
/// when `body36` is `None`.
pub fn build_offline_sync_value_random(body36: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut rng = OsRng;
    build_offline_sync_value(body36, &mut rng)
}

// ---------------------------------------------------------------------------
// 3. Padding / decoy sampling formula
// ---------------------------------------------------------------------------

/// Sample semantic TLLV tail padding length:
/// `extra_blocks = rng.randbytes(1)[0] % 12`,
/// `pad_len = (16 - (vlen % 16)) + 16 * extra_blocks`.
///
/// Always `>= 1` and ensures `(vlen + pad_len) % 16 == 0`.
pub fn sample_semantic_pad_len(vlen: usize, rng: &mut dyn RngLike) -> usize {
    let byte = rng.randbytes(1).first().copied().unwrap_or(0) as usize;
    let extra_blocks = byte % 12;
    let base_pad = 16 - (vlen % 16);
    base_pad + 16 * extra_blocks
}

/// Convenience wrapper around [`sample_semantic_pad_len`] using a fresh
/// `PyRandom::new(seed)` when `layout_seed` is `Some` (and `OsRng` otherwise).
pub fn sample_semantic_pad_len_seeded(vlen: usize, layout_seed: Option<u64>) -> usize {
    match layout_seed {
        Some(seed) => {
            let mut rng = PyRandom::new(seed);
            sample_semantic_pad_len(vlen, &mut rng)
        }
        None => {
            let mut rng = OsRng;
            sample_semantic_pad_len(vlen, &mut rng)
        }
    }
}

/// Sample `(total, vlen)` pairs for one inter-semantic gap.
///
/// Rules extracted from the reference samples (see `kotone/fields.py`):
/// 1. `budget_blocks = r % 25` (0..24) -> budget = 16 * budget_blocks.
/// 2. If `budget_blocks < 2`, cannot fit a minimal 32 B TLLV -> 0 blocks.
/// 3. Draw one shared remainder `rem = r % 16` for all blocks in this gap.
/// 4. Loop while `rem_blocks >= 2`, splitting the remaining budget into
///    `total_blocks` blocks and drawing `vlen = (r % total_blocks) * 16 + rem`.
pub fn sample_gap_decoys(rng: &mut dyn RngLike) -> Vec<(usize, usize)> {
    let budget_blocks = rng.randbytes(1).first().copied().unwrap_or(0) as usize % 25;
    if budget_blocks < 2 {
        return Vec::new();
    }
    let rem = rng.randbytes(1).first().copied().unwrap_or(0) as usize % 16;
    let mut rem_blocks = budget_blocks;
    let mut out = Vec::new();
    while rem_blocks >= 2 {
        let max_body = rem_blocks - 1;
        let total_blocks = if rem_blocks <= 3 {
            max_body
        } else {
            let r = rng.randbytes(1).first().copied().unwrap_or(0) as usize;
            let mut k = 1 + (r % max_body);
            if rem_blocks - (1 + k) == 1 {
                k = max_body;
            }
            k
        };
        let vlen_blocks = rng.randbytes(1).first().copied().unwrap_or(0) as usize % total_blocks;
        let total = total_blocks * 16;
        let vlen = vlen_blocks * 16 + rem;
        out.push((total, vlen));
        rem_blocks -= 1 + total_blocks;
    }
    out
}

/// Build a complete `StreamLayout` for all 19 semantic TLLVs + 20 gaps
/// (`gap[00]` always empty).
///
/// `key_uri_len` is the UTF-8 byte length of the key URI (used as the AssetID
/// value length). Ensures at least 5 `PaddingDecoy` blocks exist before
/// `ReturnRequest` (semantic index 8), matching the Python reference exactly.
pub fn sample_default_layout(key_uri_len: usize, rng: &mut dyn RngLike) -> StreamLayout {
    let sem_vlens: [usize; 19] = [
        20,           // 00 SecurityLevelReport
        16,           // 01 AntiReplaySeed
        key_uri_len,  // 02 AssetID
        8,            // 03 TransactionID
        4,            // 04 ProtocolVersionUsed
        4,            // 05 ProtocolVersionsSupported
        16,           // 06 ExtClientVersion
        88,           // 07 ExtDeviceAuthBlock
        64,           // 08 ReturnRequest (3 fixed + 5 decoys)
        8,            // 09 StreamingIndicator
        8,            // 10 ExtBuildCapability
        16,           // 11 MediaPlaybackState
        8,            // 12 ExtSessionNonce
        40,           // 13 OfflineSync
        16,           // 14 ClientCapabilities
        16,           // 15 DeviceInfo
        16,           // 16 SessionKeyR1Integrity
        112,          // 17 SessionKeyR1
        21,           // 18 R2
    ];

    let mut semantic_totals = HashMap::new();
    let mut gaps_before: Vec<GapSpec> = vec![GapSpec::Blocks(Vec::new())];
    let mut tail_gap = GapSpec::Blocks(Vec::new());
    let mut pads_before_rr = 0usize;

    for (sem_idx, (&tag, &vl)) in tllv::ALL_SEMANTIC_TAGS
        .iter()
        .zip(sem_vlens.iter())
        .enumerate()
    {
        let pad_len = sample_semantic_pad_len(vl, rng);
        semantic_totals.insert(tag, vl + pad_len);
        let mut gap_pads = sample_gap_decoys(rng);
        if sem_idx == 7 {
            // gap[08], immediately before ReturnRequest.
            while pads_before_rr + gap_pads.len() < 5 {
                let extra = sample_gap_decoys(rng);
                if extra.is_empty() {
                    let vlen = rng.randbytes(1).first().copied().unwrap_or(0) as usize % 16;
                    gap_pads.push((32, vlen));
                } else {
                    gap_pads.extend(extra);
                }
            }
        }
        let specs: Vec<PaddingBlockSpec> = gap_pads
            .into_iter()
            .map(|(total, vlen)| PaddingBlockSpec {
                total,
                vlen,
                tag: None,
            })
            .collect();
        let spec_count = specs.len();
        if sem_idx < 18 {
            gaps_before.push(GapSpec::Blocks(specs));
        } else {
            tail_gap = GapSpec::Blocks(specs);
        }
        if sem_idx < 8 {
            pads_before_rr += spec_count;
        }
    }

    StreamLayout {
        semantic_totals,
        gaps_before,
        tail_gap,
        return_request_decoy_count: 5,
        include_segment2: true,
        truncate_to_bytes: None,
        raw_gap_fill_byte: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kotone::rng::PyRandom;
    use base64::Engine;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn fps_bundle() -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(crate::FPS_CERT_B64)
            .expect("valid base64 bundle")
    }

    const FPS_LEAF_SHA1_HEX: &str =
        "ff9fd86d95d8e7bd2c78f5a3f224ed27e3c489cd";
    const EXT_BODY_SEED3_HEX: &str =
        "1faf11d8ad7d1325f85c3c3e469c901e3caeed7fe344b5bfeb12f1d5de334734aa5fbd8168dd5dad2436dbdb9eac773ee4dfdefe0e0b6296c42d4c23e3b64bd9a55ec68e7702de34fa304d1637906ea7";
    const EXT_BODY_FIXED_NONCES_HEX: &str =
        "e92c2ed8770c3303ccd8a474b1bf1d54f740360de8527b8f87e3200b094242da0bf38def83ea6929234b9de6085e0e901cc608607548622d05b056b8f4fe37bd2d1ec89acd954bec5bd073ad361e1c88";

    #[test]
    fn constants_match_reference() {
        assert_eq!(hex(&K_EXT), "f715c8febb21243c64c45613cf9242d5");
        assert_eq!(hex(&IV_EXT), "3a27b20fcb62675af49a43a879178f67");
        assert_eq!(hex(&RK10_EXT), "d9263c668ea605ad5a28ca0768a4cd41");
        assert_eq!(hex(&EXT_AUTH_CONST8), "0a0e000000000006");
        assert_eq!(hex(&EXT_AUTH_TAIL_LEN_BE), "00000020");
    }

    #[test]
    fn ext_device_auth_roundtrip_and_vector() {
        let bundle = fps_bundle();
        let mut rng = PyRandom::new(3);
        let body = build_ext_device_auth_body(&bundle, None, None, &mut rng).unwrap();
        assert_eq!(body.len(), 80);
        assert_eq!(hex(&body), EXT_BODY_SEED3_HEX);

        let pt = decrypt_ext_device_auth_body(&body).unwrap();
        assert_eq!(pt.len(), 80);
        let mut expected_rng = PyRandom::new(3);
        assert_eq!(&pt[0..16], &expected_rng.randbytes(16)[..]);
        assert_eq!(&pt[16..24], &EXT_AUTH_CONST8[..]);
        assert_eq!(hex(&pt[24..44]), FPS_LEAF_SHA1_HEX);
        assert_eq!(&pt[44..48], &EXT_AUTH_TAIL_LEN_BE[..]);
        assert_eq!(&pt[48..80], &expected_rng.randbytes(32)[..]);

        let check = decrypt_ext_device_auth_body_checked(&body, Some(&bundle)).unwrap();
        assert!(check.valid);
        assert!(check.const8_ok);
        assert!(check.tail_len_ok);
        assert_eq!(check.cert_hash_ok, Some(true));
        assert_eq!(check.tail_len, 32);
        assert_eq!(check.nonce16.as_slice(), &pt[0..16]);
        assert_eq!(check.const8.as_slice(), &EXT_AUTH_CONST8[..]);
        assert_eq!(check.cert_hash.as_slice(), &pt[24..44]);
        assert_eq!(check.tail32.as_slice(), &pt[48..80]);

        let unchecked = decrypt_ext_device_auth_body_checked(&body, None).unwrap();
        assert!(unchecked.valid);
        assert_eq!(unchecked.cert_hash_ok, None);
    }

    #[test]
    fn ext_device_auth_fixed_nonces_vector() {
        let bundle = fps_bundle();
        let nonce: Vec<u8> = (0..16u8).collect();
        let tail: Vec<u8> = (0..32u8).collect();
        let mut rng = PyRandom::new(0);
        let body = build_ext_device_auth_body(&bundle, Some(&nonce), Some(&tail), &mut rng).unwrap();
        assert_eq!(hex(&body), EXT_BODY_FIXED_NONCES_HEX);
        let pt = decrypt_ext_device_auth_body(&body).unwrap();
        assert_eq!(&pt[0..16], &nonce[..]);
        assert_eq!(&pt[48..80], &tail[..]);
    }

    #[test]
    fn ext_device_auth_wrong_cert() {
        let bundle = fps_bundle();
        let mut rng = PyRandom::new(3);
        let body = build_ext_device_auth_body(&bundle, None, None, &mut rng).unwrap();
        let mut bad_bundle = bundle.clone();
        let last = bad_bundle.len() - 1;
        bad_bundle[last] ^= 0x01;
        let check =
            decrypt_ext_device_auth_body_checked(&body, Some(&bad_bundle)).unwrap();
        assert!(!check.valid);
        assert!(check.const8_ok);
        assert!(check.tail_len_ok);
        assert_eq!(check.cert_hash_ok, Some(false));
    }

    #[test]
    fn ext_device_auth_errors() {
        assert!(decrypt_ext_device_auth_body(&[0u8; 79]).is_err());
        assert!(decrypt_ext_device_auth_body_checked(&[0u8; 81], None).is_err());

        let bundle = fps_bundle();
        let mut rng = PyRandom::new(0);
        let err = build_ext_device_auth_body(&bundle, Some(&[0u8; 15]), None, &mut rng)
            .unwrap_err();
        assert!(err.contains("nonce16 must be 16 bytes"), "{err}");

        let mut rng = PyRandom::new(0);
        let err = build_ext_device_auth_body(&bundle, Some(&[0u8; 16]), Some(&[0u8; 31]), &mut rng)
            .unwrap_err();
        assert!(err.contains("tail32 must be 32 bytes"), "{err}");

        let mut rng = PyRandom::new(0);
        assert!(build_ext_device_auth_body(b"not a cert", None, None, &mut rng).is_err());
        assert!(build_ext_device_auth_body(&[], None, None, &mut rng).is_err());
    }

    #[test]
    fn offline_sync_value_vectors() {
        let mut rng = PyRandom::new(1);
        let value = build_offline_sync_value(None, &mut rng).unwrap();
        assert_eq!(value.len(), 40);
        assert_eq!(&value[..4], &b"\x00\x00\x00\x00"[..]);
        assert_eq!(
            hex(&value),
            "00000000f5b165224a58b791df6af1d8303e61cdc4bb86c3d1c427103c344c4189eb2f1e7bd5d47e"
        );

        let body = [b'A'; 36];
        let mut rng = PyRandom::new(0);
        let value = build_offline_sync_value(Some(&body), &mut rng).unwrap();
        assert_eq!(
            hex(&value),
            "00000000414141414141414141414141414141414141414141414141414141414141414141414141"
        );

        let mut rng = PyRandom::new(0);
        let err = build_offline_sync_value(Some(&[0u8; 35]), &mut rng).unwrap_err();
        assert!(err.contains("must be 36 bytes"), "{err}");
    }

    #[test]
    fn semantic_pad_len_vectors_and_invariants() {
        let vlens: Vec<usize> = (0..200).step_by(7).chain([16, 88, 112, 21]).collect();
        assert_eq!(vlens.len(), 33);
        let expected: [usize; 33] = [
            128, 89, 178, 59, 132, 125, 182, 127, 168, 33, 106, 3, 188, 21, 190, 23, 96, 25, 178,
            187, 4, 109, 86, 15, 184, 81, 58, 179, 156, 112, 168, 144, 187,
        ];
        let mut rng = PyRandom::new(11);
        for (vlen, &want) in vlens.iter().zip(expected.iter()) {
            let pad = sample_semantic_pad_len(*vlen, &mut rng);
            assert_eq!(pad, want, "vlen={vlen}");
        }

        let mut rng = PyRandom::new(11);
        for vlen in vlens.iter().copied() {
            let pad = sample_semantic_pad_len(vlen, &mut rng);
            assert_eq!((vlen + pad) % 16, 0);
            assert!(pad >= 1);
            assert!(pad <= 16 + 16 * 11);
        }

        // Seeded wrapper reproduces `PyRandom::new(seed).randbytes(1)[0] % 12`.
        let mut direct = PyRandom::new(99);
        let expected_pad = 16 - 5 + 16 * ((direct.randbytes(1)[0] as usize) % 12);
        assert_eq!(sample_semantic_pad_len_seeded(5, Some(99)), expected_pad);
    }

    #[test]
    fn gap_decoys_vectors_and_invariants() {
        let expected: Vec<Vec<(usize, usize)>> = vec![
            vec![(96, 17), (16, 1)],
            vec![],
            vec![(160, 103), (16, 7), (32, 23)],
            vec![(48, 23), (64, 39), (80, 7)],
            vec![(192, 12), (16, 12)],
            vec![(128, 33), (48, 1)],
            vec![(32, 27)],
            vec![(48, 7)],
            vec![(256, 132), (64, 4)],
            vec![(96, 35), (64, 3), (80, 3)],
        ];
        let mut rng = PyRandom::new(5);
        for (i, want) in expected.iter().enumerate() {
            let got = sample_gap_decoys(&mut rng);
            assert_eq!(&got, want, "draw {i}");
        }

        let mut rng = PyRandom::new(5);
        for _ in 0..200 {
            for (total, vlen) in sample_gap_decoys(&mut rng) {
                assert_eq!(total % 16, 0);
                assert!(total >= 16);
                assert!(vlen < total);
            }
        }
    }

    #[test]
    fn sample_default_layout_matches_reference() {
        let layout = sample_default_layout(b"skd://k/p1/c1".len(), &mut PyRandom::new(2));
        assert_eq!(layout.semantic_totals.len(), 19);
        assert_eq!(
            layout.semantic_totals.keys().copied().collect::<std::collections::HashSet<_>>(),
            tllv::ALL_SEMANTIC_TAGS
                .iter()
                .copied()
                .collect::<std::collections::HashSet<_>>()
        );
        let expected_totals: [(u64, usize); 19] = [
            (tllv::TAG_SECURITY_LEVEL_REPORT, 96),
            (tllv::TAG_ANTI_REPLAY_SEED, 176),
            (tllv::TAG_ASSET_ID, 80),
            (tllv::TAG_TRANSACTION_ID, 32),
            (tllv::TAG_PROTOCOL_VERSION_USED, 128),
            (tllv::TAG_PROTOCOL_VERSIONS_SUPPORTED, 48),
            (tllv::TAG_EXT_CLIENT_VERSION, 208),
            (tllv::TAG_EXT_DEVICE_AUTH_BLOCK, 192),
            (tllv::TAG_RETURN_REQUEST, 240),
            (tllv::TAG_STREAMING_INDICATOR, 80),
            (tllv::TAG_EXT_BUILD_CAPABILITY, 112),
            (tllv::TAG_MEDIA_PLAYBACK_STATE, 64),
            (tllv::TAG_EXT_SESSION_NONCE, 128),
            (tllv::TAG_OFFLINE_SYNC, 144),
            (tllv::TAG_CLIENT_CAPABILITIES, 80),
            (tllv::TAG_DEVICE_INFO, 80),
            (tllv::TAG_SESSION_KEY_R1_INTEGRITY, 208),
            (tllv::TAG_SESSION_KEY_R1, 256),
            (tllv::TAG_R2, 192),
        ];
        for (tag, total) in expected_totals {
            assert_eq!(layout.semantic_totals.get(&tag), Some(&total));
            assert_eq!(total % 16, 0);
        }
        assert_eq!(layout.gaps_before.len(), 19);
        assert_eq!(layout.gaps_before[0], GapSpec::Blocks(vec![]));
        match &layout.gaps_before[1] {
            GapSpec::Blocks(specs) => {
                assert_eq!(
                    specs.iter().map(|s| (s.total, s.vlen)).collect::<Vec<_>>(),
                    vec![(144, 82), (96, 50), (32, 2)]
                );
            }
            other => panic!("unexpected gap[1]: {other:?}"),
        }
        match &layout.gaps_before[8] {
            GapSpec::Blocks(specs) => {
                assert_eq!(
                    specs.iter().map(|s| (s.total, s.vlen)).collect::<Vec<_>>(),
                    vec![(160, 157), (16, 13), (64, 13)]
                );
            }
            other => panic!("unexpected gap[8]: {other:?}"),
        }
        match &layout.tail_gap {
            GapSpec::Blocks(specs) => {
                assert_eq!(
                    specs.iter().map(|s| (s.total, s.vlen)).collect::<Vec<_>>(),
                    vec![(112, 102), (112, 86)]
                );
            }
            other => panic!("unexpected tail gap: {other:?}"),
        }
        assert_eq!(layout.return_request_decoy_count, 5);
        assert!(layout.include_segment2);
        assert_eq!(layout.truncate_to_bytes, None);
        assert_eq!(layout.raw_gap_fill_byte, None);
    }
}

