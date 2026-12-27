//! SPC v2 and SPC v3 container builders and parsers.
//!
//! Mirrors the reference Python implementation in `kotone/container.py`:
//! X.509 DER bundle splitting, RSA-2048 leaf selection, AES-128 helpers,
//! RSA-OAEP-SHA256 key wrapping, SPC v2 build/parse, and SPC v3
//! container build/parse with AES-CMAC transport integrity.

use std::collections::BTreeMap;

use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use x509_cert::der::{Decode, Encode};

use crate::kotone::rng::{OsRng, RngLike};
use crate::kotone::session_key::{
    aes128_ecb_decrypt_block, aes128_ecb_encrypt_block, sha1,
};

// ---------------------------------------------------------------------------
// Constants (verbatim from container.py)
// ---------------------------------------------------------------------------

pub const SPC_V2_VERSION: u32 = 2;
pub const SPC_V2_RESERVED: u32 = 0;
pub const SPC_V2_HEADER_LEN: usize = 304;

pub const SPC_V3_VERSION: u32 = 3;
pub const SPC_V3_RESERVED: u32 = 0;
pub const SPC_V3_HEADER_LEN: usize = 328;
pub const SPC_V3_INTEGRITY_TAG_LEN: usize = 16;
pub const SPC_V3_MIN_LEN: usize = SPC_V3_HEADER_LEN + SPC_V3_INTEGRITY_TAG_LEN;
pub const SPC_V3_WRAPPED_KEY_LEN: usize = 256;
pub const SPC_V3_CERT_HASH_LEN: usize = 32;

pub const SPC_V3_PROTOCOL_VERSION_UUID: [u8; 16] = [
    0x66, 0x44, 0xff, 0x2b, 0xa8, 0x7c, 0x99, 0xb6, 0xff, 0x96, 0x55, 0x27, 0x0c, 0xd0, 0x68, 0xa6,
];
pub const SPC_V3_ENCRYPTION_KEY_SEED: [u8; 16] = [
    0x70, 0xd1, 0xe6, 0xc3, 0x4f, 0x07, 0xe8, 0x49, 0xb3, 0xa6, 0x24, 0x34, 0x0f, 0x4f, 0x17, 0x6d,
];
pub const SPC_V3_INTEGRITY_KEY_SEED: [u8; 16] = [
    0x96, 0xd3, 0x43, 0x5f, 0x6e, 0xf0, 0x8d, 0x7d, 0x12, 0x1f, 0xa8, 0x6b, 0x25, 0x3e, 0x4a, 0xc9,
];
pub const SPC_V3_ENCRYPTION_IV_SEED: [u8; 16] = [
    0xc1, 0x1b, 0x3e, 0xd1, 0xa3, 0x80, 0x3f, 0x4e, 0x13, 0x22, 0xa0, 0x88, 0x03, 0x14, 0x5a, 0xc6,
];

pub const OFF_VERSION: usize = 0x00;
pub const OFF_RESERVED: usize = 0x04;
pub const OFF_DATA_IV: usize = 0x08;
pub const OFF_WRAPPED_KEY: usize = 0x18;
pub const OFF_CERT_HASH: usize = 0x118;
pub const OFF_PAYLOAD_LEN: usize = 0x12C;
pub const OFF_PAYLOAD: usize = 0x130;

pub const LEN_DATA_IV: usize = 16;
pub const LEN_SPCK: usize = 16;
pub const LEN_WRAPPED_KEY: usize = 256;
pub const LEN_CERT_HASH: usize = 20;

/// Selected RSA-2048 leaf certificate and its location in the DER bundle.
#[derive(Clone, Debug)]
pub struct LeafCert {
    pub index: usize,
    pub offset: usize,
    pub length: usize,
    pub der: Vec<u8>,
    pub sha1: [u8; 20],
    /// RSA modulus size in bytes (256 for RSA-2048).
    pub key_size_bytes: usize,
    pub rsa: RsaPublicKey,
}

struct CertCandidate {
    index: usize,
    offset: usize,
    length: usize,
    der: Vec<u8>,
    sha1: [u8; 20],
    key_size_bytes: Option<usize>,
    rsa: Option<RsaPublicKey>,
}

impl CertCandidate {
    fn into_leaf(self) -> Result<LeafCert, String> {
        match self.rsa {
            Some(rsa) => Ok(LeafCert {
                index: self.index,
                offset: self.offset,
                length: self.length,
                der: self.der,
                sha1: self.sha1,
                key_size_bytes: self.key_size_bytes.unwrap_or(0),
                rsa,
            }),
            None => Err("selected certificate does not carry an RSA public key".to_string()),
        }
    }
}

/// Split one or more concatenated X.509 DER certificates into `(offset, der)` pairs.
pub fn split_der_certs(der: &[u8]) -> Result<Vec<(usize, Vec<u8>)>, String> {
    if der.is_empty() {
        return Err("Empty certificate buffer".to_string());
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    let total_len = der.len();
    while off < total_len {
        if total_len - off < 2 || der[off] != 0x30 {
            return Err(format!("Expected ASN.1 SEQUENCE (0x30) at offset {off}"));
        }
        let len_byte = der[off + 1];
        let elem_len: usize = if len_byte & 0x80 != 0 {
            let num_octets = (len_byte & 0x7F) as usize;
            if num_octets == 0 || total_len - off < 2 + num_octets {
                return Err(format!(
                    "Invalid DER indefinite/truncated length at offset {off}"
                ));
            }
            let mut body_len: usize = 0;
            for &b in &der[off + 2..off + 2 + num_octets] {
                body_len = body_len
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(b as usize))
                    .ok_or_else(|| {
                        format!("Invalid DER indefinite/truncated length at offset {off}")
                    })?;
            }
            2usize
                .checked_add(num_octets)
                .and_then(|v| v.checked_add(body_len))
                .ok_or_else(|| {
                    format!("Invalid DER indefinite/truncated length at offset {off}")
                })?
        } else {
            2 + len_byte as usize
        };
        if elem_len > total_len - off {
            let end = off.saturating_add(elem_len);
            return Err(format!(
                "DER certificate at offset {off} extends beyond buffer ({end} > {total_len})"
            ));
        }
        out.push((off, der[off..off + elem_len].to_vec()));
        off += elem_len;
    }
    Ok(out)
}

fn parse_candidate(idx: usize, off: usize, raw: Vec<u8>) -> Result<CertCandidate, String> {
    let cert = x509_cert::Certificate::from_der(&raw)
        .map_err(|e| format!("invalid X.509 certificate at index {idx}: {e}"))?;
    let spki = cert.tbs_certificate().subject_public_key_info();
    let spki_der = spki
        .to_der()
        .map_err(|e| format!("SPKI encode failed for certificate {idx}: {e}"))?;
    // x509-cert 0.3 and rsa 0.9 use different spki majors; bridge via DER bytes.
    let rsa = RsaPublicKey::from_public_key_der(&spki_der).ok();
    let key_size_bytes = rsa.as_ref().map(|k| k.size());
    let digest = sha1(&raw);
    Ok(CertCandidate {
        index: idx,
        offset: off,
        length: raw.len(),
        der: raw,
        sha1: digest,
        key_size_bytes,
        rsa,
    })
}

/// Select the RSA-2048 leaf certificate from a DER bundle.
///
/// * `prefer_last_rsa2048 == true`: v2 semantics — pick the last RSA-2048
///   certificate in the bundle (raises the v2-style error when none exist).
/// * `prefer_last_rsa2048 == false`: v3 semantics — pick the first RSA-2048
///   certificate (with the v3-specific fallback errors).
pub fn select_leaf_cert(der: &[u8], prefer_last_rsa2048: bool) -> Result<LeafCert, String> {
    let entries = split_der_certs(der)?;
    if prefer_last_rsa2048 {
        let mut parsed = Vec::with_capacity(entries.len());
        for (idx, (off, raw)) in entries.into_iter().enumerate() {
            parsed.push(parse_candidate(idx, off, raw)?);
        }
        let mut chosen: Option<usize> = None;
        for (i, c) in parsed.iter().enumerate() {
            if c.rsa.is_some() && c.key_size_bytes == Some(256) {
                chosen = Some(i);
            }
        }
        if let Some(i) = chosen {
            let c = parsed.into_iter().nth(i).ok_or_else(|| {
                "internal error selecting RSA-2048 leaf certificate".to_string()
            })?;
            return c.into_leaf();
        }
        let sizes = parsed
            .iter()
            .map(|c| {
                let ks = c
                    .key_size_bytes
                    .map(|b| (b * 8).to_string())
                    .unwrap_or_else(|| "None".to_string());
                format!("({}, {})", c.index, ks)
            })
            .collect::<Vec<_>>()
            .join(", ");
        Err(format!(
            "No RSA-2048 leaf certificate found in bundle: [{sizes}]"
        ))
    } else {
        let mut saw_rsa = false;
        for (idx, (off, raw)) in entries.into_iter().enumerate() {
            let c = parse_candidate(idx, off, raw)?;
            if c.rsa.is_some() {
                saw_rsa = true;
                if c.key_size_bytes == Some(256) {
                    return c.into_leaf();
                }
            }
        }
        if saw_rsa {
            Err("SPC v3 requires a 2048-bit RSA leaf certificate".to_string())
        } else {
            Err("no RSA certificate found in certificate bundle".to_string())
        }
    }
}

/// v2 selection helper (last RSA-2048 certificate).
pub fn select_leaf_cert_v2(der: &[u8]) -> Result<LeafCert, String> {
    select_leaf_cert(der, true)
}

/// v3 selection helper (first RSA-2048 certificate).
pub fn select_leaf_cert_v3(der: &[u8]) -> Result<LeafCert, String> {
    select_leaf_cert(der, false)
}

/// SHA-1 of the selected RSA-2048 leaf certificate, returning an error instead
/// of falling back when the bundle cannot be parsed.
pub fn cert_sha1_checked(cert_der: &[u8]) -> Result<[u8; 20], String> {
    Ok(select_leaf_cert(cert_der, true)?.sha1)
}

/// Return the 20-byte SHA-1 hash of the selected RSA-2048 leaf certificate.
///
/// Convenience wrapper matching the Python signature. If the bundle cannot be
/// parsed at all, falls back to SHA-1 of the raw input bytes; callers that
/// need parse failures surfaced should use [`cert_sha1_checked`].
pub fn cert_sha1(cert_der: &[u8]) -> [u8; 20] {
    match cert_sha1_checked(cert_der) {
        Ok(digest) => digest,
        Err(_) => sha1(cert_der),
    }
}

/// Resolve the ext-device-auth certificate SHA-1 with the Python fallback:
/// selected RSA-2048 leaf SHA-1, else SHA-1 of the first DER certificate.
pub fn cert_sha1_with_fallback(cert_der: &[u8]) -> Result<[u8; 20], String> {
    match select_leaf_cert(cert_der, true) {
        Ok(leaf) => Ok(leaf.sha1),
        Err(_) => {
            let certs = split_der_certs(cert_der)?;
            let first = certs
                .first()
                .ok_or_else(|| "Empty certificate buffer".to_string())?;
            Ok(sha1(&first.1))
        }
    }
}

// ---------------------------------------------------------------------------
// RSA-OAEP-SHA256
// ---------------------------------------------------------------------------

/// Encrypt bytes with RSA-2048-OAEP (SHA-256 hash, MGF1-SHA256, empty label).
pub fn rsa_oaep_sha256_encrypt(
    public_key: &RsaPublicKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    if public_key.size() != 256 {
        return Err("RSA-2048 public key is required for SPC v2".to_string());
    }
    let mut rng = rand::thread_rng();
    let wrapped = public_key
        .encrypt(&mut rng, Oaep::new::<sha2::Sha256>(), plaintext)
        .map_err(|e| format!("RSA-OAEP encrypt failed: {e}"))?;
    if wrapped.len() != LEN_WRAPPED_KEY {
        return Err(format!(
            "Unexpected wrapped key length {} != {LEN_WRAPPED_KEY}",
            wrapped.len()
        ));
    }
    Ok(wrapped)
}

/// Decrypt an RSA-2048-OAEP-SHA256 wrapped key block.
pub fn rsa_oaep_sha256_decrypt(
    private_key: &RsaPrivateKey,
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if ciphertext.len() != LEN_WRAPPED_KEY {
        return Err(format!(
            "Expected {LEN_WRAPPED_KEY}-byte wrapped key, got {}",
            ciphertext.len()
        ));
    }
    private_key
        .decrypt(Oaep::new::<sha2::Sha256>(), ciphertext)
        .map_err(|e| format!("RSA-OAEP decrypt failed: {e}"))
}

// ---------------------------------------------------------------------------
// AES-128 helpers (no padding)
// ---------------------------------------------------------------------------

/// AES-128-ECB encrypt without padding; plaintext length must be a positive
/// multiple of 16.
pub fn aes128_ecb_encrypt(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != 16 {
        return Err(format!("AES-128 key must be 16 bytes, got {}", key.len()));
    }
    if plaintext.is_empty() || !plaintext.len().is_multiple_of(16) {
        return Err(format!(
            "ECB plaintext length must be a positive multiple of 16, got {}",
            plaintext.len()
        ));
    }
    let mut key_arr = [0u8; 16];
    key_arr.copy_from_slice(key);
    let mut out = Vec::with_capacity(plaintext.len());
    for chunk in plaintext.as_chunks::<16>().0 {
        out.extend_from_slice(&aes128_ecb_encrypt_block(&key_arr, chunk));
    }
    Ok(out)
}

/// AES-128-ECB decrypt without padding; ciphertext length must be a positive
/// multiple of 16.
pub fn aes128_ecb_decrypt(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != 16 {
        return Err(format!("AES-128 key must be 16 bytes, got {}", key.len()));
    }
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(format!(
            "ECB ciphertext length must be a positive multiple of 16, got {}",
            ciphertext.len()
        ));
    }
    let mut key_arr = [0u8; 16];
    key_arr.copy_from_slice(key);
    let mut out = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.as_chunks::<16>().0 {
        out.extend_from_slice(&aes128_ecb_decrypt_block(&key_arr, chunk));
    }
    Ok(out)
}

/// AES-128-CBC encrypt without padding; key/IV must be 16 bytes and plaintext
/// a positive multiple of 16.
pub fn aes128_cbc_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != LEN_SPCK {
        return Err(format!(
            "AES-128 key must be {LEN_SPCK} bytes, got {}",
            key.len()
        ));
    }
    if iv.len() != LEN_DATA_IV {
        return Err(format!(
            "AES-128-CBC IV must be {LEN_DATA_IV} bytes, got {}",
            iv.len()
        ));
    }
    if plaintext.is_empty() || !plaintext.len().is_multiple_of(16) {
        return Err(format!(
            "Plaintext TLLV length must be a positive multiple of 16, got {}",
            plaintext.len()
        ));
    }
    let mut key_arr = [0u8; 16];
    key_arr.copy_from_slice(key);
    let mut iv_arr = [0u8; 16];
    iv_arr.copy_from_slice(iv);
    // Safe: lengths validated above, so the cipher crate cannot panic.
    Ok(crate::cbc_cipher::cbc_encrypt(&key_arr, &iv_arr, plaintext))
}

/// AES-128-CBC decrypt without padding; key/IV must be 16 bytes and ciphertext
/// a positive multiple of 16.
pub fn aes128_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() != LEN_SPCK {
        return Err(format!(
            "AES-128 key must be {LEN_SPCK} bytes, got {}",
            key.len()
        ));
    }
    if iv.len() != LEN_DATA_IV {
        return Err(format!(
            "AES-128-CBC IV must be {LEN_DATA_IV} bytes, got {}",
            iv.len()
        ));
    }
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(format!(
            "Encrypted payload length must be a positive multiple of 16, got {}",
            ciphertext.len()
        ));
    }
    let mut key_arr = [0u8; 16];
    key_arr.copy_from_slice(key);
    let mut iv_arr = [0u8; 16];
    iv_arr.copy_from_slice(iv);
    Ok(crate::cbc_cipher::cbc_decrypt(&key_arr, &iv_arr, ciphertext))
}

/// Alias matching the Python name `aes128_cbc_encrypt_nopad`.
pub fn aes128_cbc_encrypt_nopad(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    aes128_cbc_encrypt(key, iv, plaintext)
}

/// Alias matching the Python name `aes128_cbc_decrypt_nopad`.
pub fn aes128_cbc_decrypt_nopad(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    aes128_cbc_decrypt(key, iv, ciphertext)
}

// ---------------------------------------------------------------------------
// SPC v2 build/parse
// ---------------------------------------------------------------------------

/// Parsed SPC v2 container with all Python reference fields and checks.
#[derive(Clone, Debug)]
pub struct SpcParsed {
    pub total_len: usize,
    pub header_len: usize,
    pub version: u32,
    pub reserved: u32,
    pub data_iv: Vec<u8>,
    pub data_iv_hex: String,
    pub wrapped_key: Vec<u8>,
    pub wrapped_key_hex: String,
    pub cert_hash: Vec<u8>,
    pub cert_hash_hex: String,
    pub payload_len: u32,
    pub payload: Vec<u8>,
    pub unwrapped_spck: Option<Vec<u8>>,
    pub plaintext_tllv: Option<Vec<u8>>,
    pub checks: BTreeMap<String, bool>,
    pub valid: bool,
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= *x ^ *y;
    }
    diff == 0
}

/// Assemble a complete SPC v2 binary message from plaintext TLLV bytes.
///
/// `tllv_bytes` must be non-empty and 16-byte aligned. `spck` and `data_iv`
/// default to fresh random bytes (matching `os.urandom(16)` in the reference).
pub fn build_spc(
    tllv_bytes: &[u8],
    cert_der: &[u8],
    spck: Option<[u8; 16]>,
    data_iv: Option<[u8; 16]>,
) -> Result<Vec<u8>, String> {
    if tllv_bytes.is_empty() || !tllv_bytes.len().is_multiple_of(16) {
        return Err(format!(
            "tllv_bytes length must be a positive multiple of 16, got {}",
            tllv_bytes.len()
        ));
    }
    let mut rng = OsRng;
    let key = match spck {
        Some(k) => k,
        None => {
            let bytes = rng.randbytes(LEN_SPCK);
            let mut arr = [0u8; 16];
            if bytes.len() != 16 {
                return Err(format!(
                    "spck must be {LEN_SPCK} bytes, got {}",
                    bytes.len()
                ));
            }
            arr.copy_from_slice(&bytes);
            arr
        }
    };
    let iv = match data_iv {
        Some(v) => v,
        None => {
            let bytes = rng.randbytes(LEN_DATA_IV);
            let mut arr = [0u8; 16];
            if bytes.len() != 16 {
                return Err(format!(
                    "data_iv must be {LEN_DATA_IV} bytes, got {}",
                    bytes.len()
                ));
            }
            arr.copy_from_slice(&bytes);
            arr
        }
    };

    let leaf = select_leaf_cert(cert_der, true)?;
    let wrapped_key = rsa_oaep_sha256_encrypt(&leaf.rsa, &key)?;
    let payload = aes128_cbc_encrypt_nopad(&key, &iv, tllv_bytes)?;

    let mut header = Vec::with_capacity(SPC_V2_HEADER_LEN + payload.len());
    header.extend_from_slice(&SPC_V2_VERSION.to_be_bytes());
    header.extend_from_slice(&SPC_V2_RESERVED.to_be_bytes());
    header.extend_from_slice(&iv);
    header.extend_from_slice(&wrapped_key);
    header.extend_from_slice(&leaf.sha1);
    header.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    debug_assert_eq!(header.len(), SPC_V2_HEADER_LEN);
    header.extend_from_slice(&payload);
    Ok(header)
}

/// Parse an SPC v2 binary message and validate structural invariants.
///
/// Optionally verifies `certHash` against `expected_cert_der` /
/// `expected_cert_hash`, unwraps SPCK via `private_key`, and decrypts the
/// TLLV payload when SPCK is known. RSA unwrap failures propagate as errors
/// (mirroring the Python `ValueError` from OAEP decryption), while structural
/// invariant failures are reported through `checks` and `valid`.
pub fn parse_spc(
    data: &[u8],
    expected_cert_der: Option<&[u8]>,
    expected_cert_hash: Option<&[u8]>,
    spck: Option<[u8; 16]>,
    private_key: Option<&RsaPrivateKey>,
) -> Result<SpcParsed, String> {
    let total_len = data.len();
    if total_len < SPC_V2_HEADER_LEN {
        return Err(format!(
            "SPC buffer too short: {total_len} < {SPC_V2_HEADER_LEN}"
        ));
    }

    let version = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let reserved = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let data_iv = data[OFF_DATA_IV..OFF_WRAPPED_KEY].to_vec();
    let wrapped_key = data[OFF_WRAPPED_KEY..OFF_CERT_HASH].to_vec();
    let cert_hash = data[OFF_CERT_HASH..OFF_PAYLOAD_LEN].to_vec();
    let payload_len = u32::from_be_bytes([
        data[OFF_PAYLOAD_LEN],
        data[OFF_PAYLOAD_LEN + 1],
        data[OFF_PAYLOAD_LEN + 2],
        data[OFF_PAYLOAD_LEN + 3],
    ]);
    let payload = data[OFF_PAYLOAD..].to_vec();

    let exp_hash: Option<Vec<u8>> = if let Some(h) = expected_cert_hash {
        Some(h.to_vec())
    } else if let Some(der) = expected_cert_der {
        Some(select_leaf_cert(der, true)?.sha1.to_vec())
    } else {
        None
    };

    let mut checks: BTreeMap<String, bool> = BTreeMap::new();
    checks.insert("version_eq_2".into(), version == SPC_V2_VERSION);
    checks.insert("reserved_eq_0".into(), reserved == SPC_V2_RESERVED);
    checks.insert(
        "wrapped_len_256".into(),
        wrapped_key.len() == LEN_WRAPPED_KEY,
    );
    checks.insert("cert_hash_len_20".into(), cert_hash.len() == LEN_CERT_HASH);
    checks.insert("payload_non_empty".into(), payload_len > 0);
    checks.insert("payload_len_mod16".into(), payload_len.is_multiple_of(16));
    checks.insert(
        "size_conservation".into(),
        (SPC_V2_HEADER_LEN as u64 + payload_len as u64) == total_len as u64,
    );
    if let Some(exp) = &exp_hash {
        checks.insert("cert_hash_match".into(), cert_hash == *exp);
    }

    let mut unwrapped_spck: Option<Vec<u8>> = None;
    if let Some(pk) = private_key {
        let unwrapped = rsa_oaep_sha256_decrypt(pk, &wrapped_key)?;
        checks.insert("oaep_unwrap_len_16".into(), unwrapped.len() == LEN_SPCK);
        if let Some(expected_spck) = spck {
            checks.insert("oaep_spck_match".into(), unwrapped == expected_spck);
        }
        unwrapped_spck = Some(unwrapped);
    }

    let decrypt_key: Option<Vec<u8>> = unwrapped_spck
        .clone()
        .or_else(|| spck.map(|s| s.to_vec()));
    let mut plaintext_tllv: Option<Vec<u8>> = None;
    let payload_non_empty = *checks.get("payload_non_empty").unwrap_or(&false);
    let payload_len_mod16 = *checks.get("payload_len_mod16").unwrap_or(&false);
    let size_conservation = *checks.get("size_conservation").unwrap_or(&false);
    if let Some(key) = decrypt_key {
        if size_conservation && payload_len_mod16 && payload_non_empty {
            plaintext_tllv = Some(aes128_cbc_decrypt(&key, &data_iv, &payload)?);
        }
    }

    let valid = checks.values().all(|v| *v);
    Ok(SpcParsed {
        total_len,
        header_len: SPC_V2_HEADER_LEN,
        version,
        reserved,
        data_iv_hex: hex_lower(&data_iv),
        data_iv,
        wrapped_key_hex: hex_lower(&wrapped_key),
        wrapped_key,
        cert_hash_hex: hex_lower(&cert_hash),
        cert_hash,
        payload_len,
        payload,
        unwrapped_spck,
        plaintext_tllv,
        checks,
        valid,
    })
}

// ---------------------------------------------------------------------------
// SPC v3 keys, CMAC, build, parse
// ---------------------------------------------------------------------------

/// Derived AES-128 keys and IV for an SPC v3 container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpcV3Keys {
    pub encryption_key: [u8; 16],
    pub encryption_iv: [u8; 16],
    pub integrity_key: [u8; 16],
}

/// Parsed SPC v3 container with all Python reference fields and checks.
///
/// For a buffer shorter than [`SPC_V3_MIN_LEN`], Python returns only
/// `valid`/`version`/`checks`/`plaintext_tllv`; the remaining fields are
/// represented as `None` here.
#[derive(Clone, Debug)]
pub struct SpcV3Parsed {
    pub valid: bool,
    pub version: Option<u32>,
    pub reserved: Option<u32>,
    pub protocol_version_uuid: Option<Vec<u8>>,
    pub wrapped_key: Option<Vec<u8>>,
    pub cert_hash_256: Option<Vec<u8>>,
    pub payload_length: Option<u32>,
    pub integrity_tag: Option<Vec<u8>>,
    pub master_key: Option<Vec<u8>>,
    pub encryption_key: Option<Vec<u8>>,
    pub data_iv: Option<Vec<u8>>,
    pub integrity_key: Option<Vec<u8>>,
    pub plaintext_tllv: Option<Vec<u8>>,
    pub checks: BTreeMap<String, bool>,
}

const CMAC_RB: u8 = 0x87;

fn cmac_double(block: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let msb = block[0] & 0x80 != 0;
    for i in 0..16 {
        let next = if i + 1 < 16 { block[i + 1] } else { 0 };
        out[i] = (block[i] << 1) | (next >> 7);
    }
    if msb {
        out[15] ^= CMAC_RB;
    }
    out
}

/// Compute the 16-byte AES-128-CMAC transport integrity tag for SPC v3.
///
/// Implemented directly from RFC 4493 using the AES-128-ECB block helper.
pub fn compute_spc_v3_cmac(integrity_key: &[u8], data: &[u8]) -> Result<[u8; 16], String> {
    if integrity_key.len() != 16 {
        return Err(format!(
            "integrity_key must be 16 bytes, got {}",
            integrity_key.len()
        ));
    }
    let mut key = [0u8; 16];
    key.copy_from_slice(integrity_key);

    let zero = [0u8; 16];
    let l = aes128_ecb_encrypt_block(&key, &zero);
    let k1 = cmac_double(&l);
    let k2 = cmac_double(&k1);

    let n_blocks = if data.is_empty() {
        1
    } else {
        data.len().div_ceil(16)
    };
    let complete = !data.is_empty() && data.len().is_multiple_of(16);

    let mut last = [0u8; 16];
    let mut x = [0u8; 16];
    let full_blocks = n_blocks - 1;
    for i in 0..full_blocks {
        let mut m = [0u8; 16];
        m.copy_from_slice(&data[i * 16..(i + 1) * 16]);
        for j in 0..16 {
            x[j] ^= m[j];
        }
        x = aes128_ecb_encrypt_block(&key, &x);
    }
    if complete {
        let start = (n_blocks - 1) * 16;
        let mut m = [0u8; 16];
        m.copy_from_slice(&data[start..start + 16]);
        for j in 0..16 {
            last[j] = m[j] ^ k1[j];
        }
    } else {
        let start = full_blocks * 16;
        let rem = data.len() - start; // 0..=15 in the incomplete branch
        // Padding: 0x80 followed by zeros (empty input -> just 0x80 + zeros).
        let mut m = [0u8; 16];
        m[..rem].copy_from_slice(&data[start..]);
        m[rem] = 0x80;
        for j in 0..16 {
            last[j] = m[j] ^ k2[j];
        }
    }
    for j in 0..16 {
        x[j] ^= last[j];
    }
    Ok(aes128_ecb_encrypt_block(&key, &x))
}

/// Derive `(encryption_key, encryption_iv, integrity_key)` from a 16-byte SPC
/// v3 master key.
pub fn derive_spc_v3_keys(master_key: &[u8]) -> Result<SpcV3Keys, String> {
    if master_key.len() != 16 {
        return Err(format!(
            "master_key must be 16 bytes, got {}",
            master_key.len()
        ));
    }
    let enc_key_vec = aes128_ecb_encrypt(master_key, &SPC_V3_ENCRYPTION_KEY_SEED)?;
    let enc_iv_vec = aes128_ecb_encrypt(master_key, &SPC_V3_ENCRYPTION_IV_SEED)?;
    let int_key_vec = aes128_ecb_encrypt(master_key, &SPC_V3_INTEGRITY_KEY_SEED)?;
    let mut encryption_key = [0u8; 16];
    let mut encryption_iv = [0u8; 16];
    let mut integrity_key = [0u8; 16];
    encryption_key.copy_from_slice(&enc_key_vec);
    encryption_iv.copy_from_slice(&enc_iv_vec);
    integrity_key.copy_from_slice(&int_key_vec);
    Ok(SpcV3Keys {
        encryption_key,
        encryption_iv,
        integrity_key,
    })
}

/// Wrap a 16-byte-aligned TLLV stream into an SPC v3 container and return
/// `(spc_bytes, master_key, data_iv)`.
///
/// `master_key`: fresh random 16 bytes when `None`.
/// `protocol_version_uuid`: [`SPC_V3_PROTOCOL_VERSION_UUID`] when `None`.
#[allow(clippy::type_complexity)]
pub fn build_spc_v3_container(
    plaintext_tllv: &[u8],
    cert_der: &[u8],
    master_key: Option<[u8; 16]>,
    protocol_version_uuid: Option<[u8; 16]>,
) -> Result<(Vec<u8>, [u8; 16], [u8; 16]), String> {
    if plaintext_tllv.is_empty() || !plaintext_tllv.len().is_multiple_of(16) {
        return Err(format!(
            "SPC v3 plaintext TLLV payload must be non-empty and 16-byte aligned, got {}",
            plaintext_tllv.len()
        ));
    }
    let uuid_bytes = protocol_version_uuid.unwrap_or(SPC_V3_PROTOCOL_VERSION_UUID);
    let mk = match master_key {
        Some(k) => k,
        None => {
            let mut rng = OsRng;
            let bytes = rng.randbytes(16);
            let mut arr = [0u8; 16];
            if bytes.len() != 16 {
                return Err(format!("master_key must be 16 bytes, got {}", bytes.len()));
            }
            arr.copy_from_slice(&bytes);
            arr
        }
    };
    let leaf = select_leaf_cert(cert_der, false)?;
    let wrapped_key = rsa_oaep_sha256_encrypt(&leaf.rsa, &mk)?;
    if wrapped_key.len() != SPC_V3_WRAPPED_KEY_LEN {
        return Err(format!(
            "wrapped master key must be {SPC_V3_WRAPPED_KEY_LEN} bytes, got {}",
            wrapped_key.len()
        ));
    }
    use sha2::{Digest, Sha256};
    let cert_hash_256 = Sha256::digest(&leaf.der);
    let keys = derive_spc_v3_keys(&mk)?;
    let enc_payload = aes128_cbc_encrypt(&keys.encryption_key, &keys.encryption_iv, plaintext_tllv)?;
    let mut cmac_input = Vec::with_capacity(
        SPC_V3_WRAPPED_KEY_LEN + SPC_V3_CERT_HASH_LEN + 16 + enc_payload.len(),
    );
    cmac_input.extend_from_slice(&wrapped_key);
    cmac_input.extend_from_slice(&cert_hash_256);
    cmac_input.extend_from_slice(&[0u8; 12]);
    cmac_input.extend_from_slice(&(enc_payload.len() as u32).to_be_bytes());
    cmac_input.extend_from_slice(&enc_payload);
    let integrity_tag = compute_spc_v3_cmac(&keys.integrity_key, &cmac_input)?;

    let mut raw = Vec::with_capacity(
        SPC_V3_VERSION_SIZE + 16 + cmac_input.len() + SPC_V3_INTEGRITY_TAG_LEN,
    );
    raw.extend_from_slice(&SPC_V3_VERSION.to_be_bytes());
    raw.extend_from_slice(&SPC_V3_RESERVED.to_be_bytes());
    raw.extend_from_slice(&uuid_bytes);
    raw.extend_from_slice(&cmac_input);
    raw.extend_from_slice(&integrity_tag);
    debug_assert_eq!(raw.len(), SPC_V3_HEADER_LEN + enc_payload.len() + SPC_V3_INTEGRITY_TAG_LEN);
    Ok((raw, mk, keys.encryption_iv))
}

const SPC_V3_VERSION_SIZE: usize = 8;

/// Parse and validate an SPC v3 binary container, optionally verifying CMAC
/// and decrypting its TLLV payload.
pub fn parse_spc_v3_container(
    spc_bytes: &[u8],
    expected_cert_der: Option<&[u8]>,
    master_key: Option<[u8; 16]>,
    private_key: Option<&RsaPrivateKey>,
) -> Result<SpcV3Parsed, String> {
    let raw = spc_bytes;
    let mut checks: BTreeMap<String, bool> = BTreeMap::new();
    if raw.len() < SPC_V3_MIN_LEN {
        checks.insert("min_length".into(), false);
        return Ok(SpcV3Parsed {
            valid: false,
            version: None,
            reserved: None,
            protocol_version_uuid: None,
            wrapped_key: None,
            cert_hash_256: None,
            payload_length: None,
            integrity_tag: None,
            master_key: None,
            encryption_key: None,
            data_iv: None,
            integrity_key: None,
            plaintext_tllv: None,
            checks,
        });
    }
    checks.insert("min_length".into(), true);

    let version = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let reserved = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let proto_uuid = &raw[8..24];
    let wrapped_key = &raw[24..280];
    let cert_hash_256 = &raw[280..312];
    let reserved_pad = &raw[312..324];
    let payload_length = u32::from_be_bytes([raw[324], raw[325], raw[326], raw[327]]);
    let expected_total = 344u64 + payload_length as u64;

    checks.insert("version_is_3".into(), version == SPC_V3_VERSION);
    checks.insert("reserved_zero".into(), reserved == SPC_V3_RESERVED);
    checks.insert(
        "protocol_version_uuid".into(),
        proto_uuid == SPC_V3_PROTOCOL_VERSION_UUID.as_slice(),
    );
    checks.insert(
        "reserved_pad_zero".into(),
        reserved_pad.iter().all(|b| *b == 0),
    );
    checks.insert(
        "payload_aligned_16".into(),
        payload_length > 0 && payload_length.is_multiple_of(16),
    );
    checks.insert("length_matches".into(), raw.len() as u64 == expected_total);

    if let Some(der) = expected_cert_der {
        let leaf = select_leaf_cert(der, false)?;
        use sha2::{Digest, Sha256};
        let cert_hash = Sha256::digest(&leaf.der);
        checks.insert(
            "cert_hash_matches".into(),
            ct_eq(cert_hash_256, &cert_hash[..]),
        );
    }

    let length_matches = *checks.get("length_matches").unwrap_or(&false);
    let payload_aligned_16 = *checks.get("payload_aligned_16").unwrap_or(&false);
    let payload_len_usize = payload_length as usize;
    let (enc_payload, integrity_tag): (&[u8], &[u8]) = if length_matches {
        let tag_start = SPC_V3_HEADER_LEN + payload_len_usize;
        (
            &raw[SPC_V3_HEADER_LEN..tag_start],
            &raw[tag_start..],
        )
    } else {
        (&[], &[])
    };

    let mut mk_resolved: Option<[u8; 16]> = None;
    if let Some(mk) = master_key {
        mk_resolved = Some(mk);
    } else if let Some(pk) = private_key {
        if length_matches {
            match rsa_oaep_sha256_decrypt(pk, wrapped_key) {
                Ok(decrypted) if decrypted.len() >= 16 => {
                    let mut mk = [0u8; 16];
                    mk.copy_from_slice(&decrypted[..16]);
                    mk_resolved = Some(mk);
                    checks.insert("rsa_decrypt_ok".into(), true);
                }
                _ => {
                    checks.insert("rsa_decrypt_ok".into(), false);
                }
            }
        }
    }

    let mut encryption_key: Option<Vec<u8>> = None;
    let mut data_iv: Option<Vec<u8>> = None;
    let mut integrity_key: Option<Vec<u8>> = None;
    let mut plaintext_tllv: Option<Vec<u8>> = None;
    if let Some(mk) = mk_resolved {
        if length_matches && payload_aligned_16 {
            let keys = derive_spc_v3_keys(&mk)?;
            let calc_cmac = compute_spc_v3_cmac(
                &keys.integrity_key,
                &raw[24..SPC_V3_HEADER_LEN + payload_len_usize],
            )?;
            let cmac_valid = ct_eq(&calc_cmac, integrity_tag);
            checks.insert("cmac_valid".into(), cmac_valid);
            if cmac_valid {
                plaintext_tllv = Some(aes128_cbc_decrypt(
                    &keys.encryption_key,
                    &keys.encryption_iv,
                    enc_payload,
                )?);
            }
            encryption_key = Some(keys.encryption_key.to_vec());
            data_iv = Some(keys.encryption_iv.to_vec());
            integrity_key = Some(keys.integrity_key.to_vec());
        }
    }

    let valid = checks.values().all(|v| *v);
    Ok(SpcV3Parsed {
        valid,
        version: Some(version),
        reserved: Some(reserved),
        protocol_version_uuid: Some(proto_uuid.to_vec()),
        wrapped_key: Some(wrapped_key.to_vec()),
        cert_hash_256: Some(cert_hash_256.to_vec()),
        payload_length: Some(payload_length),
        integrity_tag: Some(integrity_tag.to_vec()),
        master_key: mk_resolved.map(|m| m.to_vec()),
        encryption_key,
        data_iv,
        integrity_key,
        plaintext_tllv,
        checks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use rsa::pkcs8::DecodePrivateKey;

    use base64::engine::general_purpose::STANDARD;

    // Static throwaway RSA-2048 key/cert generated with openssl for tests.
    const TEST_KEY_B64: &str = concat!(
        "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQD5JA/4i8QPsk/YVsTdO52tx+tS/KpmaAhHHqV3qxZ8YummHNjvk",
        "REtlO8c3Q6LQ0CYGPQ12Eqbn3K8Xc1N7pbtWHhBPOqKYJEoDhLHj21rSP14ApGsOA+a2p4IxOul4rMtukCaxs6VANQjjUAOFHIU",
        "GSGVX0IF+BBc9mmDmgo0mR3ZCNCmHYKL1NQ9kHdUNhcsh7CT9Qwzbq3byxUsYIAv2RWbPoFNsDkkON39bV8PU4+5I96svf8wyH9C",
        "qcYTKQ7Y+a5iX/QSYY6BBmNfKRmJWgUHdNQ/H4Y+oRewP0x91/9ypwmiVBXckF2a/evFxaKbps9LeHcXr+WcLqkbtv2fAgMBAAEC",
        "ggEAG8X54863jg+7gpX1qeX4nMP8cfVfDOh3Am/3qTX7h+VCP7WCjNOiqG6saI7PYsCeBaFD2XF3AQ85gVHW+Q4/vqNjUH55H5ub",
        "7ZetX0LCw2LRIseX3qzR4do8ziR0UpCe7ITmqSUVfXB+CvKMRqWKgWllytriJ3vbsx6jF5EcpyKG7URWbpauKUTPo+VMY+OY7jPk",
        "TdMKN3LKZtcGpjESw1Lm7L54c9p7RJ2EI/3x67fEjCW6lxVoX6oNPTlQ7rSMrF99/MxgDLvWOAEC3riG9eQgP1djkBX4i/jv1pgA",
        "ubfy0ZeV6j2u58Hsh74mBqJUaG/u820xPRM2Z+rAlU0BRQKBgQD+2NRnc1Mg5Cq+DO4lxaLnzm5mmV1lQNiktQZjzwUbdqNwqAkp",
        "Gjld753zZBhGWckKCojjIKhHuWtxcUzLiEzk6ntt/fKO+pxU2kNyqaewcCq6glORGTmFpzdhbHZuxqoaRAKynPkYYzxlwF9NVoRT",
        "gDpqLdiu6jFI9U1M7d7aBQKBgQD6RJ+rMyMT5WIj2reIC07PUSDbhJBfu+q0ZUV8Cv4MExsiIgaxYqAQwvD8AglHHVSM8Dt+qeMI",
        "Nu04Q/wLnLs2ZCdBuDDKtlmikXdhPr7Fkra8OkLaGnZezj78mgZc1a6IjpwKeabBFW78akMH+PUnIlN8MF8jXHlSTBi2XZh2UwKB",
        "gC6nx4sA4/EblG+isl6b5g0GD9Qcs6p7yq2srnTLS6YRfC59tN+fe20lFweeBYurmFCMSS87pVMsMO1dzq9cTqeB/gLPAP8IBmLK",
        "apqtUJPOlSP8BAyGT6+WQ19EmhIBsNaKKOxGLJw4XrBKHahs9GDNEuSpbAfpvAgdUH+K9Md5AoGBANG9aUMFHES0XMdHqcBuGaJN",
        "j4fpVUWmK1D7/nuyiq575KV6drl6ukLR3TyWSEg9IHrtai8BGa/suGoLL9RbidpPnUbKormAkSZZWv84opDaICMngJdgzgsuNkNk",
        "oihzPE5dlhCBW2s+F0GbnIm1717Yuba+ozzzZwm9lIhhcEDZAoGBALWiKHk7bR1v4ezca3Jin3m6BrxGnSppZrBwfEXNmI6mbSzM",
        "0s0A/SuTfTJ3M85G2xhQPCMlpHW9UEurGc0xKvHRyG07AsPQ0yQJaVr4d/HnLvyXNU/uAY0De0lwuihrKSpf/Wb5XtOkTwi+dSnW",
        "obMcC9ud7goLPx2tGQQxMzj4",
    );
    const TEST_CERT_B64: &str = concat!(
        "MIIC9jCCAd6gAwIBAgIUId99X1jYSQzieGAmKuGxAFCNzxQwDQYJKoZIhvcNAQELBQAwGzEZMBcGA1UEAwwQa290b25lIHJ1c3Qg",
        "dGVzdDAeFw0yNjEyMjIwOTUyNTlaFw0zNjEyMTkwOTUyNTlaMBsxGTAXBgNVBAMMEGtvdG9uZSBydXN0IHRlc3QwggEiMA0GCSqG",
        "SIb3DQEBAQUAA4IBDwAwggEKAoIBAQD5JA/4i8QPsk/YVsTdO52tx+tS/KpmaAhHHqV3qxZ8YummHNjvkREtlO8c3Q6LQ0CYGPQ1",
        "2Eqbn3K8Xc1N7pbtWHhBPOqKYJEoDhLHj21rSP14ApGsOA+a2p4IxOul4rMtukCaxs6VANQjjUAOFHIUGSGVX0IF+BBc9mmDmgo0",
        "mR3ZCNCmHYKL1NQ9kHdUNhcsh7CT9Qwzbq3byxUsYIAv2RWbPoFNsDkkON39bV8PU4+5I96svf8wyH9CqcYTKQ7Y+a5iX/QSYY6B",
        "BmNfKRmJWgUHdNQ/H4Y+oRewP0x91/9ypwmiVBXckF2a/evFxaKbps9LeHcXr+WcLqkbtv2fAgMBAAGjMjAwMB0GA1UdDgQWBBTl",
        "cuEP5nZ/BxrvjfBDuaTIl5vGPjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAwr4KMu2LBeSAeR989bfkw+j6U",
        "qQKbt+aPvcwyOLaed7cnYJCFwQ2/jc1fm4kUxxey0tzS/RnOnz8LDBpBVljPolV77dBnX4XRu3DjefKYedO8rt0q6V4tZO3MuEsD",
        "PngaQkbwMhhF0BV5HjaPok3MjwImjNt30B69VBJpwJSHYTYb9O/tyu8GM0RkarQx1HaShHFwSIND2cfYiHSz1Rw34yqBWZsNYabG",
        "FN6ct0O4BmgyPMfzzvw1CvkPxCuSG6j9WAYsSlTR1n84zyL2Ccu4a+HLA0RX58X91ccYGPnUQNW9SyCSfhVSsDCkD6gygx7cVb61",
        "Sq2wvT+6gH90Gxcv",
    );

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

    fn fps_der() -> Vec<u8> {
        STANDARD.decode(crate::cert::FPS_CERT_B64).unwrap()
    }

    fn test_cert_der() -> Vec<u8> {
        STANDARD.decode(TEST_CERT_B64).unwrap()
    }

    fn test_private_key() -> RsaPrivateKey {
        let der = STANDARD.decode(TEST_KEY_B64).unwrap();
        RsaPrivateKey::from_pkcs8_der(&der).unwrap()
    }

    #[test]
    fn split_and_select_fps_bundle() {
        let der = fps_der();
        assert_eq!(der.len(), 2598);
        let certs = split_der_certs(&der).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].0, 0);
        assert_eq!(certs[0].1.len(), 1234);
        assert_eq!(certs[1].0, 1234);
        assert_eq!(certs[1].1.len(), 1364);
        assert_eq!(hex(&sha1(&certs[0].1)), "05d12c44b27d481b040920d62b6a737fd64a9a9a");
        assert_eq!(hex(&sha1(&certs[1].1)), "ff9fd86d95d8e7bd2c78f5a3f224ed27e3c489cd");

        for prefer_last in [true, false] {
            let leaf = select_leaf_cert(&der, prefer_last).unwrap();
            assert_eq!(leaf.index, 1);
            assert_eq!(leaf.offset, 1234);
            assert_eq!(leaf.length, 1364);
            assert_eq!(leaf.key_size_bytes, 256);
            assert_eq!(hex(&leaf.sha1), "ff9fd86d95d8e7bd2c78f5a3f224ed27e3c489cd");
            assert_eq!(leaf.der, certs[1].1);
        }
        assert_eq!(
            hex(&cert_sha1(&der)),
            "ff9fd86d95d8e7bd2c78f5a3f224ed27e3c489cd"
        );
        assert_eq!(
            hex(&cert_sha1_with_fallback(&der).unwrap()),
            "ff9fd86d95d8e7bd2c78f5a3f224ed27e3c489cd"
        );
    }

    #[test]
    fn select_single_cert_and_error_cases() {
        let cert = test_cert_der();
        let leaf = select_leaf_cert(&cert, true).unwrap();
        assert_eq!(leaf.index, 0);
        assert_eq!(leaf.offset, 0);
        assert_eq!(leaf.key_size_bytes, 256);
        assert_eq!(leaf.sha1, sha1(&cert));
        assert_eq!(cert_sha1_checked(&cert).unwrap(), sha1(&cert));

        let empty: &[u8] = &[];
        assert_eq!(split_der_certs(empty).unwrap_err(), "Empty certificate buffer");
        let mut bad = cert.clone();
        bad[0] = 0x31;
        assert!(split_der_certs(&bad).unwrap_err().contains("Expected ASN.1 SEQUENCE"));
        let mut truncated = cert.clone();
        truncated.truncate(10);
        assert!(split_der_certs(&truncated).is_err());

        // First FPS cert alone is RSA-1024.
        let fps = fps_der();
        let first = &split_der_certs(&fps).unwrap()[0].1;
        let err_v2 = select_leaf_cert(first, true).unwrap_err();
        assert!(err_v2.contains("No RSA-2048 leaf certificate found in bundle"));
        let err_v3 = select_leaf_cert(first, false).unwrap_err();
        assert_eq!(err_v3, "SPC v3 requires a 2048-bit RSA leaf certificate");

        // Fallback hashes the first X.509 cert for an unsupported key size.
        let fallback = cert_sha1_with_fallback(first).unwrap();
        assert_eq!(fallback, sha1(first));
    }

    #[test]
    fn aes_ecb_and_cbc_nist_vectors() {
        let key = unhex("000102030405060708090a0b0c0d0e0f");
        let pt = unhex("00112233445566778899aabbccddeeff");
        let ct = aes128_ecb_encrypt(&key, &pt).unwrap();
        assert_eq!(hex(&ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(aes128_ecb_decrypt(&key, &ct).unwrap(), pt);

        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv = unhex("000102030405060708090a0b0c0d0e0f");
        let pt = unhex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51",
        );
        let ct = aes128_cbc_encrypt(&key, &iv, &pt).unwrap();
        assert_eq!(
            hex(&ct),
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
        );
        assert_eq!(aes128_cbc_decrypt(&key, &iv, &ct).unwrap(), pt);
        assert_eq!(aes128_cbc_encrypt_nopad(&key, &iv, &pt).unwrap(), ct);
        assert_eq!(aes128_cbc_decrypt_nopad(&key, &iv, &ct).unwrap(), pt);

        assert!(aes128_ecb_encrypt(&key[..15], &pt).is_err());
        assert!(aes128_ecb_encrypt(&key, &pt[..15]).is_err());
        assert!(aes128_cbc_encrypt(&key, &iv[..15], &pt).is_err());
        assert!(aes128_cbc_decrypt(&key, &iv, &pt[..15]).is_err());
    }

    #[test]
    fn rsa_oaep_roundtrip_and_tamper() {
        let priv_key = test_private_key();
        let pub_key = RsaPublicKey::from(&priv_key);
        let msg = b"0123456789abcdef";
        let wrapped = rsa_oaep_sha256_encrypt(&pub_key, msg).unwrap();
        assert_eq!(wrapped.len(), 256);
        assert_eq!(
            rsa_oaep_sha256_decrypt(&priv_key, &wrapped).unwrap(),
            &msg[..]
        );
        let mut bad = wrapped.clone();
        bad[10] ^= 1;
        assert!(rsa_oaep_sha256_decrypt(&priv_key, &bad).is_err());
        assert!(rsa_oaep_sha256_decrypt(&priv_key, &wrapped[..255]).is_err());
    }

    #[test]
    fn spc_v2_build_parse_roundtrip_with_fps_bundle() {
        let bundle = fps_der();
        let tllv: Vec<u8> = (0..16u8).cycle().take(48).collect();
        let spck = [0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let iv = [0xf0u8, 0xe0, 0xd0, 0xc0, 0xb0, 0xa0, 0x90, 0x80,
                  0x70, 0x60, 0x50, 0x40, 0x30, 0x20, 0x10, 0x00];
        let msg = build_spc(&tllv, &bundle, Some(spck), Some(iv)).unwrap();
        assert_eq!(msg.len(), SPC_V2_HEADER_LEN + tllv.len());
        assert_eq!(&msg[0..4], &[0u8, 0, 0, 2][..]);
        assert_eq!(&msg[8..24], &iv[..]);
        assert_eq!(
            &msg[0x118..0x12c],
            &sha1(&split_der_certs(&bundle).unwrap()[1].1)[..]
        );

        let parsed = parse_spc(&msg, Some(&bundle), None, Some(spck), None).unwrap();
        assert!(parsed.valid, "{:?}", parsed.checks);
        assert_eq!(parsed.unwrapped_spck, None);
        assert_eq!(parsed.plaintext_tllv.as_deref(), Some(tllv.as_slice()));
        assert_eq!(parsed.data_iv.as_slice(), &iv[..]);
        assert_eq!(parsed.data_iv_hex, hex(&iv));
        assert_eq!(parsed.header_len, SPC_V2_HEADER_LEN);
        assert!(parsed.checks["cert_hash_match"]);
        assert!(parsed.checks["size_conservation"]);
        assert_eq!(parsed.payload_len as usize % 16, 0);

        // Tampered wrapped key propagates an RSA error when private_key is given.
        let mut wrong = msg.clone();
        wrong[0x20] ^= 1;
        assert!(parse_spc(&wrong, Some(&bundle), None, None, Some(&test_private_key())).is_err());
    }

    #[test]
    fn spc_v2_private_key_roundtrip_and_checks() {
        let cert = test_cert_der();
        let priv_key = test_private_key();
        let tllv: Vec<u8> = (0..16u8).collect();
        let spck = [0x55u8; 16];
        let iv = [0x33u8; 16];
        let msg = build_spc(&tllv, &cert, Some(spck), Some(iv)).unwrap();
        let parsed = parse_spc(&msg, Some(&cert), None, Some(spck), Some(&priv_key)).unwrap();
        assert!(parsed.valid, "{:?}", parsed.checks);
        assert_eq!(parsed.unwrapped_spck.as_deref(), Some(&spck[..]));
        assert_eq!(parsed.plaintext_tllv.as_deref(), Some(tllv.as_slice()));
        assert!(parsed.checks["oaep_unwrap_len_16"]);
        assert!(parsed.checks["oaep_spck_match"]);
        assert!(parsed.checks["cert_hash_match"]);

        // Wrong explicit spck: OAEP unwrap still decrypts, but the check fails.
        let wrong_spck = [0x56u8; 16];
        let bad = parse_spc(&msg, Some(&cert), None, Some(wrong_spck), Some(&priv_key)).unwrap();
        assert!(!bad.valid);
        assert!(!bad.checks["oaep_spck_match"]);
        assert_eq!(bad.plaintext_tllv.as_deref(), Some(tllv.as_slice()));

        // Size conservation failure is reported even with a known key.
        let mut appended = msg.clone();
        appended.push(0);
        let bad = parse_spc(&appended, None, None, Some(spck), None).unwrap();
        assert!(!bad.valid);
        assert!(!bad.checks["size_conservation"]);
        assert!(bad.plaintext_tllv.is_none());

        assert!(build_spc(&[0u8; 15], &cert, None, None).is_err());
        assert!(parse_spc(&msg[..SPC_V2_HEADER_LEN - 1], None, None, None, None).is_err());
    }

    #[test]
    fn spc_v3_key_derivation_vectors() {
        let mk = unhex("00112233445566778899aabbccddeeff");
        let keys = derive_spc_v3_keys(&mk).unwrap();
        assert_eq!(hex(&keys.encryption_key), "12e8e14be95f855fd2612e451fc00a0f");
        assert_eq!(hex(&keys.encryption_iv), "82f6c070b896d3231408e144b71306a7");
        assert_eq!(hex(&keys.integrity_key), "450fc756653a92618b522ba36d259992");
        assert!(derive_spc_v3_keys(&mk[..15]).is_err());
    }

    #[test]
    fn spc_v3_cmac_rfc4493_vectors() {
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        // Example 1: empty message.
        assert_eq!(
            hex(&compute_spc_v3_cmac(&key, b"").unwrap()),
            "bb1d6929e95937287fa37d129b756746"
        );
        // Example 2: 16 bytes.
        let m16 = unhex("6bc1bee22e409f96e93d7e117393172a");
        assert_eq!(
            hex(&compute_spc_v3_cmac(&key, &m16).unwrap()),
            "070a16b46b4d4144f79bdd9dd04a287c"
        );
        // Example 3: 40 bytes.
        let m40 = unhex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
        );
        assert_eq!(
            hex(&compute_spc_v3_cmac(&key, &m40).unwrap()),
            "dfa66747de9ae63030ca32611497c827"
        );
        // Example 4: 64 bytes.
        let m64 = unhex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        );
        assert_eq!(
            hex(&compute_spc_v3_cmac(&key, &m64).unwrap()),
            "51f0bebf7e3b9d92fc49741779363cfe"
        );
        assert!(compute_spc_v3_cmac(&key[..15], &m16).is_err());
    }

    #[test]
    fn spc_v3_roundtrip_with_fps_and_cmac_tamper() {
        let cert = fps_der();
        let plain: Vec<u8> = (0..16u8).cycle().take(64).collect();
        let mk = [0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                  0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let (raw, returned_mk, enc_iv) =
            build_spc_v3_container(&plain, &cert, Some(mk), None).unwrap();
        assert_eq!(returned_mk, mk);
        assert_eq!(
            raw.len(),
            SPC_V3_HEADER_LEN + plain.len() + SPC_V3_INTEGRITY_TAG_LEN
        );
        assert_eq!(&raw[0..8], &[0u8, 0, 0, 3, 0, 0, 0, 0][..]);
        assert_eq!(&raw[8..24], SPC_V3_PROTOCOL_VERSION_UUID.as_slice());
        let expected_keys = derive_spc_v3_keys(&mk).unwrap();
        assert_eq!(enc_iv, expected_keys.encryption_iv);

        let parsed = parse_spc_v3_container(&raw, Some(&cert), Some(mk), None).unwrap();
        assert!(parsed.valid, "{:?}", parsed.checks);
        assert_eq!(parsed.version, Some(3));
        assert_eq!(parsed.master_key.as_deref(), Some(&mk[..]));
        assert_eq!(parsed.data_iv.as_deref(), Some(&enc_iv[..]));
        assert_eq!(parsed.plaintext_tllv.as_deref(), Some(plain.as_slice()));
        assert!(parsed.checks["cert_hash_matches"]);
        assert!(parsed.checks["protocol_version_uuid"]);
        assert!(parsed.checks["cmac_valid"]);

        let mut tampered = raw.clone();
        tampered[SPC_V3_HEADER_LEN + 2] ^= 1;
        let bad = parse_spc_v3_container(&tampered, Some(&cert), Some(mk), None).unwrap();
        assert!(!bad.valid);
        assert!(!bad.checks["cmac_valid"]);
        assert!(bad.plaintext_tllv.is_none());

        // Wrong master key breaks CMAC.
        let bad_mk = [0x77u8; 16];
        let bad = parse_spc_v3_container(&raw, None, Some(bad_mk), None).unwrap();
        assert!(!bad.valid);
        assert!(!bad.checks["cmac_valid"]);
        assert!(bad.plaintext_tllv.is_none());

        // Certificate hash is checked against either certificate selection.
        let other = test_cert_der();
        let bad = parse_spc_v3_container(&raw, Some(&other), Some(mk), None).unwrap();
        assert!(!bad.valid);
        assert!(!bad.checks["cert_hash_matches"]);
    }

    #[test]
    fn spc_v3_private_key_roundtrip_and_short_input() {
        let cert = test_cert_der();
        let priv_key = test_private_key();
        let plain: Vec<u8> = (0..16u8).cycle().take(32).collect();
        let mk = [0x42u8; 16];
        let (raw, _, _) = build_spc_v3_container(&plain, &cert, Some(mk), None).unwrap();
        let parsed =
            parse_spc_v3_container(&raw, Some(&cert), None, Some(&priv_key)).unwrap();
        assert!(parsed.valid, "{:?}", parsed.checks);
        assert!(parsed.checks["rsa_decrypt_ok"]);
        assert_eq!(parsed.master_key.as_deref(), Some(&mk[..]));
        assert_eq!(parsed.plaintext_tllv.as_deref(), Some(plain.as_slice()));
        assert_eq!(parsed.payload_length, Some(32));

        // Tampered wrapped key makes RSA unwrap fail; CMAC cannot be evaluated.
        let mut bad_wrap = raw.clone();
        bad_wrap[30] ^= 1;
        let bad =
            parse_spc_v3_container(&bad_wrap, Some(&cert), None, Some(&priv_key)).unwrap();
        assert!(!bad.valid);
        assert!(!bad.checks["rsa_decrypt_ok"]);
        assert!(bad.plaintext_tllv.is_none());

        // Short container early return mirrors Python shape.
        let short = parse_spc_v3_container(&raw[..SPC_V3_MIN_LEN - 1], None, None, None).unwrap();
        assert!(!short.valid);
        assert_eq!(short.version, None);
        assert_eq!(short.checks.len(), 1);
        assert!(!short.checks["min_length"]);
        assert!(short.plaintext_tllv.is_none());

        // Payload alignment validation on build.
        assert!(build_spc_v3_container(&[0u8; 15], &cert, None, None).is_err());
        assert!(build_spc_v3_container(b"", &cert, None, None).is_err());

        // Wrong protocol UUID is rejected by the parser.
        let bad_uuid = [0u8; 16];
        let (raw_uuid, _, _) =
            build_spc_v3_container(&plain, &cert, Some(mk), Some(bad_uuid)).unwrap();
        let parsed = parse_spc_v3_container(&raw_uuid, None, Some(mk), None).unwrap();
        assert!(!parsed.valid);
        assert!(!parsed.checks["protocol_version_uuid"]);
    }
}

