//! High-level orchestration: build one complete, self-verified SPC message.
//!
//! This is the Rust port of Kotone's `generator.py`. It wires the layers
//! together in the same order the client engine uses them:
//!
//! ```text
//! fields    -> ExtDeviceAuthBlock body, OfflineSync value, padding layout
//! session_key -> R2 -> DASk -> SessionKeyR1 / SessionKeyR1Integrity
//! movieid   -> KDGenMovieId PRNG (when no movieId is supplied)
//! tllv      -> plaintext TLLV stream
//! container -> 304-byte header + AES-128-CBC payload, then round-trip check
//! ```
//!
//! Deterministic seeding contract (part of the public API):
//!
//! ```text
//! tllv_rng = PyRandom(seed ^ 0x544C4C56)
//! ext_rng  = PyRandom(seed ^ 0x45585441)
//! r1_rng   = PyRandom(seed ^ 0x52314446)
//! spck     = PyRandom(seed ^ 0x5350434B).randbytes(16)
//! data_iv  = PyRandom(seed ^ 0x44415441).randbytes(16)
//! movie_id = movieid.generate_movie_id(seed=seed)
//! ```

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rsa::RsaPrivateKey;
use serde_json::{json, Value};

use crate::kotone::container::{self, SPC_V2_VERSION, SPC_V3_VERSION};
use crate::kotone::fields;
use crate::kotone::movieid;
use crate::kotone::options::{self, SpcTllvOptions};
use crate::kotone::rng::{OsRng, PyRandom, RngLike};
use crate::kotone::session_key::{self, SessionKeyCheck};
use crate::kotone::tllv::{self, StreamLayout, TllvBlock, TllvSpec};

pub const SEED_TLLV: u64 = 0x544C_4C56;
pub const SEED_EXT: u64 = 0x4558_5441;
pub const SEED_R1: u64 = 0x5231_4446;
pub const SEED_SPCK: u64 = 0x5350_434B;
pub const SEED_IV: u64 = 0x4441_5441;

/// Every input needed to build one SPC v2 message.
///
/// Only `cert_der` and `key_uri` are mandatory. Any other field left as
/// `None` is derived from `seed` (deterministic) or from the OS (random).
#[derive(Clone, Debug, Default)]
pub struct SpcRequest {
    pub cert_der: Vec<u8>,
    pub key_uri: String,
    pub adam_id: u64,
    pub movie_id: Option<u64>,
    pub now: Option<u64>,
    pub seed: Option<u64>,
    pub spck: Option<Vec<u8>>,
    pub data_iv: Option<Vec<u8>>,

    // Session-key block. If `session_key_r1` is given it is used verbatim;
    // its integrity half is derived from it when not supplied. Otherwise R2
    // and the key block are generated, with the plaintext fields below as
    // optional inputs.
    pub r2: Option<Vec<u8>>,
    pub session_key_r1: Option<Vec<u8>>,
    pub session_key_r1_integrity: Option<Vec<u8>>,
    pub sk: Option<Vec<u8>>,
    pub hu: Option<Vec<u8>>,
    pub r1: Option<Vec<u8>>,
    pub r1_iv: Option<Vec<u8>>,
    pub config: Option<String>,

    // ExtDeviceAuthBlock body (80 B). Built from the certificate when omitted.
    pub ext_device_auth_body: Option<Vec<u8>>,
    pub ext_nonce16: Option<Vec<u8>>,
    pub ext_tail32: Option<Vec<u8>>,
}

/// A generated SPC message plus a JSON-friendly summary of how it was built.
#[derive(Clone, Debug)]
pub struct SpcResult {
    pub data: Vec<u8>,
    pub tllv: Vec<u8>,
    pub summary: BTreeMap<String, Value>,
}

/// Session material needed to unwrap the server's CKC for a generated SPC.
#[derive(Clone, Debug)]
pub struct SpcSessionMaterial {
    pub spck: [u8; 16],
    pub data_iv: [u8; 16],
    pub r2: Vec<u8>,
    pub sk: [u8; 16],
    pub hu: [u8; 20],
    pub r1: [u8; 44],
    pub anti_replay_seed: [u8; 16],
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn require_len<'a>(value: &'a [u8], n: usize, name: &str) -> Result<&'a [u8], String> {
    if value.len() != n {
        return Err(format!("{name} must be {n} bytes, got {}", value.len()));
    }
    Ok(value)
}

fn array16(value: &[u8], name: &str) -> Result<[u8; 16], String> {
    let bytes = require_len(value, 16, name)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn random_bytes(rng: &mut dyn RngLike, n: usize) -> Result<Vec<u8>, String> {
    let bytes = rng.randbytes(n);
    if bytes.len() != n {
        return Err(format!("RNG returned {} bytes, expected {n}", bytes.len()));
    }
    Ok(bytes)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct SessionBlock {
    r2: Vec<u8>,
    r1_blob: [u8; 112],
    r1_integrity: [u8; 16],
    check: SessionKeyCheck,
}

/// Build and self-check the SessionKeyR1 block.
fn build_session_block(
    request: &SpcRequest,
    r1_rng: &mut dyn RngLike,
) -> Result<SessionBlock, String> {
    let r2 = match &request.r2 {
        Some(raw) => require_len(raw, 21, "r2")?.to_vec(),
        None => random_bytes(r1_rng, 21)?,
    };

    let (r1_blob, r1_integrity) = if let Some(raw_blob) = &request.session_key_r1 {
        let blob_bytes = require_len(raw_blob, 112, "session_key_r1")?;
        let mut blob = [0u8; 112];
        blob.copy_from_slice(blob_bytes);
        let integrity = match &request.session_key_r1_integrity {
            Some(raw_int) => array16(raw_int, "session_key_r1_integrity")?,
            None => {
                let probe = session_key::verify_session_key_r1(&r2, blob_bytes, &[0u8; 16])?;
                probe.integrity_decrypted
            }
        };
        (blob, integrity)
    } else {
        let derived_hu = match (&request.hu, &request.config) {
            (Some(_), _) => None,
            (None, Some(config)) if !config.is_empty() => {
                Some(session_key::derive_hu_from_config(Some(config), None).to_vec())
            }
            _ => None,
        };
        let hu = request.hu.as_deref().or(derived_hu.as_deref());
        let (blob, integrity) = session_key::build_session_key_r1(
            &r2,
            request.sk.as_deref(),
            hu,
            request.r1.as_deref(),
            request.r1_iv.as_deref(),
            request.session_key_r1_integrity.as_deref(),
            Some(&mut *r1_rng),
        )?;
        (blob, integrity)
    };

    let check = session_key::verify_session_key_r1(&r2, &r1_blob, &r1_integrity)?;
    if !check.valid {
        return Err(
            "SessionKeyR1 failed the D(R2) AES-128-CBC integrity self-check".to_string(),
        );
    }

    Ok(SessionBlock {
        r2,
        r1_blob,
        r1_integrity,
        check,
    })
}

fn make_rngs(seed: Option<u64>) -> (Box<dyn RngLike>, Box<dyn RngLike>, Box<dyn RngLike>) {
    match seed {
        Some(seed) => (
            Box::new(PyRandom::new(seed ^ SEED_TLLV)),
            Box::new(PyRandom::new(seed ^ SEED_EXT)),
            Box::new(PyRandom::new(seed ^ SEED_R1)),
        ),
        None => (Box::new(OsRng), Box::new(OsRng), Box::new(OsRng)),
    }
}

fn parse_blocks_for_json(blocks: &[TllvBlock], include_raw_tag: bool) -> Vec<Value> {
    blocks
        .iter()
        .map(|block| {
            let value_hex = hex_lower(&block.value);
            if include_raw_tag {
                json!({
                    "index": block.index,
                    "offset": block.offset,
                    "tag": block.tag,
                    "tag_hex": block.tag_hex(),
                    "name": block.name,
                    "is_semantic": block.semantic,
                    "total": block.total,
                    "vlen": block.value_len,
                    "value": value_hex,
                    "value_hex": value_hex,
                })
            } else {
                json!({
                    "index": block.index,
                    "offset": block.offset,
                    "tag": block.tag_hex(),
                    "name": block.name,
                    "is_semantic": block.semantic,
                    "total": block.total,
                    "vlen": block.value_len,
                    "value_hex": value_hex,
                })
            }
        })
        .collect()
}

/// Build one SPC v2 message and run the full self-verification chain,
/// returning both the public result and the CKC unwrap session material.
pub fn generate_with_session(
    request: &SpcRequest,
) -> Result<(SpcResult, SpcSessionMaterial), String> {
    if request.key_uri.is_empty() {
        return Err("key_uri must not be empty".to_string());
    }
    if request.cert_der.is_empty() {
        return Err("cert_der must be non-empty bytes".to_string());
    }
    let cert_der = request.cert_der.as_slice();

    let leaf = container::select_leaf_cert(cert_der, true)?;
    let (mut tllv_rng, mut ext_rng, mut r1_rng) = make_rngs(request.seed);

    let session = build_session_block(request, &mut *r1_rng)?;

    let seed = request.seed;
    let spck = match &request.spck {
        Some(raw) => array16(raw, "spck")?,
        None => match seed {
            Some(seed) => {
                let mut rng = PyRandom::new(seed ^ SEED_SPCK);
                array16(&random_bytes(&mut rng, 16)?, "spck")?
            }
            None => {
                let mut rng = OsRng;
                array16(&random_bytes(&mut rng, 16)?, "spck")?
            }
        },
    };
    let data_iv = match &request.data_iv {
        Some(raw) => array16(raw, "data_iv")?,
        None => match seed {
            Some(seed) => {
                let mut rng = PyRandom::new(seed ^ SEED_IV);
                array16(&random_bytes(&mut rng, 16)?, "data_iv")?
            }
            None => {
                let mut rng = OsRng;
                array16(&random_bytes(&mut rng, 16)?, "data_iv")?
            }
        },
    };
    let movie_id = match request.movie_id {
        Some(value) => value,
        None => match seed {
            Some(seed) => movieid::generate_movie_id(Some(seed as u32), None, None),
            None => movieid::generate_movie_id(None, None, None),
        },
    };
    let now_ts = request.now.unwrap_or_else(unix_now);

    let ext80 = match &request.ext_device_auth_body {
        Some(raw) => require_len(raw, 80, "ext_device_auth_body")?.to_vec(),
        None => fields::build_ext_device_auth_body(
            cert_der,
            request.ext_nonce16.as_deref(),
            request.ext_tail32.as_deref(),
            &mut *ext_rng,
        )?,
    };
    let ext_check =
        fields::decrypt_ext_device_auth_body_checked(&ext80, Some(cert_der))?;
    if !ext_check.valid {
        return Err(format!(
            "ExtDeviceAuthBlock body failed the K_EXT/IV_EXT self-check: const8_ok={}, tail_len_ok={}, cert_hash_ok={:?}",
            ext_check.const8_ok, ext_check.tail_len_ok, ext_check.cert_hash_ok
        ));
    }

    let layout: StreamLayout =
        fields::sample_default_layout(request.key_uri.len(), &mut *tllv_rng);
    let spec = {
        let mut spec = TllvSpec::new(
            &request.key_uri,
            request.adam_id,
            movie_id,
            now_ts,
        );
        spec.layout = Some(&layout);
        spec.ext_device_auth_body = Some(&ext80);
        spec.session_key_r1_integrity = Some(&session.r1_integrity);
        spec.session_key_r1 = Some(&session.r1_blob);
        spec.r2 = Some(&session.r2);
        spec
    };
    let tllv_bytes = tllv::build_tllv_stream(&spec, &mut *tllv_rng)?;

    let spc_bytes = container::build_spc(&tllv_bytes, cert_der, Some(spck), Some(data_iv))?;
    let parsed =
        container::parse_spc(&spc_bytes, Some(cert_der), None, Some(spck), None)?;
    if !parsed.valid {
        let failed: Vec<String> = parsed
            .checks
            .iter()
            .filter(|(_, ok)| !**ok)
            .map(|(name, _)| name.clone())
            .collect();
        return Err(format!(
            "Generated SPC failed the container self-check: [{}]",
            failed.join(", ")
        ));
    }
    if parsed.plaintext_tllv.as_deref() != Some(tllv_bytes.as_slice()) {
        return Err(
            "Generated SPC failed the AES-128-CBC round-trip verification".to_string(),
        );
    }

    let blocks = tllv::parse_tllv_stream(&tllv_bytes)?;
    let semantic_count = blocks.iter().filter(|b| b.semantic).count();
    let anti_replay = blocks
        .iter()
        .find(|b| b.tag == tllv::TAG_ANTI_REPLAY_SEED)
        .ok_or_else(|| "Generated TLLV stream has no AntiReplaySeed block".to_string())?;
    let anti_replay_seed = array16(&anti_replay.value, "anti_replay_seed")?;

    let mut summary: BTreeMap<String, Value> = BTreeMap::new();
    summary.insert("total_len".to_string(), json!(parsed.total_len));
    summary.insert("header_len".to_string(), json!(parsed.header_len));
    summary.insert("version".to_string(), json!(parsed.version));
    summary.insert("reserved".to_string(), json!(parsed.reserved));
    summary.insert("data_iv".to_string(), json!(parsed.data_iv_hex));
    summary.insert("cert_hash".to_string(), json!(parsed.cert_hash_hex));
    summary.insert("leaf_cert_index".to_string(), json!(leaf.index));
    summary.insert("leaf_cert_offset".to_string(), json!(leaf.offset));
    summary.insert("leaf_cert_len".to_string(), json!(leaf.length));
    summary.insert("payload_len".to_string(), json!(parsed.payload_len));
    summary.insert(
        "payload_blocks_16b".to_string(),
        json!(parsed.payload_len as usize / 16),
    );
    summary.insert("tllv_total_blocks".to_string(), json!(blocks.len()));
    summary.insert(
        "tllv_semantic_blocks".to_string(),
        json!(semantic_count),
    );
    summary.insert(
        "tllv_padding_blocks".to_string(),
        json!(blocks.len() - semantic_count),
    );
    summary.insert("movie_id".to_string(), json!(format!("0x{movie_id:016x}")));
    summary.insert(
        "movie_id_valid".to_string(),
        json!(movieid::is_valid_movie_id(movie_id)),
    );
    summary.insert("adam_id".to_string(), json!(request.adam_id));
    summary.insert("key_uri".to_string(), json!(request.key_uri));
    summary.insert("now".to_string(), json!(now_ts));
    summary.insert("seed".to_string(), json!(seed));
    summary.insert("self_check_valid".to_string(), json!(true));
    summary.insert(
        "self_checks".to_string(),
        json!({
            "container_roundtrip": true,
            "r1_integrity": true,
            "ext_device_auth": true,
        }),
    );
    summary.insert("r2_hex".to_string(), json!(hex_lower(&session.r2)));
    summary.insert(
        "dask_hex".to_string(),
        json!(hex_lower(&session.check.dask)),
    );
    summary.insert(
        "r1_integrity_hex".to_string(),
        json!(hex_lower(&session.r1_integrity)),
    );

    let material = SpcSessionMaterial {
        spck,
        data_iv,
        r2: session.r2.clone(),
        sk: session.check.sk,
        hu: session.check.hu,
        r1: session.check.r1,
        anti_replay_seed,
    };

    Ok((
        SpcResult {
            data: spc_bytes,
            tllv: tllv_bytes,
            summary,
        },
        material,
    ))
}

/// Build one SPC v2 message and run the full self-verification chain.
pub fn generate(request: &SpcRequest) -> Result<SpcResult, String> {
    Ok(generate_with_session(request)?.0)
}

/// Build an SPC message, write it to `output`, and return the summary.
pub fn generate_to_file(
    request: &SpcRequest,
    output: impl AsRef<Path>,
) -> Result<BTreeMap<String, Value>, String> {
    let result = generate(request)?;
    let out_path = output.as_ref();
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() && parent != Path::new(".") {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create output directory {}: {e}", parent.display()))?;
        }
    }
    std::fs::write(out_path, &result.data)
        .map_err(|e| format!("write {}: {e}", out_path.display()))?;
    let mut summary = result.summary;
    summary.insert(
        "output".to_string(),
        json!(out_path.to_string_lossy().into_owned()),
    );
    Ok(summary)
}

fn option_hex(value: Option<Vec<u8>>) -> Value {
    match value {
        Some(bytes) => json!(hex_lower(&bytes)),
        None => Value::Null,
    }
}

/// Parse an SPC v2/v3 message, returning a JSON-friendly summary and TLLV
/// blocks. Supply `spck` (or `private_key`) to decrypt the payload.
pub fn inspect_spc(
    data: &[u8],
    expected_cert_der: Option<&[u8]>,
    spck: Option<[u8; 16]>,
    private_key: Option<&RsaPrivateKey>,
) -> Result<BTreeMap<String, Value>, String> {
    let mut out: BTreeMap<String, Value> = BTreeMap::new();

    if data.len() >= 4 {
        let version = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if version == SPC_V3_VERSION {
            let parsed =
                container::parse_spc_v3_container(data, expected_cert_der, spck, private_key)?;
            out.insert("valid".to_string(), json!(parsed.valid));
            out.insert("version".to_string(), json!(parsed.version));
            out.insert("reserved".to_string(), json!(parsed.reserved));
            out.insert(
                "protocol_version_uuid".to_string(),
                option_hex(parsed.protocol_version_uuid),
            );
            out.insert("wrapped_key".to_string(), option_hex(parsed.wrapped_key));
            out.insert(
                "cert_hash_256".to_string(),
                option_hex(parsed.cert_hash_256),
            );
            out.insert("payload_length".to_string(), json!(parsed.payload_length));
            out.insert(
                "integrity_tag".to_string(),
                option_hex(parsed.integrity_tag),
            );
            out.insert("master_key".to_string(), option_hex(parsed.master_key));
            out.insert(
                "encryption_key".to_string(),
                option_hex(parsed.encryption_key),
            );
            out.insert("data_iv".to_string(), option_hex(parsed.data_iv));
            out.insert(
                "integrity_key".to_string(),
                option_hex(parsed.integrity_key),
            );
            out.insert("checks".to_string(), json!(parsed.checks));
            out.insert(
                "decrypted".to_string(),
                json!(parsed.plaintext_tllv.is_some()),
            );
            if let Some(plain) = &parsed.plaintext_tllv {
                let blocks = tllv::parse_tllv_stream(plain)?;
                out.insert(
                    "tllvs".to_string(),
                    Value::Array(parse_blocks_for_json(&blocks, true)),
                );
                out.insert(
                    "blocks".to_string(),
                    Value::Array(parse_blocks_for_json(&blocks, false)),
                );
            } else {
                out.insert("tllvs".to_string(), Value::Null);
                out.insert("blocks".to_string(), Value::Null);
            }
            return Ok(out);
        }
    }

    let parsed =
        container::parse_spc(data, expected_cert_der, None, spck, private_key)?;
    out.insert("total_len".to_string(), json!(parsed.total_len));
    out.insert("header_len".to_string(), json!(parsed.header_len));
    out.insert("version".to_string(), json!(parsed.version));
    out.insert("reserved".to_string(), json!(parsed.reserved));
    out.insert("data_iv".to_string(), json!(parsed.data_iv_hex));
    out.insert("wrapped_key".to_string(), json!(parsed.wrapped_key_hex));
    out.insert("cert_hash".to_string(), json!(parsed.cert_hash_hex));
    out.insert("payload_len".to_string(), json!(parsed.payload_len));
    out.insert("checks".to_string(), json!(parsed.checks));
    out.insert("valid".to_string(), json!(parsed.valid));
    out.insert(
        "decrypted".to_string(),
        json!(parsed.plaintext_tllv.is_some()),
    );
    if let Some(plain) = &parsed.plaintext_tllv {
        let blocks = tllv::parse_tllv_stream(plain)?;
        out.insert(
            "blocks".to_string(),
            Value::Array(parse_blocks_for_json(&blocks, false)),
        );
    } else {
        out.insert("blocks".to_string(), Value::Null);
    }
    Ok(out)
}

/// Apply `options` to a base SPC message and repackage it as SPC v2 or v3.
pub fn apply_tllv_options(
    spc_bytes: &[u8],
    cert_der: &[u8],
    spck: &[u8; 16],
    options: &SpcTllvOptions,
    seed: Option<u64>,
    container_version: u32,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let parsed = container::parse_spc(spc_bytes, None, None, Some(*spck), None)?;
    if !parsed.valid || parsed.plaintext_tllv.is_none() {
        return Err("base SPC failed validation before TLLV alignment".to_string());
    }
    let base_plain = parsed.plaintext_tllv.as_deref().unwrap_or(&[]);
    let aligned_plain = options::transform_tllv_stream(base_plain, options, seed)?;

    if container_version == SPC_V3_VERSION {
        let (rebuilt_v3, _, _) = container::build_spc_v3_container(
            &aligned_plain,
            cert_der,
            Some(*spck),
            None,
        )?;
        let verify = container::parse_spc_v3_container(
            &rebuilt_v3,
            Some(cert_der),
            Some(*spck),
            None,
        )?;
        if !verify.valid {
            return Err(format!(
                "aligned SPC v3 failed container validation: {:?}",
                verify.checks
            ));
        }
        return Ok((rebuilt_v3, aligned_plain));
    }
    if container_version != SPC_V2_VERSION {
        return Err(format!(
            "unsupported SPC container version: {container_version}"
        ));
    }
    let data_iv = array16(&parsed.data_iv, "data_iv")?;
    let rebuilt = container::build_spc(
        &aligned_plain,
        cert_der,
        Some(*spck),
        Some(data_iv),
    )?;
    let verify = container::parse_spc(&rebuilt, Some(cert_der), None, Some(*spck), None)?;
    if !verify.valid {
        return Err(format!(
            "aligned SPC failed container validation: {:?}",
            verify.checks
        ));
    }
    Ok((rebuilt, aligned_plain))
}

/// Inputs for [`build_spc_v3_video`].
#[derive(Clone, Debug)]
pub struct SpcV3VideoRequest<'a> {
    pub cert_der: &'a [u8],
    pub key_uri: &'a str,
    pub adam_id: u64,
    pub config: Option<&'a str>,
    pub spck: Option<&'a [u8]>,
    pub seed: Option<u64>,
    pub now: Option<u64>,
    pub tllv_options: Option<SpcTllvOptions>,
    pub protocol_version_used: u64,
    pub r2_v3: Option<&'a [u8]>,
    pub sk_r1_v3: Option<&'a [u8]>,
    pub ext_device_auth: Option<&'a [u8]>,
    pub device_identity: Option<&'a [u8]>,
    pub windows_ext_context: Option<&'a [u8]>,
}

impl<'a> SpcV3VideoRequest<'a> {
    /// Request with the Python defaults (`protocol_version_used = 2`, all
    /// optional fields unset).
    pub fn new(cert_der: &'a [u8], key_uri: &'a str, adam_id: u64) -> Self {
        Self {
            cert_der,
            key_uri,
            adam_id,
            config: None,
            spck: None,
            seed: None,
            now: None,
            tllv_options: None,
            protocol_version_used: 2,
            r2_v3: None,
            sk_r1_v3: None,
            ext_device_auth: None,
            device_identity: None,
            windows_ext_context: None,
        }
    }
}

/// Build an SPC v3 video container message aligned with Main/4K client options.
pub fn build_spc_v3_video(request: &SpcV3VideoRequest<'_>) -> Result<SpcResult, String> {
    let opts = match &request.tllv_options {
        None => SpcTllvOptions::windows_v3_video_with(
            request.protocol_version_used,
            request.ext_device_auth.map(|b| b.to_vec()),
            request.device_identity.map(|b| b.to_vec()),
            request.r2_v3.map(|b| b.to_vec()),
            request.sk_r1_v3.map(|b| b.to_vec()),
            request.windows_ext_context.map(|b| b.to_vec()),
        ),
        Some(base) => {
            let mut updated = base.clone();
            if let Some(raw) = request.ext_device_auth {
                updated.ext_device_auth = Some(raw.to_vec());
            }
            if let Some(raw) = request.device_identity {
                updated.device_identity = Some(raw.to_vec());
            }
            if let Some(raw) = request.r2_v3 {
                updated.r2_v3 = Some(raw.to_vec());
            }
            if let Some(raw) = request.sk_r1_v3 {
                updated.sk_r1_v3 = Some(raw.to_vec());
            }
            if let Some(raw) = request.windows_ext_context {
                updated.windows_ext_context = Some(raw.to_vec());
            }
            updated
        }
    };

    let spck_bytes = match request.spck {
        Some(raw) => require_len(raw, 16, "spck")?.to_vec(),
        None => match request.seed {
            Some(seed) => {
                let mut rng = PyRandom::new(seed ^ SEED_SPCK);
                random_bytes(&mut rng, 16)?
            }
            None => {
                let mut rng = OsRng;
                random_bytes(&mut rng, 16)?
            }
        },
    };
    let spck_arr = array16(&spck_bytes, "spck")?;

    let base_request = SpcRequest {
        cert_der: request.cert_der.to_vec(),
        key_uri: request.key_uri.to_string(),
        adam_id: request.adam_id,
        config: request.config.map(str::to_string),
        spck: Some(spck_bytes),
        seed: request.seed,
        now: request.now,
        ..Default::default()
    };
    let base = generate(&base_request)?;
    let (v3_bytes, aligned_plain) = apply_tllv_options(
        &base.data,
        request.cert_der,
        &spck_arr,
        &opts,
        request.seed,
        SPC_V3_VERSION,
    )?;

    let mut summary = base.summary;
    summary.insert(
        "tllv_options".to_string(),
        serde_json::to_value(opts.describe())
            .map_err(|e| format!("serialize tllv_options summary: {e}"))?,
    );
    summary.insert("spc_version".to_string(), json!(SPC_V3_VERSION));
    summary.insert("container_len".to_string(), json!(v3_bytes.len()));
    let has_video_session_key = opts
        .r2_v3
        .as_ref()
        .is_some_and(|v| !v.is_empty())
        && opts
            .sk_r1_v3
            .as_ref()
            .is_some_and(|v| !v.is_empty());
    summary.insert(
        "has_video_session_key".to_string(),
        json!(has_video_session_key),
    );

    Ok(SpcResult {
        data: v3_bytes,
        tllv: aligned_plain,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kotone::device_auth;
    use crate::kotone::tllv::{
        TAG_DEVICE_IDENTITY, TAG_EXT_DEVICE_AUTH_BLOCK, TAG_MACOS_PLATFORM_EXT,
        TAG_PROTOCOL_VERSION_USED, TAG_R2, TAG_R2_V3, TAG_SKR1_V3,
    };
    fn cert_der() -> Vec<u8> {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(crate::FPS_CERT_B64.trim())
            .expect("cert base64")
    }

    #[test]
    fn deterministic_generate_matches_fixed_contract() {
        let req = SpcRequest {
            cert_der: cert_der(),
            key_uri: "skd://example.invalid/p7/c2".to_string(),
            adam_id: 7,
            now: Some(1_700_000_000),
            seed: Some(99),
            ..Default::default()
        };
        let a = generate(&req).unwrap();
        let b = generate(&req).unwrap();
        assert_eq!(a.tllv, b.tllv);
        assert_eq!(a.data[..24], b.data[..24]);
        assert_eq!(a.data[280..], b.data[280..]);
        assert_ne!(a.data[24..280], b.data[24..280], "OAEP salt randomized");
        assert_eq!(a.summary["header_len"], 304);
        assert_eq!(a.summary["tllv_semantic_blocks"], 19);
        assert_eq!(a.summary["key_uri"], "skd://example.invalid/p7/c2");
    }

    #[test]
    fn inspect_roundtrip_and_spck_decrypt() {
        let req = SpcRequest {
            cert_der: cert_der(),
            key_uri: "skd://example.invalid/p7/c2".to_string(),
            adam_id: 7,
            now: Some(1_700_000_000),
            seed: Some(99),
            ..Default::default()
        };
        let result = generate(&req).unwrap();
        let spck = req_spck(&result);
        let parsed =
            inspect_spc(&result.data, Some(&req.cert_der), Some(spck), None).unwrap();
        assert_eq!(parsed["valid"], true);
        assert_eq!(parsed["decrypted"], true);
        let blocks = parsed["blocks"].as_array().unwrap();
        assert_eq!(
            blocks
                .iter()
                .filter(|b| b["is_semantic"].as_bool() == Some(true))
                .count(),
            19
        );
    }

    fn req_spck(_result: &SpcResult) -> [u8; 16] {
        // Recover the SPCK from the generated request's deterministic seed
        // path via the known seed derivation.
        let mut rng = PyRandom::new(99 ^ SEED_SPCK);
        let bytes = rng.randbytes(16);
        bytes.try_into().unwrap()
    }

    #[test]
    fn explicit_session_key_is_accepted() {
        let mut req = SpcRequest {
            cert_der: cert_der(),
            key_uri: "skd://example.invalid/p7/c2".to_string(),
            adam_id: 7,
            now: Some(1_700_000_000),
            seed: Some(99),
            ..Default::default()
        };
        let r2 = vec![0u8; 21];
        let mut rng = PyRandom::new(4);
        let (blob, integrity) = session_key::build_session_key_r1(
            &r2,
            None,
            None,
            None,
            None,
            None,
            Some(&mut rng),
        )
        .unwrap();
        req.r2 = Some(r2.clone());
        req.session_key_r1 = Some(blob.to_vec());
        req.session_key_r1_integrity = Some(integrity.to_vec());
        let summary = generate(&req).unwrap().summary;
        assert_eq!(summary["r2_hex"], hex_lower(&r2));
        assert_eq!(summary["self_check_valid"], true);
    }

    #[test]
    fn empty_key_uri_rejected() {
        let req = SpcRequest {
            cert_der: cert_der(),
            key_uri: String::new(),
            ..Default::default()
        };
        assert!(generate(&req).is_err());
    }

    #[test]
    fn v3_video_generate_inspect_has_aligned_tags() {
        let cert = cert_der();
        let dev_id = device_auth::encode_macos_device_identity_from_uuid(
            "A1B2C3D4-E5F6-4789-ABCD-0123456789AB",
            0x001A_0703,
            0,
            0x001A_0703,
        )
        .unwrap();
        let ext_auth = device_auth::encode_ext_device_auth_block_from_cert_der(
            &cert,
            &[0x11u8; 16],
            &[0x22u8; 32],
            device_auth::EXT_DEVICE_AUTH_TYPE_MACOS,
        )
        .unwrap();
        let mac_ext = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let as_attest = {
            let mut v = vec![0x30, 0x82, 0x00, 0x20];
            v.extend_from_slice(&[0x55u8; 32]);
            v
        };
        let as_chip: Vec<u8> = (0u8..28).collect();
        let r2_v3 = {
            let mut v = vec![1u8];
            v.extend_from_slice(&[0x33u8; 20]);
            v
        };
        let sk_r1_v3 = {
            let mut v = options::SKR1_V3_VERSION_UUID.to_vec();
            v.extend_from_slice(&[0x44u8; 80]);
            v
        };
        let opts = SpcTllvOptions::macos_v3_video_with(
            true,
            0x001A_0703,
            Some(0),
            2,
            Some(ext_auth.clone()),
            Some(dev_id.clone()),
            None,
            Some(mac_ext.to_vec()),
            Some(as_attest.clone()),
            Some(as_chip.clone()),
            Some(r2_v3.clone()),
            Some(sk_r1_v3.clone()),
        );
        let mut req = SpcV3VideoRequest::new(
            &cert,
            "skd://example.invalid/p1503996182/c2",
            6_798_854_408,
        );
        req.seed = Some(19);
        req.now = Some(1_700_000_000);
        req.tllv_options = Some(opts);
        let result = build_spc_v3_video(&req).unwrap();
        assert_eq!(result.summary["spc_version"], 3);
        assert_eq!(result.summary["has_video_session_key"], true);

        let spck = {
            let mut rng = PyRandom::new(19 ^ SEED_SPCK);
            let b: [u8; 16] = rng.randbytes(16).try_into().unwrap();
            b
        };
        let insp = inspect_spc(&result.data, Some(&cert), Some(spck), None).unwrap();
        assert_eq!(insp["valid"], true);
        let tllvs = insp["tllvs"].as_array().unwrap();
        let block_value = |tag: u64| -> Vec<u8> {
            let entry = tllvs
                .iter()
                .find(|b| b["tag"].as_u64() == Some(tag))
                .unwrap();
            let hex = entry["value_hex"].as_str().unwrap();
            (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect()
        };
        assert_eq!(block_value(TAG_PROTOCOL_VERSION_USED), 2u32.to_be_bytes());
        assert_eq!(block_value(TAG_DEVICE_IDENTITY), dev_id);
        let tags: Vec<u64> = tllvs
            .iter()
            .map(|b| b["tag"].as_u64().unwrap())
            .collect();
        let pos = |t| tags.iter().position(|&x| x == t).unwrap();
        assert!(pos(TAG_R2) < pos(TAG_R2_V3));
        assert!(pos(TAG_R2_V3) < pos(TAG_SKR1_V3));
        assert_eq!(block_value(TAG_EXT_DEVICE_AUTH_BLOCK), ext_auth);
        assert_eq!(block_value(TAG_MACOS_PLATFORM_EXT), mac_ext);
    }

    #[test]
    fn apply_tllv_options_v2_roundtrip() {
        let cert = cert_der();
        let spck = [0x55u8; 16];
        let base = generate(&SpcRequest {
            cert_der: cert.clone(),
            key_uri: "skd://example.invalid/p1/c2".to_string(),
            adam_id: 42,
            spck: Some(spck.to_vec()),
            seed: Some(23),
            now: Some(1_700_000_000),
            ..Default::default()
        })
        .unwrap();
        let mut opts = SpcTllvOptions::windows_client();
        opts.windows_ext_context =
            Some(SpcTllvOptions::encode_windows_ext_context_value(
                0x1122_3344_5566_7788,
            ));
        let (rebuilt, aligned) = apply_tllv_options(
            &base.data,
            &cert,
            &spck,
            &opts,
            Some(23),
            SPC_V2_VERSION,
        )
        .unwrap();
        let parsed = container::parse_spc(&rebuilt, Some(&cert), None, Some(spck), None).unwrap();
        assert!(parsed.valid);
        assert_eq!(parsed.plaintext_tllv.as_deref(), Some(aligned.as_slice()));
        let blocks = tllv::parse_tllv_stream(&aligned).unwrap();
        let tags: Vec<u64> = blocks.iter().map(|b| b.tag).collect();
        assert!(tags.contains(&tllv::TAG_WINDOWS_EXT_FLAGS));
        assert!(tags.contains(&tllv::TAG_WINDOWS_EXT_CONTEXT));
    }
}
