//! am-wv — Widevine L3 key acquisition for Apple Music's web-playback
//! (CENC) grade, in pure Rust.
//!
//! Apple's `acquireWebPlaybackLicense` endpoint serves Widevine licenses
//! to subscription accounts for tracks that carry no FairPlay HLS master
//! (region-locked catalog entries; the Android app streams the same CENC
//! assets). This module is the client side of that exchange:
//!
//! 1. `webPlayback` JSON (via am-api) lists per-flavor HLS playlists whose
//!    `#EXT-X-KEY` URI is `data:;base64,<KID>`;
//! 2. [`Cdm::license_request`] builds a `SignedLicenseRequest` (Widevine
//!    protobuf wire format, hand-encoded — the schema is 6 messages)
//!    signed with the L3 device RSA key;
//! 3. Apple's endpoint (with the `AMPWebPlay` dev token) returns a
//!    `SignedLicense`; [`Cdm::content_key`] unwraps the session key,
//!    derives the key-encryption key via AES-CMAC and decrypts the
//!    CONTENT key — the 16 bytes that decrypt the track (AES-CTR CENC,
//!    8-byte explicit IVs, per the init segment's `tenc` box).
//!
//! Device material: the 2017-era public L3 device (same as the Go
//! reference implementation) is embedded. Red line: personal use with
//! one's own subscription only.

use base64::Engine;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use sha1::{Digest, Sha1};

pub mod cenc;
pub use cenc::{decrypt_fragment_cenc, kid_from_init, kid_from_key_uri, CencKey};

/// The L3 device private key (PKCS#1 PEM, 2017-era public device — same
/// material as every open-source Widevine ripper).
const DEVICE_KEY_PEM: &str = include_str!("device_key.pem");

/// The L3 device client identification blob (base64 of the raw
/// `ClientIdentification` protobuf).
const DEVICE_CLIENT_ID_B64: &str = include_str!("client_id.b64");

pub const LICENSE_URL: &str =
    "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/acquireWebPlaybackLicense";

#[derive(Debug, thiserror::Error)]
pub enum WvError {
    #[error("widevine: {0}")]
    Bad(String),
    #[error("rsa: {0}")]
    Rsa(#[from] rsa::errors::Error),
    #[error("http: {0}")]
    Http(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Hand-rolled protobuf varint/tag writing — the Widevine schema here is
/// small and fixed; a full runtime buys nothing.
mod wire {
    pub fn varint(v: u64, out: &mut Vec<u8>) {
        let mut v = v;
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
    }

    pub fn tag(field: u32, wire_type: u32, out: &mut Vec<u8>) {
        varint(((field as u64) << 3) | wire_type as u64, out);
    }

    pub fn bytes_field(field: u32, data: &[u8], out: &mut Vec<u8>) {
        tag(field, 2, out);
        varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    pub fn varint_field(field: u32, v: u64, out: &mut Vec<u8>) {
        tag(field, 0, out);
        varint(v, out);
    }

    /// Minimal protobuf reader: iterate top-level fields of a message as
    /// (field_number, wire_type, payload bytes / varint value).
    pub enum Field<'a> {
        Varint(u64),
        Bytes(&'a [u8]),
    }

    pub fn read(msg: &[u8]) -> impl Iterator<Item = Result<(u32, Field<'_>), String>> {
        let mut off = 0usize;
        std::iter::from_fn(move || {
            if off >= msg.len() {
                return None;
            }
            let (tag, n) = read_varint(msg, off)?;
            off += n;
            let field = (tag >> 3) as u32;
            match tag & 7 {
                0 => {
                    let (v, n) = read_varint(msg, off)?;
                    off += n;
                    Some(Ok((field, Field::Varint(v))))
                }
                2 => {
                    let (len, n) = read_varint(msg, off)?;
                    off += n;
                    if off + len as usize > msg.len() {
                        return Some(Err("length overflow".into()));
                    }
                    let b = &msg[off..off + len as usize];
                    off += len as usize;
                    Some(Ok((field, Field::Bytes(b))))
                }
                5 => {
                    if off + 4 > msg.len() {
                        return Some(Err("fixed32 overflow".into()));
                    }
                    let v = u32::from_le_bytes(msg[off..off + 4].try_into().unwrap()) as u64;
                    off += 4;
                    Some(Ok((field, Field::Varint(v))))
                }
                w => Some(Err(format!("wire type {w} unsupported"))),
            }
        })
    }

    fn read_varint(buf: &[u8], off: usize) -> Option<(u64, usize)> {
        let mut v = 0u64;
        let mut shift = 0;
        let mut i = off;
        loop {
            if i >= buf.len() {
                return None;
            }
            let b = buf[i];
            v |= ((b & 0x7f) as u64) << shift;
            i += 1;
            if b & 0x80 == 0 {
                return Some((v, i - off));
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
    }
}

/// A Widevine L3 CDM bound to one piece of init data (the CENC header).
/// Where env-gated diagnostics land: `$AM_DEBUG_DIR` when set,
/// otherwise the process temp dir. Never a hard-coded absolute path.
fn debug_path(name: &str) -> std::path::PathBuf {
    let dir = std::env::var_os("AM_DEBUG_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    dir.join(name)
}

pub struct Cdm {
    private_key: rsa::RsaPrivateKey,
    client_id: Vec<u8>,
    /// The `WidevineCencHeader` bytes (parsed from the pssh payload after
    /// its 32-byte prefix, or synthesized from a KID + content id).
    cenc_header: Vec<u8>,
    session_id: [u8; 32],
    request_msg: Vec<u8>,
    request_signed: Vec<u8>,
}

impl Cdm {
    /// Build a CDM from a raw KID (as parsed out of the
    /// `data:;base64,<KID>` key URI) and the track id used as content id.
    /// Mirrors the reference implementation: a synthesized
    /// `WidevineCencHeader` with algorithm AES-CTR.
    pub fn new(kid: &[u8], adam_id: &str) -> Result<Self, WvError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let client_id = b64
            .decode(DEVICE_CLIENT_ID_B64.trim())
            .map_err(|e| WvError::Bad(format!("client id: {e}")))?;
        let private_key = rsa::RsaPrivateKey::from_pkcs1_pem(DEVICE_KEY_PEM)
            .or_else(|_| {
                rsa::RsaPrivateKey::from_pkcs8_pem(DEVICE_KEY_PEM)
            })
            .map_err(|e| WvError::Bad(format!("device key parse: {e}")))?;

        // WidevineCencHeader{ algorithm: AESCTR=1 (1), key_id: [kid] (2),
        // provider: "" (3), content_id: b64(adam) (4) }.
        let content_id = b64.encode(adam_id.as_bytes());
        let mut cenc = Vec::new();
        wire::varint_field(1, 1, &mut cenc); // algorithm = AESCTR
        wire::bytes_field(2, kid, &mut cenc); // key_id
        wire::bytes_field(3, b"", &mut cenc); // provider (empty, explicit)
        wire::bytes_field(4, content_id.as_bytes(), &mut cenc); // content_id

        // Session id: 16 random alphanumerics + "01" + zeros.
        let mut session_id = [0u8; 32];
        const CHARS: &[u8] = b"ABCDEF0123456789";
        let mut seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E3779B97F4A7C15);
        for b in &mut session_id[..16] {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = CHARS[((seed >> 33) as usize) % CHARS.len()];
        }
        session_id[16] = b'0';
        session_id[17] = b'1';

        Ok(Cdm {
            private_key,
            client_id,
            cenc_header: cenc,
            session_id,
            request_msg: Vec::new(),
            request_signed: Vec::new(),
        })
    }

    /// Build the signed license request bytes (to be base64'd into the
    /// `challenge` JSON field).
    pub fn license_request(&mut self) -> Result<&[u8], WvError> {
        // Widevine license_request.proto field numbers (verified against
        // the reference implementation's generated code):
        //   LicenseRequest { client_id(1), content_id(2), type(3),
        //     request_time(4), key_control_nonce(7),
        //     protocol_version(6) }
        //   ContentIdentification { cenc_id(1) }
        //   CENC { pssh(1), license_type(2), request_id(3) }
        let mut cenc_id = Vec::new();
        wire::bytes_field(1, &self.cenc_header, &mut cenc_id); // Pssh
        wire::varint_field(2, 1, &mut cenc_id); // LicenseType.DEFAULT
        wire::bytes_field(3, &self.session_id, &mut cenc_id); // RequestId

        let mut content_id = Vec::new();
        wire::bytes_field(1, &cenc_id, &mut content_id); // CencId

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_nanos() & 0xffff_ffff) as u64)
            .unwrap_or(1);

        let mut msg = Vec::new();
        wire::bytes_field(1, &self.client_id, &mut msg); // ClientId
        wire::bytes_field(2, &content_id, &mut msg); // ContentId
        wire::varint_field(3, 1, &mut msg); // Type = NEW
        wire::varint_field(
            4,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            &mut msg,
        ); // RequestTime
        wire::varint_field(6, 1, &mut msg); // ProtocolVersion.CURRENT
        wire::varint_field(7, nonce, &mut msg); // KeyControlNonce

        // Signature over the message body: RSA-PSS with SHA-1 and salt
        // length equal to the hash (20), as the reference CDM does.
        let sig = {
            let digest: [u8; 20] = Sha1::digest(&msg).into();
            let scheme = rsa::pss::Pss::new_with_salt::<Sha1>(digest.len());
            let mut rng = rand_mock();
            self.private_key
                .sign_with_rng(&mut rng, scheme, &digest)
                .map_err(WvError::Rsa)?
        };

        // SignedLicenseRequest { type: LICENSE_REQUEST=1 (1), msg (2),
        // signature (3) }
        let mut signed = Vec::new();
        wire::varint_field(1, 1, &mut signed);
        wire::bytes_field(2, &msg, &mut signed);
        wire::bytes_field(3, &sig, &mut signed);

        self.request_msg = msg;
        self.request_signed = signed;
        Ok(&self.request_signed)
    }

    /// Exchange the license request with Apple's endpoint and extract the
    /// content key. `key_uri` is the playlist's `data:;base64,<KID>` value;
    /// tokens are the AMPWebPlay dev token + media user token.
    pub fn content_key(
        &mut self,
        adam_id: &str,
        key_uri: &str,
        dev_token: &str,
        music_token: &str,
    ) -> Result<[u8; 16], WvError> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let request = match self.request_signed.is_empty() {
            true => self.license_request()?.to_vec(),
            false => self.request_signed.clone(),
        };
        let body = serde_json::to_vec(&serde_json::json!({
            "challenge": b64.encode(&request),
            "key-system": "com.widevine.alpha",
            "uri": key_uri,
            "adamId": adam_id,
            "isLibrary": false,
            "user-initiated": true,
        }))?;
        let mut builder = ureq::AgentBuilder::new()
            .resolver(am_auth::https::ResilientResolver)
            .timeout_connect(std::time::Duration::from_secs(15))
            .timeout_read(std::time::Duration::from_secs(30));
        if let Some(proxy) = am_auth::https::env_proxy() {
            builder = builder.proxy(proxy);
        }
        let resp = builder
            .build()
            .post(LICENSE_URL)
            .set("Content-Type", "application/json")
            .set("Authorization", &format!("Bearer {dev_token}"))
            .set("x-apple-music-user-token", music_token)
            .set("Origin", "https://music.apple.com")
            .send_bytes(&body)
            .map_err(|e| WvError::Http(e.to_string()))?;
        let parsed: serde_json::Value = serde_json::from_reader(resp.into_reader())?;
        let license_b64 = parsed
            .get("license")
            .and_then(|l| l.as_str())
            .ok_or_else(|| WvError::Bad(format!("license rejected: {parsed}")))?;
        let license = b64
            .decode(license_b64)
            .map_err(|e| WvError::Bad(format!("license b64: {e}")))?;
        if std::env::var_os("AM_WV_DEBUG").is_some() {
            eprintln!("license len {}", license.len());
            for f in wire::read(&license) {
                match f {
                    Ok((n, wire::Field::Varint(v))) => eprintln!("  top varint {n} = {v}"),
                    Ok((n, wire::Field::Bytes(b))) => {
                        eprintln!("  top bytes {n} len {}", b.len());
                        for f2 in wire::read(b) {
                            match f2 {
                                Ok((n2, wire::Field::Varint(v2))) => eprintln!("    {n2} varint {v2}"),
                                Ok((n2, wire::Field::Bytes(b2))) => eprintln!("    {n2} bytes len {}", b2.len()),
                                Err(e) => eprintln!("    err {e}"),
                            }
                        }
                    }
                    Err(e) => eprintln!("  err {e}"),
                }
            }
        }
        self.derive_content_key(&license)
    }

    /// License unwrap: SignedLicense{ type(1), msg(2), session_key(3),
    /// signature… } → session key RSA-OAEP → KEK via AES-CMAC("1ENCRYPTION"
    /// + msg + 0x00000080) → AES-CBC-decrypt each key.Key with key.Iv.
    fn derive_content_key(&self, license: &[u8]) -> Result<[u8; 16], WvError> {
        let mut session_key = None;
        let mut keys = Vec::new();
        for field in wire::read(license) {
            let (num, value) = field.map_err(WvError::Bad)?;
            match (num, value) {
                // SignedLicense: type(1), msg(2), signature(3),
                // session_key(4).
                (4, wire::Field::Bytes(b)) => session_key = Some(b.to_vec()),
                (2, wire::Field::Bytes(msg)) => {
                    // License{ id(1), policy(2), key(3), license… } — we
                    // need the key containers at field 3.
                    for f2 in wire::read(msg) {
                        let (n2, v2) = f2.map_err(WvError::Bad)?;
                        if std::env::var_os("AM_WV_DEBUG").is_some() {
                            match &v2 {
                                wire::Field::Varint(v) => eprintln!("    msg {n2} varint {v}"),
                                wire::Field::Bytes(b) => eprintln!("    msg {n2} bytes {}", b.len()),
                            }
                        }
                        if n2 == 3 {
                            if let wire::Field::Bytes(kc) = v2 {
                                keys.push(kc.to_vec());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let session_key = session_key.ok_or_else(|| WvError::Bad("no session key".into()))?;
        let padding = rsa::Oaep::new::<Sha1>();
        let sk = self
            .private_key
            .decrypt(padding, &session_key)
            .map_err(|e| WvError::Bad(format!("session key decrypt: {e}")))?;
        if std::env::var_os("AM_WV_DEBUG").is_some() {
            eprintln!("  session key len {} hex {}", sk.len(),
                sk.iter().map(|b| format!("{b:02x}")).collect::<String>());
        }

        // KEK = AES-CMAC(key=sk, data="1ENCRYPTION\0" + request_msg + 0..4
        // 0x80). The CTR-based cmac over AES-128.
        let mut data = Vec::new();
        data.extend_from_slice(b"\x01ENCRYPTION\x00");
        data.extend_from_slice(&self.request_msg);
        data.extend_from_slice(&[0, 0, 0, 0x80]);
        if std::env::var_os("AM_WV_DEBUG").is_some() {
            std::fs::write(debug_path("wv_cmac_data.bin"), &data).ok();
            std::fs::write(debug_path("wv_session_key.bin"), &sk).ok();
        }
        let kek = aes_cmac(&sk, &data);
        if std::env::var_os("AM_WV_DEBUG").is_some() {
            eprintln!("  KEK hex {}", kek.iter().map(|b| format!("{b:02x}")).collect::<String>());
        }

        let mut content = None;
        for kc in &keys {
            if std::env::var_os("AM_WV_DEBUG").is_some() {
                eprintln!("  KC raw: {}", kc.iter().map(|b| format!("{b:02x}")).collect::<String>());
            }
        }
        for kc in keys {
            // KeyContainer{ id(1), iv(2), key(3), type(4), … }
            let mut ktype = None;
            let mut id = None;
            let mut iv = None;
            let mut key = None;
            for f in wire::read(&kc) {
                let (n, v) = f.map_err(WvError::Bad)?;
                match (n, v) {
                    (1, wire::Field::Bytes(b)) => id = Some(b.to_vec()),
                    (2, wire::Field::Bytes(b)) => iv = Some(b.to_vec()),
                    (3, wire::Field::Bytes(b)) => key = Some(b.to_vec()),
                    (4, wire::Field::Varint(t)) => ktype = Some(t),
                    _ => {}
                }
            }
            if ktype != Some(2) {
                continue; // CONTENT only (1=SIGNING)
            }
            if std::env::var_os("AM_WV_DEBUG").is_some() {
                eprintln!("  kc: type={ktype:?} id_len={} iv_len={} key_len={}",
                    id.map(|b: Vec<u8>| b.len()).unwrap_or(0),
                    iv.as_ref().map(|v: &Vec<u8>| v.len()).unwrap_or(0),
                    key.as_ref().map(|v: &Vec<u8>| v.len()).unwrap_or(0));
            }
            let (Some(iv), Some(key)) = (iv, key) else {
                continue;
            };
            if key.len() % 16 != 0 || iv.len() < 16 || key.len() > 64 {
                continue;
            }
            // AES-CBC decrypt the key blob with the derived KEK.
            let mut out = cbc_decrypt(&kek, &iv, &key);
            if let Some(&pad) = out.last() {
                if pad as usize <= 16 && out.len() >= pad as usize {
                    out.truncate(out.len() - pad as usize);
                }
            }
            if std::env::var_os("AM_WV_DEBUG").is_some() {
                eprintln!("  decrypted key len {} hex {}",
                    out.len(), out.iter().map(|b| format!("{b:02x}")).collect::<String>());
            }
            if out.len() == 16 {
                content = Some(out.try_into().unwrap());
            }
        }
        content.ok_or_else(|| WvError::Bad("no CONTENT key in license".into()))
    }
}

/// AES-128-CBC decrypt without padding removal (caller unpads).
fn cbc_decrypt(key: &[u8; 16], iv: &[u8], data: &[u8]) -> Vec<u8> {
    use aes::cipher::{BlockDecrypt, KeyInit};
    use aes::Block;
    let cipher = aes::Aes128::new_from_slice(key).unwrap();
    let mut out = Vec::with_capacity(data.len());
    let mut prev: Block = Block::clone_from_slice(&iv[..16]);
    for block in data.as_chunks::<16>().0 {
        let b = Block::clone_from_slice(block);
        let mut plain = b;
        cipher.decrypt_block(&mut plain);
        for i in 0..16 {
            plain[i] ^= prev[i];
        }
        out.extend_from_slice(&plain);
        prev = b;
    }
    out
}

/// Minimal AES-CMAC (NIST SP 800-38B, AES-128).
pub fn aes_cmac_pub(key: &[u8], data: &[u8]) -> [u8; 16] {
    aes_cmac(&key[..16], data)
}

fn aes_cmac(key: &[u8], data: &[u8]) -> [u8; 16] {
    use aes::cipher::KeyInit;
    const RB: u128 = 0x87;
    let k = aes::Aes128::new_from_slice(key).unwrap();
    // Subkeys.
    let l = u128::from_be_bytes(k.encrypt_block_mut_copy(&mut [0u8; 16]));
    let shift = |x: u128| x.wrapping_shl(1); // drop the shifted-out MSB
    let k1 = if l >> 127 == 0 { shift(l) } else { shift(l) ^ RB };
    let k2 = if k1 >> 127 == 0 { shift(k1) } else { shift(k1) ^ RB };
    // MAC.
    let n = data.len().div_ceil(16).max(1);
    let mut complete = n * 16 == data.len() && !data.is_empty();
    let mut blocks: Vec<[u8; 16]> = Vec::with_capacity(n);
    for i in 0..n {
        let off = i * 16;
        if off + 16 <= data.len() {
            blocks.push(data[off..off + 16].try_into().unwrap());
        } else {
            let mut b = [0u8; 16];
            b[..data.len() - off].copy_from_slice(&data[off..]);
            b[data.len() - off] = 0x80;
            blocks.push(b);
            complete = false;
        }
    }
    let kn = if complete { k1 } else { k2 };
    let mut x = [0u8; 16];
    for (i, b) in blocks.iter().enumerate() {
        let mut cur = *b;
        if i == blocks.len() - 1 {
            let knb = kn.to_be_bytes();
            for j in 0..16 {
                cur[j] ^= knb[j];
            }
        }
        for j in 0..16 {
            x[j] ^= cur[j];
        }
        x = k.encrypt_block_mut_copy(&mut x);
    }
    x
}

trait EncryptExt {
    fn encrypt_block_mut_copy(&self, b: &mut [u8; 16]) -> [u8; 16];
}
impl EncryptExt for aes::Aes128 {
    fn encrypt_block_mut_copy(&self, b: &mut [u8; 16]) -> [u8; 16] {
        use aes::cipher::BlockEncrypt;
        let mut blk = aes::cipher::generic_array::GenericArray::clone_from_slice(b);
        self.encrypt_block(&mut blk);
        b.copy_from_slice(&blk);
        *b
    }
}

/// Deterministic stand-in for rand::rngs::OsRng (RSA-PSS needs random
/// salt; any entropy works — not a security boundary for a ripper).
fn rand_mock() -> fake_rng::FakeRng {
    fake_rng::FakeRng::new()
}

mod fake_rng {
    pub struct FakeRng {
        s: u64,
    }
    impl FakeRng {
        pub fn new() -> Self {
            FakeRng {
                s: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0xDEADBEEF)
                    | 1,
            }
        }
    }
    impl rsa::rand_core::RngCore for FakeRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }

        fn next_u32(&mut self) -> u32 {
            self.s = self.s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.s >> 32) as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.next_u32() as u64 | ((self.next_u32() as u64) << 32)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for c in dest.chunks_mut(8) {
                let v = self.next_u64().to_le_bytes();
                let n = c.len().min(8);
                c.copy_from_slice(&v[..n]);
            }
        }
    }
    impl rsa::rand_core::CryptoRng for FakeRng {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        let mut out = Vec::new();
        wire::varint_field(5, 300, &mut out);
        assert_eq!(out, vec![0x28, 0xac, 0x02]);
    }

    #[test]
    fn read_back() {
        let mut out = Vec::new();
        wire::bytes_field(1, b"abc", &mut out);
        let fields: Vec<_> = wire::read(&out).collect();
        assert!(matches!(&fields[0], Ok((1, wire::Field::Bytes(b))) if b == b"abc"));
    }

    #[test]
    fn cmac_rfc4493_vectors() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        // Vec 2: one full block (subkey K1 path).
        assert_eq!(
            hex(aes_cmac(
                &key,
                &[
                    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11,
                    0x73, 0x93, 0x17, 0x2a
                ]
            )),
            "070a16b46b4d4144f79bdd9dd04a287c"
        );
        // Vec 3: 40 bytes — exercises the padded partial block + K2 path.
        let msg40: Vec<u8> = [
            "6bc1bee22e409f96e93d7e117393172a",
            "ae2d8a571e03ac9c9eb76fac45af8e51",
            "30c81c46a35ce411",
        ]
        .iter()
        .flat_map(|h| (0..h.len() / 2).map(move |i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()))
        .collect();
        assert_eq!(
            hex(aes_cmac(&key, &msg40)),
            "dfa66747de9ae63030ca32611497c827"
        );
    }

    fn hex(b: [u8; 16]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
