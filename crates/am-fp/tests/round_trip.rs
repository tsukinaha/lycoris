//! Protocol-level round-trip: our client SPC → a synthetic Apple-side
//! server (implemented exactly per the C# `FPServer.GenerateCKC` /
//! `FPExtractor.FetchKey` chain) → CKC → client content key unwrap.
//!
//! This is the strongest correctness proof available without live
//! Apple endpoints: every byte layout and derivation step is exercised
//! on both sides of the wire.

use am_fp::ckc::CkcMessage;
use am_fp::spc::{AppleSpcBuilder, SpcProvider};
use am_fp::tllv::{TllvSlab, TllvTag, slabs_to_bytes};
use am_fp::ContentKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::{Oaep, RsaPrivateKey};
use sha1::{Digest, Sha1};

/// Fake "Apple server" holding the FPS provider key (in real life
/// Apple's private key; here a locally generated RSA-2048 keypair so
/// the server can decrypt the SPC key slot) and the same ASK.
struct FakeServer {
    key: RsaPrivateKey,
    ask: [u8; 16],
}

impl FakeServer {
    /// Implements `FPServer.GenerateCKC`:
    /// 1. parse SPC, check provider hash
    /// 2. RSA-OAEP-SHA1 unwrap SPC AES key, AES-CBC-decrypt TLLV stream
    /// 3. DFunction(ASK)(R2) → unscramble SKR1 parcel → SK, HU, R1,
    ///    Integrity; verify Integrity slab
    /// 4. CKC stream key = AES-ECB(SHA1(R1)[:16], AR)
    /// 5. CKC slabs = [R1, EncryptedCK(IV + AES-ECB(SK, CK))]
    /// 6. CKC = version/reserved/IV/content_len/AES-CBC(stream_key)
    fn generate_ckc(
        &self,
        spc: &[u8],
        expected_provider_hash: &[u8; 20],
        content_key: &[u8; 16],
    ) -> Vec<u8> {
        // 1–2. SPC parse + RSA unwrap of session key.
        let spc_msg = am_fp::spc::SpcMessage::parse(spc).unwrap();
        assert_eq!(&spc_msg.provider_hash, expected_provider_hash);
        let spc_key: [u8; 16] = self
            .key
            .decrypt(Oaep::new::<sha2::Sha256>(), &spc_msg.wrapped_key)
            .unwrap()
            .try_into()
            .unwrap();

        let slabs = spc_msg.decrypt_slabs(&spc_key).unwrap();

        // 3. SKR1 unscramble (mirror of the client scramble).
        let r2 = slabs
            .iter()
            .find(|s| s.tag() == TllvTag::R2)
            .unwrap()
            .payload()
            .to_vec();
        let dask = am_fp::dfunction::derive_bytes(&self.ask, &r2).unwrap();
        let skr1 = slabs
            .iter()
            .find(|s| s.tag() == TllvTag::SKR1)
            .unwrap()
            .payload();
        let (iv, parcel) = skr1.split_at(16);
        let plain = am_fp::cbc_cipher::cbc_decrypt(&dask, iv.try_into().unwrap(), parcel);
        let sk: [u8; 16] = plain[0..16].try_into().unwrap();
        let integrity: [u8; 16] = plain[80..96].try_into().unwrap();
        let r1: [u8; 44] = plain[36..80].try_into().unwrap();
        let integrity_slab = slabs
            .iter()
            .find(|s| s.tag() == TllvTag::SKR1_INTEGRITY)
            .unwrap()
            .payload();
        assert_eq!(integrity_slab, &integrity, "SKR1 integrity check");

        let ar: [u8; 16] = slabs
            .iter()
            .find(|s| s.tag() == TllvTag::AR)
            .unwrap()
            .payload()
            .try_into()
            .unwrap();

        // 4. CKC stream key.
        let stream_key = CkcMessage::stream_key(&r1, &ar);

        // 5. CKC slabs.
        let mut eck_payload = Vec::with_capacity(32);
        eck_payload.extend_from_slice(&[0x77u8; 16]); // EncryptedCK IV
        eck_payload.extend_from_slice(&am_fp::cbc_cipher::ecb_encrypt_block(&sk, content_key));
        let ckc_slabs = vec![
            TllvSlab::new(TllvTag::R1, r1),
            TllvSlab::new(TllvTag::ENCRYPTED_CK, eck_payload),
        ];

        // 6. CKC message.
        let ckc_iv = [0x88u8; 16];
        let payload = am_fp::cbc_cipher::cbc_encrypt(
            &stream_key,
            &ckc_iv,
            &slabs_to_bytes(&ckc_slabs),
        );
        let mut ckc = Vec::new();
        ckc.extend_from_slice(&1u32.to_be_bytes());
        ckc.extend_from_slice(&0u32.to_be_bytes());
        ckc.extend_from_slice(&ckc_iv);
        ckc.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        ckc.extend_from_slice(&payload);
        ckc
    }
}

/// Minimal self-signed X.509 certificate DER for a RSA key: hand-built
/// TBS with SPKI + a self signature. The test only needs (a) the DER
/// bytes (provider hash source) and (b) a parseable SPKI (RSA key
/// extraction) — full RFC 5280 compliance is irrelevant here.
fn make_self_signed_cert_der(key: &RsaPrivateKey) -> Vec<u8> {
    // SPKI DER via the rsa crate's pkcs8 encoding.
    let spki_der = key.to_public_key().to_public_key_der().unwrap();
    let spki_der = spki_der.as_bytes();

    // TBS ::= SEQUENCE { version [0] EXPLICIT INTEGER 2 (v3),
    //                    serialNumber INTEGER 1,
    //                    signature AlgorithmIdentifier(sha256WithRSA),
    //                    issuer Name (empty RDNSequence),
    //                    validity SEQUENCE { UTCTime, UTCTime },
    //                    subject Name (empty),
    //                    subjectPublicKeyInfo ... }
    let alg_id = der_seq(vec![
        der_oid("1.2.840.113549.1.1.11"), // sha256WithRSAEncryption
        der_null(),
    ]);
    let name = der_seq(vec![]); // empty RDNSequence
    let time = |s: &str| der_utctime(s);
    let validity = der_seq(vec![time("260101000000Z"), time("270101000000Z")]);
    let version = der_ctx_explicit(0, der_integer_be(&[2]));
    let serial = der_integer_be(&[1]);
    let tbs = der_seq(vec![
        version,
        serial,
        alg_id.clone(),
        name.clone(),
        validity,
        name,
        der_raw(spki_der),
    ]);
    // Sign TBS with a raw PKCS#1 v1.5 signature (prefix-free; the test
    // certificate's signature is never verified) and assemble it.
    use rsa::Pkcs1v15Sign;
    let mut rng = rand::rngs::OsRng;
    let sig = key
        .sign_with_rng(&mut rng, Pkcs1v15Sign::new_unprefixed(), &sha2::Sha256::digest(&tbs))
        .unwrap();
    let sig_bits = der_bitstring(&sig);
    der_seq(vec![der_raw(&tbs), alg_id, sig_bits])
}

// -- minimal DER helpers ---------------------------------------------------

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let be = n.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap();
        let mut out = vec![0x80 | (be.len() - first) as u8];
        out.extend_from_slice(&be[first..]);
        out
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: Vec<Vec<u8>>) -> Vec<u8> {
    let mut content = Vec::new();
    for p in parts {
        content.extend_from_slice(&p);
    }
    der_tlv(0x30, &content)
}

fn der_raw(der: &[u8]) -> Vec<u8> {
    der.to_vec()
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_oid(s: &str) -> Vec<u8> {
    let parts: Vec<u64> = s.split('.').map(|p| p.parse().unwrap()).collect();
    let mut content = vec![(parts[0] * 40 + parts[1]) as u8];
    for &p in &parts[2..] {
        let mut tmp = Vec::new();
        let mut v = p;
        tmp.push((v & 0x7F) as u8);
        v >>= 7;
        while v > 0 {
            tmp.push(((v & 0x7F) | 0x80) as u8);
            v >>= 7;
        }
        tmp.reverse();
        content.extend_from_slice(&tmp);
    }
    der_tlv(0x06, &content)
}

fn der_integer_be(bytes: &[u8]) -> Vec<u8> {
    let mut b = bytes.to_vec();
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    der_tlv(0x02, &b)
}

fn der_utctime(s: &str) -> Vec<u8> {
    der_tlv(0x17, s.as_bytes())
}

fn der_bitstring(bytes: &[u8]) -> Vec<u8> {
    let mut content = vec![0u8];
    content.extend_from_slice(bytes);
    der_tlv(0x03, &content)
}

fn der_ctx_explicit(n: u8, inner: Vec<u8>) -> Vec<u8> {
    der_tlv(0xA0 | n, &inner)
}

/// End-to-end protocol proof:
/// client SPC (with all real layouts/crypto) → server CKC → content key.
#[test]
fn protocol_round_trip_spc_to_content_key() {
    // Build a local "Apple FPS provider" keypair; give the client only
    // the certificate (public key + DER hash), the server the private
    // key — exactly the real-world trust split. RSA-1024: Apple's FPS
    // provider certs (e.g. the FPS1 cert in FPS_CERT_B64) use 1024-bit
    // keys so the SPC key slot is a 128-byte OAEP ciphertext.
    let mut rng = rand::thread_rng();
    let server_key = RsaPrivateKey::new(&mut rng, 1024).unwrap();
    let server_cert_der = make_self_signed_cert_der(&server_key);

    let ask = [0x5Au8; 16];
    let client_builder =
        AppleSpcBuilder::from_cert_der(server_cert_der.clone(), Some(ask)).unwrap();
    let server = FakeServer {
        key: server_key,
        ask,
    };

    let key_uri = "skd://music.example/track/1440922509";
    let (spc, session) = client_builder.build_spc(key_uri).unwrap();

    // Provider hash the server will check = SHA1(first cert DER), the
    // same normalization AppleSpcBuilder applies (chain → first cert).
    use x509_cert::der::Decode;
    let (first_cert, _) =
        x509_cert::Certificate::from_der_partial(&server_cert_der).unwrap();
    use x509_cert::der::Encode;
    let expected_hash: [u8; 20] = Sha1::digest(first_cert.to_der().unwrap()).into();

    let real_content_key = [
        0xC0, 0xFF, 0xEE, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
        0xBB, 0xCC,
    ];
    let ckc = server.generate_ckc(&spc, &expected_hash, &real_content_key);

    // Client-side unwrap (same chain as FpsClient::content_key).
    let ckc_msg = CkcMessage::parse(&ckc).unwrap();
    let slabs = ckc_msg.decrypt_slabs(&session.r1, &session.ar).unwrap();
    let content_key: ContentKey =
        CkcMessage::extract_content_key(&slabs, &session.sk).unwrap();

    assert_eq!(
        content_key.bytes, real_content_key,
        "client recovered the exact server-side content key"
    );
}

/// The DFunction derivation must be deterministic across roles.
#[test]
fn dfunction_agreement_between_roles() {
    let ask = [0x5Au8; 16];
    let r2 = [7u8; 21];
    let a = am_fp::dfunction::derive_bytes(&ask, &r2).unwrap();
    let b = am_fp::dfunction::derive_bytes(&ask, &r2).unwrap();
    assert_eq!(a, b, "deterministic");
    assert_ne!(a, [0u8; 16]);
}

/// FPS_CERT_B64 must be usable by the client builder directly (the
/// production code path).
#[test]
fn bundled_cert_builds_spc() {
    let builder =
        AppleSpcBuilder::from_cert_b64(am_fp::FPS_CERT_B64, Some([1u8; 16])).unwrap();
    let (spc, session) = builder.build_spc("skd://x/y").unwrap();
    let msg = am_fp::spc::SpcMessage::parse(&spc).unwrap();
    let slabs = msg.decrypt_slabs(&session.spc_key).unwrap();
    assert!(slabs.iter().any(|s| s.tag() == TllvTag::ASSET));
}
