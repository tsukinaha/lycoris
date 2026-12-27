//! CKC — Content Key Context (server → client message).
//!
//! Wire layout, per `/tmp/am-ref/FairPlay-KSM/sources/Entities/CKCMessage.cs`:
//!
//! ```text
//! offset  size  field
//! 0       4     version (u32 BE)
//! 4       4     reserved (u32 BE, opaque)
//! 8       16    IV (AES-128-CBC IV for the TLLV stream)
//! 24      4     content_len (u32 BE, multiple of 16)
//! 28      …     AES-128-CBC(unwrap_key, IV) over the concatenated TLLV slabs
//! ```
//!
//! ## Client unwrap chain
//!
//! Per `FPExtractor.FetchKey` (`/tmp/am-ref/FairPlay-KSM/sources/FPExtractor.cs`),
//! the client already holds (from its own SPC generation):
//!
//! 1. **AR seed** — the 16-byte `AR` slab payload it generated.
//! 2. **SK** — the 16-byte session key it generated (inside SKR1).
//!
//! The server's CKC TLLV stream contains an `R1` slab (44B random the
//! server read out of the client's SKR1 parcel and echoes back) and an
//! `EncryptedCK` slab (`IV(16) + AES-128-ECB(SK, contentKey)(16)`).
//!
//! * CKC stream key = `AES-128-ECB(key = SHA1(R1)[:16], block = AR)` —
//!   i.e. encrypt the AR seed under SHA1(R1) truncated to 16 bytes.
//! * contentKey = `AES-128-ECB-decrypt(SK, EncryptedCK.parcel)`.
//!
//! Note the C# server-side code (`FPServer.GenerateCKC`) derives the
//! same key from *its* R1 (the SPC SKR1 parcel's R1) — identical
//! value, since the server echoes the client's R1 into the CKC. We
//! implement the client side using the session R1 and require the CKC's
//! R1 slab to echo that exact value.

use crate::cbc_cipher::{cbc_decrypt, ecb_decrypt_block, ecb_encrypt_block};
use crate::tllv::{TllvSlab, TllvTag};
use sha1::{Digest, Sha1};

/// A parsed CKC message.
#[derive(Debug, Clone)]
pub struct CkcMessage {
    pub version: u32,
    pub iv: [u8; 16],
    pub content_payload: Vec<u8>,
}

impl CkcMessage {
    pub const HEADER_LEN: usize = 28;

    /// Parse, validating exactly like `CKCMessage.cs`.
    pub fn parse(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < Self::HEADER_LEN {
            return Err(format!(
                "CKC too short: {} bytes, need at least {}",
                buf.len(),
                Self::HEADER_LEN
            ));
        }
        let version = u32::from_be_bytes(buf[0..4].try_into().unwrap());
        if version != 1 {
            return Err(format!("unsupported CKC version {version}"));
        }
        let iv = buf[8..24].try_into().unwrap();
        let content_len = u32::from_be_bytes(buf[24..28].try_into().unwrap()) as usize;
        if !content_len.is_multiple_of(16) {
            return Err(format!("CKC content length {content_len} not 16-aligned"));
        }
        let total = Self::HEADER_LEN + content_len;
        if buf.len() != total {
            return Err(format!(
                "CKC length mismatch: {} bytes, header implies {}",
                buf.len(),
                total
            ));
        }
        Ok(Self {
            version,
            iv,
            content_payload: buf[28..].to_vec(),
        })
    }

    /// Derive the AES key protecting the CKC TLLV stream, given the AR
    /// seed the client generated for this session and the R1 the server
    /// echoed: `AES-128-ECB(SHA1(R1)[:16], AR)`.
    pub fn stream_key(r1: &[u8], ar: &[u8; 16]) -> [u8; 16] {
        let hash: [u8; 20] = Sha1::digest(r1).into();
        ecb_encrypt_block(&hash[..16].try_into().unwrap(), ar)
    }

    /// Decrypt and parse the CKC TLLV slabs.
    pub fn decrypt_slabs(&self, r1: &[u8], ar: &[u8; 16]) -> Result<Vec<TllvSlab>, String> {
        if self.version != 1 {
            return Err(format!("unsupported CKC version {}", self.version));
        }
        let key = Self::stream_key(r1, ar);
        let plain = cbc_decrypt(&key, &self.iv, &self.content_payload);
        let slabs = TllvSlab::parse_stream(&plain).map_err(|e| e.to_string())?;
        let echoed_r1 = slabs
            .iter()
            .find(|slab| slab.tag() == TllvTag::R1)
            .ok_or_else(|| "CKC is missing required R1 slab".to_string())?;
        if echoed_r1.payload() != r1 {
            return Err("CKC R1 does not echo the SPC R1".to_string());
        }
        Ok(slabs)
    }

    /// Extract the 16-byte content key from decrypted CKC slabs, given
    /// the client session key SK: `EncryptedCK.parcel` is
    /// `AES-128-ECB(SK, contentKey)`.
    pub fn extract_content_key(slabs: &[TllvSlab], sk: &[u8; 16]) -> Result<ContentKey, String> {
        let eck = slabs
            .iter()
            .find(|s| s.tag() == TllvTag::ENCRYPTED_CK)
            .ok_or_else(|| "CKC has no EncryptedCK slab".to_string())?;
        let payload = eck.payload();
        if payload.len() != 32 {
            return Err(format!(
                "EncryptedCK payload must be 32 bytes (IV+parcel), got {}",
                payload.len()
            ));
        }
        // EncryptedCK = content IV (16B) + AES-128-ECB(SK, content key).
        let iv: [u8; 16] = payload[0..16].try_into().unwrap();
        let parcel: [u8; 16] = payload[16..32].try_into().unwrap();
        Ok(ContentKey {
            bytes: ecb_decrypt_block(sk, &parcel),
            iv,
        })
    }
}

/// A decrypted FairPlay content key (16 bytes, plaintext) and the
/// per-sample AES-128-CBC initialization vector delivered alongside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentKey {
    pub bytes: [u8; 16],
    pub iv: [u8; 16],
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbc_cipher::{cbc_encrypt, ecb_encrypt_block};
    use crate::tllv::TllvSlab;

    /// Synthesize a CKC the way `FPServer.GenerateCKC` does and verify
    /// the client-side parser recovers the exact content key. This is
    /// the protocol-level proof of the unwrap chain.
    #[test]
    fn synthetic_ckc_round_trip() {
        let sk = [0x11u8; 16];
        let ar = [0x22u8; 16];
        let r1 = [0x33u8; 44];
        let content_key = [0xABu8; 16];
        let ckc_iv = [0x44u8; 16];

        // Server side (per FPServer.GenerateCKC):
        let stream_key = CkcMessage::stream_key(&r1, &ar);
        assert_eq!(stream_key, {
            let hash: [u8; 20] = Sha1::digest(r1).into();
            ecb_encrypt_block(&hash[..16].try_into().unwrap(), &ar)
        });

        let encrypted_ck_parcel = ecb_encrypt_block(&sk, &content_key);
        let mut eck_payload = Vec::with_capacity(32);
        eck_payload.extend_from_slice(&[0x55u8; 16]); // EncryptedCK IV
        eck_payload.extend_from_slice(&encrypted_ck_parcel);
        let slabs = vec![
            TllvSlab::new(TllvTag::R1, r1),
            TllvSlab::new(TllvTag::ENCRYPTED_CK, eck_payload),
        ];
        let plain = crate::tllv::slabs_to_bytes(&slabs);
        let payload = cbc_encrypt(&stream_key, &ckc_iv, &plain);

        let mut ckc = Vec::new();
        ckc.extend_from_slice(&1u32.to_be_bytes());
        ckc.extend_from_slice(&0u32.to_be_bytes());
        ckc.extend_from_slice(&ckc_iv);
        ckc.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        ckc.extend_from_slice(&payload);

        // Client side:
        let msg = CkcMessage::parse(&ckc).unwrap();
        let decrypted = msg.decrypt_slabs(&r1, &ar).unwrap();
        let key = CkcMessage::extract_content_key(&decrypted, &sk).unwrap();
        assert_eq!(key.bytes, content_key, "content key recovered end-to-end");
        assert_eq!(key.iv, [0x55u8; 16], "content IV carried with the key");
    }

    #[test]
    fn parse_rejects_bad_ckc() {
        assert!(CkcMessage::parse(&[0u8; 27]).is_err());
        let mut b = vec![0u8; 44];
        b[0..4].copy_from_slice(&1u32.to_be_bytes());
        b[24..28].copy_from_slice(&17u32.to_be_bytes());
        assert!(CkcMessage::parse(&b).is_err(), "unaligned content length");
        let mut b = vec![0u8; 44];
        b[0..4].copy_from_slice(&1u32.to_be_bytes());
        b[24..28].copy_from_slice(&32u32.to_be_bytes());
        assert!(CkcMessage::parse(&b).is_err(), "total size mismatch");

        let mut unknown = vec![0u8; 28];
        unknown[0..4].copy_from_slice(&2u32.to_be_bytes());
        assert!(CkcMessage::parse(&unknown).is_err());
        let mut reserved = vec![0u8; 28];
        reserved[0..4].copy_from_slice(&1u32.to_be_bytes());
        reserved[4..8].copy_from_slice(&0x3611u32.to_be_bytes());
        assert!(CkcMessage::parse(&reserved).is_ok());
    }

    #[test]
    fn legacy_ckc_requires_matching_r1() {
        let r1 = [0x33u8; 44];
        let ar = [0x22u8; 16];
        let iv = [0x44u8; 16];
        let encode = |slabs: &[TllvSlab]| {
            let plain = crate::tllv::slabs_to_bytes(slabs);
            let payload = cbc_encrypt(&CkcMessage::stream_key(&r1, &ar), &iv, &plain);
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&1u32.to_be_bytes());
            bytes.extend_from_slice(&0u32.to_be_bytes());
            bytes.extend_from_slice(&iv);
            bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            bytes.extend_from_slice(&payload);
            bytes
        };

        let valid = CkcMessage::parse(&encode(&[TllvSlab::new(TllvTag::R1, r1)])).unwrap();
        assert!(valid.decrypt_slabs(&r1, &ar).is_ok());

        let missing =
            CkcMessage::parse(&encode(&[TllvSlab::new(TllvTag::ENCRYPTED_CK, [0u8; 32])])).unwrap();
        assert_eq!(
            missing.decrypt_slabs(&r1, &ar).unwrap_err(),
            "CKC is missing required R1 slab"
        );

        let wrong =
            CkcMessage::parse(&encode(&[TllvSlab::new(TllvTag::R1, [0x34u8; 44])])).unwrap();
        assert_eq!(
            wrong.decrypt_slabs(&r1, &ar).unwrap_err(),
            "CKC R1 does not echo the SPC R1"
        );
    }

    #[test]
    fn extract_requires_encrypted_ck() {
        let slabs = vec![TllvSlab::new(TllvTag::R1, [0u8; 44])];
        assert!(CkcMessage::extract_content_key(&slabs, &[0u8; 16]).is_err());
    }
}
