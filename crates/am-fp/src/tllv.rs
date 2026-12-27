//! TLLV slab codec (Type-Length-Length-Value with 16-byte alignment).
//!
//! Wire layout, per `/tmp/am-ref/FairPlay-KSM/sources/Entities/TLLVSlab.cs`:
//!
//! ```text
//! ┌──────────────┬───────────┬──────────────┬────────┬────────┐
//! │ tag (8B, BE) │ len (4B)  │ clen (4B)    │ payload│ pad    │
//! │              │ = 0x10 +  │ payload size │        │ random │
//! │              │ slab_size │ (BE)         │        │        │
//! └──────────────┴───────────┴──────────────┴────────┴────────┘
//! ```
//!
//! The C# `length` field stores the **total slab size** (header 16 +
//! payload padded up to a multiple of 16; when payload is already
//! aligned, the slab still adds a full pad block, so size ≥ 32). The
//! `content_len` field stores the unpadded payload length. Padding
//! bytes are random in the C# implementation; we use random bytes too.
//!
//! Tag codes: `/tmp/am-ref/FairPlay-KSM/sources/Entities/TLLVTag.cs`.

use rand::RngCore;

/// 8-byte big-endian tag identifying a TLLV slab's payload type.
///
/// Codes from `TLLVTag.cs` (`TLLVTag.Id.*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TllvTag(pub u64);

impl TllvTag {
    /// AR — 16-byte client random "seed" (returned wrapped in the CKC
    /// unwrap key derivation).
    pub const AR: Self = Self(0x89c9_0f12_2041_06b2);
    /// Asset — asset identifier (the key URI / key request URI bytes).
    pub const ASSET: Self = Self(0x1bf7_f53f_5d5d_5a1f);
    /// Capabilities.
    pub const CAPABILITIES: Self = Self(0x9c02_af32_53c0_7fb2);
    /// DurationCK — license duration block.
    pub const DURATION_CK: Self = Self(0x47ac_f6a4_18cd_091a);
    /// EncryptedCK — IV(16) + AES-ECB(SK, contentKey)(16).
    pub const ENCRYPTED_CK: Self = Self(0x58b3_8165_af0e_3d5a);
    /// HDCPEnforcement.
    pub const HDCP_ENFORCEMENT: Self = Self(0x2e52_f153_0d8d_db4a);
    /// MediaPlayback — playback context with creation date.
    pub const MEDIA_PLAYBACK: Self = Self(0xeb8e_fdf2_b25a_b3a0);
    /// ProtocolSupported.
    pub const PROTOCOL_SUPPORTED: Self = Self(0x67b8_fb79_ecce_1a13);
    /// ProtocolUsed — u32 BE version.
    pub const PROTOCOL_USED: Self = Self(0x5d81_bcbc_c7f6_1703);
    /// R1 — 44-byte random.
    pub const R1: Self = Self(0xea74_c464_5d5e_fee9);
    /// R2 — 21-byte random.
    pub const R2: Self = Self(0x71b5_595a_c152_1133);
    /// SKR1Integrity — 16-byte integrity tag over the SKR1 parcel.
    pub const SKR1_INTEGRITY: Self = Self(0xb349_d480_9e91_0687);
    /// SKR1 — IV(16) + AES-CBC(DFunction(ASK)(R2), parcel 96)(96).
    pub const SKR1: Self = Self(0x3d1a_10b8_bffa_c2ec);
    /// StreamIndicator.
    pub const STREAM_INDICATOR: Self = Self(0xabb0_256a_3184_3974);
    /// Transaction.
    pub const TRANSACTION: Self = Self(0x47aa_7ad3_4405_77de);
    /// TRR — tag-return-request list.
    pub const TRR: Self = Self(0x19f9_d4e5_ab76_09cb);

    fn write_be(self, out: &mut [u8; 8]) {
        out.copy_from_slice(&self.0.to_be_bytes());
    }
}

/// One decoded TLLV slab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TllvSlab {
    tag: TllvTag,
    /// Unpadded payload (content_len bytes).
    payload: Vec<u8>,
    /// Whole slab length including header and padding.
    slab_len: usize,
}

/// TLLV parse failure detail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TllvError {
    #[error("truncated TLLV buffer")]
    Truncated,
    #[error("TLLV slab length not 16-byte aligned")]
    Unaligned,
    #[error("TLLV content length exceeds slab bounds")]
    BadContentLength,
}

impl TllvSlab {
    /// Build a slab with random padding, exactly as `TLLVSlab.cs`
    /// constructor does (`length = ((payload - payload%16)/16 + 1) * 16`).
    pub fn new(tag: TllvTag, payload: impl AsRef<[u8]>) -> Self {
        let payload = payload.as_ref();
        assert!(!payload.is_empty(), "TLLV payload can not be empty");
        // C# TLLVSlab.cs: stored length field = payload rounded up to a
        // 16-aligned value that is strictly greater than the payload
        // (i.e. always ≥ one pad block); total slab = 0x10 + stored.
        let stored_len = (payload.len() - payload.len() % 16) / 16 * 16 + 16;
        let slab_len = 0x10 + stored_len;
        let mut binary = Vec::with_capacity(slab_len);
        let mut tag_bytes = [0u8; 8];
        tag.write_be(&mut tag_bytes);
        binary.extend_from_slice(&tag_bytes);
        binary.extend_from_slice(&(stored_len as u32).to_be_bytes());
        binary.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        binary.extend_from_slice(payload);
        debug_assert_eq!(binary.len(), 0x10 + payload.len());
        let mut pad = vec![0u8; stored_len - payload.len()];
        rand::thread_rng().fill_bytes(&mut pad);
        binary.extend_from_slice(&pad);
        Self {
            tag,
            payload: payload.to_vec(),
            slab_len,
        }
    }

    pub fn tag(&self) -> TllvTag {
        self.tag
    }

    /// Unpadded payload (content_len bytes).
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Wire bytes of this slab (header + payload + random padding).
    pub fn to_bytes(&self) -> Vec<u8> {
        // Regenerate rather than cache: padding is random per C# impl.
        let stored_len = self.slab_len - 0x10;
        let mut out = Vec::with_capacity(self.slab_len);
        let mut tag_bytes = [0u8; 8];
        self.tag.write_be(&mut tag_bytes);
        out.extend_from_slice(&tag_bytes);
        out.extend_from_slice(&(stored_len as u32).to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        debug_assert_eq!(out.len(), 0x10 + self.payload.len());
        let mut pad = vec![0u8; stored_len - self.payload.len()];
        rand::thread_rng().fill_bytes(&mut pad);
        out.extend_from_slice(&pad);
        out
    }

    /// Parse a stream of concatenated slabs, mirroring
    /// `TLLVSlab.FromBuffer` (strict: header alignment, length, and
    /// content-length bounds are all validated).
    pub fn parse_stream(buf: &[u8]) -> Result<Vec<TllvSlab>, TllvError> {
        let mut slabs = Vec::new();
        let mut rest = buf;
        while !rest.is_empty() {
            let (slab, tail) = Self::parse_one(rest)?;
            slabs.push(slab);
            rest = tail;
        }
        Ok(slabs)
    }

    fn parse_one(buf: &[u8]) -> Result<(TllvSlab, &[u8]), TllvError> {
        if buf.len() < 0x10 {
            return Err(TllvError::Truncated);
        }
        let tag = TllvTag(u64::from_be_bytes(buf[0..8].try_into().unwrap()));
        let slab_len = 0x10 + u32::from_be_bytes(buf[8..12].try_into().unwrap()) as usize;
        let content_len = u32::from_be_bytes(buf[12..16].try_into().unwrap()) as usize;
        if !slab_len.is_multiple_of(16) {
            return Err(TllvError::Unaligned);
        }
        if buf.len() < slab_len {
            return Err(TllvError::Truncated);
        }
        if content_len > slab_len - 0x10 {
            return Err(TllvError::BadContentLength);
        }
        let payload = buf[16..16 + content_len].to_vec();
        Ok((
            Self {
                tag,
                payload,
                slab_len,
            },
            &buf[slab_len..],
        ))
    }
}

/// Serialize a list of slabs.
pub fn slabs_to_bytes<'a>(slabs: impl IntoIterator<Item = &'a TllvSlab>) -> Vec<u8> {
    let mut out = Vec::new();
    for s in slabs {
        out.extend_from_slice(&s.to_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slab_layout_matches_csharp() {
        // TLLVSlab.cs: stored length = floor(len/16)*16+16, total = 0x10+stored.
        let slab = TllvSlab::new(TllvTag::AR, [7u8; 16]); // aligned 16B payload
        let b = slab.to_bytes();
        assert_eq!(b.len(), 48, "16B payload → stored 32, total 0x10+32=48");
        assert_eq!(&b[0..8], &TllvTag::AR.0.to_be_bytes());
        assert_eq!(u32::from_be_bytes(b[8..12].try_into().unwrap()), 32, "stored len");
        assert_eq!(u32::from_be_bytes(b[12..16].try_into().unwrap()), 16, "content len");
        assert_eq!(&b[16..32], &[7u8; 16], "payload at 0x10");

        let slab = TllvSlab::new(TllvTag::R2, [9u8; 21]); // 21B → stored 32, total 48
        let b = slab.to_bytes();
        assert_eq!(b.len(), 48);
        assert_eq!(u32::from_be_bytes(b[8..12].try_into().unwrap()), 32);
        assert_eq!(u32::from_be_bytes(b[12..16].try_into().unwrap()), 21);
        assert_eq!(&b[16..37], &[9u8; 21], "payload at 0x10");
    }

    #[test]
    fn round_trip_stream() {
        let slabs = vec![
            TllvSlab::new(TllvTag::ASSET, b"skd://example/asset/uri\x01\x02"),
            TllvSlab::new(TllvTag::R2, [3u8; 21]),
            TllvSlab::new(TllvTag::AR, [5u8; 16]),
            TllvSlab::new(TllvTag::SKR1, [0xAA; 112]),
        ];
        let buf = slabs_to_bytes(&slabs);
        assert_eq!(buf.len() % 16, 0, "slab stream is 16-aligned");
        let parsed = TllvSlab::parse_stream(&buf).unwrap();
        assert_eq!(parsed.len(), slabs.len());
        for (p, s) in parsed.iter().zip(&slabs) {
            assert_eq!(p.tag(), s.tag());
            assert_eq!(p.payload(), s.payload());
        }
    }

    #[test]
    fn parse_rejects_garbage() {
        assert_eq!(TllvSlab::parse_stream(&[0u8; 15]), Err(TllvError::Truncated));
        // aligned header claiming unaligned length
        let mut b = vec![0u8; 32];
        b[8..12].copy_from_slice(&17u32.to_be_bytes());
        assert_eq!(TllvSlab::parse_stream(&b), Err(TllvError::Unaligned));
        // content_len larger than slab body
        let mut b = vec![0u8; 32];
        b[8..12].copy_from_slice(&16u32.to_be_bytes());
        b[12..16].copy_from_slice(&17u32.to_be_bytes());
        assert_eq!(
            TllvSlab::parse_stream(&b),
            Err(TllvError::BadContentLength)
        );
        // slab extends beyond buffer
        let mut b = vec![0u8; 32];
        b[8..12].copy_from_slice(&32u32.to_be_bytes());
        assert_eq!(TllvSlab::parse_stream(&b), Err(TllvError::Truncated));
    }

    #[test]
    fn tag_codes_match_csharp_table() {
        // 16 tags from TLLVTag.cs Id table
        let all = [
            (TllvTag::AR, 0x89c90f12204106b2),
            (TllvTag::ASSET, 0x1bf7f53f5d5d5a1f),
            (TllvTag::CAPABILITIES, 0x9c02af3253c07fb2),
            (TllvTag::DURATION_CK, 0x47acf6a418cd091a),
            (TllvTag::ENCRYPTED_CK, 0x58b38165af0e3d5a),
            (TllvTag::HDCP_ENFORCEMENT, 0x2e52f1530d8ddb4a),
            (TllvTag::MEDIA_PLAYBACK, 0xeb8efdf2b25ab3a0),
            (TllvTag::PROTOCOL_SUPPORTED, 0x67b8fb79ecce1a13),
            (TllvTag::PROTOCOL_USED, 0x5d81bcbcc7f61703),
            (TllvTag::R1, 0xea74c4645d5efee9),
            (TllvTag::R2, 0x71b5595ac1521133),
            (TllvTag::SKR1_INTEGRITY, 0xb349d4809e910687),
            (TllvTag::SKR1, 0x3d1a10b8bffac2ec),
            (TllvTag::STREAM_INDICATOR, 0xabb0256a31843974),
            (TllvTag::TRANSACTION, 0x47aa7ad3440577de),
            (TllvTag::TRR, 0x19f9d4e5ab7609cb),
        ];
        for (tag, code) in all {
            assert_eq!(tag.0, code);
        }
    }
}
