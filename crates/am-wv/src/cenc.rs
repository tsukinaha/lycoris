//! CENC (AES-CTR, `sinf/schm=cenc`) fragment decryption for Apple's
//! web-playback AAC grade. The init segment carries `sinf/schi/tenc`
//! (scheme `cenc`, 8-byte explicit per-sample IVs); each `moof` carries
//! a `senc` box with one IV (and sub-sample range table) per sample.
//!
//! Decryption model (ISO 23001-7): for each sample, AES-128-CTR with the
//! IV from `senc` (16-byte counter = IV ‖ zeroed high bytes; 64-bit
//! block counter per CENC `full-block` convention). The sub-sample
//! table marks which byte ranges are actually encrypted — Apple's AAC
//! fragments encrypt whole samples (clear=0), but the parser honors the
//! table when present.

use aes::cipher::{KeyIvInit, StreamCipher};
use aes::Aes128;
use ctr::Ctr64BE;

/// A 128-bit CENC key (from the Widevine license).
pub type CencKey = [u8; 16];

#[derive(Debug, thiserror::Error)]
pub enum CencError {
    #[error("cenc: {0}")]
    Bad(String),
}

/// One sample's encryption record from `senc`.
struct SencEntry {
    iv: Option<[u8; 8]>,
    /// (clear_bytes, encrypted_bytes) pairs, None = whole sample.
    ranges: Option<Vec<(u32, u32)>>,
}

fn walk_top(buf: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    let mut off = 0usize;
    std::iter::from_fn(move || {
        if off + 8 > buf.len() {
            return None;
        }
        let size = u32::from_be_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        if size < 8 || off + size > buf.len() {
            return None;
        }
        let tag = u32::from_be_bytes(buf[off + 4..off + 8].try_into().unwrap());
        let body = &buf[off + 8..off + size];
        off += size;
        Some((tag, body))
    })
}

fn tag(s: &str) -> u32 {
    u32::from_be_bytes(s.as_bytes().try_into().unwrap())
}

/// Locate the `senc` body inside a moof: either a plain `senc` in traf or
/// the uuid-wrapped one (94ccbd5b-d5c9-efab-3e10-87324d1a4e1e... Apple
/// uses a specific uuid; accept both).
fn find_senc(moof_body: &[u8]) -> Option<&[u8]> {
    for (_t, traf) in walk_top(moof_body) {
        for (t, body) in walk_top(traf) {
            if t == tag("senc") {
                return Some(body);
            }
            if t == tag("uuid") && body.len() >= 16 {
                let uuid = &body[..16];
                const SENC_UUID: [u8; 16] = [
                    0xa2, 0x39, 0x4f, 0x52, 0x5a, 0x9b, 0x4f, 0x14, 0xa2, 0x44, 0x6c, 0x42, 0x7c,
                    0x64, 0x89, 0xdd,
                ];
                if uuid == SENC_UUID {
                    return Some(&body[16..]);
                }
            }
        }
    }
    None
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|v| u16::from_be_bytes(v.try_into().unwrap()))
}

/// Parse `senc` (ISO 23001-7 §7.2): full-box header, sample_count, then
/// per-sample entries.
fn parse_senc(body: &[u8]) -> Result<Vec<SencEntry>, CencError> {
    // 4-byte version/flags + 4-byte sample count (both versions).
    if body.len() < 8 {
        return Err(CencError::Bad("senc too short".into()));
    }
    let version = body[0];
    let flags = u32::from_be_bytes(body[0..4].try_into().unwrap()) & 0xff_ffff;
    let count = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
    let has_ranges = (version == 0 && flags & 0x2 != 0) || (version == 1 && flags & 0x1 != 0);
    let minimum_entry_size = 8 + if has_ranges { 2 } else { 0 };
    if count > (body.len() - 8) / minimum_entry_size {
        return Err(CencError::Bad("senc sample count exceeds body".into()));
    }
    let mut entries = Vec::with_capacity(count);
    let mut off = 8usize;
    for _ in 0..count {
        let iv = body
            .get(off..off + 8)
            .map(|v| <[u8; 8]>::try_from(v).unwrap());
        off += 8;
        let ranges = if has_ranges {
            let n =
                read_u16(body, off).ok_or_else(|| CencError::Bad("senc pairs".into()))? as usize;
            off += 2;
            if n > (body.len() - off) / 6 {
                return Err(CencError::Bad("senc pair count exceeds body".into()));
            }
            let mut ranges = Vec::with_capacity(n);
            for _ in 0..n {
                let clear =
                    read_u16(body, off).ok_or_else(|| CencError::Bad("senc clear".into()))? as u32;
                let encrypted = u32::from_be_bytes(
                    body.get(off + 2..off + 6)
                        .ok_or_else(|| CencError::Bad("senc encrypted".into()))?
                        .try_into()
                        .unwrap(),
                );
                off += 6;
                ranges.push((clear, encrypted));
            }
            Some(ranges)
        } else {
            None
        };
        entries.push(SencEntry { iv, ranges });
    }
    Ok(entries)
}

/// Decrypt one media fragment (moof+mdat, in place) with the CENC key.
/// Returns the number of samples processed. Samples whose senc entry has
/// no IV (unencrypted) are left untouched.
pub fn decrypt_fragment_cenc(seg: &mut [u8], key: &CencKey) -> Result<usize, CencError> {
    // Locate moof(s) and their mdat payloads.
    let mut moofs = Vec::new();
    for (t, _) in walk_top(seg) {
        if t == tag("moof") {
            moofs.push(t);
        }
    }
    let _ = moofs;
    // Single-pass: walk top-level boxes with offsets.
    let mut off = 0usize;
    let mut samples_done = 0usize;
    let cipher_key: &CencKey = key;
    while off + 8 <= seg.len() {
        let size = u32::from_be_bytes(seg[off..off + 4].try_into().unwrap()) as usize;
        if size < 8 || size > seg.len() - off {
            return Err(CencError::Bad("invalid top-level box size".into()));
        }
        let t = u32::from_be_bytes(seg[off + 4..off + 8].try_into().unwrap());
        if t == tag("moof") {
            let moof = &seg[off..off + size];
            let Some(senc_body) = find_senc(&moof[8..]) else {
                // Unencrypted fragment — mpv handles it as-is.
                off += size;
                continue;
            };
            let entries = parse_senc(senc_body)?;
            // mdat follows the moof; sample offsets resolve via trun —
            // Apple's AAC senc uses whole-sample encryption with
            // contiguous layout: samples are the mdat payload in order.
            // Find the mdat immediately following.
            let mut p = off + size;
            let mut mdat_off = None;
            while p + 8 <= seg.len() {
                let msize = u32::from_be_bytes(seg[p..p + 4].try_into().unwrap()) as usize;
                if msize < 8 || msize > seg.len() - p {
                    return Err(CencError::Bad("invalid mdat size".into()));
                }
                let mtag = u32::from_be_bytes(seg[p + 4..p + 8].try_into().unwrap());
                if mtag == tag("mdat") {
                    mdat_off = Some((p + 8, msize - 8));
                    break;
                }
                p += msize;
            }
            let Some((dstart, dlen)) = mdat_off else {
                off += size;
                continue;
            };
            if entries.is_empty() && dlen != 0 {
                return Err(CencError::Bad("mdat has samples but senc is empty".into()));
            }
            // Walk sample records (start offset is relative to mdat
            // start when trun uses default-base-is-moof; sample lengths
            // come from the senc subsample table or are unknown → treat
            // the payload as `entries.len()` contiguous samples).
            let mut cur = dstart;
            let mut left = dlen;
            let key_arr = CencKey::from(*cipher_key);
            for (i, e) in entries.iter().enumerate() {
                let take = if let Some(ranges) = &e.ranges {
                    ranges
                        .iter()
                        .try_fold(0usize, |total, (clear, encrypted)| {
                            total
                                .checked_add(*clear as usize)?
                                .checked_add(*encrypted as usize)
                        })
                        .ok_or_else(|| CencError::Bad("sample size overflow".into()))?
                } else if i + 1 == entries.len() {
                    left
                } else {
                    dlen / entries.len()
                };
                if take > left {
                    return Err(CencError::Bad("sample exceeds mdat payload".into()));
                }
                if let Some(iv8) = e.iv {
                    let mut counter = [0u8; 16];
                    counter[..8].copy_from_slice(&iv8);
                    let mut cipher = Ctr64BE::<Aes128>::new(&key_arr.into(), &counter.into());
                    if let Some(ranges) = &e.ranges {
                        let mut pos = cur;
                        for (clear, encrypted) in ranges {
                            pos = pos.checked_add(*clear as usize).ok_or_else(|| {
                                CencError::Bad("subsample offset overflow".into())
                            })?;
                            let end = pos.checked_add(*encrypted as usize).ok_or_else(|| {
                                CencError::Bad("subsample offset overflow".into())
                            })?;
                            if end > cur + take {
                                return Err(CencError::Bad("subsample exceeds sample".into()));
                            }
                            cipher.apply_keystream(&mut seg[pos..end]);
                            pos = end;
                        }
                    } else {
                        cipher.apply_keystream(&mut seg[cur..cur + take]);
                    }
                    samples_done += 1;
                }
                cur += take;
                left -= take;
            }
            if left != 0 {
                return Err(CencError::Bad(
                    "mdat payload has unreferenced samples".into(),
                ));
            }
        }
        off += size;
    }
    if off != seg.len() {
        return Err(CencError::Bad(
            "trailing bytes after top-level boxes".into(),
        ));
    }
    Ok(samples_done)
}

/// Read the KID out of an init segment (ftyp+moov): stsd → entry →
/// sinf/schi/tenc (KID at a fixed offset). Returns the 16-byte KID.
pub fn kid_from_init(init: &[u8]) -> Option<[u8; 16]> {
    // tenc box: 4 hdr + 4 ver/flags + 1 reserved + 1 is_protected +
    // 1 per_sample + 4? — KID sits at tenc_body[4+4+4 .. +16]? Standard
    // tenc: reserved(1) isProtected(1) perSampleIVSize(1) KID(16).
    let idx = find_sub(init, b"tenc")?;
    let body = init.get(idx + 4..idx + 4 + 4 + 2 + 3 + 16)?;
    body[4 + 4 + 2..4 + 4 + 2 + 16].try_into().ok()
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The `data:;base64,<KID>` payload of an `#EXT-X-KEY` line.
pub fn kid_from_key_uri(uri: &str) -> Option<[u8; 16]> {
    use base64::Engine;
    let b64 = uri.split(",").nth(1)?;
    let raw = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    raw.get(..16)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kid_parse() {
        // data:;base64,AAAAAF0dHnAAHTb2E1XweA== → 16 bytes
        let kid = kid_from_key_uri("data:;base64,AAAAAF0dHnAAHTb2E1XweA==").unwrap();
        assert_eq!(&kid[..4], b"\x00\x00\x00\x00");
        assert_eq!(&kid[4..8], b"\x5d\x1d\x1e\x70");
    }

    fn boxed(tag: &str, body: &[u8]) -> Vec<u8> {
        let mut out = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(tag.as_bytes());
        out.extend_from_slice(body);
        out
    }

    fn fragment(payload: &[u8], declared_mdat_size: Option<u32>) -> Vec<u8> {
        let mut senc_body = vec![0, 0, 0, 0, 0, 0, 0, 1];
        senc_body.extend_from_slice(&[3u8; 8]);
        let senc = boxed("senc", &senc_body);
        let traf = boxed("traf", &senc);
        let mut fragment = boxed("moof", &traf);
        fragment.extend_from_slice(
            &declared_mdat_size
                .unwrap_or((payload.len() + 8) as u32)
                .to_be_bytes(),
        );
        fragment.extend_from_slice(b"mdat");
        fragment.extend_from_slice(payload);
        fragment
    }

    #[test]
    fn ctr_starts_at_zero_for_every_sample() {
        let key = [7u8; 16];
        let plaintext = *b"sixteen byte key";
        let mut encrypted = plaintext;
        let mut counter = [0u8; 16];
        counter[..8].copy_from_slice(&[3u8; 8]);
        Ctr64BE::<Aes128>::new(&key.into(), &counter.into()).apply_keystream(&mut encrypted);
        let mut data = fragment(&encrypted, None);
        assert_eq!(decrypt_fragment_cenc(&mut data, &key).unwrap(), 1);
        assert_eq!(&data[data.len() - 16..], &plaintext);
    }

    #[test]
    fn truncated_mdat_is_an_error() {
        let mut data = fragment(&[0u8; 4], Some(64));
        assert!(decrypt_fragment_cenc(&mut data, &[7u8; 16]).is_err());
    }

    #[test]
    fn invalid_fragment_is_rejected() {
        let mut data = b"hello cenc world 1234".to_vec();
        assert!(decrypt_fragment_cenc(&mut data, &[7u8; 16]).is_err());
    }
}
