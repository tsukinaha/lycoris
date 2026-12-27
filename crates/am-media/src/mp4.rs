//! Minimal ISO-BMFF (fMP4) reader/rewriter for FairPlay-encrypted Apple
//! Music media files.
//!
//! The download is a single file laid out as:
//! `ftyp | moov | (moof | mdat)*`
//! `moov` holds the (possibly duplicated) `stsd` entry with `sinf/frma` +
//! `schm` + `schi/tenc`; each `moof/traf` holds `tfhd`, `tfdt`, `senc`,
//! `saiz`/`saio` and `trun` sample tables pointing into the following
//! `mdat`.
//!
//! Decryption flow (mirrors zhaarey's Go implementation on mp4ff):
//! 1. parse the init segment; per encrypted track, rewrite the `enca`
//!    sample entry back to its clear format (drop `sinf`, rename to
//!    `frma`'s data format, e.g. `alac`), and if `stsd` carries two
//!    same-type entries keep only the first (sanitizeInit);
//! 2. per fragment: expand samples from `trun` + `trex` defaults,
//!    decrypt each sample's 16-byte-aligned prefix through the Temari
//!    template, strip encryption boxes (`senc`, `saiz`, `saio`,
//!    `sbgp` seam/seig), fix `trun.data_offset` for removed bytes;
//! 3. drop `pssh` boxes from `moof`.

use std::collections::BTreeMap;

#[derive(Debug, thiserror::Error)]
pub enum Mp4Error {
    #[error("bad mp4: {0}")]
    Bad(&'static str),
    #[error("truncated mp4 at offset {0}")]
    Truncated(u64),
    #[error("unsupported mp4: {0}")]
    Unsupported(String),
}

pub type BoxType = [u8; 4];

pub fn btype(s: &str) -> BoxType {
    let b = s.as_bytes();
    [b[0], b[1], b[2], b[3]]
}

pub fn tstr(t: &BoxType) -> String {
    t.iter().map(|c| *c as char).collect()
}

/// A raw box: type + absolute byte range in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawBox {
    pub start: u64,
    pub len: u64,
    pub kind: BoxType,
}

pub struct Reader<'a> {
    pub data: &'a [u8],
    pub pos: u64,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    pub fn u8(&mut self) -> Result<u8, Mp4Error> {
        let p = self.pos as usize;
        if p + 1 > self.data.len() {
            return Err(Mp4Error::Truncated(self.pos));
        }
        self.pos += 1;
        Ok(self.data[p])
    }

    pub fn u16(&mut self) -> Result<u16, Mp4Error> {
        Ok(((self.u8()? as u16) << 8) | self.u8()? as u16)
    }

    pub fn i16(&mut self) -> Result<i16, Mp4Error> {
        Ok(self.u16()? as i16)
    }

    pub fn u24(&mut self) -> Result<u32, Mp4Error> {
        Ok(((self.u16()? as u32) << 8) | self.u8()? as u32)
    }

    pub fn u32(&mut self) -> Result<u32, Mp4Error> {
        Ok(((self.u16()? as u32) << 16) | self.u16()? as u32)
    }

    pub fn i32(&mut self) -> Result<i32, Mp4Error> {
        Ok(self.u32()? as i32)
    }

    pub fn u64(&mut self) -> Result<u64, Mp4Error> {
        Ok(((self.u32()? as u64) << 32) | self.u32()? as u64)
    }

    pub fn skip(&mut self, n: u64) -> Result<(), Mp4Error> {
        self.pos = self
            .pos
            .checked_add(n)
            .ok_or(Mp4Error::Bad("offset overflow"))?;
        if self.pos > self.data.len() as u64 {
            return Err(Mp4Error::Truncated(self.pos));
        }
        Ok(())
    }

    pub fn seek(&mut self, to: u64) -> Result<(), Mp4Error> {
        if to > self.data.len() as u64 {
            return Err(Mp4Error::Truncated(to));
        }
        self.pos = to;
        Ok(())
    }

    pub fn eof(&self) -> bool {
        self.pos >= self.data.len() as u64
    }
}

/// Walk top-level (or same-level) boxes in `data`.
pub fn walk_boxes(data: &[u8]) -> Result<Vec<RawBox>, Mp4Error> {
    walk_range(data, 0, data.len() as u64)
}

fn walk_range(data: &[u8], rel_start: u64, rel_end: u64) -> Result<Vec<RawBox>, Mp4Error> {
    let mut out = Vec::new();
    let mut pos = rel_start;
    while pos + 8 <= rel_end {
        let base = pos as usize;
        let len32 =
            u32::from_be_bytes([data[base], data[base + 1], data[base + 2], data[base + 3]]);
        let kind = [
            data[base + 4],
            data[base + 5],
            data[base + 6],
            data[base + 7],
        ];
        let len = if len32 == 1 {
            if pos + 16 > rel_end {
                return Err(Mp4Error::Bad("large box length out of range"));
            }
            let b = base + 8;
            u64::from_be_bytes([
                data[b],
                data[b + 1],
                data[b + 2],
                data[b + 3],
                data[b + 4],
                data[b + 5],
                data[b + 6],
                data[b + 7],
            ])
        } else if len32 == 0 {
            rel_end - pos
        } else {
            len32 as u64
        };
        if len < 8 || pos.saturating_add(len) > rel_end {
            return Err(Mp4Error::Bad("box length out of range"));
        }
        out.push(RawBox {
            start: pos,
            len,
            kind,
        });
        pos += len;
    }
    if pos != rel_end {
        return Err(Mp4Error::Bad("trailing garbage"));
    }
    Ok(out)
}

/// Body slice of a box relative to its enclosing buffer.
fn body<'a>(data: &'a [u8], b: &RawBox) -> &'a [u8] {
    &data[(b.start + 8) as usize..(b.start + b.len) as usize]
}

/// Locate a nested box path under `data`, returning its byte range
/// relative to `data`.  Container descent skips the fixed header that
/// precedes children: fullbox ver/flags for `stsd`, the sample-entry
/// fixed fields for entries like `enca`.
fn find_path(data: &[u8], path: &[&str]) -> Result<Option<(usize, usize)>, Mp4Error> {
    let mut offset = 0usize; // origin of `cur` within `data`
    let mut cur = data;
    for (depth, name) in path.iter().enumerate() {
        let want = btype(name);
        let boxes = walk_boxes(cur)?;
        let Some(b) = boxes.iter().find(|b| b.kind == want) else {
            return Ok(None);
        };
        if depth == path.len() - 1 {
            return Ok(Some((
                offset + b.start as usize,
                offset + b.start as usize + b.len as usize,
            )));
        }
        // Fixed bytes before this container's children.
        let fixed = fixed_header_len(name);
        let abs_child_start = offset + b.start as usize + 8 + fixed;
        let abs_end = offset + b.start as usize + b.len as usize;
        if abs_end > data.len() || abs_child_start > abs_end {
            return Err(Mp4Error::Bad("container shorter than fixed header"));
        }
        offset = abs_child_start;
        cur = &data[offset..abs_end];
    }
    Ok(None)
}

/// Fixed-field bytes that precede the child boxes of a container, by
/// container name in a lookup path.
fn fixed_header_len(name: &str) -> usize {
    match name {
        "stsd" => 8,                             // fullbox ver/flags + entry_count
        "enca" | "alac" | "mp4a" | "ec-3" => 28, // sample entry 8 + audio 20
        _ => 0,
    }
}

/// `tenc` (track encryption configuration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tenc {
    pub default_crypt_byte_block: u8,
    pub default_skip_byte_block: u8,
    pub default_per_sample_iv_size: u8,
    pub default_kid: [u8; 16],
    /// `tenc` version ≥ 1 with `iv_size == 0` carries a 16-byte
    /// *constant* IV after the KID (CENC §9.6). Apple's FairPlay
    /// SAMPLE-AES `cbcs` audio (the lossless `enhancedHls` grades)
    /// uses exactly this form; every sample decrypts with the same
    /// IV under the licensed key.
    pub constant_iv: Option<[u8; 16]>,
}

/// Per-track decryption info from the init segment.
#[derive(Debug, Clone)]
pub struct TrackDecryptInfo {
    pub track_id: u32,
    pub scheme_type: String,
    /// Original (clear) format name from `sinf/frma`, e.g. "alac".
    pub original_format: String,
    pub tenc: Option<Tenc>,
}

fn parse_tenc_body(body: &[u8]) -> Result<Tenc, Mp4Error> {
    // fullbox ver/flags (4) | reserved (1) | crypt<<4|skip (1) |
    // iv_size (1) | kid (16) [ | const IV (16) when ver ≥ 1 and
    // iv_size == 0 ]
    let mut r = Reader::new(body);
    let ver_flags = r.u32()?;
    let ver = (ver_flags >> 24) as u8;
    let _reserved = r.u8()?;
    let crypt_skip = r.u8()?;
    let iv_size = r.u8()?;
    let mut kid = [0u8; 16];
    for b in &mut kid {
        *b = r.u8()?;
    }
    let constant_iv = if ver >= 1 && iv_size == 0 && body.len() >= 39 {
        let mut iv = [0u8; 16];
        for b in &mut iv {
            *b = r.u8()?;
        }
        Some(iv)
    } else {
        None
    };
    Ok(Tenc {
        default_crypt_byte_block: crypt_skip >> 4,
        default_skip_byte_block: crypt_skip & 0xf,
        default_per_sample_iv_size: iv_size,
        default_kid: kid,
        constant_iv,
    })
}

/// Parse the init segment (`ftyp` + `moov`): per-track decrypt info.
pub fn parse_init(data: &[u8]) -> Result<Vec<TrackDecryptInfo>, Mp4Error> {
    let boxes = walk_boxes(data)?;
    let moov = boxes
        .iter()
        .find(|b| b.kind == btype("moov"))
        .ok_or(Mp4Error::Bad("no moov in init segment"))?;
    let moov_body = body(data, moov);
    let mut tracks = Vec::new();
    for b in walk_boxes(moov_body)? {
        if b.kind == btype("trak") {
            if let Some(info) = parse_trak(body(moov_body, &b))? {
                tracks.push(info);
            }
        }
    }
    Ok(tracks)
}

fn parse_trak(trak: &[u8]) -> Result<Option<TrackDecryptInfo>, Mp4Error> {
    let boxes = walk_boxes(trak)?;
    let mut track_id = None;
    for b in &boxes {
        if b.kind == btype("tkhd") {
            let mut r = Reader::new(body(trak, b));
            let version = r.u8()?;
            r.skip(3)?; // flags
            if version == 1 {
                r.skip(16)?;
            } else {
                r.skip(8)?; // creation + modification
            }
            track_id = Some(r.u32()?);
        }
    }
    let track_id = track_id.ok_or(Mp4Error::Bad("trak without tkhd"))?;

    let Some((s, e)) = find_path(trak, &["mdia", "minf", "stbl", "stsd"])? else {
        return Ok(None);
    };
    let stsd = &trak[s..e];
    let mut scheme = None;
    let mut original_format = None;
    let mut tenc = None;

    // stsd layout: header(8) | ver/flags(4) | entry_count(4) | entries
    if stsd.len() < 16 {
        return Err(Mp4Error::Bad("stsd short"));
    }
    let entries_region = &stsd[16..];
    for en in walk_boxes(entries_region)? {
        if en.kind != btype("enca") {
            continue;
        }
        let enca = &entries_region[en.start as usize..(en.start + en.len) as usize];
        if enca.len() < 36 {
            return Err(Mp4Error::Bad("enca short"));
        }
        // Sample entry children start after header(8) + fixed fields(28).
        let inner = walk_boxes(&enca[36..])?;
        let sinf = inner
            .iter()
            .find(|c| c.kind == btype("sinf"))
            .ok_or(Mp4Error::Bad("enca without sinf"))?;
        let sinf_body =
            &enca[(36 + sinf.start as usize + 8)..(36 + (sinf.start + sinf.len) as usize)];
        for c in walk_boxes(sinf_body)? {
            match &c.kind {
                k if *k == btype("frma") => {
                    let f = &sinf_body[(c.start + 8) as usize..];
                    let format = f.get(..4).ok_or(Mp4Error::Bad("frma short"))?;
                    original_format = Some(format.iter().map(|b| *b as char).collect());
                }
                k if *k == btype("schm") => {
                    let b = &sinf_body[(c.start + 8) as usize..(c.start + c.len) as usize];
                    let name = b.get(4..8).ok_or(Mp4Error::Bad("schm short"))?;
                    scheme = Some(name.iter().map(|c| *c as char).collect());
                }
                k if *k == btype("schi") => {
                    let schi = &sinf_body[(c.start + 8) as usize..(c.start + c.len) as usize];
                    for t in walk_boxes(schi)? {
                        if t.kind == btype("tenc") {
                            let body = &schi[(t.start + 8) as usize..(t.start + t.len) as usize];
                            tenc = Some(parse_tenc_body(body)?);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if scheme.is_none() {
        // Plain (unencrypted) track.
        return Ok(Some(TrackDecryptInfo {
            track_id,
            scheme_type: String::new(),
            original_format: String::new(),
            tenc: None,
        }));
    }
    Ok(Some(TrackDecryptInfo {
        track_id,
        scheme_type: scheme.unwrap_or_default(),
        original_format: original_format.unwrap_or_default(),
        tenc,
    }))
}

/// Trex defaults per track: (duration, size, flags).
pub type TrexDefaults = BTreeMap<u32, (u32, u32, u32)>;

pub fn parse_trex(data: &[u8]) -> Result<TrexDefaults, Mp4Error> {
    let boxes = walk_boxes(data)?;
    let moov = boxes
        .iter()
        .find(|b| b.kind == btype("moov"))
        .ok_or(Mp4Error::Bad("no moov"))?;
    let moov_body = body(data, moov);
    let mut out = BTreeMap::new();
    for b in walk_boxes(moov_body)? {
        if b.kind == btype("mvex") {
            let mvex_body = body(moov_body, &b);
            for t in walk_boxes(mvex_body)? {
                if t.kind == btype("trex") {
                    let mut r = Reader::new(body(mvex_body, &t));
                    let _vf = r.u32()?;
                    let track_id = r.u32()?;
                    let dur = r.u32()?;
                    let size = r.u32()?;
                    let flags = r.u32()?;
                    out.insert(track_id, (dur, size, flags));
                }
            }
        }
    }
    Ok(out)
}

/// Expanded sample entry for one fragment.
#[derive(Debug, Clone)]
pub struct SampleEntry {
    /// Absolute file offset of sample data.
    pub offset: u64,
    pub size: u32,
}

/// Parsed fragment (moof + following mdat).
#[derive(Debug, Clone)]
pub struct Fragment {
    pub raw: RawBox,
    pub mdat: RawBox,
    pub track_id: u32,
    pub samples: Vec<SampleEntry>,
    /// `tfdt` base media decode time (track timescale ticks) when present.
    /// Streaming callers use it to stamp buffer PTS.
    pub base_media_time: Option<u64>,
}

pub fn parse_fragment(
    file: &[u8],
    moof: &RawBox,
    trex: &TrexDefaults,
) -> Result<Fragment, Mp4Error> {
    let moof_body = body(file, moof);
    let boxes = walk_boxes(moof_body)?;
    let traf = boxes
        .iter()
        .find(|b| b.kind == btype("traf"))
        .ok_or(Mp4Error::Bad("moof without traf"))?;
    let traf_body = body(moof_body, traf);
    let inner = walk_boxes(traf_body)?;
    let mut track_id = 0u32;
    let mut base_data_offset: Option<u64> = None;
    let mut default_duration = 0u32;
    let mut default_size = 0u32;
    let mut default_flags = 0u32;
    let mut base_media_time: Option<u64> = None;

    for b in &inner {
        if b.kind == btype("tfhd") {
            let mut r = Reader::new(body(traf_body, b));
            let _ver = r.u8()?;
            let flags = r.u24()?;
            track_id = r.u32()?;
            let (d0, s0, _f0) = trex.get(&track_id).copied().unwrap_or((0, 0, 0));
            default_duration = d0;
            default_size = s0;
            if flags & 0x1 != 0 {
                base_data_offset = Some(r.u64()?);
            }
            if flags & 0x2 != 0 {
                // sample_description_index (1-based stsd entry reference;
                // Apple fragments alternate between the two identical
                // entries).  Consumed, not used: offsets derive from
                // trun.data_offset.
                let _sdi = r.u32()?;
            }
            if flags & 0x8 != 0 {
                default_duration = r.u32()?;
            }
            if flags & 0x10 != 0 {
                default_size = r.u32()?;
            }
            if flags & 0x20 != 0 {
                default_flags = r.u32()?;
            }
        } else if b.kind == btype("tfdt") {
            // ISO 14496-12 §8.8.12: v0 = 32-bit, v1 = 64-bit base media
            // decode time (track timescale).
            let mut r = Reader::new(body(traf_body, b));
            let ver = r.u8()?;
            let _flags = r.u24()?;
            base_media_time = Some(if ver == 1 { r.u64()? } else { r.u32()? as u64 });
        }
    }

    // Expand trun sample tables.
    // trun flags (ISO 14496-12 §8.8.8): 0x1 data-offset, 0x4 first-sample-
    // flags, 0x100 duration, 0x200 size, 0x400 flags, 0x800 cts.
    let mut samples = Vec::new();
    let mut cursor: Option<u64> = None;
    for b in &inner {
        if b.kind != btype("trun") {
            continue;
        }
        let mut r = Reader::new(body(traf_body, b));
        let _ver = r.u8()?;
        let flags = r.u24()?;
        let sample_count = r.u32()?;
        if flags & 0x1 != 0 {
            // data_offset precedes first_sample_flags when both are present.
            let off = r.i32()?;
            cursor = Some((moof.start as i64 + off as i64).max(0) as u64);
        }
        if flags & 0x4 != 0 {
            let _first_flags = r.u32()?;
        }
        let start = cursor
            .or(base_data_offset)
            // Default base: the mdat payload that follows this moof.
            .unwrap_or(moof.start + moof.len + 8);
        cursor = Some(start);
        for _ in 0..sample_count {
            let _dur = if flags & 0x100 != 0 {
                r.u32()?
            } else {
                default_duration
            };
            let size = if flags & 0x200 != 0 {
                r.u32()?
            } else {
                default_size
            };
            let _flg = if flags & 0x400 != 0 {
                r.u32()?
            } else {
                default_flags
            };
            let _cts = if flags & 0x800 != 0 { r.i32()? } else { 0 };
            samples.push(SampleEntry {
                offset: cursor.unwrap(),
                size,
            });
            *cursor.as_mut().unwrap() += size as u64;
        }
    }
    let final_cursor = cursor;

    let mdat = walk_boxes(file)?
        .into_iter()
        .find(|b| b.start == moof.start + moof.len && b.kind == btype("mdat"))
        .ok_or(Mp4Error::Bad("no mdat after moof"))?;
    let _ = final_cursor;
    Ok(Fragment {
        raw: *moof,
        mdat,
        track_id,
        samples,
        base_media_time,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn box32(kind: &str, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(8 + payload.len());
        v.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        v.extend_from_slice(kind.as_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn full_box(kind: &str, version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
        let mut body = vec![version];
        body.extend_from_slice(&flags.to_be_bytes()[1..4]);
        body.extend_from_slice(payload);
        box32(kind, &body)
    }

    /// Build a realistic init segment:
    /// ftyp | moov( trak( tkhd(v0) mdia( minf( stbl( stsd( enca( sinf ) ) ) ) ) ) mvex( trex ) )
    fn synth_init() -> Vec<u8> {
        let ftyp = box32("ftyp", b"isom\x00\x00\x02\x00isomiso2");

        // tkhd v0: ver/flags(4) creation(4) mod(4) track_id(4) reserved(4)
        // duration(4) reserved(8) layer(2) altgroup(2) volume(2) reserved(2)
        // matrix(36) width(4) height(4)
        let mut tkhd_body = Vec::new();
        tkhd_body.extend_from_slice(&[0, 0, 0, 3]); // ver=0 flags=3
        tkhd_body.extend_from_slice(&[0; 8]); // creation+mod
        tkhd_body.extend_from_slice(&1u32.to_be_bytes()); // track_id
        tkhd_body.extend_from_slice(&[0; 4]); // reserved
        tkhd_body.extend_from_slice(&[0; 4]); // duration
        tkhd_body.extend_from_slice(&[0; 8]);
        tkhd_body.extend_from_slice(&[0; 2]); // layer
        tkhd_body.extend_from_slice(&[0; 2]); // alt group
        tkhd_body.extend_from_slice(&[0; 2]); // volume
        tkhd_body.extend_from_slice(&[0; 2]);
        tkhd_body.extend_from_slice(&[0; 36]); // matrix
        tkhd_body.extend_from_slice(&[0; 8]);
        let tkhd = box32("tkhd", &tkhd_body);

        // tenc: reserved(1)=0, crypt_skip(1)=0x10? Apple uses full-sample
        // (no pattern) → crypt=0 skip=0 per Go ref (they reject pattern),
        // IV size 16, zero kid.
        let mut tenc_body = vec![0u8, 0x00, 0x10];
        tenc_body.extend_from_slice(&[0u8; 16]);
        let tenc = full_box("tenc", 0, 0, &tenc_body);
        let schi = box32("schi", &tenc);
        let schm = full_box("schm", 0, 0, b"cbcs");
        let frma = box32("frma", b"alac");
        let sinf = box32("sinf", &[frma, schm, schi].concat());

        // enca sample entry (ISO 14496-12 §8.5.2 + §12.2.3): generic 8
        // (reserved 6 + data_ref_index 2) + audio 20 (QT ver/rev/vendor 8,
        // channelcount 2, samplesize 2, compression 2, packet 2, rate 4).
        let mut enca_body = vec![0u8; 6];
        enca_body.extend_from_slice(&1u16.to_be_bytes()); // data_ref_index
        enca_body.extend_from_slice(&[0u8; 8]); // QT version/revision/vendor
        enca_body.extend_from_slice(&2u16.to_be_bytes()); // channelcount
        enca_body.extend_from_slice(&16u16.to_be_bytes()); // samplesize
        enca_body.extend_from_slice(&[0u8; 2]); // compression_id
        enca_body.extend_from_slice(&[0u8; 2]); // packet size
        enca_body.extend_from_slice(&44100u32.to_be_bytes()[0..4]); // rate 16.16
        enca_body.extend_from_slice(&sinf);
        let enca = box32("enca", &enca_body);

        let mut stsd_body = vec![0u8, 0, 0, 0]; // fullbox ver/flags
        stsd_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count
        stsd_body.extend_from_slice(&enca);
        let stsd = box32("stsd", &stsd_body);

        let stbl = box32("stbl", &stsd);
        let minf = box32("minf", &stbl);
        let mdia = box32("mdia", &minf);
        let trak = box32("trak", &[tkhd, mdia].concat());

        let trex_payload = 1u32
            .to_be_bytes()
            .iter()
            .chain(&1024u32.to_be_bytes())
            .chain(&1024u32.to_be_bytes())
            .chain(&0u32.to_be_bytes())
            .cloned()
            .collect::<Vec<u8>>();
        let trex = full_box("trex", 0, 0, &trex_payload);
        let mvex = box32("mvex", &trex);
        let moov = box32("moov", &[trak, mvex].concat());
        [ftyp, moov].concat()
    }

    #[test]
    fn init_parse_finds_tenc_and_format() {
        let init = synth_init();
        let infos = parse_init(&init).unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].track_id, 1);
        assert_eq!(infos[0].scheme_type, "cbcs");
        assert_eq!(infos[0].original_format, "alac");
        let tenc = infos[0].tenc.as_ref().unwrap();
        assert_eq!(tenc.default_per_sample_iv_size, 0x10);
        assert_eq!(tenc.default_crypt_byte_block, 0);
        assert_eq!(tenc.default_skip_byte_block, 0);
    }

    #[test]
    fn trex_defaults() {
        let init = synth_init();
        let trex = parse_trex(&init).unwrap();
        assert_eq!(trex.get(&1), Some(&(1024, 1024, 0)));
    }

    #[test]
    fn fragment_parse_offsets() {
        // init | moof(traf(tfhd+trun with 2 sample sizes)) | mdat(8 bytes)
        let init = synth_init();
        // trun flags 0x200: data_offset present (signed i32).
        // Build moof first to know its start, then set data_offset.
        let mdat = box32("mdat", &[0xAAu8; 8]);
        let tfhd = full_box("tfhd", 0, 0, &1u32.to_be_bytes());
        let mk_moof = |data_offset: i32| -> Vec<u8> {
            let trun_payload = {
                let mut p = Vec::new();
                p.extend_from_slice(&2u32.to_be_bytes()); // sample count
                p.extend_from_slice(&data_offset.to_be_bytes()); // 0x1 offset
                p.extend_from_slice(&4u32.to_be_bytes()); // size 1 (0x200)
                p.extend_from_slice(&4u32.to_be_bytes()); // size 2
                p
            };
            let trun = full_box("trun", 0, 0x201, &trun_payload);
            let traf = box32("traf", &[tfhd.clone(), trun].concat());
            box32("moof", &traf)
        };
        let moof_len = mk_moof(0).len() as u64;
        // data_offset is moof-relative: samples start at mdat payload.
        let data_offset = (moof_len + 8) as i32;
        let moof = mk_moof(data_offset);

        let file = [init.clone(), moof.clone(), mdat].concat();
        let top = walk_boxes(&file).unwrap();
        let moof_box = top.iter().find(|b| b.kind == btype("moof")).unwrap();
        let trex = parse_trex(&file).unwrap();
        let frag = parse_fragment(&file, moof_box, &trex).unwrap();
        assert_eq!(frag.track_id, 1);
        assert_eq!(frag.samples.len(), 2);
        assert_eq!(frag.samples[0].size, 4);
        assert_eq!(frag.samples[1].size, 4);
        let mdat_payload_start = frag.mdat.start + 8;
        assert_eq!(frag.samples[0].offset, mdat_payload_start);
        assert_eq!(frag.samples[1].offset, mdat_payload_start + 4);
        assert_eq!(frag.mdat.len, 8 + 8);
    }

    #[test]
    fn trun_reads_data_offset_before_first_sample_flags() {
        let init = synth_init();
        let tfhd = full_box("tfhd", 0, 0, &1u32.to_be_bytes());
        let make_moof = |data_offset: i32| {
            let mut payload = Vec::new();
            payload.extend_from_slice(&1u32.to_be_bytes());
            payload.extend_from_slice(&data_offset.to_be_bytes());
            payload.extend_from_slice(&0x0200_0000u32.to_be_bytes());
            payload.extend_from_slice(&4u32.to_be_bytes());
            let trun = full_box("trun", 0, 0x205, &payload);
            let traf = box32("traf", &[tfhd.clone(), trun].concat());
            box32("moof", &traf)
        };
        let data_offset = (make_moof(0).len() + 8) as i32;
        let file = [init, make_moof(data_offset), box32("mdat", &[7u8; 4])].concat();
        let top = walk_boxes(&file).unwrap();
        let trex = parse_trex(&file).unwrap();
        let moof = top.iter().find(|b| b.kind == btype("moof")).unwrap();
        let fragment = parse_fragment(&file, moof, &trex).unwrap();
        assert_eq!(fragment.samples[0].offset, fragment.mdat.start + 8);
    }

    #[test]
    fn short_sample_entry_boxes_are_errors() {
        fn trak(stsd: Vec<u8>) -> Vec<u8> {
            let tkhd = full_box("tkhd", 0, 0, &[0u8; 12]);
            let stbl = box32("stbl", &stsd);
            let minf = box32("minf", &stbl);
            let mdia = box32("mdia", &minf);
            box32("trak", &[tkhd, mdia].concat())
        }
        let stsd = |entry: Vec<u8>| {
            let mut payload = vec![0u8; 8];
            payload.extend(entry);
            box32("stsd", &payload)
        };
        assert!(parse_trak(&trak(box32("stsd", &[0u8; 4]))).is_err());
        assert!(parse_trak(&trak(stsd(box32("enca", &[])))).is_err());

        let frma = box32("frma", &[]);
        let sinf = box32("sinf", &frma);
        let enca = box32("enca", &[vec![0u8; 28], sinf].concat());
        assert!(parse_trak(&trak(stsd(enca))).is_err());

        let schm = box32("schm", &[0u8; 4]);
        let sinf = box32("sinf", &schm);
        let enca = box32("enca", &[vec![0u8; 28], sinf].concat());
        assert!(parse_trak(&trak(stsd(enca))).is_err());
    }

    #[test]
    fn walk_rejects_garbage() {
        assert!(walk_boxes(&[0, 0, 0, 99]).is_err());
        let bad = [0u8, 0, 0, 40, b'm', b'o', b'o', b'v']; // len beyond eof
        assert!(walk_boxes(&bad).is_err());
    }

    #[test]
    fn multiple_fragments_parse() {
        let init = synth_init();
        let mk_moof = |samples: u32| -> Vec<u8> {
            let tfhd = full_box("tfhd", 0, 0, &1u32.to_be_bytes());
            let mut trun_payload = Vec::new();
            trun_payload.extend_from_slice(&samples.to_be_bytes());
            for _ in 0..samples {
                trun_payload.extend_from_slice(&4u32.to_be_bytes());
            }
            // Sizes present (0x200), no data_offset: default base is the
            // mdat that follows the moof.
            let trun = full_box("trun", 0, 0x200, &trun_payload);
            let traf = box32("traf", &[tfhd, trun].concat());
            box32("moof", &traf)
        };
        let moof1 = mk_moof(2);
        let mdat1 = box32("mdat", &[0x11u8; 8]);
        let moof2 = mk_moof(3);
        let mdat2 = box32("mdat", &[0x22u8; 12]);
        let file = [init, moof1, mdat1, moof2, mdat2].concat();

        let top = walk_boxes(&file).unwrap();
        let trex = parse_trex(&file).unwrap();
        let moofs: Vec<_> = top.iter().filter(|b| b.kind == btype("moof")).collect();
        assert_eq!(moofs.len(), 2);
        let f1 = parse_fragment(&file, moofs[0], &trex).unwrap();
        assert_eq!(f1.samples.len(), 2);
        assert_eq!(f1.mdat.len, 8 + 8);
        let f2 = parse_fragment(&file, moofs[1], &trex).unwrap();
        assert_eq!(f2.samples.len(), 3);
        assert_eq!(f2.mdat.len, 8 + 12);
        // Default base (no tfhd base_data_offset, no trun offset) = mdat start.
        assert_eq!(f1.samples[0].offset, f1.mdat.start + 8);
        assert_eq!(f2.samples[0].offset, f2.mdat.start + 8);
    }
}
