//! Sample decryption + whole-file pipeline: download → decrypt → cache.

pub mod hls;
pub mod mp4;

use std::io::Read;
use std::path::{Path, PathBuf};

use mp4::{
    btype, parse_fragment, parse_init, parse_trex, walk_boxes, Fragment, Mp4Error, RawBox,
    TrackDecryptInfo, TrexDefaults,
};
use temari::rounds::{decrypt as tm_decrypt, Template};

#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    #[error("mp4: {0}")]
    Mp4(#[from] Mp4Error),
    #[error("download failed: {0}")]
    Download(String),
    #[error("no encrypted track in init segment")]
    NotEncrypted,
    #[error("missing capture data for decryption template")]
    NoCapture,
    #[error("no decryption template for fragment {0}")]
    NoTemplate(usize),
    #[error("template build failed: {0}")]
    Template(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DecryptStats {
    pub samples: u64,
    pub bytes: u64,
}

/// Decrypt an in-memory encrypted m4a (fMP4) in place and produce a clean,
/// playable file.
///
/// Pipeline (mirrors zhaarey Go + mp4ff semantics):
/// 1. decrypt every sample of the encrypted track in place (Temari round
///    chain over the 16-byte-aligned prefix, tail passes through);
/// 2. rebuild the container into a fresh buffer:
///    - `moov`: restore the `enca` sample entry to its clear format (drop
///      `sinf`, rename to the `frma` data format e.g. `alac`); when stsd
///      has multiple same-codec entries deduplicate to 1 and normalize
///      `trex.default_sample_description_index` to 1 (required by Symphonia's
///      `isomp4` demuxer, which rejects `stsd` with `entry_count > 1`); drop
///      `sbgp`/`sgpd` with grouping type `seam`/`seig`; drop moov-level `pssh`;
///    - each `moof`: drop `senc` (incl. uuid-wrapped), `saiz`, `saio`,
///      `sbgp`(seam|seig), `pssh`; normalize `tfhd.sample_description_index`
///      to 1; re-encode `traf` with `trun.data_offset` adjusted by the bytes
///      removed;
///    - drop top-level `pssh`.
///
/// The rewrite replaces the buffer wholesale — no offset arithmetic on a
/// mutated file.
pub fn decrypt_file(data: &mut Vec<u8>, tmpl: &Template) -> Result<DecryptStats, MediaError> {
    decrypt_file_multi(data, |_, _| Some(tmpl.clone()))
}

/// Whole-file decrypt with per-fragment template switching.
///
/// Apple's playlists switch `#EXT-X-KEY` after the first fragment: the
/// first fragment is covered by the shared prefetch key (P000000000), the
/// rest by the per-track key.  A single template therefore cannot decrypt
/// a whole track — `chooser(fragment_index, fragment)` picks the template
/// per fragment (index counts *encrypted-track* fragments from 0).
pub fn decrypt_file_multi(
    data: &mut Vec<u8>,
    mut chooser: impl FnMut(usize, &Fragment) -> Option<Template>,
) -> Result<DecryptStats, MediaError> {
    let tracks = parse_init(data)?;
    let Some(track) = tracks
        .iter()
        .find(|t| t.scheme_type == "cbcs" || t.scheme_type == "cenc")
        .cloned()
    else {
        return Err(MediaError::NotEncrypted);
    };
    if track.tenc.is_none() {
        return Err(MediaError::NotEncrypted);
    }

    // Phase 1: sample decryption (offsets all against original layout).
    let trex = parse_trex(data)?;
    let mut stats = DecryptStats::default();
    let top = walk_boxes(data)?;
    let mut frag_index = 0usize;
    for moof in top.iter().filter(|b| b.kind == btype("moof")) {
        let frag = parse_fragment(data, moof, &trex)?;
        if frag.track_id != track.track_id {
            continue;
        }
        let Some(tmpl) = chooser(frag_index, &frag) else {
            return Err(MediaError::NoTemplate(frag_index));
        };
        decrypt_samples(data, &frag, &tmpl, &mut stats)?;
        frag_index += 1;
    }

    // Phase 2: container rewrite.
    let rewritten = rewrite_container(data, &track)?;
    *data = rewritten;
    Ok(stats)
}

// ---------------------------------------------------------------------------
// Streaming: init-segment rewrite + per-fragment decrypt/rewrite
// ---------------------------------------------------------------------------

/// Rewrite an init segment (ftyp+moov) into its clear form.  Streaming
/// entry point: call once, feed the result to the demuxer first.
pub fn rewrite_init_segment(init: &[u8]) -> Result<Vec<u8>, MediaError> {
    let tracks = parse_init(init)?;
    let Some(track) = tracks
        .iter()
        .find(|t| t.scheme_type == "cbcs" || t.scheme_type == "cenc")
        .cloned()
    else {
        return Err(MediaError::NotEncrypted);
    };
    if track.tenc.is_none() {
        return Err(MediaError::NotEncrypted);
    }
    rewrite_container(init, &track)
}

/// Decrypt and rewrite one media fragment (moof+mdat) in place for
/// streaming: sample decryption with `tmpl`, then strip the encryption
/// boxes and fix trun.data_offset.  `trex` comes from the init segment.
/// Streaming entry point: call per downloaded segment, in order.
///
/// Returns the fragment's `tfdt` base media time (track timescale ticks)
/// alongside the stats so callers can stamp buffer PTS; `None` when the
/// fragment carries no `tfdt` (callers fall back to accumulating durations).
pub fn decrypt_fragment(
    seg: &mut [u8],
    tmpl: &Template,
    trex: &TrexDefaults,
    track_id: u32,
) -> Result<(DecryptStats, Option<u64>), MediaError> {
    let mut stats = DecryptStats::default();
    let mut base_media_time = None;
    let top = walk_boxes(seg)?;
    for moof in top.iter().filter(|b| b.kind == btype("moof")) {
        let frag = parse_fragment(seg, moof, trex)?;
        if frag.track_id != track_id {
            continue;
        }
        if base_media_time.is_none() {
            base_media_time = frag.base_media_time;
        }
        decrypt_samples(seg, &frag, tmpl, &mut stats)?;
    }
    rewrite_fragments_in_place(seg, &top)?;
    Ok((stats, base_media_time))
}

/// Decrypt and rewrite one FairPlay `cbcs` fragment (moof+mdat) in place
/// for streaming. Each sample's 16-byte-aligned prefix is decrypted with
/// AES-128-CBC, resetting to the CKC content IV for every sample; a
/// partial trailing block passes through unchanged. The container
/// rewrite matches the CENC path (drops senc/saiz/saio/pssh and fixes
/// `trun.data_offset`).
pub fn decrypt_fragment_fairplay(
    seg: &mut [u8],
    key: &[u8; 16],
    iv: &[u8; 16],
    trex: &TrexDefaults,
    track_id: u32,
) -> Result<(DecryptStats, Option<u64>), MediaError> {
    let mut stats = DecryptStats::default();
    let mut base_media_time = None;
    let top = walk_boxes(seg)?;
    for moof in top.iter().filter(|b| b.kind == btype("moof")) {
        let frag = parse_fragment(seg, moof, trex)?;
        if frag.track_id != track_id {
            continue;
        }
        if base_media_time.is_none() {
            base_media_time = frag.base_media_time;
        }
        let payload_start = frag.mdat.start + 8;
        let payload_end = frag.mdat.start + frag.mdat.len;
        for s in &frag.samples {
            if s.size == 0 {
                continue;
            }
            let end = s.offset + s.size as u64;
            if s.offset < payload_start || end > payload_end {
                return Err(MediaError::Mp4(Mp4Error::Bad("sample outside mdat")));
            }
            let sample = &mut seg[s.offset as usize..end as usize];
            let aligned = sample.len() & !15;
            decrypt_cbc_blocks(&mut sample[..aligned], key, iv);
            stats.samples += 1;
            stats.bytes += s.size as u64;
        }
    }
    rewrite_fragments_in_place(seg, &top)?;
    Ok((stats, base_media_time))
}

fn decrypt_cbc_blocks(data: &mut [u8], key: &[u8; 16], iv: &[u8; 16]) {
    use aes::cipher::{BlockDecryptMut, KeyIvInit};
    type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

    let mut dec = Aes128CbcDec::new(key.into(), iv.into());
    for chunk in data.as_chunks_mut::<16>().0 {
        let block = aes::cipher::generic_array::GenericArray::from_mut_slice(chunk);
        dec.decrypt_block_mut(block);
    }
}

/// Rewrite the fragment boxes in place: media segments carry no moov, so
/// only moof rewriting applies.
fn rewrite_fragments_in_place(seg: &mut [u8], top: &[RawBox]) -> Result<(), MediaError> {
    let mut out = Vec::with_capacity(seg.len());
    for b in top {
        match &b.kind {
            k if *k == btype("moof") => reencode_moof(seg, b, &mut out)?,
            k if *k == btype("pssh") => {}
            _ => out.extend_from_slice(slice_of(seg, b)),
        }
    }
    // The rewrite only removes bytes, so `out` never exceeds `seg.len()`;
    // pad with the original tail in case a future rewrite grows it.
    let n = out.len().min(seg.len());
    seg[..n].copy_from_slice(&out);
    if out.len() < seg.len() {
        // zero-fill the slack (callers treat the first n bytes as the segment)
        for b in &mut seg[n..] {
            *b = 0;
        }
    }
    Ok(())
}

/// Read the track defaults (trex) and the encrypted track's id from an
/// init segment; streaming callers pass these to [`decrypt_fragment`].
pub fn init_stream_context(
    init: &[u8],
) -> Result<(TrexDefaults, u32, TrackDecryptInfo), MediaError> {
    let trex = parse_trex(init)?;
    let tracks = parse_init(init)?;
    let track = tracks
        .into_iter()
        .find(|t| t.scheme_type == "cbcs" || t.scheme_type == "cenc")
        .ok_or(MediaError::NotEncrypted)?;
    if track.tenc.is_none() {
        return Err(MediaError::NotEncrypted);
    }
    Ok((trex, track.track_id, track))
}

fn decrypt_samples(
    data: &mut [u8],
    frag: &Fragment,
    tmpl: &Template,
    stats: &mut DecryptStats,
) -> Result<(), MediaError> {
    let payload_start = frag.mdat.start + 8;
    let payload_end = frag.mdat.start + frag.mdat.len;
    for s in &frag.samples {
        if s.size == 0 {
            continue;
        }
        let end = s.offset + s.size as u64;
        if s.offset < payload_start || end > payload_end {
            return Err(MediaError::Mp4(Mp4Error::Bad("sample outside mdat")));
        }
    }
    for s in &frag.samples {
        if s.size == 0 {
            continue;
        }
        let ct = &data[s.offset as usize..(s.offset + s.size as u64) as usize];
        // Temari semantics: decrypt the 16-byte-aligned prefix, pass the
        // tail through unchanged (returns Vec of same length).
        let out = tm_decrypt(tmpl, ct);
        let n = out.len().min(ct.len());
        data[s.offset as usize..s.offset as usize + n].copy_from_slice(&out[..n]);
        stats.samples += 1;
        stats.bytes += s.size as u64;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Container rewrite: rebuild into a fresh buffer
// ---------------------------------------------------------------------------

fn rewrite_container(data: &[u8], track: &TrackDecryptInfo) -> Result<Vec<u8>, MediaError> {
    let top = walk_boxes(data)?;
    let mut out = Vec::with_capacity(data.len());
    for b in &top {
        match &b.kind {
            k if *k == btype("pssh") => {}
            k if *k == btype("moov") => reencode_moov(data, b, track, &mut out)?,
            k if *k == btype("moof") => reencode_moof(data, b, &mut out)?,
            _ => out.extend_from_slice(slice_of(data, b)),
        }
    }
    Ok(out)
}

/// Generic full-box re-encode with a children filter/map.
enum ChildAction {
    Keep,
    Drop,
    Replace(Vec<u8>),
}

// clippy::type_complexity: the visitor shape mirrors the box-walker contract;
// factoring a type alias breaks lifetimes (visitor borrows parent slices).
#[allow(clippy::type_complexity)]
fn reencode_box(
    buf: &[u8],
    parent: &RawBox,
    name: &str,
    out: &mut Vec<u8>,
    on_child: &mut dyn FnMut(&[u8], &RawBox) -> Result<ChildAction, MediaError>,
) -> Result<(), MediaError> {
    // Parent content excludes the 8-byte header; children coordinates are
    // relative to that content region.
    let full = slice_of(buf, parent);
    let body = &full[8..];
    let children = walk_boxes(body)?;
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for c in &children {
        match on_child(body, c)? {
            ChildAction::Keep => kept.push(slice_of(body, c).to_vec()),
            ChildAction::Drop => {}
            ChildAction::Replace(v) => kept.push(v),
        }
    }
    let payload: usize = kept.iter().map(|v| v.len()).sum();
    out.reserve(8 + payload);
    out.extend_from_slice(&((8 + payload) as u32).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    for v in kept {
        out.extend_from_slice(&v);
    }
    Ok(())
}

fn reencode_moov(
    data: &[u8],
    moov: &RawBox,
    track: &TrackDecryptInfo,
    out: &mut Vec<u8>,
) -> Result<(), MediaError> {
    reencode_box(data, moov, "moov", out, &mut |buf, c| match &c.kind {
        k if *k == btype("pssh") => Ok(ChildAction::Drop),
        k if *k == btype("mvex") => {
            let mut rebuilt = Vec::new();
            reencode_box(buf, c, "mvex", &mut rebuilt, &mut |b2, c2| {
                if c2.kind == btype("trex") {
                    let patched = patch_trex_sample_desc_index(slice_of(b2, c2), track.track_id);
                    Ok(ChildAction::Replace(patched))
                } else {
                    Ok(ChildAction::Keep)
                }
            })?;
            Ok(ChildAction::Replace(rebuilt))
        }
        k if *k == btype("trak") => {
            let mut rebuilt = Vec::new();
            reencode_box(buf, c, "trak", &mut rebuilt, &mut |b2, c2| {
                if c2.kind == btype("mdia") {
                    let mut r = Vec::new();
                    reencode_box(b2, c2, "mdia", &mut r, &mut |b3, c3| {
                        if c3.kind == btype("minf") {
                            let mut r2 = Vec::new();
                            reencode_box(b3, c3, "minf", &mut r2, &mut |b4, c4| {
                                if c4.kind == btype("stbl") {
                                    let r3 = reencode_stbl(b4, c4, track)?;
                                    Ok(ChildAction::Replace(r3))
                                } else {
                                    Ok(ChildAction::Keep)
                                }
                            })?;
                            Ok(ChildAction::Replace(r2))
                        } else {
                            Ok(ChildAction::Keep)
                        }
                    })?;
                    Ok(ChildAction::Replace(r))
                } else {
                    Ok(ChildAction::Keep)
                }
            })?;
            Ok(ChildAction::Replace(rebuilt))
        }
        _ => Ok(ChildAction::Keep),
    })
}

fn reencode_stbl(
    stbl_buf: &[u8],
    stbl: &RawBox,
    track: &TrackDecryptInfo,
) -> Result<Vec<u8>, MediaError> {
    let mut out = Vec::new();
    reencode_box(
        stbl_buf,
        stbl,
        "stbl",
        &mut out,
        &mut |buf, c| match &c.kind {
            k if *k == btype("stsd") => {
                let v = reencode_stsd(buf, c, track)?;
                Ok(ChildAction::Replace(v))
            }
            k if *k == btype("sbgp") || *k == btype("sgpd") => {
                if grouping_is_seam_or_seig(buf, c) {
                    Ok(ChildAction::Drop)
                } else {
                    Ok(ChildAction::Keep)
                }
            }
            _ => Ok(ChildAction::Keep),
        },
    )?;
    Ok(out)
}

/// stsd: fullbox(4) + entry_count(4) + entries. Restore every `enca` to its
/// clear format (rename + drop sinf).
///
/// Apple Music frequently serves two identical sample entries (e.g. `enca` +
/// clear `mp4a`/`alac` or an alternating pair) so segments can switch
/// encryption contexts via 1-based `sample_description_index`. Once decrypted,
/// every entry has the same clear codec format; deduplicating them to 1 entry
/// (while normalizing `trex`/`tfhd` `sample_description_index` to 1) satisfies
/// Symphonia's `isomp4` demuxer (which rejects `stsd` with `n_entries > 1`)
/// as well as GStreamer `qtdemux`, FFmpeg, and VLC.
fn reencode_stsd(
    stbl_buf: &[u8],
    stsd: &RawBox,
    track: &TrackDecryptInfo,
) -> Result<Vec<u8>, MediaError> {
    let body = slice_of(stbl_buf, stsd);
    let ver_flags = &body[8..12];
    let entries = walk_boxes(&body[16..])?;

    let mut kept: Vec<Vec<u8>> = Vec::new();
    for e in &entries {
        let entry = &body[(16 + e.start as usize)..(16 + (e.start + e.len) as usize)];
        let restored: Vec<u8> = if e.kind == btype("enca") {
            restore_clear_entry(entry, track)?
        } else {
            entry.to_vec()
        };
        kept.push(restored);
    }
    if kept.len() > 1 {
        let first_kind = kept[0].get(4..8);
        let all_same_kind = first_kind.is_some()
            && kept.iter().all(|entry| entry.get(4..8) == first_kind);
        if all_same_kind {
            // Prefer the first entry carrying codec configuration child boxes
            // (`esds` / `alac`, i.e. longer than the 36-byte AudioSampleEntry header).
            let best_idx = kept
                .iter()
                .position(|entry| entry.len() > 36)
                .unwrap_or(0);
            let chosen = kept.swap_remove(best_idx);
            kept.clear();
            kept.push(chosen);
        }
    }
    let new_count = kept.len() as u32;
    /* stsd = header(8) + fullbox ver/flags(4) + entry_count(4) + entries */
    let payload: usize = 16 + kept.iter().map(|v| v.len()).sum::<usize>();
    let mut v = Vec::with_capacity(payload);
    v.extend_from_slice(&(payload as u32).to_be_bytes());
    v.extend_from_slice(b"stsd");
    v.extend_from_slice(ver_flags);
    v.extend_from_slice(&new_count.to_be_bytes());
    for k in kept {
        v.extend_from_slice(&k);
    }
    Ok(v)
}

/// Normalize `trex.default_sample_description_index` to 1 for the decrypted
/// track so it matches the deduplicated single-entry `stsd`.
fn patch_trex_sample_desc_index(raw: &[u8], track_id: u32) -> Vec<u8> {
    let mut out = raw.to_vec();
    // trex: header(8) | ver/flags(4) | track_ID(4) | default_sample_description_index(4) | ...
    if out.len() >= 20 {
        let tid = u32::from_be_bytes(out[12..16].try_into().unwrap());
        let sdi = u32::from_be_bytes(out[16..20].try_into().unwrap());
        if tid == track_id && sdi > 1 {
            out[16..20].copy_from_slice(&1u32.to_be_bytes());
        }
    }
    out
}

/// Normalize `tfhd.sample_description_index` to 1 in place (exact same byte
/// length, so `trun.data_offset` is unaffected).
fn patch_tfhd_sample_desc_index(mut tfhd: Vec<u8>) -> Vec<u8> {
    // tfhd: header(8) | ver(1) flags(3) | track_ID(4) | [base_data_offset(8)] | [sample_description_index(4)]
    if tfhd.len() < 16 {
        return tfhd;
    }
    let flags = ((tfhd[9] as u32) << 16) | ((tfhd[10] as u32) << 8) | tfhd[11] as u32;
    if flags & 0x2 == 0 {
        return tfhd;
    }
    let mut pos = 16;
    if flags & 0x1 != 0 {
        pos += 8;
    }
    if tfhd.len() >= pos + 4 {
        let sdi = u32::from_be_bytes(tfhd[pos..pos + 4].try_into().unwrap());
        if sdi > 1 {
            tfhd[pos..pos + 4].copy_from_slice(&1u32.to_be_bytes());
        }
    }
    tfhd
}

/// enca entry → clear entry: drop `sinf`, rename to the `frma` data format.
fn restore_clear_entry(entry: &[u8], track: &TrackDecryptInfo) -> Result<Vec<u8>, MediaError> {
    // entry: header(8) + fixed fields(28 total after header) + children.
    let inner = walk_boxes(&entry[8 + 28..])?;
    let mut sinf_format: Option<[u8; 4]> = None;
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for c in &inner {
        if c.kind == btype("sinf") {
            let base = 8 + 28 + c.start as usize;
            let sinf_body = &entry[base + 8..base + c.len as usize];
            if let Some(f) = walk_boxes(sinf_body)?
                .iter()
                .find(|f| f.kind == btype("frma"))
            {
                sinf_format = Some(
                    sinf_body[(f.start + 8) as usize..(f.start + 8) as usize + 4]
                        .try_into()
                        .unwrap(),
                );
            }
            continue; // dropped
        }
        let base = 8 + 28 + c.start as usize;
        kept.push(entry[base..base + c.len as usize].to_vec());
    }
    let format: [u8; 4] = sinf_format.unwrap_or_else(|| {
        track
            .original_format
            .as_bytes()
            .try_into()
            .unwrap_or(*b"alac")
    });
    /* entry total = header(8) + AudioSampleEntry fixed fields(28) + children */
    let payload: usize = 8 + 28 + kept.iter().map(|v| v.len()).sum::<usize>();
    let mut v = Vec::with_capacity(payload);
    v.extend_from_slice(&(payload as u32).to_be_bytes());
    v.extend_from_slice(&format);
    v.extend_from_slice(&entry[8..8 + 28]);
    for k in kept {
        v.extend_from_slice(&k);
    }
    Ok(v)
}

fn reencode_moof(data: &[u8], moof: &RawBox, out: &mut Vec<u8>) -> Result<(), MediaError> {
    reencode_box(data, moof, "moof", out, &mut |buf, c| match &c.kind {
        k if *k == btype("pssh") => Ok(ChildAction::Drop),
        k if *k == btype("traf") => {
            let traf_full = slice_of(buf, c);
            let traf_buf = &traf_full[8..]; // children live after the header
            let traf_children = walk_boxes(traf_buf)?;
            let mut drop_before_data: u64 = 0;
            let mut kept_children: Vec<Vec<u8>> = Vec::new();
            for t in &traf_children {
                let drop = match &t.kind {
                    k if *k == btype("senc") || *k == btype("saiz") || *k == btype("saio") => true,
                    k if *k == btype("uuid") => is_uuid_senc(traf_buf, t),
                    k if *k == btype("sbgp") => grouping_is_seam_or_seig(traf_buf, t),
                    _ => false,
                };
                if drop {
                    drop_before_data += t.len;
                } else {
                    let mut child = slice_of(traf_buf, t).to_vec();
                    if t.kind == btype("tfhd") {
                        child = patch_tfhd_sample_desc_index(child);
                    }
                    kept_children.push(child);
                }
            }
            if drop_before_data > 0 {
                // trun.data_offset is moof-relative; removing bytes that
                // precede the mdat payload shifts it back by exactly the
                // removed byte count.
                for k in kept_children.iter_mut() {
                    if k.len() >= 8 && &k[4..8] == b"trun" {
                        *k = patch_trun_data_offset(std::mem::take(k), -(drop_before_data as i32))?;
                    }
                }
            }
            let traf_payload: usize = kept_children.iter().map(|v| v.len()).sum();
            let mut v = Vec::with_capacity(8 + traf_payload);
            v.extend_from_slice(&((8 + traf_payload) as u32).to_be_bytes());
            v.extend_from_slice(b"traf");
            for k in kept_children {
                v.extend_from_slice(&k);
            }
            Ok(ChildAction::Replace(v))
        }
        _ => Ok(ChildAction::Keep),
    })
}

/// mp4ff's SencInTraf UUID.
const SENC_UUID: [u8; 16] = [
    0xa2, 0x34, 0x58, 0x8e, 0x97, 0xc7, 0x49, 0x36, 0xaf, 0xb0, 0x60, 0xb0, 0x48, 0xf5, 0x14, 0x9c,
];

fn is_uuid_senc(container: &[u8], b: &RawBox) -> bool {
    let body = &container[(b.start + 8) as usize..(b.start + b.len) as usize];
    body.len() >= 16 && body[..16] == SENC_UUID
}

fn grouping_is_seam_or_seig(container: &[u8], b: &RawBox) -> bool {
    let body = &container[(b.start + 8) as usize..(b.start + b.len) as usize];
    if body.len() < 8 {
        return false;
    }
    &body[4..8] == b"seam" || &body[4..8] == b"seig"
}

/// Patch the data_offset field of a serialized trun box.
fn patch_trun_data_offset(mut trun: Vec<u8>, delta: i32) -> Result<Vec<u8>, MediaError> {
    // Box: len(4) type(4) | ver(1) flags(3) | count(4) | [first_flags(4)]
    // | data_offset(4) ...
    if trun.len() < 16 {
        return Err(MediaError::Mp4(Mp4Error::Bad("trun short")));
    }
    let flags = ((trun[9] as u32) << 16) | ((trun[10] as u32) << 8) | trun[11] as u32;
    if flags & 0x1 == 0 {
        return Ok(trun); // no data_offset field
    }
    let mut pos = 8 + 4 + 4; // ver/flags + sample_count
    if flags & 0x4 != 0 {
        pos += 4; // first_sample_flags
    }
    if trun.len() < pos + 4 {
        return Err(MediaError::Mp4(Mp4Error::Bad("trun data_offset short")));
    }
    let off = i32::from_be_bytes(trun[pos..pos + 4].try_into().unwrap());
    trun[pos..pos + 4].copy_from_slice(&off.wrapping_add(delta).to_be_bytes());
    Ok(trun)
}
fn slice_of<'a>(buf: &'a [u8], b: &RawBox) -> &'a [u8] {
    &buf[b.start as usize..(b.start + b.len) as usize]
}

// ---------------------------------------------------------------------------
// Cache / metadata / HTTP
// ---------------------------------------------------------------------------

/// Cache metadata stored next to the decrypted file.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
pub struct TrackMeta {
    pub adam_id: String,
    pub codec: String,
    pub key_uri: String,
    pub scheme: String,
    pub content_key: String,
    pub m3u8_url: String,
    pub media_url: String,
    pub samples: u64,
}

/// Resolve cache paths for an adamId/codec.
pub fn cache_paths(cache_dir: &Path, adam_id: &str, codec: &str) -> (PathBuf, PathBuf) {
    (
        cache_dir.join(format!("{adam_id}-{codec}.m4a")),
        cache_dir.join(format!("{adam_id}.json")),
    )
}

/// Shared keep-alive HTTP agent. All CDN traffic (m3u8 playlists, init
/// segment, fragments) hits one origin — reusing the TLS session saves
/// a ~300ms handshake per request (live-measured: second request on a
/// kept-alive connection is 4× faster). `ureq::Agent` is internally
/// synchronized and safe to share across the download window threads.
static AGENT: std::sync::LazyLock<ureq::Agent> = std::sync::LazyLock::new(|| {
    let mut builder = ureq::AgentBuilder::new()
        .resolver(am_auth::https::ResilientResolver)
        .timeout_connect(std::time::Duration::from_secs(15))
        .timeout_read(std::time::Duration::from_secs(30))
        .user_agent("Music/5.0.2");
    if let Some(proxy) = am_auth::https::env_proxy() {
        builder = builder.proxy(proxy);
    }
    builder.build()
});

/// The shared keep-alive agent (for range requests against the same CDN).
pub fn http_agent() -> &'static ureq::Agent {
    &AGENT
}
/// HTTP GET a URL into memory (bare GET; the leased CDN URL is the
/// credential, no auth headers).
pub fn http_get(url: &str) -> Result<Vec<u8>, MediaError> {
    let resp = AGENT
        .get(url)
        .call()
        .map_err(|e| MediaError::Download(e.to_string()))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .read_to_end(&mut buf)
        .map_err(|e| MediaError::Download(e.to_string()))?;
    Ok(buf)
}

/// HTTP GET a byte range (`bytes=start-end`, inclusive) into memory.
/// A 206 must describe exactly the requested range. A 200 is only usable
/// for a zero-offset request; in that case the bounded read and final
/// length check still guarantee that every requested byte was returned.
pub fn http_get_range(url: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>, MediaError> {
    let len = end_inclusive
        .checked_sub(start)
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| MediaError::Download("invalid empty byte range".into()))?;
    let resp = AGENT
        .get(url)
        .set("Range", &format!("bytes={start}-{end_inclusive}"))
        .call()
        .map_err(|e| MediaError::Download(e.to_string()))?;
    match resp.status() {
        206 => {
            let value = resp
                .header("Content-Range")
                .ok_or_else(|| MediaError::Download("206 response missing Content-Range".into()))?;
            if parse_content_range(value) != Some((start, end_inclusive)) {
                return Err(MediaError::Download(format!(
                    "unexpected Content-Range for bytes={start}-{end_inclusive}: {value}"
                )));
            }
        }
        200 if start == 0 => {}
        200 => {
            return Err(MediaError::Download(format!(
                "server ignored Range bytes={start}-{end_inclusive} with 200"
            )))
        }
        status => {
            return Err(MediaError::Download(format!(
                "unexpected HTTP {status} for byte range"
            )))
        }
    }
    let mut buf = Vec::new();
    resp.into_reader()
        .take(len)
        .read_to_end(&mut buf)
        .map_err(|e| MediaError::Download(e.to_string()))?;
    if buf.len() as u64 != len {
        return Err(MediaError::Download(format!(
            "short range response: got {} of {len} bytes",
            buf.len()
        )));
    }
    Ok(buf)
}

fn parse_content_range(value: &str) -> Option<(u64, u64)> {
    let (unit, rest) = value.trim().split_once(' ')?;
    if unit != "bytes" {
        return None;
    }
    let (range, total) = rest.split_once('/')?;
    if total != "*" && total.parse::<u64>().is_err() {
        return None;
    }
    let (start, end) = range.split_once('-')?;
    let start = start.parse::<u64>().ok()?;
    let end = end.parse::<u64>().ok()?;
    (end >= start).then_some((start, end))
}

/// The encrypted track's id from an init segment (the track whose stsd carries sinf).
pub fn encrypted_track_id(init: &[u8]) -> Result<u32, MediaError> {
    let infos = mp4::parse_init(init)?;
    infos
        .iter()
        .find(|t| !t.scheme_type.is_empty())
        .map(|t| t.track_id)
        .ok_or(MediaError::NotEncrypted)
}
// ---------------------------------------------------------------------------
// CENC (AES-CTR) fragment decryption — the web-playback AAC grade.
// ---------------------------------------------------------------------------

/// One sample's senc record.
struct SencEntry {
    iv: Option<[u8; 8]>,
    /// (clear, encrypted) pairs; None = whole-sample encryption.
    ranges: Option<Vec<(u32, u32)>>,
}

/// Parse a `senc` body (ISO 23001-7 §7.2, the fields Apple emits):
/// full-box header, sample count, then per sample an 8-byte IV followed
/// (when the subsample flag is set) by a pair count and 6-byte entries —
/// `BytesOfClearData(u16) + BytesOfProtectedData(u32)`.
fn senc_entries(body: &[u8]) -> Result<Vec<SencEntry>, MediaError> {
    if body.len() < 8 {
        return Err(MediaError::Mp4(Mp4Error::Bad("senc short")));
    }
    let version = body[0];
    let flags = u32::from_be_bytes(body[0..4].try_into().unwrap()) & 0xff_ffff;
    let count = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
    let has_ranges = (version == 0 && flags & 0x2 != 0) || (version == 1 && flags & 0x1 != 0);
    let minimum_entry_size = 8 + if has_ranges { 2 } else { 0 };
    if count > (body.len() - 8) / minimum_entry_size {
        return Err(MediaError::Mp4(Mp4Error::Bad(
            "senc sample count exceeds body",
        )));
    }
    let mut out = Vec::with_capacity(count);
    let mut off = 8usize;
    for _ in 0..count {
        let iv = body
            .get(off..off + 8)
            .and_then(|v| <[u8; 8]>::try_from(v).ok());
        off += 8;
        let ranges = if has_ranges {
            let pairs = u16::from_be_bytes(
                body.get(off..off + 2)
                    .ok_or(MediaError::Mp4(Mp4Error::Bad("senc pairs")))?
                    .try_into()
                    .unwrap(),
            ) as usize;
            off += 2;
            if pairs > (body.len() - off) / 6 {
                return Err(MediaError::Mp4(Mp4Error::Bad(
                    "senc pair count exceeds body",
                )));
            }
            let mut v = Vec::with_capacity(pairs);
            for _ in 0..pairs {
                let clear = u16::from_be_bytes(
                    body.get(off..off + 2)
                        .ok_or(MediaError::Mp4(Mp4Error::Bad("senc clear")))?
                        .try_into()
                        .unwrap(),
                ) as u32;
                let encr = u32::from_be_bytes(
                    body.get(off + 2..off + 6)
                        .ok_or(MediaError::Mp4(Mp4Error::Bad("senc encr")))?
                        .try_into()
                        .unwrap(),
                );
                off += 6;
                v.push((clear, encr));
            }
            Some(v)
        } else {
            None
        };
        out.push(SencEntry { iv, ranges });
    }
    Ok(out)
}

/// Locate the senc payload for a fragment: plain `senc` in traf, or the
/// uuid-wrapped variant (Apple's is not the standard DASH uuid — accept
/// both by shape).
fn find_senc<'a>(seg: &'a [u8], moof: &RawBox) -> Option<&'a [u8]> {
    let moof_body = &seg[(moof.start + 8) as usize..(moof.start + moof.len) as usize];
    let traf = walk_boxes(moof_body)
        .ok()?
        .into_iter()
        .find(|b| b.kind == btype("traf"))?;
    let traf_body = &moof_body[(traf.start + 8) as usize..(traf.start + traf.len) as usize];
    for b in walk_boxes(traf_body).ok()? {
        if b.kind == btype("senc") {
            return Some(&traf_body[(b.start + 8) as usize..(b.start + b.len) as usize]);
        }
    }
    None
}

/// Find the complete `moof..mdat` run in a webPlayback BYTERANGE. The
/// span may start in the previous mdat and end in the next moof. This is
/// a zero-copy scan; decryption can run directly on the returned subslice.
pub fn aligned_fragment_run(span: &[u8]) -> Option<&[u8]> {
    let mut off = 0usize;
    loop {
        let hit = span[off..]
            .windows(4)
            .position(|w| w == b"moof")
            .map(|p| p + off)?;
        let box_off = hit.checked_sub(4)?;
        if box_off.checked_add(8)? > span.len() {
            return None;
        }
        let size = u32::from_be_bytes(span[box_off..box_off + 4].try_into().ok()?) as usize;
        if size >= 8 && box_off.checked_add(size)? <= span.len() {
            off = box_off;
            break;
        }
        off = hit + 4;
    }
    let mut end = off;
    while end + 8 <= span.len() {
        let size = u32::from_be_bytes(span[end..end + 4].try_into().ok()?) as usize;
        if size < 8 || end.checked_add(size)? > span.len() {
            break;
        }
        end += size;
    }
    Some(&span[off..end])
}

/// Decrypt one media fragment (moof+mdat, in place) with a CENC AES-128
/// key (the Widevine content key). Sample offsets come from the trun
/// table (already resolved by [`parse_fragment`]); per-sample IVs come
/// from the `senc` box. AES-CTR with the senc IV in the low half and a
/// 64-bit block counter (cenc `full-block` convention). The container
/// rewrite (senc/saiz/saio/pssh removal) is shared with the temari path.
pub fn decrypt_fragment_cenc(
    seg: &mut [u8],
    key: &[u8; 16],
    trex: &TrexDefaults,
    track_id: u32,
) -> Result<(DecryptStats, Option<u64>), MediaError> {
    use aes::cipher::{KeyIvInit, StreamCipher};
    type AesCtr = ctr::Ctr64BE<aes::Aes128>;

    let mut stats = DecryptStats::default();
    let mut base_media_time = None;
    let top = walk_boxes(seg)?;
    for moof in top.iter().filter(|b| b.kind == btype("moof")) {
        let frag = parse_fragment(seg, moof, trex)?;
        if frag.track_id != track_id {
            continue;
        }
        if base_media_time.is_none() {
            base_media_time = frag.base_media_time;
        }
        let Some(senc) = find_senc(seg, moof) else {
            continue; // unencrypted fragment
        };
        let entries = senc_entries(senc)?;
        if entries.len() != frag.samples.len() {
            return Err(MediaError::Mp4(Mp4Error::Bad("senc/trun count mismatch")));
        }
        for (s, e) in frag.samples.iter().zip(entries.iter()) {
            let Some(iv8) = e.iv else { continue };
            if s.size == 0 || s.offset as usize + s.size as usize > seg.len() {
                continue;
            }
            let base = s.offset as usize;
            // CTR keystream position advances across clear and encrypted
            // regions alike (one counter stream per sample).
            let mut counter = [0u8; 16];
            counter[..8].copy_from_slice(&iv8);
            let mut cipher = AesCtr::new(&(*key).into(), &counter.into());
            let seg_len = seg.len();
            match &e.ranges {
                Some(ranges) => {
                    let mut pos = base;
                    for (clear, encr) in ranges {
                        pos += *clear as usize;
                        let end = pos + *encr as usize;
                        let lo = pos.min(seg_len);
                        let hi = end.min(seg_len);
                        if hi > lo {
                            cipher.apply_keystream(&mut seg[lo..hi]);
                        }
                        pos = end;
                    }
                }
                None => {
                    let hi = (base + s.size as usize).min(seg_len);
                    cipher.apply_keystream(&mut seg[base..hi]);
                }
            }
            stats.samples += 1;
            stats.bytes += s.size as u64;
        }
    }
    // Shared container rewrite: drops senc/saiz/saio/pssh, fixes offsets.
    let mut out = Vec::with_capacity(seg.len());
    for b in &top {
        match &b.kind {
            k if *k == btype("moof") => reencode_moof(seg, b, &mut out)?,
            k if *k == btype("pssh") => {}
            _ => out.extend_from_slice(slice_of(seg, b)),
        }
    }
    let n = out.len().min(seg.len());
    seg[..n].copy_from_slice(&out);
    for b in &mut seg[n..] {
        *b = 0;
    }
    Ok((stats, base_media_time))
}

/// CENC variant of [`init_stream_context`]: same trex/track-id extraction
/// (the scheme filter already accepts `cenc`).
pub fn init_stream_context_cenc(init: &[u8]) -> Result<(TrexDefaults, u32), MediaError> {
    let trex = parse_trex(init)?;
    let tracks = parse_init(init)?;
    let track = tracks
        .into_iter()
        .find(|t| t.scheme_type == "cenc" || t.scheme_type == "cbcs")
        .ok_or(MediaError::NotEncrypted)?;
    if track.tenc.is_none() {
        return Err(MediaError::NotEncrypted);
    }
    Ok((trex, track.track_id))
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

    /// Synthetic encrypted fMP4: ftyp | moov(enca(alac)) | moof(senc,
    /// trun with 2 samples: 16 aligned + 20 with tail) | mdat(36 bytes).
    pub(crate) fn synth_encrypted_mp4() -> Vec<u8> {
        let ftyp = box32("ftyp", b"isom\x00\x00\x02\x00isomiso2");

        let mut tenc_body = vec![0u8, 0x00, 0x10];
        tenc_body.extend_from_slice(&[0u8; 16]);
        let tenc = full_box("tenc", 0, 0, &tenc_body);
        let schi = box32("schi", &tenc);
        let schm = full_box("schm", 0, 0, b"cbcs");
        let frma = box32("frma", b"alac");
        let sinf = box32("sinf", &[frma, schm, schi].concat());

        let mut enca_body = vec![0u8; 6];
        enca_body.extend_from_slice(&1u16.to_be_bytes());
        enca_body.extend_from_slice(&[0u8; 8]); // QT ver/rev/vendor
        enca_body.extend_from_slice(&2u16.to_be_bytes());
        enca_body.extend_from_slice(&16u16.to_be_bytes());
        enca_body.extend_from_slice(&[0u8; 2]);
        enca_body.extend_from_slice(&[0u8; 2]);
        enca_body.extend_from_slice(&44100u32.to_be_bytes()[0..4]);
        enca_body.extend_from_slice(&sinf);
        let enca = box32("enca", &enca_body);

        let mut stsd_body = vec![0u8, 0, 0, 0];
        stsd_body.extend_from_slice(&1u32.to_be_bytes());
        stsd_body.extend_from_slice(&enca);
        let stsd = box32("stsd", &stsd_body);

        let stbl = box32("stbl", &stsd);
        let minf = box32("minf", &stbl);
        let mdia = box32("mdia", &minf);

        let mut tkhd_body = Vec::new();
        tkhd_body.extend_from_slice(&[0, 0, 0, 3]);
        tkhd_body.extend_from_slice(&[0; 8]);
        tkhd_body.extend_from_slice(&1u32.to_be_bytes());
        tkhd_body.extend_from_slice(&[0; 56]);
        let tkhd = box32("tkhd", &tkhd_body);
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

        let media_bytes = 16 + 20;
        let mdat = box32("mdat", &vec![0xAB; media_bytes]);

        let build_moof = |data_offset: i32| -> Vec<u8> {
            let tfhd = full_box("tfhd", 0, 0, &1u32.to_be_bytes());
            // trun flags: 0x1 data_offset | 0x200 sample sizes.
            let mut trun_payload = Vec::new();
            trun_payload.extend_from_slice(&2u32.to_be_bytes());
            trun_payload.extend_from_slice(&data_offset.to_be_bytes());
            trun_payload.extend_from_slice(&16u32.to_be_bytes());
            trun_payload.extend_from_slice(&20u32.to_be_bytes());
            let trun = full_box("trun", 0, 0x1 | 0x200, &trun_payload);
            let senc_body = vec![0u8; 4 + 4 + 2 * 16];
            let senc = full_box("senc", 0, 0, &senc_body);
            let traf = box32("traf", &[tfhd, trun, senc].concat());
            box32("moof", &traf)
        };
        let placeholder = build_moof(0);
        // data_offset is moof-relative: mdat payload starts at moof_len + 8.
        let payload_start = (placeholder.len() + 8) as i32;
        let moof = build_moof(payload_start);

        [ftyp, moov, moof, mdat].concat()
    }

    /// All-zero ctx/state with non-zero registers (deterministic template).
    /// Synthetic 40020-style capture JSON (all-zero ctx/state, non-zero
    /// registers) → Template through temari's own JSON loader. Replaces the
    /// former am-proto KeyData path after the wrapper chain removal.
    pub(crate) fn zero_key_template() -> temari::rounds::Template {
        let ctx = base64_of_zeros(0x8000);
        let state = base64_of_zeros(0x2100);
        let json = format!(
            "{{\"ctx\":\"{ctx}\",\"state\":\"{state}\",\"rcx\":\"0x1\",\"rax\":\"0x2\",\"rdx\":\"0x40\",\"r9\":\"0x3\",\"rbp\":\"0x4\"}}"
        );
        temari::template::template_from_json(&json).unwrap()
    }

    fn base64_of_zeros(n: usize) -> String {
        let mut s = String::with_capacity(n.div_ceil(3) * 4);
        let mut i = 0;
        while i < n {
            let rem = (n - i).min(3);
            s.push('A');
            s.push('A');
            s.push(if rem > 1 { 'A' } else { '=' });
            s.push(if rem > 2 { 'A' } else { '=' });
            i += 3;
        }
        s
    }

    #[test]
    fn decrypt_pipeline_produces_clean_file() {
        let tmpl = zero_key_template();

        let mut data = synth_encrypted_mp4();
        let stats = decrypt_file(&mut data, &tmpl).unwrap();
        assert_eq!(stats.samples, 2);
        assert_eq!(stats.bytes, 36);

        assert!(!data.windows(4).any(|w| w == b"senc"), "senc must be gone");
        assert!(!data.windows(4).any(|w| w == b"sinf"), "sinf must be gone");
        assert!(!data.windows(4).any(|w| w == b"enca"), "enca renamed");
        assert!(data.windows(4).any(|w| w == b"alac"), "alac present");

        let top = mp4::walk_boxes(&data).unwrap();
        let kinds: Vec<String> = top.iter().map(|b| mp4::tstr(&b.kind)).collect();
        assert_eq!(kinds, vec!["ftyp", "moov", "moof", "mdat"]);

        // moof's trun.data_offset must land samples inside mdat payload.
        let trex = mp4::parse_trex(&data).unwrap();
        let moof = top.iter().find(|b| b.kind == btype("moof")).unwrap();
        let frag = mp4::parse_fragment(&data, moof, &trex).unwrap();
        assert_eq!(frag.samples.len(), 2);
        assert_eq!(frag.samples[0].offset, frag.mdat.start + 8);
        assert_eq!(frag.samples[0].size, 16);
        assert_eq!(frag.samples[1].offset, frag.mdat.start + 8 + 16);
        assert_eq!(frag.samples[1].size, 20);

        // Rewritten moov parses as a clear track.
        let infos = mp4::parse_init(&data).unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].scheme_type, "");
        assert!(infos[0].tenc.is_none());
    }

    #[test]
    fn decrypt_is_deterministic() {
        let tmpl = zero_key_template();
        let mut a = synth_encrypted_mp4();
        let mut b = synth_encrypted_mp4();
        decrypt_file(&mut a, &tmpl).unwrap();
        decrypt_file(&mut b, &tmpl).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn tail_passthrough_semantics() {
        let tmpl = zero_key_template();
        let orig = synth_encrypted_mp4();
        let mut data = orig.clone();
        decrypt_file(&mut data, &tmpl).unwrap();
        let top = mp4::walk_boxes(&data).unwrap();
        let mdat = top.iter().find(|b| b.kind == btype("mdat")).unwrap();
        let otop = mp4::walk_boxes(&orig).unwrap();
        let omdat = otop.iter().find(|b| b.kind == btype("mdat")).unwrap();
        // 20-byte sample: 16-byte prefix decrypted; its 4-byte tail (the
        // last 4 bytes of the payload, after sample0's 16) passes through.
        let new_tail =
            &data[(mdat.start + mdat.len - 4) as usize..(mdat.start + mdat.len) as usize];
        let old_tail =
            &orig[(omdat.start + 8 + 16) as usize + 16..(omdat.start + omdat.len) as usize];
        assert_eq!(new_tail, old_tail);
    }

    #[test]
    fn double_stsd_entry_deduped_and_indices_normalized() {
        // stsd with enca + alac pair: rewrite restores the enca, deduplicates
        // identical clear entries down to 1 (required by Symphonia's isomp4
        // demuxer), and normalizes trex/tfhd sample_description_index 2 → 1 so
        // strict demuxers (qtdemux/FFmpeg/VLC) remain valid too.
        let tmpl = zero_key_template();

        let ftyp = box32("ftyp", b"isom\x00\x00\x02\x00isomiso2");
        let mut tenc_body = vec![0u8, 0x00, 0x10];
        tenc_body.extend_from_slice(&[0u8; 16]);
        let tenc = full_box("tenc", 0, 0, &tenc_body);
        let schi = box32("schi", &tenc);
        let schm = full_box("schm", 0, 0, b"cbcs");
        let frma = box32("frma", b"alac");
        let sinf = box32("sinf", &[frma, schm, schi].concat());
        let mut enca_body = vec![0u8; 6];
        enca_body.extend_from_slice(&1u16.to_be_bytes());
        enca_body.extend_from_slice(&[0u8; 20]); // QT + audio fixed fields
        enca_body.extend_from_slice(&sinf);
        let enca = box32("enca", &enca_body);
        let alac = box32("alac", &[0u8; 28]);
        let mut stsd_body = vec![0u8, 0, 0, 0];
        stsd_body.extend_from_slice(&2u32.to_be_bytes());
        stsd_body.extend_from_slice(&enca);
        stsd_body.extend_from_slice(&alac);
        let stsd = box32("stsd", &stsd_body);
        let stbl = box32("stbl", &stsd);
        let minf = box32("minf", &stbl);
        let mdia = box32("mdia", &minf);
        let mut tkhd_body = Vec::new();
        tkhd_body.extend_from_slice(&[0, 0, 0, 3]);
        tkhd_body.extend_from_slice(&[0; 8]);
        tkhd_body.extend_from_slice(&1u32.to_be_bytes());
        tkhd_body.extend_from_slice(&[0; 56]);
        let tkhd = box32("tkhd", &tkhd_body);
        let trak = box32("trak", &[tkhd, mdia].concat());

        let mut trex_payload = Vec::new();
        trex_payload.extend_from_slice(&1u32.to_be_bytes()); // track_id
        trex_payload.extend_from_slice(&2u32.to_be_bytes()); // default_sample_description_index = 2
        trex_payload.extend_from_slice(&1024u32.to_be_bytes());
        trex_payload.extend_from_slice(&0u32.to_be_bytes());
        trex_payload.extend_from_slice(&0u32.to_be_bytes());
        let mvex = box32("mvex", &full_box("trex", 0, 0, &trex_payload));
        let moov = box32("moov", &[trak, mvex].concat());

        // Fragment whose tfhd references sample_description_index = 2.
        let mut tfhd_payload = Vec::new();
        tfhd_payload.extend_from_slice(&1u32.to_be_bytes()); // track_id
        tfhd_payload.extend_from_slice(&2u32.to_be_bytes()); // sample_description_index = 2
        let tfhd = full_box("tfhd", 0, 0x02_0002, &tfhd_payload);
        let trun = full_box("trun", 0, 0, &0u32.to_be_bytes());
        let traf = box32("traf", &[tfhd, trun].concat());
        let mfhd = full_box("mfhd", 0, 0, &1u32.to_be_bytes());
        let moof = box32("moof", &[mfhd, traf].concat());
        let mdat = box32("mdat", &[]);

        let mut file = [ftyp, moov, moof, mdat].concat();

        let stats = decrypt_file(&mut file, &tmpl).unwrap();
        assert_eq!(stats.samples, 0);

        let stsd_pos = find_box_pos(&file, b"stsd").expect("stsd present");
        let count = u32::from_be_bytes(file[stsd_pos + 12..stsd_pos + 16].try_into().unwrap());
        assert_eq!(count, 1, "dual stsd entries deduplicated to 1 for Symphonia");
        assert!(!file.windows(4).any(|w| w == b"enca"), "enca renamed");

        let trex_pos = find_box_pos(&file, b"trex").expect("trex present");
        let trex_sdi = u32::from_be_bytes(file[trex_pos + 16..trex_pos + 20].try_into().unwrap());
        assert_eq!(trex_sdi, 1, "trex default_sample_description_index normalized");

        let tfhd_pos = find_box_pos(&file, b"tfhd").expect("tfhd present");
        let tfhd_sdi = u32::from_be_bytes(file[tfhd_pos + 16..tfhd_pos + 20].try_into().unwrap());
        assert_eq!(tfhd_sdi, 1, "tfhd sample_description_index normalized");
    }

    fn find_box_pos(hay: &[u8], name: &[u8]) -> Option<usize> {
        hay.windows(8).position(|w| &w[4..8] == name)
    }

    fn cbc_encrypt_blocks(data: &mut [u8], key: &[u8; 16], iv: &[u8; 16]) {
        use cbc::cipher::{BlockEncryptMut, KeyIvInit};
        type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
        let mut enc = Aes128CbcEnc::new(key.into(), iv.into());
        for chunk in data.as_chunks_mut::<16>().0 {
            let block = aes::cipher::generic_array::GenericArray::from_mut_slice(chunk);
            enc.encrypt_block_mut(block);
        }
    }

    #[test]
    fn fairplay_cbcs_resets_iv_per_sample() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let mut whole = synth_encrypted_mp4();
        let trex = mp4::parse_trex(&whole).unwrap();
        let top = mp4::walk_boxes(&whole).unwrap();
        let moof = top.iter().find(|b| b.kind == btype("moof")).unwrap();
        let frag = mp4::parse_fragment(&whole, moof, &trex).unwrap();
        assert_eq!(frag.samples.len(), 2);

        let payload = (frag.mdat.start + 8) as usize;
        let total: usize = frag.samples.iter().map(|s| s.size as usize).sum();
        let plain: Vec<u8> = (0..total)
            .map(|i| (i as u8).wrapping_mul(7).wrapping_add(3))
            .collect();
        whole[payload..payload + total].copy_from_slice(&plain);
        for s in &frag.samples {
            let start = s.offset as usize;
            let aligned = (s.size as usize) & !15;
            cbc_encrypt_blocks(&mut whole[start..start + aligned], &key, &iv);
        }

        let (stats, bmt) =
            decrypt_fragment_fairplay(&mut whole, &key, &iv, &trex, frag.track_id).unwrap();
        assert_eq!((stats.samples, stats.bytes), (2, total as u64));
        assert_eq!(bmt, None);

        // senc removed, trun.data_offset patched: mdat shifted left by the
        // removed box and both samples still resolve to their plaintext.
        assert!(!whole.windows(4).any(|w| w == b"senc"));
        let top = mp4::walk_boxes(&whole).unwrap();
        let moof = top.iter().find(|b| b.kind == btype("moof")).unwrap();
        let frag = mp4::parse_fragment(&whole, moof, &trex).unwrap();
        let new_payload = (frag.mdat.start + 8) as usize;
        assert_eq!(&whole[new_payload..new_payload + total], plain.as_slice());
        assert_eq!(frag.samples[0].offset, new_payload as u64);
        assert_eq!(frag.samples[1].offset, (new_payload + 16) as u64);
    }

    fn serve_range(
        status: u16,
        content_range: Option<String>,
        body: Vec<u8>,
    ) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/asset", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..n]);
            }
            assert!(String::from_utf8_lossy(&request)
                .to_ascii_lowercase()
                .contains("range: bytes="));
            let reason = if status == 206 {
                "Partial Content"
            } else {
                "OK"
            };
            let mut headers = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            if let Some(value) = content_range {
                headers.push_str(&format!("Content-Range: {value}\r\n"));
            }
            headers.push_str("\r\n");
            stream.write_all(headers.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
        });
        (url, server)
    }

    #[test]
    fn range_rejects_ignored_nonzero_offset() {
        let (url, server) = serve_range(200, None, b"full resource".to_vec());
        let error = http_get_range(&url, 4, 7).unwrap_err().to_string();
        assert!(error.contains("200"));
        server.join().unwrap();
    }

    #[test]
    fn range_rejects_wrong_206_start() {
        let (url, server) = serve_range(206, Some("bytes 8-11/32".into()), b"abcd".to_vec());
        let error = http_get_range(&url, 4, 7).unwrap_err().to_string();
        assert!(error.contains("Content-Range"));
        server.join().unwrap();
    }

    #[test]
    fn range_rejects_short_response() {
        let (url, server) = serve_range(206, Some("bytes 4-7/32".into()), b"ab".to_vec());
        let error = http_get_range(&url, 4, 7).unwrap_err().to_string();
        assert!(error.contains("short"));
        server.join().unwrap();
    }

    #[test]
    fn range_accepts_exact_206_and_bounded_zero_offset_200() {
        let (url, server) = serve_range(206, Some("bytes 4-7/32".into()), b"abcd".to_vec());
        assert_eq!(http_get_range(&url, 4, 7).unwrap(), b"abcd");
        server.join().unwrap();

        let (url, server) = serve_range(200, None, b"abcd".to_vec());
        assert_eq!(http_get_range(&url, 0, 3).unwrap(), b"abcd");
        server.join().unwrap();
    }

    fn cenc_test_fragment(key: &[u8; 16], iv: &[u8; 8], plaintext: &[u8]) -> Vec<u8> {
        use aes::cipher::{KeyIvInit, StreamCipher};
        type AesCtr = ctr::Ctr64BE<aes::Aes128>;

        let tfhd = full_box("tfhd", 0, 0, &1u32.to_be_bytes());
        let make_moof = |data_offset: i32| {
            let mut trun_payload = 1u32.to_be_bytes().to_vec();
            trun_payload.extend_from_slice(&data_offset.to_be_bytes());
            trun_payload.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
            let trun = full_box("trun", 0, 0x1 | 0x200, &trun_payload);
            let mut senc_payload = 1u32.to_be_bytes().to_vec();
            senc_payload.extend_from_slice(iv);
            let senc = full_box("senc", 0, 0, &senc_payload);
            let traf = box32("traf", &[tfhd.clone(), trun, senc].concat());
            box32("moof", &traf)
        };
        let payload_start = (make_moof(0).len() + 8) as i32;
        let mut fragment = [make_moof(payload_start), box32("mdat", plaintext)].concat();
        let top = walk_boxes(&fragment).unwrap();
        let frag = parse_fragment(&fragment, &top[0], &TrexDefaults::new()).unwrap();
        let mut counter = [0u8; 16];
        counter[..8].copy_from_slice(iv);
        let mut cipher = AesCtr::new(key.into(), &counter.into());
        let start = frag.samples[0].offset as usize;
        cipher.apply_keystream(&mut fragment[start..start + plaintext.len()]);
        fragment
    }

    #[test]
    fn nonaligned_cenc_span_decrypts_after_zero_copy_alignment() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 8];
        let plaintext = [0x5au8; 32];
        let fragment = cenc_test_fragment(&key, &iv, &plaintext);
        let next_moof_header = [0, 0, 0, 32, b'm', b'o', b'o', b'f'];
        let mut span = [
            b"previous-mdat-tail".as_slice(),
            &fragment,
            &next_moof_header,
        ]
        .concat();

        let aligned = aligned_fragment_run(&span).unwrap();
        assert_eq!(aligned, fragment);
        let offset = aligned.as_ptr() as usize - span.as_ptr() as usize;
        let len = aligned.len();
        let run = &mut span[offset..offset + len];
        let (stats, _) = decrypt_fragment_cenc(run, &key, &TrexDefaults::new(), 1).unwrap();
        assert_eq!((stats.samples, stats.bytes), (1, plaintext.len() as u64));

        let moof_len = u32::from_be_bytes(run[0..4].try_into().unwrap()) as usize;
        let mdat_len = u32::from_be_bytes(run[moof_len..moof_len + 4].try_into().unwrap()) as usize;
        let output = &run[..moof_len + mdat_len];
        let top = walk_boxes(output).unwrap();
        let frag = parse_fragment(output, &top[0], &TrexDefaults::new()).unwrap();
        let start = frag.samples[0].offset as usize;
        assert_eq!(&output[start..start + plaintext.len()], plaintext);
    }

    #[test]
    fn senc_counts_cannot_exceed_the_body() {
        let mut samples = vec![0u8; 8];
        samples[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(senc_entries(&samples).is_err());

        let mut pairs = vec![0, 0, 0, 2, 0, 0, 0, 1];
        pairs.extend_from_slice(&[0u8; 8]);
        pairs.extend_from_slice(&u16::MAX.to_be_bytes());
        assert!(senc_entries(&pairs).is_err());
    }

    #[test]
    fn short_trun_is_an_error() {
        assert!(patch_trun_data_offset(vec![0u8; 12], 0).is_err());
    }

    #[test]
    fn not_encrypted_rejected() {
        let tmpl = zero_key_template();
        let mut plain = box32("ftyp", b"x");
        assert!(matches!(
            decrypt_file(&mut plain, &tmpl),
            Err(MediaError::Mp4(Mp4Error::Bad("no moov in init segment")))
        ));
    }

    #[test]
    fn no_capture_rejected() {
        // The JSON loader must reject an empty capture (the former
        // NoCapture contract, kept as a loader-level invariant).
        assert!(temari::template::template_from_json("{}").is_err());
    }

    /// Streaming contract: init-segment rewrite + per-fragment decrypt
    /// must equal the whole-file pipeline over the same bytes.  The whole
    /// file is ftyp|moov|moof|mdat — split as (ftyp+moov) init + (moof+mdat)
    /// fragment, which is exactly how the segments arrive.
    #[test]
    fn streaming_matches_whole_file() {
        let tmpl = zero_key_template();
        let whole = synth_encrypted_mp4();

        // Whole-file reference.
        let mut reference = whole.clone();
        decrypt_file(&mut reference, &tmpl).unwrap();

        // Streaming: split at the moof boundary.
        let top = mp4::walk_boxes(&whole).unwrap();
        let init_end = top
            .iter()
            .find(|b| b.kind == btype("moof"))
            .map(|b| b.start as usize)
            .unwrap();
        let (init_raw, frag_raw) = whole.split_at(init_end);

        let init = rewrite_init_segment(init_raw).unwrap();
        let (trex, track_id, _track) = init_stream_context(init_raw).unwrap();
        let mut frag = frag_raw.to_vec();
        let (stats, _bmt) = decrypt_fragment(&mut frag, &tmpl, &trex, track_id).unwrap();
        assert_eq!(stats.samples, 2);
        // init is the same bytes the whole-file pipeline yields before its
        // first moof; the fragment's moof+mdat likewise.
        let ref_top = mp4::walk_boxes(&reference).unwrap();
        let ref_init_end = ref_top
            .iter()
            .find(|b| b.kind == btype("moof"))
            .map(|b| b.start as usize)
            .unwrap();
        let (ref_init, ref_frag) = reference.split_at(ref_init_end);
        assert_eq!(init, ref_init);
        assert_eq!(frag[..ref_frag.len()].to_vec(), ref_frag);
    }
}
