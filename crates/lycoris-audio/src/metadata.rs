//! 纯 Rust ISO-BMFF / iTunes (`moov/udta/meta/ilst`) 元数据与封面写入器。
//!
//! 直接操作 `.m4a`（同时兼容 Apple Music FairPlay/Widevine 解密后的 fMP4 与常规 MP4）的
//! `moov` 盒子，无需外部依赖或 FFmpeg，支持写入：
//! - 标题 (`©nam`)、歌手 (`©ART`)、专辑艺人 (`aART`)、专辑 (`©alb`)
//! - 作曲 (`©wrt`)、流派 (`©gen`)、发行日期 (`©day`)、版权 (`cprt`)
//! - 曲目号/总曲目 (`trkn`)、碟号/总碟数 (`disk`)、内容分级 (`rtng`)
//! - 高清封面图片 (`covr`，自动识别 JPEG / PNG)

use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use am_media::mp4::{self, RawBox};
use anyhow::{Context as _, Result, bail};
use lycoris_api::DownloadMetadata;

const DATA_TYPE_IMPLICIT: u32 = 0;
const DATA_TYPE_UTF8: u32 = 1;
const DATA_TYPE_JPEG: u32 = 13;
const DATA_TYPE_PNG: u32 = 14;
const DATA_TYPE_SIGNED_INT: u32 = 21;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverFormat {
    Jpeg,
    Png,
}

impl CoverFormat {
    pub fn detect(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
            Some(Self::Png)
        } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
            Some(Self::Jpeg)
        } else {
            None
        }
    }

    const fn data_type(self) -> u32 {
        match self {
            Self::Jpeg => DATA_TYPE_JPEG,
            Self::Png => DATA_TYPE_PNG,
        }
    }
}

/// 将完整曲目元数据、可选歌词与封面图片写入指定 `.m4a` 文件（流式原子替换，不占用整文件内存）。
pub fn write_mp4_metadata(
    path: &Path,
    meta: &DownloadMetadata,
    cover_bytes: Option<&[u8]>,
    lyrics: Option<&str>,
) -> Result<()> {
    let cover = cover_bytes.and_then(|bytes| CoverFormat::detect(bytes).map(|fmt| (bytes, fmt)));
    let meta_box = build_meta_box(meta, cover, lyrics);
    if meta_box.is_empty() {
        return Ok(());
    }

    let mut input =
        File::open(path).with_context(|| format!("无法打开待写标签的音频 {}", path.display()))?;
    let file_len = input.metadata()?.len();
    let moov = find_top_level_box(&mut input, file_len, *b"moov")?
        .context("音频文件缺少 moov 盒子，跳过元数据写入")?;

    if moov.len < 8 || moov.len > 64 * 1024 * 1024 {
        bail!("moov 盒子尺寸异常（{} 字节）", moov.len);
    }

    input.seek(SeekFrom::Start(moov.start))?;
    let mut old_moov = vec![0u8; moov.len as usize];
    input.read_exact(&mut old_moov)?;

    let old_moov_end = moov.start + moov.len;
    let new_moov = rebuild_moov_with_meta(&old_moov, &meta_box, old_moov_end)?;

    let tmp_path = path.with_extension(format!("m4a.meta.{}.part", std::process::id()));
    let write_res = (|| -> Result<()> {
        let out_file = File::create(&tmp_path)
            .with_context(|| format!("无法创建临时标签文件 {}", tmp_path.display()))?;
        let mut writer = BufWriter::with_capacity(64 * 1024, out_file);

        // 1. 拷贝 moov 之前的所有盒子（通常为 ftyp）
        input.seek(SeekFrom::Start(0))?;
        copy_exact(&mut input, &mut writer, moov.start)?;

        // 2. 写入带完整 udta/meta/ilst 的新 moov
        writer.write_all(&new_moov)?;

        // 3. 流式拷贝 moov 之后的全部数据（fMP4 的 moof/mdat 或常规 mdat）
        input.seek(SeekFrom::Start(old_moov_end))?;
        io::copy(&mut input, &mut writer)?;
        writer.flush()?;
        Ok(())
    })();

    drop(input);
    match write_res {
        Ok(()) => {
            fs::rename(&tmp_path, path)
                .with_context(|| format!("无法原子替换带标签的音频文件 {}", path.display()))?;
            Ok(())
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

fn copy_exact<R: Read, W: Write>(reader: &mut R, writer: &mut W, len: u64) -> io::Result<()> {
    let mut limited = reader.take(len);
    let copied = io::copy(&mut limited, writer)?;
    if copied != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "源音频文件长度不足",
        ));
    }
    Ok(())
}

fn find_top_level_box(file: &mut File, file_len: u64, target: [u8; 4]) -> Result<Option<RawBox>> {
    let mut pos = 0u64;
    let mut header = [0u8; 8];
    let mut ext = [0u8; 8];
    while pos + 8 <= file_len {
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut header)?;
        let len32 = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let kind = [header[4], header[5], header[6], header[7]];
        let len = if len32 == 1 {
            if pos + 16 > file_len {
                bail!("64 位 MP4 盒子头截断");
            }
            file.read_exact(&mut ext)?;
            u64::from_be_bytes(ext)
        } else if len32 == 0 {
            file_len - pos
        } else {
            len32 as u64
        };
        if len < 8 || pos.saturating_add(len) > file_len {
            bail!("MP4 盒子尺寸越界（pos={pos}, len={len}）");
        }
        if kind == target {
            return Ok(Some(RawBox {
                start: pos,
                len,
                kind,
            }));
        }
        pos += len;
    }
    Ok(None)
}

fn box_header_len(data: &[u8]) -> Result<usize> {
    if data.len() < 8 {
        bail!("MP4 盒子头不足 8 字节");
    }
    let len32 = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if len32 == 1 {
        if data.len() < 16 {
            bail!("64 位 MP4 盒子头不足 16 字节");
        }
        Ok(16)
    } else {
        Ok(8)
    }
}

fn wrap_box(kind: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = 8u64 + payload.len() as u64;
    let mut out = Vec::with_capacity(total as usize);
    if let Ok(len32) = u32::try_from(total) {
        out.extend_from_slice(&len32.to_be_bytes());
        out.extend_from_slice(&kind);
    } else {
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&kind);
        out.extend_from_slice(&(total + 8).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

fn build_ilst_item(atom: [u8; 4], data_type: u32, value: &[u8]) -> Vec<u8> {
    let mut data_payload = Vec::with_capacity(8 + value.len());
    data_payload.extend_from_slice(&data_type.to_be_bytes());
    data_payload.extend_from_slice(&0u32.to_be_bytes()); // locale = 0
    data_payload.extend_from_slice(value);
    let data_box = wrap_box(*b"data", &data_payload);
    wrap_box(atom, &data_box)
}

fn build_text_item(atom: [u8; 4], text: &str) -> Option<Vec<u8>> {
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| build_ilst_item(atom, DATA_TYPE_UTF8, trimmed.as_bytes()))
}

fn build_meta_box(
    meta: &DownloadMetadata,
    cover: Option<(&[u8], CoverFormat)>,
    lyrics: Option<&str>,
) -> Vec<u8> {
    let mut ilst_payload = Vec::new();

    if let Some(item) = build_text_item([0xA9, b'n', b'a', b'm'], &meta.title) {
        ilst_payload.extend_from_slice(&item);
    }
    if let Some(item) = build_text_item([0xA9, b'A', b'R', b'T'], &meta.artist) {
        ilst_payload.extend_from_slice(&item);
    }
    let album_artist = if !meta.album_artist.trim().is_empty() {
        meta.album_artist.trim()
    } else {
        meta.artist.trim()
    };
    if let Some(item) = build_text_item(*b"aART", album_artist) {
        ilst_payload.extend_from_slice(&item);
    }
    if let Some(item) = build_text_item([0xA9, b'a', b'l', b'b'], &meta.album) {
        ilst_payload.extend_from_slice(&item);
    }
    if let Some(composer) = meta.composer.as_deref()
        && let Some(item) = build_text_item([0xA9, b'w', b'r', b't'], composer)
    {
        ilst_payload.extend_from_slice(&item);
    }
    if let Some(genre) = meta.genre.as_deref()
        && let Some(item) = build_text_item([0xA9, b'g', b'e', b'n'], genre)
    {
        ilst_payload.extend_from_slice(&item);
    }
    if let Some(date) = meta.release_date.as_deref()
        && let Some(item) = build_text_item([0xA9, b'd', b'a', b'y'], date)
    {
        ilst_payload.extend_from_slice(&item);
    }
    if let Some(copyright) = meta.copyright.as_deref()
        && let Some(item) = build_text_item(*b"cprt", copyright)
    {
        ilst_payload.extend_from_slice(&item);
    }
    if meta.track_number.is_some() || meta.track_total.is_some() {
        let num = meta.track_number.unwrap_or(0);
        let total = meta.track_total.unwrap_or(0);
        let mut trkn = [0u8; 8];
        trkn[2..4].copy_from_slice(&num.to_be_bytes());
        trkn[4..6].copy_from_slice(&total.to_be_bytes());
        ilst_payload.extend_from_slice(&build_ilst_item(*b"trkn", DATA_TYPE_IMPLICIT, &trkn));
    }
    if meta.disc_number.is_some() || meta.disc_total.is_some() {
        let num = meta.disc_number.unwrap_or(0);
        let total = meta.disc_total.unwrap_or(0);
        let mut disk = [0u8; 8];
        disk[2..4].copy_from_slice(&num.to_be_bytes());
        disk[4..6].copy_from_slice(&total.to_be_bytes());
        ilst_payload.extend_from_slice(&build_ilst_item(*b"disk", DATA_TYPE_IMPLICIT, &disk));
    }
    if let Some(rating) = meta.content_rating.as_deref() {
        let code: Option<u8> = match rating.trim().to_lowercase().as_str() {
            "explicit" => Some(1),
            "clean" => Some(2),
            _ => None,
        };
        if let Some(code) = code {
            ilst_payload.extend_from_slice(&build_ilst_item(
                *b"rtng",
                DATA_TYPE_SIGNED_INT,
                &[code],
            ));
        }
    }
    if let Some(text) = lyrics
        && let Some(item) = build_text_item([0xA9, b'l', b'y', b'r'], text)
    {
        ilst_payload.extend_from_slice(&item);
    }
    if let Some((bytes, fmt)) = cover {
        ilst_payload.extend_from_slice(&build_ilst_item(*b"covr", fmt.data_type(), bytes));
    }
    if ilst_payload.is_empty() {
        return Vec::new();
    }
    if let Some(item) = build_text_item([0xA9, b't', b'o', b'o'], "Lycoris") {
        ilst_payload.extend_from_slice(&item);
    }

    // 标准 iTunes/ISO-BMFF `hdlr` FullBox (33 bytes)
    let mut hdlr_payload = Vec::with_capacity(25);
    hdlr_payload.extend_from_slice(&0u32.to_be_bytes()); // version + flags
    hdlr_payload.extend_from_slice(&0u32.to_be_bytes()); // pre_defined
    hdlr_payload.extend_from_slice(b"mdir"); // handler_type
    hdlr_payload.extend_from_slice(b"appl"); // manufacturer
    hdlr_payload.extend_from_slice(&[0u8; 8]); // reserved
    hdlr_payload.push(0); // null-terminated empty name
    let hdlr_box = wrap_box(*b"hdlr", &hdlr_payload);

    let ilst_box = wrap_box(*b"ilst", &ilst_payload);

    let mut meta_payload = Vec::with_capacity(4 + hdlr_box.len() + ilst_box.len());
    meta_payload.extend_from_slice(&0u32.to_be_bytes()); // FullBox version=0, flags=0
    meta_payload.extend_from_slice(&hdlr_box);
    meta_payload.extend_from_slice(&ilst_box);
    wrap_box(*b"meta", &meta_payload)
}

fn rebuild_moov_with_meta(
    old_moov: &[u8],
    meta_box: &[u8],
    old_moov_end: u64,
) -> Result<Vec<u8>> {
    let header_len = box_header_len(old_moov)?;
    let children = mp4::walk_boxes(&old_moov[header_len..])
        .map_err(|e| anyhow::anyhow!("解析 moov 子盒子失败：{e}"))?;

    let mut new_udta_payload = Vec::new();
    let mut moov_payload = Vec::with_capacity(old_moov.len() + meta_box.len() + 32);

    for child in &children {
        let start = header_len + child.start as usize;
        let end = start + child.len as usize;
        if child.kind == *b"udta" {
            let udta_slice = &old_moov[start..end];
            let udta_hdr = box_header_len(udta_slice)?;
            if let Ok(udta_children) = mp4::walk_boxes(&udta_slice[udta_hdr..]) {
                for uchild in udta_children {
                    if uchild.kind != *b"meta" {
                        let ustart = udta_hdr + uchild.start as usize;
                        let uend = ustart + uchild.len as usize;
                        new_udta_payload.extend_from_slice(&udta_slice[ustart..uend]);
                    }
                }
            }
        } else {
            moov_payload.extend_from_slice(&old_moov[start..end]);
        }
    }

    new_udta_payload.extend_from_slice(meta_box);
    let udta_box = wrap_box(*b"udta", &new_udta_payload);
    moov_payload.extend_from_slice(&udta_box);

    let mut new_moov = wrap_box(*b"moov", &moov_payload);
    let delta = new_moov.len() as i64 - old_moov.len() as i64;
    if delta != 0 {
        let new_hdr = box_header_len(&new_moov)?;
        adjust_chunk_offsets_in_container(&mut new_moov[new_hdr..], old_moov_end, delta)?;
    }
    Ok(new_moov)
}

/// 若文件为常规非分片 MP4（`stco` / `co64` 含位于 `moov` 之后的绝对偏移），按 `moov` 尺寸增量同步修正。
/// 对 Apple Music 分片 fMP4 而言 `stco` 为空且 `moof/trun` 采用相对偏移，本函数自动为空操作。
fn adjust_chunk_offsets_in_container(
    container_payload: &mut [u8],
    threshold: u64,
    delta: i64,
) -> Result<()> {
    let boxes = mp4::walk_boxes(container_payload)
        .map_err(|e| anyhow::anyhow!("扫描 moov 偏移表失败：{e}"))?;
    for b in boxes {
        let start = b.start as usize;
        let end = start + b.len as usize;
        let slice = &mut container_payload[start..end];
        let hdr = box_header_len(slice)?;
        match &b.kind {
            b"trak" | b"mdia" | b"minf" | b"stbl" => {
                adjust_chunk_offsets_in_container(&mut slice[hdr..], threshold, delta)?;
            }
            b"stco" => {
                let body = &mut slice[hdr..];
                if body.len() >= 8 {
                    let count = u32::from_be_bytes([body[4], body[5], body[6], body[7]]) as usize;
                    for i in 0..count {
                        let off = 8 + i * 4;
                        if off + 4 > body.len() {
                            break;
                        }
                        let val = u32::from_be_bytes([
                            body[off],
                            body[off + 1],
                            body[off + 2],
                            body[off + 3],
                        ]) as u64;
                        if val >= threshold {
                            let shifted = (val as i64)
                                .checked_add(delta)
                                .and_then(|v| u32::try_from(v).ok())
                                .context("stco 偏移修正溢出")?;
                            body[off..off + 4].copy_from_slice(&shifted.to_be_bytes());
                        }
                    }
                }
            }
            b"co64" => {
                let body = &mut slice[hdr..];
                if body.len() >= 8 {
                    let count = u32::from_be_bytes([body[4], body[5], body[6], body[7]]) as usize;
                    for i in 0..count {
                        let off = 8 + i * 8;
                        if off + 8 > body.len() {
                            break;
                        }
                        let val = u64::from_be_bytes([
                            body[off],
                            body[off + 1],
                            body[off + 2],
                            body[off + 3],
                            body[off + 4],
                            body[off + 5],
                            body[off + 6],
                            body[off + 7],
                        ]);
                        if val >= threshold {
                            let shifted = (val as i128)
                                .checked_add(delta as i128)
                                .and_then(|v| u64::try_from(v).ok())
                                .context("co64 偏移修正溢出")?;
                            body[off..off + 8].copy_from_slice(&shifted.to_be_bytes());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// 将 Apple Music TTML 歌词转换为 `(lrc_text, plain_text)`。
/// 同步歌词自动输出 `[mm:ss.xx]词句` 格式；无时间轴的纯文本歌词按行输出。
pub fn ttml_to_lrc_and_plain(ttml: &str) -> (Option<String>, Option<String>) {
    let mut lrc_lines = Vec::new();
    let mut plain_lines = Vec::new();
    let mut rest = ttml;

    while let Some(open_pos) = rest.find("<p") {
        let after_p = &rest[open_pos + 2..];
        let Some(first_ch) = after_p.chars().next() else {
            break;
        };
        if !(first_ch == '>' || first_ch == '/' || first_ch.is_ascii_whitespace()) {
            rest = after_p;
            continue;
        }
        let Some(tag_end) = after_p.find('>') else {
            break;
        };
        let attrs = &after_p[..tag_end];
        let body_start = &after_p[tag_end + 1..];
        if attrs.trim_end().ends_with('/') {
            rest = body_start;
            continue;
        }
        let Some(close_pos) = body_start.find("</p>") else {
            break;
        };
        let body = &body_start[..close_pos];
        rest = &body_start[close_pos + 4..];

        let begin_ms = extract_xml_attr(attrs, "begin").and_then(parse_ttml_timestamp_ms);
        let text = strip_xml_tags_to_lines(body);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            plain_lines.push(trimmed.to_owned());
            if let Some(ms) = begin_ms {
                let mins = ms / 60_000;
                let secs = (ms % 60_000) / 1000;
                let centis = (ms % 1000) / 10;
                lrc_lines.push(format!("[{mins:02}:{secs:02}.{centis:02}]{trimmed}"));
            } else {
                lrc_lines.push(trimmed.to_owned());
            }
        }
    }

    let lrc = (!lrc_lines.is_empty()).then(|| lrc_lines.join("\n"));
    let plain = (!plain_lines.is_empty()).then(|| plain_lines.join("\n"));
    (lrc, plain)
}

fn extract_xml_attr<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let start = attrs.find(&needle)? + needle.len();
    let end = attrs[start..].find('"')?;
    Some(&attrs[start..start + end])
}

fn parse_ttml_timestamp_ms(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(secs_str) = s.strip_suffix('s') {
        let secs: f64 = secs_str.parse().ok()?;
        return Some((secs * 1000.0).round() as u64);
    }
    let parts: Vec<&str> = s.split(':').collect();
    match parts.as_slice() {
        [secs] => {
            let v: f64 = secs.parse().ok()?;
            Some((v * 1000.0).round() as u64)
        }
        [mins, secs] => {
            let m: u64 = mins.parse().ok()?;
            let sec: f64 = secs.parse().ok()?;
            Some(m * 60_000 + (sec * 1000.0).round() as u64)
        }
        [hours, mins, secs] => {
            let h: u64 = hours.parse().ok()?;
            let m: u64 = mins.parse().ok()?;
            let sec: f64 = secs.parse().ok()?;
            Some(h * 3_600_000 + m * 60_000 + (sec * 1000.0).round() as u64)
        }
        _ => None,
    }
}

fn strip_xml_tags_to_lines(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(lt) = rest.find('<') {
        out.push_str(&unescape_xml_entities(&rest[..lt]));
        let after = &rest[lt + 1..];
        let Some(gt) = after.find('>') else {
            break;
        };
        let tag = after[..gt].trim();
        let tag_lower = tag.to_ascii_lowercase();
        if tag_lower == "br" || tag_lower == "br/" || tag_lower.starts_with("br ") {
            out.push('\n');
        } else if tag_lower.contains("x-translation") || tag_lower.contains("x-roman") {
            // 跳过 TTML 内嵌的译文/罗马音 span，避免与主歌词粘连。
            if !tag.ends_with('/')
                && let Some(close_span) = after[gt + 1..].find("</span>")
            {
                rest = &after[gt + 1 + close_span + 7..];
                continue;
            }
        }
        rest = &after[gt + 1..];
    }
    out.push_str(&unescape_xml_entities(rest));
    out
}

fn unescape_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                if let Some(ch) = u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    out.push(ch);
                }
            }
            _ if entity.starts_with('#') => {
                if let Some(ch) = entity[1..].parse::<u32>().ok().and_then(char::from_u32) {
                    out.push(ch);
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use symphonia::core::formats::FormatOptions;
    use symphonia::core::io::MediaSourceStream;
    use symphonia::core::meta::{MetadataOptions, StandardTagKey};
    use symphonia::core::probe::Hint;

    fn build_minimal_fmp4() -> Vec<u8> {
        let mut ftyp_body = Vec::new();
        ftyp_body.extend_from_slice(b"M4A ");
        ftyp_body.extend_from_slice(&0u32.to_be_bytes());
        ftyp_body.extend_from_slice(b"M4A mp42isom");
        let ftyp = wrap_box(*b"ftyp", &ftyp_body);

        // mvhd v0 (100 bytes payload)
        let mut mvhd_body = vec![0u8; 100];
        mvhd_body[12..16].copy_from_slice(&44100u32.to_be_bytes()); // timescale
        mvhd_body[16..20].copy_from_slice(&44100u32.to_be_bytes()); // duration
        mvhd_body[20..24].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // rate
        mvhd_body[24..26].copy_from_slice(&0x0100u16.to_be_bytes()); // volume
        mvhd_body[36..40].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // matrix
        mvhd_body[52..56].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        mvhd_body[68..72].copy_from_slice(&0x4000_0000u32.to_be_bytes());
        mvhd_body[96..100].copy_from_slice(&2u32.to_be_bytes()); // next_track_id
        let mvhd = wrap_box(*b"mvhd", &mvhd_body);

        // minimal empty stco
        let stco = wrap_box(*b"stco", &[0u8; 8]);
        let stts = wrap_box(*b"stts", &[0u8; 8]);
        let stsc = wrap_box(*b"stsc", &[0u8; 8]);
        let stsz = wrap_box(*b"stsz", &[0u8; 12]);
        // minimal stsd with 1 `mp4a` sample entry (AudioSampleEntry + esds) so Symphonia probes cleanly
        let mut mp4a_body = vec![0u8; 28];
        mp4a_body[6..8].copy_from_slice(&1u16.to_be_bytes()); // data_reference_index = 1
        mp4a_body[16..18].copy_from_slice(&2u16.to_be_bytes()); // channelcount = 2
        mp4a_body[18..20].copy_from_slice(&16u16.to_be_bytes()); // samplesize = 16
        mp4a_body[24..28].copy_from_slice(&(44100u32 << 16).to_be_bytes()); // samplerate 16.16
        // Minimal valid esds (AAC-LC 44.1kHz stereo AudioSpecificConfig: 0x12 0x10)
        let esds_payload: [u8; 31] = [
            0, 0, 0, 0, // version + flags (4B)
            0x03, 25, 0x00, 0x01, 0x00, // ES_Descriptor (2B + 3B + 19B + 3B)
            0x04, 17, 0x40, 0x15, 0x00, 0x00, 0x00, 0x00, 0x03, 0xE8, 0x00, 0x00, 0x03, 0xE8,
            0x00, // DecoderConfigDescriptor (13B + 4B = 17B)
            0x05, 2, 0x12, 0x10, // DecoderSpecificInfo (4B)
            0x06, 1, 0x02, // SLConfigDescriptor (3B)
        ];
        mp4a_body.extend_from_slice(&wrap_box(*b"esds", &esds_payload));
        let mp4a = wrap_box(*b"mp4a", &mp4a_body);
        let mut stsd_body = Vec::new();
        stsd_body.extend_from_slice(&0u32.to_be_bytes()); // version + flags
        stsd_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
        stsd_body.extend_from_slice(&mp4a);
        let stsd = wrap_box(*b"stsd", &stsd_body);
        let mut stbl_body = Vec::new();
        stbl_body.extend_from_slice(&stsd);
        stbl_body.extend_from_slice(&stts);
        stbl_body.extend_from_slice(&stsc);
        stbl_body.extend_from_slice(&stsz);
        stbl_body.extend_from_slice(&stco);
        let stbl = wrap_box(*b"stbl", &stbl_body);

        let smhd = wrap_box(*b"smhd", &[0u8; 8]);
        let mut minf_body = Vec::new();
        minf_body.extend_from_slice(&smhd);
        minf_body.extend_from_slice(&stbl);
        let minf = wrap_box(*b"minf", &minf_body);

        let mut mdhd_body = vec![0u8; 24];
        mdhd_body[12..16].copy_from_slice(&44100u32.to_be_bytes());
        let mdhd = wrap_box(*b"mdhd", &mdhd_body);

        let mut hdlr_body = vec![0u8; 25];
        hdlr_body[8..12].copy_from_slice(b"soun");
        let hdlr = wrap_box(*b"hdlr", &hdlr_body);

        let mut mdia_body = Vec::new();
        mdia_body.extend_from_slice(&mdhd);
        mdia_body.extend_from_slice(&hdlr);
        mdia_body.extend_from_slice(&minf);
        let mdia = wrap_box(*b"mdia", &mdia_body);

        let mut tkhd_body = vec![0u8; 84];
        tkhd_body[3] = 3; // flags: enabled + in_movie
        tkhd_body[12..16].copy_from_slice(&1u32.to_be_bytes()); // track_id
        let tkhd = wrap_box(*b"tkhd", &tkhd_body);

        let mut trak_body = Vec::new();
        trak_body.extend_from_slice(&tkhd);
        trak_body.extend_from_slice(&mdia);
        let trak = wrap_box(*b"trak", &trak_body);

        let mut moov_body = Vec::new();
        moov_body.extend_from_slice(&mvhd);
        moov_body.extend_from_slice(&trak);
        let moov = wrap_box(*b"moov", &moov_body);

        let mdat = wrap_box(*b"mdat", b"fake-audio-payload");

        let mut file = Vec::new();
        file.extend_from_slice(&ftyp);
        file.extend_from_slice(&moov);
        file.extend_from_slice(&mdat);
        file
    }

    #[test]
    fn writes_itunes_metadata_and_cover_art_readable_by_symphonia() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("lycoris-meta-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir)?;
        let path = dir.join("test.m4a");
        fs::write(&path, build_minimal_fmp4())?;

        let fake_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0xFF, 0xD9];
        let meta = DownloadMetadata {
            title: "星が瞬くこんな夜に".into(),
            artist: "supercell".into(),
            album: "魔法使いの夜 オリジナルサウンドトラック".into(),
            album_artist: "深澤秀行".into(),
            composer: Some("ryo".into()),
            genre: Some("サウンドトラック".into()),
            release_date: Some("2012-05-09".into()),
            track_number: Some(28),
            track_total: Some(58),
            disc_number: Some(3),
            disc_total: Some(3),
            copyright: Some("℗ 2012 TYPE-MOON".into()),
            content_rating: Some("clean".into()),
            cover_url: None,
        };

        // 连续写入两次以验证覆盖已有 udta/meta 时不会重复或损坏容器。
        let lyrics = "[00:12.34]星が瞬くこんな夜に";
        write_mp4_metadata(&path, &meta, Some(&fake_jpeg), Some(lyrics))?;
        write_mp4_metadata(&path, &meta, Some(&fake_jpeg), Some(lyrics))?;

        let file = File::open(&path)?;
        let mss = MediaSourceStream::new(Box::new(file), Default::default());
        let mut hint = Hint::new();
        hint.with_extension("m4a");
        let mut probed = symphonia::default::get_probe().format(
            &hint,
            mss,
            &FormatOptions::default(),
            &MetadataOptions::default(),
        )?;

        let mut tags = Vec::new();
        let mut visuals = Vec::new();
        if let Some(rev) = probed.format.metadata().current() {
            tags.extend(rev.tags().iter().cloned());
            visuals.extend(rev.visuals().iter().cloned());
        }
        if let Some(m) = probed.metadata.get()
            && let Some(rev) = m.current()
        {
            tags.extend(rev.tags().iter().cloned());
            visuals.extend(rev.visuals().iter().cloned());
        }

        let tag_val = |key: StandardTagKey| -> Option<String> {
            tags.iter()
                .find(|t| t.std_key == Some(key))
                .map(|t| t.value.to_string())
        };

        assert_eq!(tag_val(StandardTagKey::TrackTitle).as_deref(), Some("星が瞬くこんな夜に"));
        assert_eq!(tag_val(StandardTagKey::Artist).as_deref(), Some("supercell"));
        assert_eq!(
            tag_val(StandardTagKey::Album).as_deref(),
            Some("魔法使いの夜 オリジナルサウンドトラック")
        );
        assert_eq!(tag_val(StandardTagKey::AlbumArtist).as_deref(), Some("深澤秀行"));
        assert_eq!(tag_val(StandardTagKey::Composer).as_deref(), Some("ryo"));
        assert_eq!(tag_val(StandardTagKey::Genre).as_deref(), Some("サウンドトラック"));
        assert_eq!(tag_val(StandardTagKey::Date).as_deref(), Some("2012-05-09"));
        assert_eq!(tag_val(StandardTagKey::TrackNumber).as_deref(), Some("28"));
        assert_eq!(tag_val(StandardTagKey::TrackTotal).as_deref(), Some("58"));
        assert_eq!(tag_val(StandardTagKey::DiscNumber).as_deref(), Some("3"));
        assert_eq!(tag_val(StandardTagKey::DiscTotal).as_deref(), Some("3"));
        assert_eq!(tag_val(StandardTagKey::Copyright).as_deref(), Some("℗ 2012 TYPE-MOON"));
        assert_eq!(tag_val(StandardTagKey::Lyrics).as_deref(), Some(lyrics));
        assert_eq!(visuals.len(), 1);
        assert_eq!(visuals[0].media_type, "image/jpeg");
        assert_eq!(&*visuals[0].data, fake_jpeg.as_slice());

        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn converts_synced_and_unsynced_ttml_to_lrc_and_plain() {
        let synced = r#"<tt><body><div>
            <p begin="00:12.345" end="00:15.000"><span>Hello </span><span>&amp; World</span><span ttm:role="x-translation">你好世界</span></p>
            <p begin="1:05.500" end="1:09.000">Second Line</p>
        </div></body></tt>"#;
        let (lrc, plain) = ttml_to_lrc_and_plain(synced);
        assert_eq!(
            lrc.as_deref(),
            Some("[00:12.34]Hello & World\n[01:05.50]Second Line")
        );
        assert_eq!(plain.as_deref(), Some("Hello & World\nSecond Line"));

        let unsynced = r#"<tt itunes:timing="None"><body><div><p>Line 1<br/>Line 2</p></div></body></tt>"#;
        let (lrc, plain) = ttml_to_lrc_and_plain(unsynced);
        assert_eq!(lrc.as_deref(), Some("Line 1\nLine 2"));
        assert_eq!(plain.as_deref(), Some("Line 1\nLine 2"));
    }
}
