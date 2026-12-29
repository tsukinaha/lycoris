//! 纯 Rust ISO-BMFF fMP4 E-AC-3 / AC-3 / Dolby Atmos (JOC) 流式与可跳转解码器。
//!
//! 绕过 `symphonia` 缺失的 E-AC-3 解码管线，直接复用已解密的 clear fMP4（`moov` + `moof`/`mdat`），
//! 通过纯 Rust `oxideav-ac3` 解码完整 ATSC A/52 Annex E（SPX / AHT / ECPL / 依赖子流）与
//! ETSI TS 103 420 JOC/OAMD 杜比全景声对象，并根据输出设备声道数自动渲染至立体声 / 5.1 / 7.1。

use std::collections::VecDeque;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::num::NonZero;
use std::time::Duration;

use am_media::mp4::{self, RawBox};
use anyhow::{Context as _, Result, bail};
use oxideav_ac3::eac3::JocLayout;
use oxideav_core::{
    CodecId, CodecParameters, Decoder as OxideDecoder, Error as OxideError, Frame, Packet,
    SampleFormat, TimeBase,
};
use rodio::source::SeekError;
use rodio::{ChannelCount, Sample, SampleRate, Source};

const DEFAULT_EAC3_SAMPLES_PER_FRAME: u32 = 1536;
const MAX_MOOV_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MOOF_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SAMPLE_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug)]
struct TrackMoovInfo {
    track_id: u32,
    codec_fourcc: [u8; 4],
    timescale: u32,
    duration_ticks: u64,
    sample_rate: u32,
    default_sample_duration: u32,
    default_sample_size: u32,
}

#[derive(Clone, Copy, Debug)]
struct PendingSample {
    offset: u64,
    size: u32,
    duration: u32,
}

/// 根据音频输出设备声道数选择最合适的 Dolby Atmos JOC 渲染声道布局。
pub(crate) fn joc_layout_for_channels(device_channels: u16) -> JocLayout {
    match device_channels {
        8.. => JocLayout::Surround71,
        6..=7 => JocLayout::Surround51,
        _ => JocLayout::Stereo,
    }
}

/// 检测一段 fMP4 init 头部（`ftyp` + `moov`）是否包含 E-AC-3 / AC-3 音轨。
pub(crate) fn is_eac3_init_bytes(init_bytes: &[u8]) -> bool {
    parse_moov_from_slice(init_bytes)
        .ok()
        .flatten()
        .is_some_and(|info| info.codec_fourcc == *b"ec-3" || info.codec_fourcc == *b"ac-3")
}

/// 检测并打开一个 clear fMP4 E-AC-3 / AC-3 音频源。
///
/// 若输入流不是 `ec-3`/`ac-3`（例如 ALAC 或 AAC），会将流倒回起始位置并原样归还 `reader`，
/// 交由上层继续走 `symphonia` 解码路径。
pub(crate) fn try_open_fmp4_eac3<R: Read + Seek + Send + 'static>(
    mut reader: BufReader<R>,
    seekable: bool,
    device_channels: u16,
) -> Result<std::result::Result<Fmp4Eac3Source<R>, BufReader<R>>> {
    let start_pos = reader.stream_position().unwrap_or(0);
    let mut cursor = start_pos;
    let mut moov_info: Option<TrackMoovInfo> = None;
    let mut first_moof_offset: Option<u64> = None;

    // 扫描顶层盒子直至遇到 moov（跳过 ftyp / free / skip / wide）。
    for _ in 0..32 {
        let Some((box_len, kind, header_len)) = read_box_header(&mut reader)? else {
            break;
        };
        let payload_len = match box_len {
            Some(total) => total.saturating_sub(header_len),
            None => break,
        };
        if kind == *b"moov" {
            if payload_len > MAX_MOOV_BYTES {
                bail!("fMP4 moov 盒子过大（{payload_len} 字节）");
            }
            let mut moov_body = vec![0u8; payload_len as usize];
            reader
                .read_exact(&mut moov_body)
                .context("读取 fMP4 moov 盒子失败")?;
            moov_info = parse_moov_body(&moov_body)?;
            first_moof_offset = Some(cursor + header_len + payload_len);
            break;
        }
        skip_bytes(&mut reader, payload_len, seekable)?;
        cursor += header_len + payload_len;
    }

    let Some(info) = moov_info.filter(|i| i.codec_fourcc == *b"ec-3" || i.codec_fourcc == *b"ac-3")
    else {
        // 不是 E-AC-3 / AC-3：将流倒回起点供 symphonia 探测。
        reader
            .seek(SeekFrom::Start(start_pos))
            .context("重置非 E-AC-3 音频流位置失败")?;
        return Ok(Err(reader));
    };

    let layout = joc_layout_for_channels(device_channels);
    let channels = layout.channel_count();
    let sample_rate = if info.sample_rate > 0 {
        info.sample_rate
    } else {
        48_000
    };

    let mut params = CodecParameters::audio(CodecId::new(oxideav_ac3::CODEC_ID_STR_EAC3));
    params.channels = Some(channels);
    params.sample_format = Some(SampleFormat::F32);
    params.sample_rate = Some(sample_rate);

    let decoder = oxideav_ac3::decoder::make_eac3_decoder_with_joc_layout(&params, layout)
        .map_err(|e| anyhow::anyhow!("无法初始化纯 Rust E-AC-3 / Atmos 解码器：{e}"))?;

    let stream_pos = first_moof_offset.unwrap_or(cursor);
    let mut source = Fmp4Eac3Source {
        reader,
        stream_pos,
        first_moof_offset: stream_pos,
        seekable,
        info,
        channels,
        sample_rate,
        decoder,
        pending_samples: VecDeque::new(),
        active_mdat_end: None,
        pcm_buf: Vec::with_capacity(1536 * usize::from(channels)),
        pcm_pos: 0,
        flushed: false,
        eof: false,
    };

    // 预解码第一帧，确认实际采样率与输出声道数，同时验证流可读。
    source.fill_pcm_buffer()?;
    if source.pcm_buf.is_empty() && source.eof {
        bail!("E-AC-3 音频流中未解码出任何有效音频帧");
    }

    Ok(Ok(source))
}

pub(crate) struct Fmp4Eac3Source<R: Read + Seek> {
    reader: BufReader<R>,
    stream_pos: u64,
    first_moof_offset: u64,
    seekable: bool,
    info: TrackMoovInfo,
    channels: u16,
    sample_rate: u32,
    decoder: Box<dyn OxideDecoder>,
    pending_samples: VecDeque<PendingSample>,
    active_mdat_end: Option<u64>,
    pcm_buf: Vec<f32>,
    pcm_pos: usize,
    flushed: bool,
    eof: bool,
}

impl<R: Read + Seek> Fmp4Eac3Source<R> {
    fn read_exact_tracked(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.reader.read_exact(buf)?;
        self.stream_pos += buf.len() as u64;
        Ok(())
    }

    fn advance_to(&mut self, target: u64) -> Result<()> {
        if target == self.stream_pos {
            return Ok(());
        }
        if target > self.stream_pos {
            let delta = target - self.stream_pos;
            skip_bytes(&mut self.reader, delta, self.seekable)?;
            self.stream_pos = target;
            return Ok(());
        }
        if self.seekable {
            self.reader.seek(SeekFrom::Start(target))?;
            self.stream_pos = target;
            Ok(())
        } else {
            bail!(
                "流式 E-AC-3 样本偏移回退（target={target}, current={}）",
                self.stream_pos
            );
        }
    }

    fn next_access_unit(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if let Some(sample) = self.pending_samples.pop_front() {
                if sample.size == 0 {
                    continue;
                }
                if sample.size as usize > MAX_SAMPLE_BYTES {
                    bail!("E-AC-3 样本尺寸异常（{} 字节）", sample.size);
                }
                self.advance_to(sample.offset)?;
                let mut payload = vec![0u8; sample.size as usize];
                self.read_exact_tracked(&mut payload)
                    .context("读取 E-AC-3 音频样本失败")?;
                if self.pending_samples.is_empty()
                    && let Some(mdat_end) = self.active_mdat_end.take()
                    && mdat_end > self.stream_pos
                {
                    let _ = self.advance_to(mdat_end);
                }
                return Ok(Some(payload));
            }

            // 先确保上一个 mdat 尾部已跳过。
            if let Some(mdat_end) = self.active_mdat_end.take()
                && mdat_end > self.stream_pos
            {
                self.advance_to(mdat_end)?;
            }

            let box_start = self.stream_pos;
            let Some((box_len, kind, header_len)) = read_box_header(&mut self.reader)? else {
                return Ok(None);
            };
            self.stream_pos += header_len;
            let payload_len = match box_len {
                Some(total) => total.saturating_sub(header_len),
                None => {
                    // size == 0：延伸至文件末尾。
                    if kind == *b"mdat" && !self.pending_samples.is_empty() {
                        self.active_mdat_end = None;
                        continue;
                    }
                    return Ok(None);
                }
            };

            match &kind {
                b"moof" => {
                    if payload_len > MAX_MOOF_BYTES {
                        bail!("fMP4 moof 盒子过大（{payload_len} 字节）");
                    }
                    let mut moof_body = vec![0u8; payload_len as usize];
                    self.read_exact_tracked(&mut moof_body)
                        .context("读取 fMP4 moof 盒子失败")?;
                    let parsed = parse_moof_samples(
                        &moof_body,
                        box_start,
                        self.info.track_id,
                        self.info.default_sample_duration,
                        self.info.default_sample_size,
                    )?;
                    self.pending_samples.extend(parsed.samples);
                }
                b"mdat" => {
                    let mdat_end = self.stream_pos + payload_len;
                    if self.pending_samples.is_empty() {
                        skip_bytes(&mut self.reader, payload_len, self.seekable)?;
                        self.stream_pos = mdat_end;
                    } else {
                        self.active_mdat_end = Some(mdat_end);
                    }
                }
                _ => {
                    skip_bytes(&mut self.reader, payload_len, self.seekable)?;
                    self.stream_pos += payload_len;
                }
            }
        }
    }

    fn fill_pcm_buffer(&mut self) -> Result<()> {
        self.pcm_buf.clear();
        self.pcm_pos = 0;

        loop {
            match self.decoder.receive_frame() {
                Ok(Frame::Audio(frame)) => {
                    if let Some(params) = self.decoder.output_params() {
                        if let Some(sr) = params.sample_rate
                            && sr > 0
                        {
                            self.sample_rate = sr;
                        }
                        if let Some(ch) = params.channels
                            && ch > 0
                        {
                            self.channels = ch;
                        }
                    }
                    if let Some(plane) = frame.data.first()
                        && !plane.is_empty()
                    {
                        append_f32_le_bytes(&mut self.pcm_buf, plane);
                        if !self.pcm_buf.is_empty() {
                            return Ok(());
                        }
                    }
                }
                Ok(_) => continue,
                Err(OxideError::NeedMore) => {
                    if self.flushed {
                        self.eof = true;
                        return Ok(());
                    }
                    match self.next_access_unit()? {
                        Some(au) => {
                            // 首个有效同步帧校正采样率（若 moov 未准确给出）。
                            if let Some(sync) = oxideav_ac3::container::parse_sync_frame(&au)
                                && sync.sample_rate > 0
                            {
                                self.sample_rate = sync.sample_rate;
                            }
                            let pkt = Packet::new(
                                0,
                                TimeBase::new(1, i64::from(self.sample_rate.max(1))),
                                au,
                            );
                            if let Err(err) = self.decoder.send_packet(&pkt) {
                                // 若单个损坏帧被拒绝，重置内部缓冲尝试继续后续帧。
                                let _ = self.decoder.reset();
                                let _ = self.decoder.send_packet(&pkt).map_err(|_| err);
                            }
                        }
                        None => {
                            self.flushed = true;
                            let _ = self.decoder.flush();
                        }
                    }
                }
                Err(OxideError::Eof) => {
                    self.eof = true;
                    return Ok(());
                }
                Err(_) => {
                    // 跳过单个异常帧，继续尝试读取后续音频帧。
                    if self.flushed {
                        self.eof = true;
                        return Ok(());
                    }
                }
            }
        }
    }

    fn seek_internal(&mut self, target: Duration) -> Result<()> {
        if !self.seekable {
            bail!("流式 E-AC-3 音频暂不支持直接字节跳转");
        }
        let timescale = u64::from(self.info.timescale.max(1));
        let target_ticks = (target.as_secs_f64() * timescale as f64).round() as u64;

        self.reader.seek(SeekFrom::Start(self.first_moof_offset))?;
        self.stream_pos = self.first_moof_offset;
        self.pending_samples.clear();
        self.active_mdat_end = None;
        self.pcm_buf.clear();
        self.pcm_pos = 0;
        self.flushed = false;
        self.eof = false;

        let mut running_ticks: u64 = 0;
        let mut chosen_fragment: Option<(Vec<PendingSample>, Option<u64>, usize, u64)> = None;

        while let Some((box_len, kind, header_len)) = read_box_header(&mut self.reader)? {
            let box_start = self.stream_pos;
            self.stream_pos += header_len;
            let Some(total) = box_len else {
                break;
            };
            let payload_len = total.saturating_sub(header_len);

            if kind == *b"moof" {
                if payload_len > MAX_MOOF_BYTES {
                    bail!("fMP4 moof 盒子过大（{payload_len} 字节）");
                }
                let mut moof_body = vec![0u8; payload_len as usize];
                self.read_exact_tracked(&mut moof_body)?;
                let parsed = parse_moof_samples(
                    &moof_body,
                    box_start,
                    self.info.track_id,
                    self.info.default_sample_duration,
                    self.info.default_sample_size,
                )?;
                let frag_start = parsed.base_media_time.unwrap_or(running_ticks);
                let frag_dur: u64 = parsed.samples.iter().map(|s| u64::from(s.duration)).sum();
                let frag_end = frag_start.saturating_add(frag_dur);
                running_ticks = frag_end;

                if target_ticks < frag_end || frag_dur == 0 {
                    // 定位目标样本在当前 fragment 中的序号与帧内剩余偏移。
                    let mut acc = frag_start;
                    let mut target_idx = 0usize;
                    let mut intra_ticks = 0u64;
                    for (idx, sample) in parsed.samples.iter().enumerate() {
                        let next_acc = acc.saturating_add(u64::from(sample.duration));
                        if target_ticks < next_acc || idx + 1 == parsed.samples.len() {
                            target_idx = idx;
                            intra_ticks = target_ticks.saturating_sub(acc);
                            break;
                        }
                        acc = next_acc;
                    }
                    // 预读后续紧邻的 mdat 结束位置。
                    let mdat_end = peek_next_mdat_end(&mut self.reader, &mut self.stream_pos)?;
                    chosen_fragment = Some((parsed.samples, mdat_end, target_idx, intra_ticks));
                    break;
                }
            } else {
                skip_bytes(&mut self.reader, payload_len, true)?;
                self.stream_pos += payload_len;
            }
        }

        // 重置解码器状态，消除旧重叠相加与 QMF 延迟残留。
        self.decoder
            .reset()
            .map_err(|e| anyhow::anyhow!("重置 E-AC-3 解码器失败：{e}"))?;

        let Some((samples, mdat_end, target_idx, intra_ticks)) = chosen_fragment else {
            self.eof = true;
            return Ok(());
        };

        // 若目标样本前存在一帧，先解码 1 帧作为 preroll 预热 IMDCT/QMF 滤波器，避免跳转爆音。
        let preroll_idx = target_idx.saturating_sub(1);
        let has_preroll = preroll_idx < target_idx;

        self.active_mdat_end = mdat_end;
        self.pending_samples.extend(samples.into_iter().skip(preroll_idx));

        if has_preroll {
            self.fill_pcm_buffer()?;
            self.pcm_buf.clear();
            self.pcm_pos = 0;
        }
        self.fill_pcm_buffer()?;

        if intra_ticks > 0 && !self.pcm_buf.is_empty() {
            let skip_frames = ((intra_ticks as f64 / timescale as f64)
                * f64::from(self.sample_rate))
            .round() as usize;
            let skip_samples = skip_frames
                .saturating_mul(usize::from(self.channels))
                .min(self.pcm_buf.len());
            self.pcm_pos = skip_samples;
        }
        Ok(())
    }
}

impl<R: Read + Seek + Send> Iterator for Fmp4Eac3Source<R> {
    type Item = Sample;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.pcm_pos < self.pcm_buf.len() {
                let sample = self.pcm_buf[self.pcm_pos];
                self.pcm_pos += 1;
                return Some(sample);
            }
            if self.eof {
                return None;
            }
            if self.fill_pcm_buffer().is_err() {
                self.eof = true;
                return None;
            }
            if self.pcm_buf.is_empty() && self.eof {
                return None;
            }
        }
    }
}

impl<R: Read + Seek + Send> Source for Fmp4Eac3Source<R> {
    fn current_span_len(&self) -> Option<usize> {
        None
    }

    fn channels(&self) -> ChannelCount {
        NonZero::new(self.channels.max(1)).expect("non-zero channels")
    }

    fn sample_rate(&self) -> SampleRate {
        NonZero::new(self.sample_rate.max(1)).expect("non-zero sample rate")
    }

    fn total_duration(&self) -> Option<Duration> {
        if self.info.timescale == 0 || self.info.duration_ticks == 0 {
            return None;
        }
        Some(Duration::from_secs_f64(
            self.info.duration_ticks as f64 / f64::from(self.info.timescale),
        ))
    }

    fn try_seek(&mut self, pos: Duration) -> std::result::Result<(), SeekError> {
        if !self.seekable {
            return Err(SeekError::NotSupported {
                underlying_source: "streaming fMP4 E-AC-3",
            });
        }
        self.seek_internal(pos)
            .map_err(|err| SeekError::Other(std::sync::Arc::new(ArcBoxError(err.to_string()))))
    }
}

#[derive(Debug)]
struct ArcBoxError(String);

impl std::fmt::Display for ArcBoxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArcBoxError {}

fn append_f32_le_bytes(out: &mut Vec<f32>, bytes: &[u8]) {
    out.reserve(bytes.len() / 4);
    for chunk in bytes.chunks_exact(4) {
        let val = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        out.push(if val.is_finite() {
            val.clamp(-1.0, 1.0)
        } else {
            0.0
        });
    }
}

fn read_box_header<R: Read>(reader: &mut R) -> io::Result<Option<(Option<u64>, [u8; 4], u64)>> {
    let mut head = [0u8; 8];
    let mut filled = 0usize;
    while filled < 8 {
        match reader.read(&mut head[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated MP4 box header",
                ));
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    let size32 = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    let kind = [head[4], head[5], head[6], head[7]];
    match size32 {
        0 => Ok(Some((None, kind, 8))),
        1 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext)?;
            let size64 = u64::from_be_bytes(ext);
            if size64 < 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid 64-bit MP4 box size",
                ));
            }
            Ok(Some((Some(size64), kind, 16)))
        }
        2..=7 => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid MP4 box size",
        )),
        n => Ok(Some((Some(u64::from(n)), kind, 8))),
    }
}

fn skip_bytes<R: Read + Seek>(reader: &mut R, len: u64, seekable: bool) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    if seekable {
        reader.seek(SeekFrom::Current(len as i64))?;
        return Ok(());
    }
    let mut remaining = len;
    let mut scratch = [0u8; 8192];
    while remaining > 0 {
        let to_read = (remaining as usize).min(scratch.len());
        reader.read_exact(&mut scratch[..to_read])?;
        remaining -= to_read as u64;
    }
    Ok(())
}

fn peek_next_mdat_end<R: Read + Seek>(
    reader: &mut R,
    stream_pos: &mut u64,
) -> Result<Option<u64>> {
    while let Some((box_len, kind, header_len)) = read_box_header(reader)? {
        *stream_pos += header_len;
        if kind == *b"mdat" {
            return Ok(box_len.map(|total| *stream_pos + total.saturating_sub(header_len)));
        }
        let Some(total) = box_len else {
            return Ok(None);
        };
        let payload_len = total.saturating_sub(header_len);
        skip_bytes(reader, payload_len, true)?;
        *stream_pos += payload_len;
    }
    Ok(None)
}

fn slice_box<'a>(buf: &'a [u8], b: &RawBox) -> &'a [u8] {
    &buf[b.start as usize..(b.start + b.len) as usize]
}

fn box_body<'a>(buf: &'a [u8], b: &RawBox) -> &'a [u8] {
    let raw = slice_box(buf, b);
    let header_len = if raw.len() >= 16 && u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) == 1
    {
        16
    } else {
        8
    };
    &raw[header_len.min(raw.len())..]
}

fn parse_moov_from_slice(data: &[u8]) -> Result<Option<TrackMoovInfo>> {
    let Ok(boxes) = mp4::walk_boxes(data) else {
        return Ok(None);
    };
    let Some(moov) = boxes.iter().find(|b| b.kind == *b"moov") else {
        return Ok(None);
    };
    parse_moov_body(box_body(data, moov))
}

fn parse_moov_body(moov_body: &[u8]) -> Result<Option<TrackMoovInfo>> {
    let boxes = mp4::walk_boxes(moov_body).map_err(|e| anyhow::anyhow!("解析 moov 失败：{e}"))?;

    let mut mvhd_timescale = 0u32;
    let mut mvhd_duration = 0u64;
    let mut mehd_duration = 0u64;
    let mut trex_map: Vec<(u32, u32, u32)> = Vec::new();

    for b in &boxes {
        match &b.kind {
            b"mvhd" => {
                let body = box_body(moov_body, b);
                if body.len() >= 20 {
                    let version = body[0];
                    if version == 1 && body.len() >= 32 {
                        mvhd_timescale = u32::from_be_bytes(body[20..24].try_into().unwrap());
                        mvhd_duration = u64::from_be_bytes(body[24..32].try_into().unwrap());
                    } else if version == 0 && body.len() >= 20 {
                        mvhd_timescale = u32::from_be_bytes(body[12..16].try_into().unwrap());
                        mvhd_duration =
                            u64::from(u32::from_be_bytes(body[16..20].try_into().unwrap()));
                    }
                }
            }
            b"mvex" => {
                let mvex_body = box_body(moov_body, b);
                if let Ok(mvex_children) = mp4::walk_boxes(mvex_body) {
                    for child in &mvex_children {
                        if child.kind == *b"mehd" {
                            let body = box_body(mvex_body, child);
                            if body.len() >= 8 {
                                if body[0] == 1 && body.len() >= 12 {
                                    mehd_duration =
                                        u64::from_be_bytes(body[4..12].try_into().unwrap());
                                } else {
                                    mehd_duration = u64::from(u32::from_be_bytes(
                                        body[4..8].try_into().unwrap(),
                                    ));
                                }
                            }
                        } else if child.kind == *b"trex" {
                            let body = box_body(mvex_body, child);
                            // ver_flags(4) | track_id(4) | default_sdi(4) | default_dur(4) | default_size(4) | default_flags(4)
                            if body.len() >= 20 {
                                let tid = u32::from_be_bytes(body[4..8].try_into().unwrap());
                                let dur = u32::from_be_bytes(body[12..16].try_into().unwrap());
                                let size = u32::from_be_bytes(body[16..20].try_into().unwrap());
                                trex_map.push((tid, dur, size));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for b in &boxes {
        if b.kind != *b"trak" {
            continue;
        }
        let trak_body = box_body(moov_body, b);
        let Ok(trak_children) = mp4::walk_boxes(trak_body) else {
            continue;
        };

        let mut track_id = 0u32;
        let mut mdhd_timescale = 0u32;
        let mut mdhd_duration = 0u64;
        let mut codec_fourcc: Option<[u8; 4]> = None;
        let mut sample_rate = 0u32;

        for child in &trak_children {
            match &child.kind {
                b"tkhd" => {
                    let body = box_body(trak_body, child);
                    if body.len() >= 16 {
                        let version = body[0];
                        let off = if version == 1 { 20 } else { 12 };
                        if body.len() >= off + 4 {
                            track_id =
                                u32::from_be_bytes(body[off..off + 4].try_into().unwrap());
                        }
                    }
                }
                b"mdia" => {
                    let mdia_body = box_body(trak_body, child);
                    let Ok(mdia_children) = mp4::walk_boxes(mdia_body) else {
                        continue;
                    };
                    for mc in &mdia_children {
                        if mc.kind == *b"mdhd" {
                            let body = box_body(mdia_body, mc);
                            if body.len() >= 20 {
                                if body[0] == 1 && body.len() >= 32 {
                                    mdhd_timescale =
                                        u32::from_be_bytes(body[20..24].try_into().unwrap());
                                    mdhd_duration =
                                        u64::from_be_bytes(body[24..32].try_into().unwrap());
                                } else {
                                    mdhd_timescale =
                                        u32::from_be_bytes(body[12..16].try_into().unwrap());
                                    mdhd_duration = u64::from(u32::from_be_bytes(
                                        body[16..20].try_into().unwrap(),
                                    ));
                                }
                            }
                        } else if mc.kind == *b"minf" {
                            let minf_body = box_body(mdia_body, mc);
                            if let Ok(minf_children) = mp4::walk_boxes(minf_body)
                                && let Some(stbl) =
                                    minf_children.iter().find(|x| x.kind == *b"stbl")
                            {
                                let stbl_body = box_body(minf_body, stbl);
                                if let Ok(stbl_children) = mp4::walk_boxes(stbl_body)
                                    && let Some(stsd) =
                                        stbl_children.iter().find(|x| x.kind == *b"stsd")
                                {
                                    let stsd_body = box_body(stbl_body, stsd);
                                    if stsd_body.len() >= 8
                                        && let Ok(entries) = mp4::walk_boxes(&stsd_body[8..])
                                        && let Some(entry) = entries.first()
                                    {
                                        codec_fourcc = Some(entry.kind);
                                        let entry_body = box_body(&stsd_body[8..], entry);
                                        // AudioSampleEntry: reserved(6)+data_ref(2)+reserved(8)+ch(2)+ss(2)+pre(2)+res(2)+sr_hi(2)+sr_lo(2)
                                        if entry_body.len() >= 28 {
                                            let sr_hi = u16::from_be_bytes([
                                                entry_body[24],
                                                entry_body[25],
                                            ]);
                                            if sr_hi > 0 {
                                                sample_rate = u32::from(sr_hi);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(fourcc) = codec_fourcc {
            let (def_dur, def_size) = trex_map
                .iter()
                .find(|(tid, _, _)| *tid == track_id)
                .map(|(_, d, s)| (*d, *s))
                .unwrap_or((DEFAULT_EAC3_SAMPLES_PER_FRAME, 0));
            let timescale = if mdhd_timescale > 0 {
                mdhd_timescale
            } else if sample_rate > 0 {
                sample_rate
            } else {
                48_000
            };
            let duration_ticks = if mdhd_duration > 0 {
                mdhd_duration
            } else if mehd_duration > 0 && mvhd_timescale > 0 {
                ((mehd_duration as u128 * u128::from(timescale)) / u128::from(mvhd_timescale))
                    as u64
            } else if mvhd_duration > 0 && mvhd_timescale > 0 {
                ((mvhd_duration as u128 * u128::from(timescale)) / u128::from(mvhd_timescale))
                    as u64
            } else {
                0
            };
            return Ok(Some(TrackMoovInfo {
                track_id,
                codec_fourcc: fourcc,
                timescale,
                duration_ticks,
                sample_rate,
                default_sample_duration: if def_dur > 0 {
                    def_dur
                } else {
                    DEFAULT_EAC3_SAMPLES_PER_FRAME
                },
                default_sample_size: def_size,
            }));
        }
    }

    Ok(None)
}

struct ParsedMoof {
    base_media_time: Option<u64>,
    samples: Vec<PendingSample>,
}

fn parse_moof_samples(
    moof_body: &[u8],
    moof_start: u64,
    want_track_id: u32,
    trex_default_duration: u32,
    trex_default_size: u32,
) -> Result<ParsedMoof> {
    let boxes = mp4::walk_boxes(moof_body).map_err(|e| anyhow::anyhow!("解析 moof 失败：{e}"))?;
    let mut base_media_time = None;
    let mut samples = Vec::new();

    for b in &boxes {
        if b.kind != *b"traf" {
            continue;
        }
        let traf_body = box_body(moof_body, b);
        let inner =
            mp4::walk_boxes(traf_body).map_err(|e| anyhow::anyhow!("解析 traf 失败：{e}"))?;

        let mut track_id = 0u32;
        let mut base_data_offset: Option<u64> = None;
        let mut default_duration = trex_default_duration;
        let mut default_size = trex_default_size;

        for tc in &inner {
            match &tc.kind {
                b"tfhd" => {
                    let body = box_body(traf_body, tc);
                    if body.len() < 8 {
                        continue;
                    }
                    let flags = ((body[1] as u32) << 16) | ((body[2] as u32) << 8) | body[3] as u32;
                    track_id = u32::from_be_bytes(body[4..8].try_into().unwrap());
                    let mut pos = 8usize;
                    if flags & 0x000001 != 0 && body.len() >= pos + 8 {
                        base_data_offset =
                            Some(u64::from_be_bytes(body[pos..pos + 8].try_into().unwrap()));
                        pos += 8;
                    }
                    if flags & 0x000002 != 0 && body.len() >= pos + 4 {
                        pos += 4; // sample_description_index
                    }
                    if flags & 0x000008 != 0 && body.len() >= pos + 4 {
                        default_duration =
                            u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                        pos += 4;
                    }
                    if flags & 0x000010 != 0 && body.len() >= pos + 4 {
                        default_size = u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    }
                }
                b"tfdt" => {
                    let body = box_body(traf_body, tc);
                    if body.len() >= 8 {
                        base_media_time = if body[0] == 1 && body.len() >= 12 {
                            Some(u64::from_be_bytes(body[4..12].try_into().unwrap()))
                        } else {
                            Some(u64::from(u32::from_be_bytes(
                                body[4..8].try_into().unwrap(),
                            )))
                        };
                    }
                }
                _ => {}
            }
        }

        if want_track_id != 0 && track_id != want_track_id {
            continue;
        }

        let base = base_data_offset.unwrap_or(moof_start);
        for tc in &inner {
            if tc.kind != *b"trun" {
                continue;
            }
            let body = box_body(traf_body, tc);
            if body.len() < 8 {
                continue;
            }
            let flags = ((body[1] as u32) << 16) | ((body[2] as u32) << 8) | body[3] as u32;
            let sample_count = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
            let mut pos = 8usize;
            let data_offset = if flags & 0x000001 != 0 && body.len() >= pos + 4 {
                let off = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                pos += 4;
                off
            } else {
                0
            };
            if flags & 0x000004 != 0 && body.len() >= pos + 4 {
                pos += 4; // first_sample_flags
            }
            let mut cur_offset = (base as i128 + i128::from(data_offset)).max(0) as u64;
            let has_dur = flags & 0x000100 != 0;
            let has_size = flags & 0x000200 != 0;
            let has_flags = flags & 0x000400 != 0;
            let has_cto = flags & 0x000800 != 0;

            samples.reserve(sample_count);
            for _ in 0..sample_count {
                let dur = if has_dur && body.len() >= pos + 4 {
                    let v = u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    v
                } else {
                    default_duration
                };
                let size = if has_size && body.len() >= pos + 4 {
                    let v = u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    v
                } else {
                    default_size
                };
                if has_flags && body.len() >= pos + 4 {
                    pos += 4;
                }
                if has_cto && body.len() >= pos + 4 {
                    pos += 4;
                }
                samples.push(PendingSample {
                    offset: cur_offset,
                    size,
                    duration: dur,
                });
                cur_offset += u64::from(size);
            }
        }
    }

    Ok(ParsedMoof {
        base_media_time,
        samples,
    })
}

#[cfg(test)]
pub(crate) use tests::build_test_eac3_fmp4_bytes;

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use oxideav_core::{AudioFrame, ChannelLayout, CodecId, CodecParameters, Frame, SampleFormat};

    use super::*;

    fn wrap_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    fn encode_test_eac3_packets(frame_count: usize, channels: u16) -> Vec<Vec<u8>> {
        let mut params = CodecParameters::audio(CodecId::new(oxideav_ac3::CODEC_ID_STR_EAC3));
        params.sample_rate = Some(48_000);
        params.channels = Some(channels);
        params.sample_format = Some(SampleFormat::S16);
        params.channel_layout = Some(if channels == 6 {
            ChannelLayout::Surround51
        } else {
            ChannelLayout::Stereo
        });
        params.bit_rate = Some(if channels == 6 { 448_000 } else { 256_000 });

        let mut enc = oxideav_ac3::eac3::encoder::make_encoder(&params).expect("eac3 encoder");
        let mut packets = Vec::new();
        for frame_idx in 0..frame_count {
            let mut data = Vec::with_capacity(1536 * usize::from(channels) * 2);
            for s in 0..1536usize {
                let t = (frame_idx * 1536 + s) as f32 / 48_000.0;
                let sample = ((t * 440.0 * std::f32::consts::TAU).sin() * 12000.0) as i16;
                for ch in 0..channels {
                    let val = if ch == 3 { 0 } else { sample };
                    data.extend_from_slice(&val.to_le_bytes());
                }
            }
            let af = AudioFrame {
                samples: 1536,
                pts: Some((frame_idx * 1536) as i64),
                data: vec![data],
            };
            enc.send_frame(&Frame::Audio(af)).expect("send_frame");
            while let Ok(pkt) = enc.receive_packet() {
                packets.push(pkt.data);
            }
        }
        let _ = enc.flush();
        while let Ok(pkt) = enc.receive_packet() {
            packets.push(pkt.data);
        }
        packets
    }

    fn build_test_eac3_fmp4(packets: &[Vec<u8>], fragments: usize) -> Vec<u8> {
        let ftyp = wrap_box(b"ftyp", b"isom\0\0\x02\0isommp41");

        // AudioSampleEntry `ec-3`: fixed 28 bytes (sample_rate = 48000 at bytes 24..26).
        let mut ec3_body = vec![0u8; 28];
        ec3_body[7] = 1; // data_reference_index
        ec3_body[16..18].copy_from_slice(&6u16.to_be_bytes());
        ec3_body[18..20].copy_from_slice(&16u16.to_be_bytes());
        ec3_body[24..26].copy_from_slice(&48_000u16.to_be_bytes());
        let ec3_entry = wrap_box(b"ec-3", &ec3_body);

        let mut stsd_body = Vec::new();
        stsd_body.extend_from_slice(&0u32.to_be_bytes()); // ver/flags
        stsd_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count
        stsd_body.extend_from_slice(&ec3_entry);
        let stsd = wrap_box(b"stsd", &stsd_body);

        let stbl = wrap_box(b"stbl", &stsd);
        let minf = wrap_box(b"minf", &stbl);

        let total_ticks = (packets.len() as u32) * 1536;
        let mut mdhd_body = vec![0u8; 24];
        mdhd_body[12..16].copy_from_slice(&48_000u32.to_be_bytes());
        mdhd_body[16..20].copy_from_slice(&total_ticks.to_be_bytes());
        let mdhd = wrap_box(b"mdhd", &mdhd_body);

        let mut mdia_body = Vec::new();
        mdia_body.extend_from_slice(&mdhd);
        mdia_body.extend_from_slice(&minf);
        let mdia = wrap_box(b"mdia", &mdia_body);

        let mut tkhd_body = vec![0u8; 84];
        tkhd_body[3] = 3;
        tkhd_body[12..16].copy_from_slice(&1u32.to_be_bytes());
        let tkhd = wrap_box(b"tkhd", &tkhd_body);

        let mut trak_body = Vec::new();
        trak_body.extend_from_slice(&tkhd);
        trak_body.extend_from_slice(&mdia);
        let trak = wrap_box(b"trak", &trak_body);

        let mut trex_body = vec![0u8; 24];
        trex_body[4..8].copy_from_slice(&1u32.to_be_bytes());
        trex_body[8..12].copy_from_slice(&1u32.to_be_bytes());
        trex_body[12..16].copy_from_slice(&1536u32.to_be_bytes());
        let trex = wrap_box(b"trex", &trex_body);
        let mvex = wrap_box(b"mvex", &trex);

        let mut mvhd_body = vec![0u8; 100];
        mvhd_body[12..16].copy_from_slice(&48_000u32.to_be_bytes());
        mvhd_body[16..20].copy_from_slice(&total_ticks.to_be_bytes());
        let mvhd = wrap_box(b"mvhd", &mvhd_body);

        let mut moov_body = Vec::new();
        moov_body.extend_from_slice(&mvhd);
        moov_body.extend_from_slice(&trak);
        moov_body.extend_from_slice(&mvex);
        let moov = wrap_box(b"moov", &moov_body);

        let mut out = Vec::new();
        out.extend_from_slice(&ftyp);
        out.extend_from_slice(&moov);

        let per_frag = (packets.len() / fragments.max(1)).max(1);
        let mut base_time = 0u64;
        for chunk in packets.chunks(per_frag) {
            let mut tfhd_body = vec![0u8; 8];
            tfhd_body[4..8].copy_from_slice(&1u32.to_be_bytes());
            let tfhd = wrap_box(b"tfhd", &tfhd_body);

            let mut tfdt_body = Vec::new();
            tfdt_body.extend_from_slice(&[1, 0, 0, 0]);
            tfdt_body.extend_from_slice(&base_time.to_be_bytes());
            let tfdt = wrap_box(b"tfdt", &tfdt_body);

            // trun with data_offset (0x01) + sample_duration (0x100) + sample_size (0x200)
            let mut trun_body = Vec::new();
            trun_body.extend_from_slice(&[0, 0, 0x03, 0x01]);
            trun_body.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
            let data_offset_pos = trun_body.len();
            trun_body.extend_from_slice(&0i32.to_be_bytes());
            for pkt in chunk {
                trun_body.extend_from_slice(&1536u32.to_be_bytes());
                trun_body.extend_from_slice(&(pkt.len() as u32).to_be_bytes());
            }

            // Patch data_offset = moof_size + 8 (mdat header).
            let trun_len = 8 + trun_body.len();
            let traf_len = 8 + tfhd.len() + tfdt.len() + trun_len;
            let moof_len = 8 + traf_len;
            let data_offset = (moof_len + 8) as i32;
            trun_body[data_offset_pos..data_offset_pos + 4]
                .copy_from_slice(&data_offset.to_be_bytes());
            let trun = wrap_box(b"trun", &trun_body);

            let mut traf_body = Vec::new();
            traf_body.extend_from_slice(&tfhd);
            traf_body.extend_from_slice(&tfdt);
            traf_body.extend_from_slice(&trun);
            let traf = wrap_box(b"traf", &traf_body);
            let moof = wrap_box(b"moof", &traf);

            let mut mdat_payload = Vec::new();
            for pkt in chunk {
                mdat_payload.extend_from_slice(pkt);
            }
            let mdat = wrap_box(b"mdat", &mdat_payload);

            out.extend_from_slice(&moof);
            out.extend_from_slice(&mdat);
            base_time += (chunk.len() as u64) * 1536;
        }
        out
    }

    pub(crate) fn build_test_eac3_fmp4_bytes(num_frames: usize) -> Result<Vec<u8>> {
        let packets = encode_test_eac3_packets(num_frames, 6);
        Ok(build_test_eac3_fmp4(&packets, 2))
    }

    #[test]
    fn decodes_5_1_eac3_fmp4_to_stereo_and_surround_with_seek() -> Result<()> {
        let packets = encode_test_eac3_packets(24, 6);
        assert!(packets.len() >= 20);
        let fmp4 = build_test_eac3_fmp4(&packets, 4);
        assert!(is_eac3_init_bytes(&fmp4));

        // 1. 立体声输出设备（2ch）：自动下混/JOC 渲染为 2 声道 48kHz PCM，且非静音。
        let mut stereo = try_open_fmp4_eac3(BufReader::new(Cursor::new(fmp4.clone())), true, 2)?
            .ok()
            .expect("should detect ec-3 fMP4");
        assert_eq!(stereo.channels().get(), 2);
        assert_eq!(stereo.sample_rate().get(), 48_000);
        assert!(stereo.total_duration().is_some());

        let first_chunk: Vec<f32> = stereo.by_ref().take(4800 * 2).collect();
        assert_eq!(first_chunk.len(), 4800 * 2);
        let peak = first_chunk
            .iter()
            .fold(0.0f32, |acc, &s| acc.max(s.abs()));
        assert!(peak > 0.05, "expected audible decoded PCM, got peak={peak}");

        // 2. 跳转至中段 320ms 处并继续解码，验证无错误且仍有有效音频信号。
        stereo
            .try_seek(Duration::from_millis(320))
            .expect("seek should succeed");
        let after_seek: Vec<f32> = stereo.by_ref().take(3072 * 2).collect();
        assert_eq!(after_seek.len(), 3072 * 2);
        let seek_peak = after_seek.iter().fold(0.0f32, |acc, &s| acc.max(s.abs()));
        assert!(
            seek_peak > 0.05,
            "expected audible PCM after seek, got peak={seek_peak}"
        );

        // 3. 5.1 输出设备（6ch）：原生 6 声道渲染输出。
        let mut surround = try_open_fmp4_eac3(BufReader::new(Cursor::new(fmp4)), true, 6)?
            .ok()
            .expect("should detect ec-3 fMP4 for 5.1");
        assert_eq!(surround.channels().get(), 6);
        let s51: Vec<f32> = surround.by_ref().take(1536 * 6).collect();
        assert_eq!(s51.len(), 1536 * 6);
        Ok(())
    }

    #[tokio::test]
    async fn prepared_playback_handles_tagged_eac3_local_file_with_resume() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("lycoris-eac3-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("atmos.m4a");
        let packets = encode_test_eac3_packets(16, 6);
        let fmp4 = build_test_eac3_fmp4(&packets, 2);
        std::fs::write(&path, &fmp4)?;

        let meta = lycoris_api::DownloadMetadata {
            title: "Atmos Track".into(),
            artist: "Dolby Artist".into(),
            album: "Spatial Album".into(),
            album_artist: "Dolby Artist".into(),
            ..Default::default()
        };
        crate::metadata::write_mp4_metadata(&path, &meta, None, Some("[00:01.00]Atmos"))?;

        let cancel = tokio_util::sync::CancellationToken::new();
        let prepared =
            crate::PreparedPlayback::prepare_local_file(path, Duration::from_millis(160), 2, &cancel)
                .await?;
        drop(prepared);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
