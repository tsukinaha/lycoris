//! 纯 Rust 流式音频转码至 FLAC 与标准元数据（STREAMINFO / SEEKTABLE / VORBIS_COMMENT / PICTURE）写入器。
//!
//! 特点：
//! - 零外部依赖（无需 FFmpeg / libFLAC），基于 `symphonia`、`oxideav-ac3` 与 `flacenc` 实现；
//! - 支持 Apple Music 全系格式转码：
//!   - ALAC 无损 / Hi-Res（16-bit / 24-bit，最高 192 kHz）：逐比特无损保留原始位深与采样率；
//!   - AAC / AAC Binaural：解码为 16-bit 线性 PCM 后无损封装为 FLAC；
//!   - Dolby Atmos (`ec-3` / `ac-3`)：通过纯 Rust `oxideav-ac3` + JOC 解码为 24-bit 多声道/立体声 FLAC；
//! - 边解码边按帧落盘，内存占用恒定且支持即时取消；
//! - 自动写入完整 RFC 9639 `STREAMINFO`（含精确总采样数与 PCM MD5 校验）、`SEEKTABLE`（快速跳转表）、
//!   `VORBIS_COMMENT`（标题/歌手/专辑艺人/专辑/作曲/流派/发行日期/版权/曲目号/碟号/歌词）与
//!   `PICTURE`（高清封面，自动解析 JPEG/PNG 尺寸）。

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use flacenc::bitsink::ByteSink;
use flacenc::component::{BitRepr as _, StreamInfo};
use flacenc::config;
use flacenc::error::Verify as _;
use flacenc::source::{Context as FlacContext, Fill as _, FrameBuf};
use lycoris_api::DownloadMetadata;
use rodio::Source as _;
use symphonia::core::audio::AudioBufferRef;
use symphonia::core::codecs::{CODEC_TYPE_NULL, DecoderOptions};
use symphonia::core::errors::Error as SymphoniaError;
use symphonia::core::formats::FormatOptions;
use symphonia::core::io::MediaSourceStream;
use symphonia::core::meta::MetadataOptions;
use symphonia::core::probe::Hint;
use tokio_util::sync::CancellationToken;

use crate::eac3;
use crate::metadata::CoverFormat;

const FLAC_BLOCK_SIZE: usize = 4096;
const MAX_SEEKPOINTS: usize = 128;
const STREAMINFO_PAYLOAD_LEN: usize = 34;
const SEEKPOINT_BYTES: usize = 18;
const SEEKTABLE_PAYLOAD_LEN: usize = MAX_SEEKPOINTS * SEEKPOINT_BYTES;
const METADATA_BLOCK_STREAMINFO: u8 = 0;
const METADATA_BLOCK_SEEKTABLE: u8 = 3;
const METADATA_BLOCK_VORBIS_COMMENT: u8 = 4;
const METADATA_BLOCK_PICTURE: u8 = 6;
const PLACEHOLDER_SEEKPOINT_SAMPLE: u64 = u64::MAX;

/// 将本地已解密的 `.m4a`（ALAC / AAC / E-AC-3 Atmos）流式纯 Rust 转码为带完整元数据与封面的 `.flac` 文件。
///
/// `on_progress` 回调参数为 `(已编码采样帧数, 预计总采样帧数, 当前已写入字节数)`。
pub(crate) fn transcode_m4a_to_flac(
    src_path: &Path,
    dest_path: &Path,
    meta: &DownloadMetadata,
    cover_bytes: Option<&[u8]>,
    lyrics: Option<&str>,
    on_progress: Option<&(dyn Fn(usize, usize, u64) + Send + Sync)>,
    cancel: &CancellationToken,
) -> Result<u64> {
    anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("无法创建下载目录 {}", parent.display()))?;
    }

    let file = File::open(src_path)
        .with_context(|| format!("无法打开待转码源音频 {}", src_path.display()))?;
    let reader = BufReader::with_capacity(64 * 1024, file);

    let part_path = make_part_path(dest_path);
    let transcode_result = match eac3::try_open_fmp4_eac3(reader, true, 6) {
        Ok(Ok(eac3_source)) => transcode_eac3_to_flac(
            eac3_source,
            &part_path,
            meta,
            cover_bytes,
            lyrics,
            on_progress,
            cancel,
        ),
        Ok(Err(rewound_reader)) => transcode_symphonia_to_flac(
            rewound_reader.into_inner(),
            &part_path,
            meta,
            cover_bytes,
            lyrics,
            on_progress,
            cancel,
        ),
        Err(err) => Err(err.context("无法打开 Dolby Atmos (E-AC-3) 音源进行 FLAC 转码")),
    };

    match transcode_result {
        Ok(size_bytes) => {
            fs::rename(&part_path, dest_path)
                .with_context(|| format!("无法保存 FLAC 文件 {}", dest_path.display()))?;
            Ok(size_bytes)
        }
        Err(err) => {
            let _ = fs::remove_file(&part_path);
            Err(err)
        }
    }
}

fn make_part_path(dest_path: &Path) -> PathBuf {
    let mut os = OsString::from(dest_path.as_os_str());
    os.push(format!(".{}.part", std::process::id()));
    PathBuf::from(os)
}

fn transcode_eac3_to_flac(
    mut source: eac3::Fmp4Eac3Source<File>,
    part_path: &Path,
    meta: &DownloadMetadata,
    cover_bytes: Option<&[u8]>,
    lyrics: Option<&str>,
    on_progress: Option<&(dyn Fn(usize, usize, u64) + Send + Sync)>,
    cancel: &CancellationToken,
) -> Result<u64> {
    let sample_rate = source.sample_rate().get() as usize;
    let channels = usize::from(source.channels().get());
    let bits_per_sample = 24usize;
    let estimated_samples = source
        .total_duration()
        .map(|d| (d.as_secs_f64() * sample_rate as f64).round() as usize)
        .unwrap_or(0);

    let mut encoder = FlacStreamWriter::create(
        part_path,
        sample_rate,
        channels,
        bits_per_sample,
        meta,
        cover_bytes,
        lyrics,
    )?;

    let chunk_cap = FLAC_BLOCK_SIZE * channels;
    let mut interleaved = Vec::with_capacity(chunk_cap);
    let mut last_reported_frame = 0usize;

    loop {
        anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");
        interleaved.clear();
        for _ in 0..chunk_cap {
            match source.next() {
                Some(sample) => interleaved.push(f32_to_signed_int(sample, bits_per_sample)),
                None => break,
            }
        }
        let usable = (interleaved.len() / channels) * channels;
        if usable == 0 {
            break;
        }
        encoder.push_interleaved(&interleaved[..usable], cancel)?;
        report_progress(
            on_progress,
            encoder.encoded_samples(),
            estimated_samples,
            encoder.bytes_written(),
            encoder.encoded_frames(),
            &mut last_reported_frame,
        );
    }

    let final_bytes = encoder.finish(cancel)?;
    if let Some(cb) = on_progress {
        let total = estimated_samples.max(1);
        cb(total, total, final_bytes);
    }
    Ok(final_bytes)
}

fn transcode_symphonia_to_flac(
    mut file: File,
    part_path: &Path,
    meta: &DownloadMetadata,
    cover_bytes: Option<&[u8]>,
    lyrics: Option<&str>,
    on_progress: Option<&(dyn Fn(usize, usize, u64) + Send + Sync)>,
    cancel: &CancellationToken,
) -> Result<u64> {
    file.seek(SeekFrom::Start(0))?;
    let mss = MediaSourceStream::new(Box::new(file), Default::default());
    let mut hint = Hint::new();
    hint.with_extension("m4a");
    let mut probed = symphonia::default::get_probe()
        .format(
            &hint,
            mss,
            &FormatOptions::default(),
            &MetadataOptions::default(),
        )
        .context("无法解析待转码源音频容器")?;

    let track = probed
        .format
        .default_track()
        .filter(|t| t.codec_params.codec != CODEC_TYPE_NULL)
        .or_else(|| {
            probed
                .format
                .tracks()
                .iter()
                .find(|t| t.codec_params.codec != CODEC_TYPE_NULL)
        })
        .ok_or_else(|| anyhow!("源音频中未找到可解码音轨"))?;
    let track_id = track.id;
    let codec_params = track.codec_params.clone();
    let container_bps = codec_params
        .bits_per_sample
        .or(codec_params.bits_per_coded_sample);
    let estimated_samples = codec_params.n_frames.unwrap_or(0) as usize;

    let mut decoder = symphonia::default::get_codecs()
        .make(&codec_params, &DecoderOptions::default())
        .context("无法初始化音频解码器")?;

    let mut encoder: Option<FlacStreamWriter> = None;
    let mut target_bps = 16usize;
    let mut interleaved = Vec::new();
    let mut last_reported_frame = 0usize;

    loop {
        anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");
        let packet = match probed.format.next_packet() {
            Ok(packet) => packet,
            Err(SymphoniaError::IoError(err))
                if err.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                break;
            }
            Err(SymphoniaError::ResetRequired) => {
                decoder.reset();
                continue;
            }
            Err(err) => return Err(anyhow!(err)).context("读取源音频数据包失败"),
        };
        if packet.track_id() != track_id {
            continue;
        }

        let decoded = match decoder.decode(&packet) {
            Ok(buf) => buf,
            Err(SymphoniaError::DecodeError(_)) => continue,
            Err(SymphoniaError::ResetRequired) => {
                decoder.reset();
                continue;
            }
            Err(err) => return Err(anyhow!(err)).context("解码源音频帧失败"),
        };
        if decoded.frames() == 0 {
            continue;
        }

        let enc = match encoder.as_mut() {
            Some(enc) => enc,
            None => {
                let spec = *decoded.spec();
                let sample_rate = spec.rate as usize;
                let channels = spec.channels.count();
                target_bps = choose_target_bps(&decoded, container_bps);
                let created = FlacStreamWriter::create(
                    part_path,
                    sample_rate,
                    channels,
                    target_bps,
                    meta,
                    cover_bytes,
                    lyrics,
                )?;
                encoder.insert(created)
            }
        };

        interleaved.clear();
        audio_buffer_to_interleaved_i32(&decoded, target_bps, &mut interleaved);
        if !interleaved.is_empty() {
            enc.push_interleaved(&interleaved, cancel)?;
            report_progress(
                on_progress,
                enc.encoded_samples(),
                estimated_samples,
                enc.bytes_written(),
                enc.encoded_frames(),
                &mut last_reported_frame,
            );
        }
    }

    let Some(encoder) = encoder else {
        bail!("源音频未解码出任何有效音频采样");
    };
    let final_bytes = encoder.finish(cancel)?;
    if let Some(cb) = on_progress {
        let total = estimated_samples.max(1);
        cb(total, total, final_bytes);
    }
    Ok(final_bytes)
}

fn choose_target_bps(buf: &AudioBufferRef<'_>, container_bps: Option<u32>) -> usize {
    match buf {
        AudioBufferRef::S32(_) | AudioBufferRef::U32(_) => {
            // Symphonia 的 ALAC/FLAC/PCM 解码器输出 32-bit MSB 对齐有符号整数，
            // 原始位深保存在 codec_params.bits_per_sample（常见为 16 或 24）。
            let raw = container_bps.unwrap_or(24);
            if raw <= 16 { 16 } else { 24 }
        }
        AudioBufferRef::S24(_) | AudioBufferRef::U24(_) => 24,
        AudioBufferRef::S16(_) | AudioBufferRef::U16(_) => 16,
        AudioBufferRef::S8(_) | AudioBufferRef::U8(_) => 16,
        AudioBufferRef::F32(_) | AudioBufferRef::F64(_) => {
            if container_bps.is_some_and(|bps| bps > 16) {
                24
            } else {
                16
            }
        }
    }
}

fn audio_buffer_to_interleaved_i32(
    buf: &AudioBufferRef<'_>,
    target_bps: usize,
    out: &mut Vec<i32>,
) {
    let frames = buf.frames();
    let channels = buf.spec().channels.count();
    out.reserve(frames * channels);

    match buf {
        AudioBufferRef::S32(b) => {
            let shift = 32usize.saturating_sub(target_bps);
            let planes = b.planes();
            let chans = planes.planes();
            for f in 0..frames {
                for ch in chans {
                    out.push(ch[f] >> shift);
                }
            }
        }
        AudioBufferRef::S24(b) => {
            let shift = 24usize.saturating_sub(target_bps);
            let planes = b.planes();
            let chans = planes.planes();
            for f in 0..frames {
                for ch in chans {
                    out.push(ch[f].inner() >> shift);
                }
            }
        }
        AudioBufferRef::S16(b) => {
            let shift = target_bps.saturating_sub(16);
            let planes = b.planes();
            let chans = planes.planes();
            for f in 0..frames {
                for ch in chans {
                    out.push(i32::from(ch[f]) << shift);
                }
            }
        }
        AudioBufferRef::S8(b) => {
            let shift = target_bps.saturating_sub(8);
            let planes = b.planes();
            let chans = planes.planes();
            for f in 0..frames {
                for ch in chans {
                    out.push(i32::from(ch[f]) << shift);
                }
            }
        }
        AudioBufferRef::U32(b) => {
            let shift = 32usize.saturating_sub(target_bps);
            let planes = b.planes();
            let chans = planes.planes();
            for f in 0..frames {
                for ch in chans {
                    let signed = (ch[f] ^ 0x8000_0000) as i32;
                    out.push(signed >> shift);
                }
            }
        }
        AudioBufferRef::U24(b) => {
            let shift = 24usize.saturating_sub(target_bps);
            let planes = b.planes();
            let chans = planes.planes();
            for f in 0..frames {
                for ch in chans {
                    let signed = ch[f].inner() as i32 - (1 << 23);
                    out.push(signed >> shift);
                }
            }
        }
        AudioBufferRef::U16(b) => {
            let shift = target_bps.saturating_sub(16);
            let planes = b.planes();
            let chans = planes.planes();
            for f in 0..frames {
                for ch in chans {
                    let signed = i32::from(ch[f]) - 32768;
                    out.push(signed << shift);
                }
            }
        }
        AudioBufferRef::U8(b) => {
            let shift = target_bps.saturating_sub(8);
            let planes = b.planes();
            let chans = planes.planes();
            for f in 0..frames {
                for ch in chans {
                    let signed = i32::from(ch[f]) - 128;
                    out.push(signed << shift);
                }
            }
        }
        AudioBufferRef::F32(b) => {
            let planes = b.planes();
            let chans = planes.planes();
            for f in 0..frames {
                for ch in chans {
                    out.push(f32_to_signed_int(ch[f], target_bps));
                }
            }
        }
        AudioBufferRef::F64(b) => {
            let planes = b.planes();
            let chans = planes.planes();
            for f in 0..frames {
                for ch in chans {
                    out.push(f64_to_signed_int(ch[f], target_bps));
                }
            }
        }
    }
}

#[inline]
fn f32_to_signed_int(sample: f32, bits_per_sample: usize) -> i32 {
    f64_to_signed_int(f64::from(sample), bits_per_sample)
}

#[inline]
fn f64_to_signed_int(sample: f64, bits_per_sample: usize) -> i32 {
    if !sample.is_finite() {
        return 0;
    }
    let max_val = ((1i64 << (bits_per_sample - 1)) - 1) as f64;
    let min_val = -(1i64 << (bits_per_sample - 1)) as f64;
    let scaled = (sample.clamp(-1.0, 1.0) * max_val).round();
    scaled.clamp(min_val, max_val) as i32
}

fn report_progress(
    on_progress: Option<&(dyn Fn(usize, usize, u64) + Send + Sync)>,
    encoded_samples: usize,
    estimated_samples: usize,
    bytes_written: u64,
    encoded_frames: usize,
    last_reported_frame: &mut usize,
) {
    let Some(cb) = on_progress else {
        return;
    };
    if encoded_frames.saturating_sub(*last_reported_frame) >= 12 {
        *last_reported_frame = encoded_frames;
        let total = estimated_samples.max(encoded_samples).max(1);
        cb(encoded_samples.min(total), total, bytes_written);
    }
}

struct RecordedFrame {
    sample_number: u64,
    byte_offset: u64,
    block_samples: u16,
}

struct FlacStreamWriter {
    writer: BufWriter<File>,
    encoder_cfg: flacenc::error::Verified<config::Encoder>,
    stream_info: StreamInfo,
    context: FlacContext,
    frame_buf: FrameBuf,
    byte_sink: ByteSink,
    channels: usize,
    pending: Vec<i32>,
    frame_index: usize,
    sample_offset: u64,
    frame_bytes_offset: u64,
    total_bytes_written: u64,
    seektable_payload_pos: u64,
    recorded_frames: Vec<RecordedFrame>,
}

impl FlacStreamWriter {
    fn create(
        path: &Path,
        sample_rate: usize,
        channels: usize,
        bits_per_sample: usize,
        meta: &DownloadMetadata,
        cover_bytes: Option<&[u8]>,
        lyrics: Option<&str>,
    ) -> Result<Self> {
        anyhow::ensure!(
            (1..=8).contains(&channels),
            "FLAC 仅支持 1~8 声道，当前音频为 {channels} 声道"
        );
        anyhow::ensure!(
            (4..=24).contains(&bits_per_sample),
            "FLAC 编码位深不受支持：{bits_per_sample}"
        );
        anyhow::ensure!(
            (1..=655_350).contains(&sample_rate),
            "FLAC 采样率超出范围：{sample_rate} Hz"
        );

        let mut cfg = config::Encoder::default();
        cfg.block_size = FLAC_BLOCK_SIZE;
        let encoder_cfg = cfg
            .into_verified()
            .map_err(|(_, err)| anyhow!("无效的 FLAC 编码器配置：{err}"))?;

        let mut stream_info = StreamInfo::new(sample_rate, channels, bits_per_sample)
            .map_err(|err| anyhow!("无法创建 FLAC STREAMINFO：{err}"))?;
        stream_info
            .set_block_sizes(FLAC_BLOCK_SIZE, FLAC_BLOCK_SIZE)
            .map_err(|err| anyhow!("无法设置 FLAC 块大小：{err}"))?;

        let frame_buf = FrameBuf::with_size(channels, FLAC_BLOCK_SIZE)
            .map_err(|err| anyhow!("无法分配 FLAC 帧缓冲：{err}"))?;
        let context = FlacContext::new(bits_per_sample, channels);

        let file = File::create(path)
            .with_context(|| format!("无法创建临时 FLAC 文件 {}", path.display()))?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);

        // 1. 魔数 "fLaC"
        writer.write_all(b"fLaC")?;

        // 2. 占位 STREAMINFO（总计 4 + 34 = 38 字节，位于偏移 4..42）
        let placeholder_streaminfo = [0u8; STREAMINFO_PAYLOAD_LEN];
        write_metadata_block(
            &mut writer,
            METADATA_BLOCK_STREAMINFO,
            false,
            &placeholder_streaminfo,
        )?;

        // 3. 占位 SEEKTABLE（128 个 18 字节表项，结束时回填真实跳转点）
        let seektable_payload_pos = 4 + 4 + STREAMINFO_PAYLOAD_LEN as u64 + 4;
        let seektable_placeholder = build_seektable_payload(&[]);
        write_metadata_block(
            &mut writer,
            METADATA_BLOCK_SEEKTABLE,
            false,
            &seektable_placeholder,
        )?;

        // 4. VORBIS_COMMENT 元数据块与可选 PICTURE 封面块
        let picture_payload = cover_bytes.and_then(build_picture_payload);
        let vorbis_payload = build_vorbis_comment_payload(meta, lyrics);
        write_metadata_block(
            &mut writer,
            METADATA_BLOCK_VORBIS_COMMENT,
            picture_payload.is_none(),
            &vorbis_payload,
        )?;

        if let Some(pic) = picture_payload.as_deref() {
            write_metadata_block(&mut writer, METADATA_BLOCK_PICTURE, true, pic)?;
        }

        let header_bytes = 4u64
            + (4 + STREAMINFO_PAYLOAD_LEN as u64)
            + (4 + SEEKTABLE_PAYLOAD_LEN as u64)
            + (4 + vorbis_payload.len() as u64)
            + picture_payload
                .as_ref()
                .map_or(0, |p| 4 + p.len() as u64);

        Ok(Self {
            writer,
            encoder_cfg,
            stream_info,
            context,
            frame_buf,
            byte_sink: ByteSink::with_capacity(FLAC_BLOCK_SIZE * channels * 4),
            channels,
            pending: Vec::with_capacity(FLAC_BLOCK_SIZE * channels * 2),
            frame_index: 0,
            sample_offset: 0,
            frame_bytes_offset: 0,
            total_bytes_written: header_bytes,
            seektable_payload_pos,
            recorded_frames: Vec::with_capacity(2048),
        })
    }

    fn encoded_samples(&self) -> usize {
        self.sample_offset as usize
    }

    fn encoded_frames(&self) -> usize {
        self.frame_index
    }

    fn bytes_written(&self) -> u64 {
        self.total_bytes_written
    }

    fn push_interleaved(&mut self, samples: &[i32], cancel: &CancellationToken) -> Result<()> {
        self.pending.extend_from_slice(samples);
        let full_block_len = FLAC_BLOCK_SIZE * self.channels;
        if self.pending.len() < full_block_len {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.pending);
        let mut cursor = 0usize;
        let encode_res = (|| -> Result<()> {
            while pending.len() - cursor >= full_block_len {
                anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");
                self.encode_chunk(&pending[cursor..cursor + full_block_len])?;
                cursor += full_block_len;
            }
            Ok(())
        })();
        self.pending.extend_from_slice(&pending[cursor..]);
        encode_res
    }

    fn encode_chunk(&mut self, interleaved: &[i32]) -> Result<()> {
        let block_samples = interleaved.len() / self.channels;
        if block_samples == 0 {
            return Ok(());
        }
        {
            let mut dest = (&mut self.frame_buf, &mut self.context);
            dest.fill_interleaved(interleaved)
                .map_err(|err| anyhow!("填充 FLAC 帧缓冲失败：{err}"))?;
        }
        let frame = flacenc::encode_fixed_size_frame(
            &self.encoder_cfg,
            &self.frame_buf,
            self.frame_index,
            &self.stream_info,
        )
        .map_err(|err| anyhow!("FLAC 帧编码失败：{err}"))?;

        self.stream_info.update_frame_info(&frame);

        self.byte_sink.clear();
        frame
            .write(&mut self.byte_sink)
            .map_err(|err| anyhow!("序列化 FLAC 帧失败：{err}"))?;
        let frame_bytes = self.byte_sink.as_slice();
        self.writer.write_all(frame_bytes)?;

        self.recorded_frames.push(RecordedFrame {
            sample_number: self.sample_offset,
            byte_offset: self.frame_bytes_offset,
            block_samples: block_samples as u16,
        });
        self.frame_index += 1;
        self.sample_offset += block_samples as u64;
        self.frame_bytes_offset += frame_bytes.len() as u64;
        self.total_bytes_written += frame_bytes.len() as u64;
        Ok(())
    }

    fn finish(mut self, cancel: &CancellationToken) -> Result<u64> {
        anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");
        let tail_samples = (self.pending.len() / self.channels) * self.channels;
        if tail_samples > 0 {
            let tail = std::mem::take(&mut self.pending);
            self.encode_chunk(&tail[..tail_samples])?;
        }
        anyhow::ensure!(self.sample_offset > 0, "FLAC 编码输出为空");

        // 固定块大小流按 RFC 9639 要求：STREAMINFO 的 min/max block_size 均保持固定块大小
        // （最后一帧允许短于 min_block_size）。
        self.stream_info
            .set_block_sizes(FLAC_BLOCK_SIZE, FLAC_BLOCK_SIZE)
            .map_err(|err| anyhow!("更新 FLAC STREAMINFO 块大小失败：{err}"))?;
        self.stream_info.set_md5_digest(&self.context.md5_digest());
        self.stream_info
            .set_total_samples(self.context.total_samples());

        self.byte_sink.clear();
        self.stream_info
            .write(&mut self.byte_sink)
            .map_err(|err| anyhow!("序列化 FLAC STREAMINFO 失败：{err}"))?;
        let streaminfo_payload = self.byte_sink.as_slice();
        anyhow::ensure!(
            streaminfo_payload.len() == STREAMINFO_PAYLOAD_LEN,
            "FLAC STREAMINFO 长度异常（{} 字节）",
            streaminfo_payload.len()
        );

        let seektable_payload = build_seektable_payload(&self.recorded_frames);

        self.writer.flush()?;
        let mut file = self
            .writer
            .into_inner()
            .map_err(|err| anyhow!("刷新 FLAC 文件缓冲失败：{}", err.error()))?;

        // 回填 STREAMINFO（偏移 4）
        file.seek(SeekFrom::Start(4))?;
        write_metadata_block(
            &mut file,
            METADATA_BLOCK_STREAMINFO,
            false,
            streaminfo_payload,
        )?;

        // 回填 SEEKTABLE payload
        file.seek(SeekFrom::Start(self.seektable_payload_pos))?;
        file.write_all(&seektable_payload)?;
        file.flush()?;

        Ok(self.total_bytes_written)
    }
}

fn write_metadata_block<W: std::io::Write>(
    writer: &mut W,
    block_type: u8,
    is_last: bool,
    payload: &[u8],
) -> Result<()> {
    anyhow::ensure!(
        payload.len() <= 0x00FF_FFFF,
        "FLAC 元数据块超过 16 MiB 限制（{} 字节）",
        payload.len()
    );
    let len = payload.len() as u32;
    let header = [
        (block_type & 0x7F) | if is_last { 0x80 } else { 0x00 },
        ((len >> 16) & 0xFF) as u8,
        ((len >> 8) & 0xFF) as u8,
        (len & 0xFF) as u8,
    ];
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    Ok(())
}

fn build_seektable_payload(frames: &[RecordedFrame]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEEKTABLE_PAYLOAD_LEN);
    let mut written = 0usize;

    if !frames.is_empty() {
        let count = frames.len().min(MAX_SEEKPOINTS);
        for i in 0..count {
            let idx = if count == 1 {
                0
            } else {
                (i * (frames.len() - 1)) / (count - 1)
            };
            let entry = &frames[idx];
            out.extend_from_slice(&entry.sample_number.to_be_bytes());
            out.extend_from_slice(&entry.byte_offset.to_be_bytes());
            out.extend_from_slice(&entry.block_samples.to_be_bytes());
            written += 1;
        }
    }

    for _ in written..MAX_SEEKPOINTS {
        out.extend_from_slice(&PLACEHOLDER_SEEKPOINT_SAMPLE.to_be_bytes());
        out.extend_from_slice(&0u64.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    debug_assert_eq!(out.len(), SEEKTABLE_PAYLOAD_LEN);
    out
}

fn build_vorbis_comment_payload(meta: &DownloadMetadata, lyrics: Option<&str>) -> Vec<u8> {
    let vendor = b"Lycoris";
    let mut comments: Vec<String> = Vec::with_capacity(16);

    let mut push = |key: &str, value: &str| {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            comments.push(format!("{key}={trimmed}"));
        }
    };

    push("TITLE", &meta.title);
    push("ARTIST", &meta.artist);
    let album_artist = if !meta.album_artist.trim().is_empty() {
        meta.album_artist.trim()
    } else {
        meta.artist.trim()
    };
    push("ALBUMARTIST", album_artist);
    push("ALBUM", &meta.album);
    if let Some(composer) = meta.composer.as_deref() {
        push("COMPOSER", composer);
    }
    if let Some(genre) = meta.genre.as_deref() {
        push("GENRE", genre);
    }
    if let Some(date) = meta.release_date.as_deref() {
        push("DATE", date);
    }
    if let Some(copyright) = meta.copyright.as_deref() {
        push("COPYRIGHT", copyright);
    }
    if let Some(num) = meta.track_number.filter(|&n| n > 0) {
        push("TRACKNUMBER", &num.to_string());
    }
    if let Some(total) = meta.track_total.filter(|&n| n > 0) {
        push("TRACKTOTAL", &total.to_string());
    }
    if let Some(num) = meta.disc_number.filter(|&n| n > 0) {
        push("DISCNUMBER", &num.to_string());
    }
    if let Some(total) = meta.disc_total.filter(|&n| n > 0) {
        push("DISCTOTAL", &total.to_string());
    }
    if let Some(text) = lyrics {
        push("LYRICS", text);
    }
    push("ENCODER", "Lycoris");

    // Vorbis Comment 采用小端 32 位长度前缀。
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    out.extend_from_slice(vendor);
    out.extend_from_slice(&(comments.len() as u32).to_le_bytes());
    for entry in &comments {
        let bytes = entry.as_bytes();
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
    }
    out
}

fn build_picture_payload(cover_bytes: &[u8]) -> Option<Vec<u8>> {
    // 预留 64 字节给头字段，确保整块不超过 FLAC 24-bit 块长上限。
    if cover_bytes.is_empty() || cover_bytes.len() > 0x00FF_FF00 {
        return None;
    }
    let fmt = CoverFormat::detect(cover_bytes)?;
    let (mime, dims) = match fmt {
        CoverFormat::Jpeg => (b"image/jpeg".as_slice(), parse_jpeg_dimensions(cover_bytes)),
        CoverFormat::Png => (b"image/png".as_slice(), parse_png_dimensions(cover_bytes)),
    };
    let (width, height) = dims.unwrap_or((0, 0));
    let color_depth = if width > 0 && height > 0 { 24u32 } else { 0u32 };

    let mut out = Vec::with_capacity(32 + mime.len() + cover_bytes.len());
    out.extend_from_slice(&3u32.to_be_bytes()); // Picture type 3: Cover (front)
    out.extend_from_slice(&(mime.len() as u32).to_be_bytes());
    out.extend_from_slice(mime);
    out.extend_from_slice(&0u32.to_be_bytes()); // empty description
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&color_depth.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // indexed colors (0 for non-indexed)
    out.extend_from_slice(&(cover_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(cover_bytes);
    Some(out)
}

fn parse_png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    Some((width, height))
}

fn parse_jpeg_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut i = 2usize;
    while i + 4 <= bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            continue;
        }
        if i + 2 > bytes.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            break;
        }
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof && seg_len >= 7 {
            let height = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
            let width = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
            return Some((width, height));
        }
        i += seg_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::player::PreparedPlayback;
    use std::time::Duration;
    use symphonia::core::meta::StandardTagKey;

    fn write_test_flac_from_pcm(
        path: &Path,
        sample_rate: usize,
        channels: usize,
        bps: usize,
        samples: &[i32],
        meta: &DownloadMetadata,
        cover: Option<&[u8]>,
        lyrics: Option<&str>,
    ) -> Result<u64> {
        let cancel = CancellationToken::new();
        let mut writer =
            FlacStreamWriter::create(path, sample_rate, channels, bps, meta, cover, lyrics)?;
        writer.push_interleaved(samples, &cancel)?;
        writer.finish(&cancel)
    }

    fn build_minimal_png_1x1() -> Vec<u8> {
        // 标准最小合法 PNG 头部（1x1 RGB）
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&600u32.to_be_bytes()); // width
        out.extend_from_slice(&600u32.to_be_bytes()); // height
        out.extend_from_slice(&[8, 2, 0, 0, 0]);
        out.extend_from_slice(&0u32.to_be_bytes());
        out
    }

    #[test]
    fn encodes_24bit_hires_flac_with_vorbis_comments_cover_and_seek() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("lycoris-flac-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir)?;
        let flac_path = dir.join("hires.flac");

        let sample_rate = 96_000usize;
        let channels = 2usize;
        let bps = 24usize;
        let total_frames = 12_345usize; // 非 4096 整数倍，覆盖尾帧处理
        let mut pcm = Vec::with_capacity(total_frames * channels);
        for i in 0..total_frames {
            let t = i as f64 / sample_rate as f64;
            let l = ((2.0 * std::f64::consts::PI * 440.0 * t).sin() * 4_000_000.0).round() as i32;
            let r = ((2.0 * std::f64::consts::PI * 880.0 * t).sin() * 4_000_000.0).round() as i32;
            pcm.push(l);
            pcm.push(r);
        }

        let meta = DownloadMetadata {
            title: "星が瞬くこんな夜に".into(),
            artist: "supercell".into(),
            album: "魔法使いの夜 オリジナルサウンドトラック".into(),
            album_artist: "深澤秀行".into(),
            composer: Some("ryo".into()),
            genre: Some("Soundtrack".into()),
            release_date: Some("2012-05-09".into()),
            track_number: Some(28),
            track_total: Some(58),
            disc_number: Some(3),
            disc_total: Some(3),
            copyright: Some("℗ 2012 TYPE-MOON".into()),
            content_rating: None,
            cover_url: None,
        };
        let png = build_minimal_png_1x1();
        let lyrics = "[00:12.34]星が瞬くこんな夜に";

        let written = write_test_flac_from_pcm(
            &flac_path,
            sample_rate,
            channels,
            bps,
            &pcm,
            &meta,
            Some(&png),
            Some(lyrics),
        )?;
        assert!(written > 0);

        // 用 Symphonia 完整解析并逐采样核对 24-bit 无损一致性与全部标签。
        let file = File::open(&flac_path)?;
        let mss = MediaSourceStream::new(Box::new(file), Default::default());
        let mut hint = Hint::new();
        hint.with_extension("flac");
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
        assert_eq!(tag_val(StandardTagKey::AlbumArtist).as_deref(), Some("深澤秀行"));
        assert_eq!(
            tag_val(StandardTagKey::Album).as_deref(),
            Some("魔法使いの夜 オリジナルサウンドトラック")
        );
        assert_eq!(tag_val(StandardTagKey::Composer).as_deref(), Some("ryo"));
        assert_eq!(tag_val(StandardTagKey::Genre).as_deref(), Some("Soundtrack"));
        assert_eq!(tag_val(StandardTagKey::Date).as_deref(), Some("2012-05-09"));
        assert_eq!(tag_val(StandardTagKey::TrackNumber).as_deref(), Some("28"));
        assert_eq!(tag_val(StandardTagKey::TrackTotal).as_deref(), Some("58"));
        assert_eq!(tag_val(StandardTagKey::DiscNumber).as_deref(), Some("3"));
        assert_eq!(tag_val(StandardTagKey::DiscTotal).as_deref(), Some("3"));
        assert_eq!(tag_val(StandardTagKey::Copyright).as_deref(), Some("℗ 2012 TYPE-MOON"));
        assert_eq!(tag_val(StandardTagKey::Lyrics).as_deref(), Some(lyrics));
        assert_eq!(visuals.len(), 1);
        assert_eq!(visuals[0].media_type, "image/png");
        assert_eq!(&*visuals[0].data, png.as_slice());

        let track = probed.format.default_track().unwrap();
        assert_eq!(track.codec_params.sample_rate, Some(96_000));
        assert_eq!(track.codec_params.bits_per_sample, Some(24));
        assert_eq!(track.codec_params.n_frames, Some(total_frames as u64));

        let mut dec = symphonia::default::get_codecs()
            .make(&track.codec_params, &DecoderOptions::default())?;
        let mut decoded_pcm = Vec::new();
        while let Ok(pkt) = probed.format.next_packet() {
            let buf = dec.decode(&pkt)?;
            audio_buffer_to_interleaved_i32(&buf, 24, &mut decoded_pcm);
        }
        assert_eq!(decoded_pcm, pcm, "24-bit Hi-Res FLAC 应逐采样完全无损一致");

        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn transcodes_eac3_fmp4_to_playable_flac_and_supports_local_playback() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("lycoris-flac-e2e-{}", rand::random::<u64>()));
        fs::create_dir_all(&dir)?;
        let m4a_path = dir.join("atmos.m4a");
        let flac_path = dir.join("atmos.flac");

        let eac3_bytes = crate::eac3::build_test_eac3_fmp4_bytes(4)?;
        fs::write(&m4a_path, &eac3_bytes)?;

        let meta = DownloadMetadata {
            title: "Atmos Track".into(),
            artist: "Artist".into(),
            album: "Album".into(),
            album_artist: "Artist".into(),
            ..DownloadMetadata::default()
        };
        let cancel = CancellationToken::new();
        let size = transcode_m4a_to_flac(
            &m4a_path,
            &flac_path,
            &meta,
            None,
            Some("Test lyrics"),
            None,
            &cancel,
        )?;
        assert!(size > 100);

        // 验证生成的 .flac 可直接由 Lycoris 本地播放器打开并断点续播。
        let playback = PreparedPlayback::prepare_local_file(
            flac_path.clone(),
            Duration::from_millis(20),
            2,
            &cancel,
        )
        .await?;
        drop(playback);

        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
