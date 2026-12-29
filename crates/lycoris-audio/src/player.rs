use std::io::BufReader;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use rodio::cpal::traits::{DeviceTrait as _, HostTrait as _};
use rodio::decoder::DecoderError;
use rodio::source::SeekError;
use rodio::{
    ChannelCount, Decoder, DeviceSinkBuilder, MixerDeviceSink, Player, Sample, SampleRate,
    Source,
};
use tokio_util::sync::CancellationToken;

use crate::cache::{CachedAudioSource, PreparedStream};
use crate::eac3::{self, Fmp4Eac3Source};

type StreamingDecoder = Decoder<BufReader<CachedAudioSource>>;

enum PlaybackDecoder {
    Symphonia(Box<StreamingDecoder>),
    Eac3(Box<Fmp4Eac3Source<CachedAudioSource>>),
}

impl Iterator for PlaybackDecoder {
    type Item = Sample;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Symphonia(dec) => dec.next(),
            Self::Eac3(dec) => dec.next(),
        }
    }
}

impl Source for PlaybackDecoder {
    fn current_span_len(&self) -> Option<usize> {
        match self {
            Self::Symphonia(dec) => dec.current_span_len(),
            Self::Eac3(dec) => dec.current_span_len(),
        }
    }

    fn channels(&self) -> ChannelCount {
        match self {
            Self::Symphonia(dec) => dec.channels(),
            Self::Eac3(dec) => dec.channels(),
        }
    }

    fn sample_rate(&self) -> SampleRate {
        match self {
            Self::Symphonia(dec) => dec.sample_rate(),
            Self::Eac3(dec) => dec.sample_rate(),
        }
    }

    fn total_duration(&self) -> Option<Duration> {
        match self {
            Self::Symphonia(dec) => dec.total_duration(),
            Self::Eac3(dec) => dec.total_duration(),
        }
    }

    fn try_seek(&mut self, pos: Duration) -> std::result::Result<(), SeekError> {
        match self {
            Self::Symphonia(dec) => dec.try_seek(pos),
            Self::Eac3(dec) => dec.try_seek(pos),
        }
    }
}

struct CancelOnDrop(Option<CancellationToken>);

impl CancelOnDrop {
    fn new(token: Option<CancellationToken>) -> Self {
        Self(token)
    }

    fn into_inner(mut self) -> Option<CancellationToken> {
        self.0.take()
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(token) = self.0.take() {
            token.cancel();
        }
    }
}

pub struct PreparedPlayback {
    decoder: PlaybackDecoder,
    cancellation: CancelOnDrop,
    position_offset: Duration,
}

impl PreparedPlayback {
    pub(crate) async fn prepare(
        stream: PreparedStream,
        resume_at: Duration,
        device_channels: u16,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        let download = stream.cancellation.clone();
        let decoder =
            tokio::task::spawn_blocking(move || Self::new(stream, resume_at, device_channels));
        let Some(result) = cancel.run_until_cancelled(decoder).await else {
            if let Some(download) = download {
                download.cancel();
            }
            anyhow::bail!("音源准备已取消");
        };
        result.context("音频解码准备任务异常退出")?
    }

    pub async fn prepare_local_file(
        path: std::path::PathBuf,
        resume_at: Duration,
        device_channels: u16,
        cancel: &CancellationToken,
    ) -> Result<Self> {
        let stream = tokio::task::spawn_blocking(move || {
            crate::cache::prepare_local_file_stream(&path)
        })
        .await
        .context("打开本地音频文件任务异常退出")??;
        Self::prepare(stream, resume_at, device_channels, cancel).await
    }

    pub(crate) fn invalid_audio(error: &anyhow::Error) -> bool {
        matches!(
            error.downcast_ref::<DecoderError>(),
            Some(
                DecoderError::UnrecognizedFormat
                    | DecoderError::DecodeError(_)
                    | DecoderError::NoStreams
            )
        )
    }

    fn new(stream: PreparedStream, resume_at: Duration, device_channels: u16) -> Result<Self> {
        let seekable = stream.content_length.is_some();
        let pump_error = stream.pump_error;
        let init_probe_bytes = stream.init_probe_bytes;
        let format_hint = stream.format_hint;
        let reader = BufReader::new(stream.source);

        // 对 E-AC-3 / AC-3（Dolby Atmos）fMP4 自动路由至纯 Rust oxideav-ac3 + JOC 解码器；
        // 对流式非 seekable 源先用 init_probe_bytes 预检，避免回退 seek；对本地/缓存文件直接探测 moov。
        let try_eac3 = seekable
            || init_probe_bytes
                .as_deref()
                .is_some_and(eac3::is_eac3_init_bytes);

        let mut decoder = if try_eac3 {
            match eac3::try_open_fmp4_eac3(reader, seekable, device_channels) {
                Ok(Ok(eac3_source)) => PlaybackDecoder::Eac3(Box::new(eac3_source)),
                Ok(Err(rewound_reader)) => build_symphonia_decoder(
                    rewound_reader,
                    format_hint,
                    seekable,
                    stream.content_length,
                    pump_error,
                    init_probe_bytes,
                )?,
                Err(err) => {
                    if let Some(slot) = pump_error
                        && let Ok(guard) = slot.lock()
                        && let Some(real_err) = guard.as_ref()
                    {
                        anyhow::bail!("音频流拉取/解密失败：{real_err}");
                    }
                    return Err(err.context("无法解码 Dolby Atmos (E-AC-3) 音频流"));
                }
            }
        } else {
            build_symphonia_decoder(
                reader,
                format_hint,
                seekable,
                stream.content_length,
                pump_error,
                init_probe_bytes,
            )?
        };

        let mut position_offset = Duration::ZERO;
        if !resume_at.is_zero() {
            if seekable {
                decoder
                    .try_seek(resume_at)
                    .context("无法跳转到目标播放位置")?;
                position_offset = resume_at;
            } else if decoder.try_seek(resume_at).is_ok() {
                position_offset = resume_at;
            } else {
                // 流式 fMP4 在尚未完整落盘前不可按字节 seek，按采样数前跳至目标位置。
                let target_samples = (resume_at.as_secs_f64()
                    * f64::from(decoder.sample_rate().get())
                    * f64::from(decoder.channels().get()))
                    as usize;
                let mut skipped = 0usize;
                for _ in 0..target_samples {
                    if decoder.next().is_none() {
                        break;
                    }
                    skipped += 1;
                }
                let rate = f64::from(decoder.sample_rate().get())
                    * f64::from(decoder.channels().get());
                if rate > 0.0 {
                    position_offset = Duration::from_secs_f64(skipped as f64 / rate);
                }
            }
        }

        Ok(Self {
            decoder,
            cancellation: CancelOnDrop::new(stream.cancellation),
            position_offset,
        })
    }
}

fn build_symphonia_decoder(
    reader: BufReader<CachedAudioSource>,
    format_hint: &'static str,
    seekable: bool,
    content_length: Option<u64>,
    pump_error: Option<std::sync::Arc<Mutex<Option<String>>>>,
    init_probe_bytes: Option<Vec<u8>>,
) -> Result<PlaybackDecoder> {
    let builder = Decoder::builder()
        .with_data(reader)
        .with_hint(format_hint)
        .with_seekable(seekable);
    let decoder = match content_length {
        Some(len) => builder.with_byte_len(len).build(),
        None => builder.build(),
    }
    .map_err(|decode_err| {
        if let Some(slot) = pump_error
            && let Ok(guard) = slot.lock()
            && let Some(real_err) = guard.as_ref()
        {
            return anyhow::anyhow!("音频流拉取/解密失败：{real_err}");
        }
        if matches!(decode_err, DecoderError::UnrecognizedFormat)
            && let Some(init_bytes) = init_probe_bytes
            && let Some(detail) = diagnose_symphonia_init(init_bytes, format_hint)
        {
            return anyhow::Error::new(decode_err)
                .context(format!("无法解码歌曲音频流（{detail}）"));
        }
        anyhow::Error::new(decode_err).context("无法解码歌曲音频流")
    })?;
    Ok(PlaybackDecoder::Symphonia(Box::new(decoder)))
}

pub fn list_output_devices() -> Vec<String> {
    let host = rodio::cpal::default_host();
    let Ok(devices) = host.output_devices() else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for device in devices {
        if let Ok(desc) = device.description() {
            let name = desc.name().trim().to_owned();
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

pub struct AudioPlayer {
    _device: MixerDeviceSink,
    output_channels: u16,
    player: Player,
    active_stream: Mutex<Option<CancellationToken>>,
    next_stream: Mutex<Option<CancellationToken>>,
    position: Mutex<PlaybackPosition>,
}

#[derive(Default)]
struct PlaybackPosition {
    offset: Duration,
    origin: Option<Duration>,
    clock: Option<SmoothClock>,
}

#[derive(Clone, Copy)]
struct SmoothClock {
    raw: Duration,
    raw_seen: Instant,
    shown: Duration,
    shown_at: Instant,
}

impl AudioPlayer {
    pub fn new() -> Result<Self> {
        Self::with_device(None)
    }

    pub fn with_device(device_name: Option<&str>) -> Result<Self> {
        let mut device = if let Some(target) = device_name.map(str::trim).filter(|s| !s.is_empty())
        {
            let host = rodio::cpal::default_host();
            let matched = host.output_devices().ok().and_then(|devices| {
                devices.into_iter().find(|dev| {
                    dev.description()
                        .ok()
                        .is_some_and(|desc| desc.name().trim() == target)
                })
            });
            match matched {
                Some(dev) => DeviceSinkBuilder::from_device(dev)
                    .context("无法初始化所选音频输出设备")?
                    .open_sink_or_fallback()
                    .with_context(|| format!("无法打开音频输出设备“{target}”"))?,
                None => anyhow::bail!("未找到音频输出设备“{target}”"),
            }
        } else {
            DeviceSinkBuilder::open_default_sink().context("无法打开默认音频输出设备")?
        };
        device.log_on_drop(false);
        let output_channels = device.config().channel_count().get();
        let player = Player::connect_new(device.mixer());
        Ok(Self {
            _device: device,
            output_channels,
            player,
            active_stream: Mutex::new(None),
            next_stream: Mutex::new(None),
            position: Mutex::new(PlaybackPosition::default()),
        })
    }

    /// 返回当前音频输出设备的声道数（如 2 = 立体声，6 = 5.1，8 = 7.1）。
    pub fn output_channels(&self) -> u16 {
        self.output_channels
    }

    /// 将已预加载完成的下一曲目直接追加至 rodio 播放队列，实现采样级无缝切歌。
    pub fn append_gapless(&self, playback: PreparedPlayback) {
        let PreparedPlayback {
            decoder,
            cancellation,
            ..
        } = playback;
        let cancellation = cancellation.into_inner();
        if let Some(old_next) = self
            .next_stream
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replace(cancellation.unwrap_or_default())
        {
            old_next.cancel();
        }
        self.player.append(decoder);
    }

    pub fn queued_len(&self) -> usize {
        self.player.len()
    }

    /// 当前一首播完且 rodio 已自动切入预追加的下一首时，同步切换活动流令牌并重置进度原点。
    pub fn complete_gapless_transition(&self) {
        let next = self
            .next_stream
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        *self
            .active_stream
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = next;
        *self
            .position
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = PlaybackPosition::default();
    }

    pub fn replace(&self, playback: PreparedPlayback, autoplay: bool) -> Result<()> {
        let position_origin = self.player.get_pos();
        self.cancel_active_stream();
        self.player.clear();
        if !autoplay {
            self.player.pause();
        }
        let PreparedPlayback {
            decoder,
            cancellation,
            position_offset,
        } = playback;
        let cancellation = cancellation.into_inner();
        *self
            .position
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = PlaybackPosition {
            offset: position_offset,
            origin: (!position_origin.is_zero()).then_some(position_origin),
            clock: None,
        };
        self.player.append(decoder);
        *self
            .active_stream
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = cancellation;
        if autoplay {
            self.player.play();
        }
        Ok(())
    }

    pub fn toggle(&self) -> bool {
        if self.player.is_paused() {
            self.player.play();
            true
        } else {
            self.player.pause();
            false
        }
    }

    pub fn is_playing(&self) -> bool {
        !self.player.is_paused() && !self.player.empty()
    }

    pub fn position(&self) -> Duration {
        self.position_and_elapsed().0
    }

    // 断点恢复和跳转会改变显示位置，但只有当前音源实际输出的时长能证明已经开播。
    pub fn position_and_elapsed(&self) -> (Duration, Duration) {
        let raw_position = self.player.get_pos();
        let mut position = self
            .position
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let source_position = position_since_replace(raw_position, &mut position.origin);
        let absolute = absolute_position(position.offset, source_position);
        let shown = if self.player.is_paused() {
            position.clock = None;
            absolute
        } else {
            smooth_position(&mut position.clock, absolute, Instant::now())
        };
        (shown, source_position)
    }

    pub fn set_volume(&self, volume: f32) {
        self.player.set_volume(volume.clamp(0.0, 1.0));
    }

    pub fn is_empty(&self) -> bool {
        self.player.empty()
    }

    // rodio 按已输出的样本计时，不含跳转起点、暂停和等待数据的时间。
    pub fn stop(&self) -> Duration {
        let raw = self.player.get_pos();
        self.cancel_active_stream();
        let mut position = self
            .position
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let played = position_since_replace(raw, &mut position.origin);
        *position = PlaybackPosition::default();
        self.player.stop();
        played
    }

    fn cancel_active_stream(&self) {
        if let Some(cancellation) = self
            .active_stream
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            cancellation.cancel();
        }
        if let Some(cancellation) = self
            .next_stream
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            cancellation.cancel();
        }
    }
}

fn position_since_replace(raw_position: Duration, origin: &mut Option<Duration>) -> Duration {
    // 替换音源后底层时钟可能暂时仍属于上一首，先减去旧原点；
    // 观察到时钟回落后才改用新音源的相对进度，避免短暂跳到上一首的位置。
    let Some(previous_position) = *origin else {
        return raw_position;
    };
    if raw_position < previous_position {
        *origin = None;
        raw_position
    } else {
        raw_position.saturating_sub(previous_position)
    }
}

fn absolute_position(source_start: Duration, source_position: Duration) -> Duration {
    source_start.saturating_add(source_position)
}

fn smooth_position(clock: &mut Option<SmoothClock>, raw: Duration, now: Instant) -> Duration {
    // rodio 只在设备拉取缓冲时更新位置，每 30~60ms 跳一次；用墙钟外推，
    // 再以有界的速率微调追赶原始时钟，使显示位置连续且不回退。
    const SNAP: f32 = 0.25;
    const CORRECTION: f32 = 0.25;
    const MAX_EXTRAPOLATION: Duration = Duration::from_millis(100);
    let Some(state) = clock.as_mut() else {
        *clock = Some(SmoothClock {
            raw,
            raw_seen: now,
            shown: raw,
            shown_at: now,
        });
        return raw;
    };
    if raw != state.raw {
        state.raw = raw;
        state.raw_seen = now;
    }
    // 上限避免缓冲不足时无限外推，恢复后又被拉回。
    let target = (state.raw
        + now
            .saturating_duration_since(state.raw_seen)
            .min(MAX_EXTRAPOLATION))
    .as_secs_f32();
    let shown = state.shown.as_secs_f32();
    let elapsed = now.saturating_duration_since(state.shown_at).as_secs_f32();
    let error = target - shown;
    let next = if error.abs() > SNAP {
        target
    } else {
        shown + elapsed * (1. + error / CORRECTION).clamp(0., 1.5)
    };
    state.shown = Duration::from_secs_f32(next.max(0.));
    state.shown_at = now;
    state.shown
}

/// 当 `rodio` 将 `symphonia::Error::Unsupported(_)` 折叠为泛化的 `UnrecognizedFormat` 时，
/// 使用 symphonia 直接探针 init 段以提取真实的不支持原因（例如 `isomp4:` / `aac:` / `alac:`）。
fn diagnose_symphonia_init(init_bytes: Vec<u8>, format_hint: &str) -> Option<String> {
    use symphonia::core::codecs::{CODEC_TYPE_NULL, DecoderOptions};
    use symphonia::core::formats::FormatOptions;
    use symphonia::core::io::MediaSourceStream;
    use symphonia::core::meta::MetadataOptions;
    use symphonia::core::probe::Hint;

    let mut hint = Hint::new();
    hint.with_extension(format_hint);
    let mss = MediaSourceStream::new(Box::new(std::io::Cursor::new(init_bytes)), Default::default());
    let probed = match symphonia::default::get_probe().format(
        &hint,
        mss,
        &FormatOptions::default(),
        &MetadataOptions::default(),
    ) {
        Ok(probed) => probed,
        Err(err) => return Some(err.to_string()),
    };
    let Some(track) = probed
        .format
        .tracks()
        .iter()
        .find(|t| t.codec_params.codec != CODEC_TYPE_NULL)
    else {
        return Some("init 段中无受支持的音频轨道".to_owned());
    };
    if let Err(err) = symphonia::default::get_codecs()
        .make(&track.codec_params, &DecoderOptions::default())
    {
        return Some(err.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeked_source_position_stays_on_the_absolute_timeline() {
        assert_eq!(
            absolute_position(Duration::from_secs(90), Duration::from_secs(3)),
            Duration::from_secs(93)
        );
    }

    #[test]
    fn test_smooth_position() {
        let start = Instant::now();
        let mut clock = None;
        let mut previous = smooth_position(&mut clock, Duration::ZERO, start);
        // 原始时钟每 50ms 跳 50ms，每 10ms 采样一次。
        for step in 1..=100u64 {
            let raw = Duration::from_millis(step / 5 * 50);
            let shown = smooth_position(&mut clock, raw, start + Duration::from_millis(step * 10));
            let advance = shown - previous;
            assert!(advance >= Duration::from_millis(5) && advance <= Duration::from_millis(15));
            previous = shown;
        }
        assert!(previous.abs_diff(Duration::from_secs(1)) < Duration::from_millis(60));

        let seeked = smooth_position(
            &mut clock,
            Duration::from_secs(30),
            start + Duration::from_millis(1010),
        );
        assert_eq!(seeked, Duration::from_secs(30));
    }

    #[test]
    fn replacement_position_ignores_the_previous_source_clock_until_it_resets() {
        let mut origin = Some(Duration::from_secs(48));

        assert_eq!(
            position_since_replace(Duration::from_millis(48_120), &mut origin),
            Duration::from_millis(120)
        );
        assert_eq!(
            position_since_replace(Duration::from_millis(15), &mut origin),
            Duration::from_millis(15)
        );
        assert_eq!(origin, None);
    }

    #[test]
    fn non_seekable_m4a_without_byte_len_does_not_panic_in_symphonia_init() {
        // 最小 ftyp 盒子：若错误开启 with_seekable(true) 且未提供 byte_len，
        // symphonia IsoMp4Reader::try_new 会返回 SeekError::Unseekable，
        // 触发 rodio 0.23.0 unreachable! panic；关闭 seekable 后应优雅返回解码错误。
        let ftyp: Vec<u8> = vec![
            0x00, 0x00, 0x00, 0x18, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm', 0x00, 0x00,
            0x02, 0x00, b'i', b's', b'o', b'm', b'm', b'p', b'4', b'1',
        ];
        let result = Decoder::builder()
            .with_data(std::io::Cursor::new(ftyp))
            .with_hint("m4a")
            .with_seekable(false)
            .build();
        assert!(result.is_err());
    }

    #[test]
    fn cancel_on_drop_cancels_unless_disarmed() {
        let dropped_token = CancellationToken::new();
        {
            let _guard = CancelOnDrop::new(Some(dropped_token.clone()));
            assert!(!dropped_token.is_cancelled());
        }
        assert!(dropped_token.is_cancelled());

        let kept_token = CancellationToken::new();
        let disarmed = {
            let guard = CancelOnDrop::new(Some(kept_token.clone()));
            guard.into_inner()
        };
        assert!(!kept_token.is_cancelled());
        assert!(disarmed.is_some());
    }
}
