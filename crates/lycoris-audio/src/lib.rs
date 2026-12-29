mod cache;
mod eac3;
mod flac;
mod metadata;
mod player;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Context as _;
use lycoris_api::{
    CredentialSession, DecryptKind, DownloadMetadata, PlaybackOption, ProtocolClient, Quality,
    Track,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub use cache::{
    AudioCache, DownloadFormat, DownloadPathOptions, DownloadPathStyle, DownloadPhase,
    DownloadProgress, DownloadProgressCallback, audio_cache_limit_bytes, cache_key,
    default_download_dir, sanitize_filename, track_download_path, track_download_path_with_options,
};
pub use player::{AudioPlayer, PreparedPlayback, list_output_devices};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DownloadOptions {
    pub path: DownloadPathOptions,
    pub embed_lyrics: bool,
    pub export_lrc: bool,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            path: DownloadPathOptions::default(),
            embed_lyrics: true,
            export_lrc: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DownloadedTrack {
    pub path: PathBuf,
    pub quality: Quality,
    pub size_bytes: u64,
    pub reused_existing: bool,
}

#[derive(Clone)]
pub struct PlaybackLocation {
    pub track_mid: String,
    pub quality: Quality,
    pub options: Arc<[PlaybackOption]>,
}

pub enum PlaybackLoadEvent {
    ResolvingOptions,
    Options(Vec<Quality>),
    Finished(anyhow::Result<(PreparedPlayback, PlaybackLocation, Vec<Quality>)>),
}

/// 准备 Apple Music 曲目的解码播放流：
/// 1. 优先命中本地完整已解密 `.m4a` 缓存；
/// 2. 未命中则解析 HLS 音质档位，拉取 FairPlay 或 Widevine L3 密钥；
/// 3. FairPlay 密钥不可用时自动回退至 Widevine L3 CENC AAC，确保稳定开播；
/// 4. 边解密边写入磁盘缓存并交由 `rodio`/`symphonia` 解码（原生支持 ALAC 与 AAC）。
#[allow(clippy::too_many_arguments)]
pub async fn prepare_playback(
    audio_cache: &AudioCache,
    client: &ProtocolClient,
    credential: &CredentialSession,
    track: &Track,
    desired_quality: Quality,
    resume_at: Duration,
    device_channels: u16,
    mut options: Arc<[PlaybackOption]>,
    sender: &mpsc::Sender<PlaybackLoadEvent>,
    cancel: &CancellationToken,
) -> anyhow::Result<(PreparedPlayback, PlaybackLocation, Vec<Quality>)> {
    let mut cached = match track.preferred_quality_from_metadata(desired_quality) {
        Some(quality) => audio_cache
            .prepare_cached(track, quality, cancel)
            .await?
            .map(|stream| (quality, stream)),
        None => None,
    };

    let mut retried = false;
    loop {
        let reused = if let Some(hit) = cached.take() {
            Some(hit)
        } else if let Some(option) = options.iter().find(|opt| opt.quality == desired_quality) {
            prepare_option_with_fallback(audio_cache, client, credential, track, option, cancel)
                .await
                .ok()
        } else {
            None
        };

        let (quality, stream, available_qualities) = if let Some((quality, stream)) = reused {
            let available = if options.is_empty() {
                vec![quality]
            } else {
                options.iter().map(|opt| opt.quality).collect()
            };
            (quality, stream, available)
        } else {
            anyhow::ensure!(!cancel.is_cancelled(), "音源准备已取消");
            let _ = sender.send(PlaybackLoadEvent::ResolvingOptions).await;
            options = client.playback_options(credential, track).await?.into();
            anyhow::ensure!(!cancel.is_cancelled(), "音源准备已取消");

            let mut available_qualities = options
                .iter()
                .map(|opt| opt.quality)
                .collect::<Vec<_>>();
            let _ = sender
                .send(PlaybackLoadEvent::Options(available_qualities.clone()))
                .await;

            let candidates = Quality::fallback_order(&available_qualities, desired_quality);
            let mut prepared = None;
            let mut last_error = None;
            for candidate in candidates {
                anyhow::ensure!(!cancel.is_cancelled(), "音源准备已取消");
                let Some(option) = options.iter().find(|opt| opt.quality == candidate) else {
                    continue;
                };
                match prepare_option_with_fallback(
                    audio_cache,
                    client,
                    credential,
                    track,
                    option,
                    cancel,
                )
                .await
                {
                    Ok((actual_quality, stream)) => {
                        prepared = Some((actual_quality, stream));
                        break;
                    }
                    Err(error) => {
                        available_qualities.retain(|q| *q != candidate);
                        last_error = Some(error.context(format!(
                            "“{}”的{}音源不可用",
                            track.title,
                            candidate.label()
                        )));
                    }
                }
            }

            let (quality, stream) = prepared.ok_or_else(|| {
                last_error
                    .unwrap_or_else(|| anyhow::anyhow!("Apple Music 未返回当前账号可播放的音质"))
            })?;
            (quality, stream, available_qualities)
        };

        anyhow::ensure!(!cancel.is_cancelled(), "音源准备已取消");
        let complete_key = stream.source.complete_key().map(str::to_owned);
        let playback = PreparedPlayback::prepare(stream, resume_at, device_channels, cancel).await;
        if let Err(error) = &playback
            && let Some(key) = complete_key
            && PreparedPlayback::invalid_audio(error)
        {
            audio_cache.invalidate(&key, cancel).await?;
            if !retried {
                retried = true;
                continue;
            }
        }
        return Ok((
            playback?,
            PlaybackLocation {
                track_mid: track.mid.clone(),
                quality,
                options,
            },
            available_qualities,
        ));
    }
}

async fn prepare_option_with_fallback(
    audio_cache: &AudioCache,
    client: &ProtocolClient,
    credential: &CredentialSession,
    track: &Track,
    option: &PlaybackOption,
    cancel: &CancellationToken,
) -> anyhow::Result<(Quality, cache::PreparedStream)> {
    match audio_cache
        .prepare_hls_decrypted(credential, track, option, cancel)
        .await
    {
        Ok(stream) => Ok((option.quality, stream)),
        Err(fairplay_err) if option.decrypt == DecryptKind::FairPlay && !cancel.is_cancelled() => {
            // FairPlay 密钥或解密失败时，自动降级至 Widevine L3 CENC AAC。
            let cenc_opt = client
                .resolve_cenc_fallback(credential, track.adam_id())
                .await
                .with_context(|| format!("FairPlay 失败（{fairplay_err:#}）且 CENC 回退不可用"))?;
            let stream = audio_cache
                .prepare_hls_decrypted(credential, track, &cenc_opt, cancel)
                .await
                .context("Widevine CENC 回退解密失败")?;
            Ok((cenc_opt.quality, stream))
        }
        Err(error) => Err(error),
    }
}

/// 将指定 Apple Music 曲目按偏好音质纯 Rust 解密并保存为标准 `.m4a` 文件。
/// 若目标文件已存在则直接复用；若音频缓存已有同音质完整文件则直接复制导出。
#[allow(clippy::too_many_arguments)]
pub async fn download_track(
    audio_cache: &AudioCache,
    client: &ProtocolClient,
    credential: &CredentialSession,
    track: &Track,
    desired_quality: Quality,
    dest_dir: &Path,
    path_style: DownloadPathStyle,
    album_artist_override: Option<&str>,
    fallback_album: Option<&str>,
    cancel: &CancellationToken,
) -> anyhow::Result<DownloadedTrack> {
    download_track_with_progress(
        audio_cache,
        client,
        credential,
        track,
        desired_quality,
        dest_dir,
        path_style,
        album_artist_override,
        fallback_album,
        None,
        cancel,
    )
    .await
}

/// 与 [`download_track`] 相同，但在每个 HLS 分片写入时回调实时下载进度，
/// 并在落盘后自动写入完整 iTunes MP4 元数据与高清封面。
#[allow(clippy::too_many_arguments)]
pub async fn download_track_with_progress(
    audio_cache: &AudioCache,
    client: &ProtocolClient,
    credential: &CredentialSession,
    track: &Track,
    desired_quality: Quality,
    dest_dir: &Path,
    path_style: DownloadPathStyle,
    album_artist_override: Option<&str>,
    fallback_album: Option<&str>,
    on_progress: Option<DownloadProgressCallback>,
    cancel: &CancellationToken,
) -> anyhow::Result<DownloadedTrack> {
    download_track_with_options(
        audio_cache,
        client,
        credential,
        track,
        desired_quality,
        dest_dir,
        DownloadOptions {
            path: DownloadPathOptions {
                style: path_style,
                format: DownloadFormat::M4a,
                include_track_number: false,
                disc_subfolder: false,
            },
            embed_lyrics: true,
            export_lrc: false,
        },
        album_artist_override,
        fallback_album,
        on_progress,
        cancel,
    )
    .await
}

/// 完整下载选项入口：支持曲目号前缀、多碟 `Disc N/` 子目录、内嵌 `©lyr` 歌词以及额外导出 `.lrc` 文件。
#[allow(clippy::too_many_arguments)]
pub async fn download_track_with_options(
    audio_cache: &AudioCache,
    client: &ProtocolClient,
    credential: &CredentialSession,
    track: &Track,
    desired_quality: Quality,
    dest_dir: &Path,
    download_options: DownloadOptions,
    album_artist_override: Option<&str>,
    fallback_album: Option<&str>,
    on_progress: Option<DownloadProgressCallback>,
    cancel: &CancellationToken,
) -> anyhow::Result<DownloadedTrack> {
    anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");

    // 拉取完整曲目与专辑元数据（专辑艺人、曲目号/总曲目、碟号、作曲、流派、发行日期、版权、高清封面）。
    let mut meta = cancel
        .run_until_cancelled(client.resolve_download_metadata(credential, track))
        .await
        .ok_or_else(|| anyhow::anyhow!("下载已取消"))?
        .unwrap_or_else(|_| DownloadMetadata {
            title: track.title.clone(),
            artist: track.artists.clone(),
            album: track.album.clone(),
            album_artist: track.album_artist.clone(),
            cover_url: track.cover_url.clone(),
            ..DownloadMetadata::default()
        });
    if let Some(override_artist) = album_artist_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && meta.album_artist.trim().is_empty()
    {
        meta.album_artist = override_artist.to_owned();
    }
    if let Some(fb_album) = fallback_album.map(str::trim).filter(|s| !s.is_empty())
        && meta.album.trim().is_empty()
    {
        meta.album = fb_album.to_owned();
    }
    anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");

    let effective_album_artist = album_artist_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let a = meta.album_artist.trim();
            (!a.is_empty()).then_some(a)
        });
    let effective_fallback_album = (!meta.album.trim().is_empty())
        .then_some(meta.album.as_str())
        .or(fallback_album);

    let dest_path = track_download_path_with_options(
        dest_dir,
        download_options.path,
        effective_album_artist,
        effective_fallback_album,
        track,
        meta.track_number,
        meta.disc_number,
        meta.disc_total,
    );
    if let Ok(meta_fs) = std::fs::metadata(&dest_path)
        && meta_fs.is_file()
        && meta_fs.len() > 0
    {
        if let Some(cb) = &on_progress {
            cb(DownloadProgress {
                phase: DownloadPhase::Downloading,
                completed_segments: 1,
                total_segments: 1,
                bytes_written: meta_fs.len(),
            });
        }
        return Ok(DownloadedTrack {
            path: dest_path,
            quality: track
                .preferred_quality_from_metadata(desired_quality)
                .unwrap_or(desired_quality),
            size_bytes: meta_fs.len(),
            reused_existing: true,
        });
    }

    let convert_to_flac = download_options.path.format == DownloadFormat::Flac;

    // 若音频缓存已有匹配音质的完整解密文件：
    // - M4A 模式：直接复制并写入 iTunes 标签；
    // - FLAC 模式：零拷贝持有缓存租约，直接纯 Rust 转码至目标 `.flac` 并写入完整标签与封面。
    if let Some(expected_quality) = track.preferred_quality_from_metadata(desired_quality) {
        if convert_to_flac {
            if let Some((cached_m4a, _lease)) = audio_cache
                .lease_cached_path(track, expected_quality, cancel)
                .await?
            {
                let size_bytes = finalize_flac_from_m4a(
                    audio_cache,
                    client,
                    credential,
                    track,
                    &cached_m4a,
                    &dest_path,
                    &meta,
                    download_options,
                    on_progress.clone(),
                    cancel,
                )
                .await?;
                return Ok(DownloadedTrack {
                    path: dest_path,
                    quality: expected_quality,
                    size_bytes,
                    reused_existing: false,
                });
            }
        } else if let Some(raw_size) = audio_cache
            .copy_cached_to(track, expected_quality, &dest_path, cancel)
            .await?
        {
            let size_bytes = embed_metadata_and_lyrics_best_effort(
                audio_cache,
                client,
                credential,
                track,
                &dest_path,
                &meta,
                download_options,
                cancel,
                raw_size,
            )
            .await;
            if let Some(cb) = &on_progress {
                cb(DownloadProgress {
                    phase: DownloadPhase::Downloading,
                    completed_segments: 1,
                    total_segments: 1,
                    bytes_written: size_bytes,
                });
            }
            return Ok(DownloadedTrack {
                path: dest_path,
                quality: expected_quality,
                size_bytes,
                reused_existing: false,
            });
        }
    }

    let options = client.playback_options(credential, track).await?;
    anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");
    let available: Vec<Quality> = options.iter().map(|opt| opt.quality).collect();
    let candidates = Quality::fallback_order(&available, desired_quality);

    let mut last_error = None;
    for candidate in candidates {
        anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");
        let Some(option) = options.iter().find(|opt| opt.quality == candidate) else {
            continue;
        };
        let temp_m4a_guard = convert_to_flac.then(|| TempFileGuard::new(temp_m4a_path(&dest_path)));
        let download_target = temp_m4a_guard
            .as_ref()
            .map(|g| g.path.as_path())
            .unwrap_or(dest_path.as_path());

        match audio_cache
            .download_hls_to_file(
                credential,
                track,
                option,
                download_target,
                on_progress.clone(),
                cancel,
            )
            .await
        {
            Ok(raw_size) => {
                let size_bytes = if convert_to_flac {
                    finalize_flac_from_m4a(
                        audio_cache,
                        client,
                        credential,
                        track,
                        download_target,
                        &dest_path,
                        &meta,
                        download_options,
                        on_progress.clone(),
                        cancel,
                    )
                    .await?
                } else {
                    embed_metadata_and_lyrics_best_effort(
                        audio_cache,
                        client,
                        credential,
                        track,
                        &dest_path,
                        &meta,
                        download_options,
                        cancel,
                        raw_size,
                    )
                    .await
                };
                return Ok(DownloadedTrack {
                    path: dest_path,
                    quality: option.quality,
                    size_bytes,
                    reused_existing: false,
                });
            }
            Err(fairplay_err)
                if option.decrypt == DecryptKind::FairPlay && !cancel.is_cancelled() =>
            {
                let cenc_opt = match client
                    .resolve_cenc_fallback(credential, track.adam_id())
                    .await
                {
                    Ok(opt) => opt,
                    Err(cenc_err) => {
                        last_error = Some(cenc_err.context(format!(
                            "FairPlay 失败（{fairplay_err:#}）且 CENC 回退不可用"
                        )));
                        continue;
                    }
                };
                match audio_cache
                    .download_hls_to_file(
                        credential,
                        track,
                        &cenc_opt,
                        download_target,
                        on_progress.clone(),
                        cancel,
                    )
                    .await
                {
                    Ok(raw_size) => {
                        let size_bytes = if convert_to_flac {
                            finalize_flac_from_m4a(
                                audio_cache,
                                client,
                                credential,
                                track,
                                download_target,
                                &dest_path,
                                &meta,
                                download_options,
                                on_progress.clone(),
                                cancel,
                            )
                            .await?
                        } else {
                            embed_metadata_and_lyrics_best_effort(
                                audio_cache,
                                client,
                                credential,
                                track,
                                &dest_path,
                                &meta,
                                download_options,
                                cancel,
                                raw_size,
                            )
                            .await
                        };
                        return Ok(DownloadedTrack {
                            path: dest_path,
                            quality: cenc_opt.quality,
                            size_bytes,
                            reused_existing: false,
                        });
                    }
                    Err(err) => {
                        last_error = Some(err.context("Widevine CENC 回退下载失败"));
                    }
                }
            }
            Err(err) => {
                last_error = Some(err);
            }
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("Apple Music 未返回可下载的音源")))
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn temp_m4a_path(dest_flac_path: &Path) -> PathBuf {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let mut os = OsString::from(dest_flac_path.as_os_str());
    os.push(format!(".{}.{seq}.src.m4a", std::process::id()));
    PathBuf::from(os)
}

async fn fetch_cover_and_lyrics(
    audio_cache: &AudioCache,
    client: &ProtocolClient,
    credential: &CredentialSession,
    track: &Track,
    dest_path: &Path,
    meta: &DownloadMetadata,
    options: DownloadOptions,
    cancel: &CancellationToken,
) -> (Option<Arc<Vec<u8>>>, Option<String>) {
    if cancel.is_cancelled() {
        return (None, None);
    }
    let cover = match meta.cover_url.as_deref() {
        Some(url) => audio_cache.fetch_cover_cached(url, cancel).await,
        None => None,
    };
    let (lrc_text, plain_lyrics) = if options.embed_lyrics || options.export_lrc {
        match cancel
            .run_until_cancelled(client.lyrics(credential, track))
            .await
        {
            Some(Ok(res)) if !res.lyric.trim().is_empty() => {
                metadata::ttml_to_lrc_and_plain(&res.lyric)
            }
            _ => (None, None),
        }
    } else {
        (None, None)
    };
    if options.export_lrc
        && let Some(lrc) = lrc_text.as_deref()
        && !lrc.is_empty()
    {
        if let Some(parent) = dest_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let lrc_path = dest_path.with_extension("lrc");
        let _ = std::fs::write(lrc_path, lrc);
    }
    let embedded_lyrics = options
        .embed_lyrics
        .then(|| lrc_text.or(plain_lyrics))
        .flatten();
    (cover, embedded_lyrics)
}

#[allow(clippy::too_many_arguments)]
async fn finalize_flac_from_m4a(
    audio_cache: &AudioCache,
    client: &ProtocolClient,
    credential: &CredentialSession,
    track: &Track,
    src_m4a_path: &Path,
    dest_flac_path: &Path,
    meta: &DownloadMetadata,
    options: DownloadOptions,
    on_progress: Option<DownloadProgressCallback>,
    cancel: &CancellationToken,
) -> anyhow::Result<u64> {
    anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");
    if let Some(cb) = &on_progress {
        cb(DownloadProgress {
            phase: DownloadPhase::TranscodingFlac,
            completed_segments: 0,
            total_segments: 1,
            bytes_written: 0,
        });
    }
    let (cover, embedded_lyrics) = fetch_cover_and_lyrics(
        audio_cache,
        client,
        credential,
        track,
        dest_flac_path,
        meta,
        options,
        cancel,
    )
    .await;
    anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");

    let src = src_m4a_path.to_path_buf();
    let dest = dest_flac_path.to_path_buf();
    let tag_meta = meta.clone();
    let worker_cancel = cancel.clone();
    let progress_cb = on_progress.clone();
    let size_bytes = tokio::task::spawn_blocking(move || {
        let wrapped_progress = progress_cb.map(|cb| {
            move |done: usize, total: usize, bytes: u64| {
                cb(DownloadProgress {
                    phase: DownloadPhase::TranscodingFlac,
                    completed_segments: done,
                    total_segments: total,
                    bytes_written: bytes,
                });
            }
        });
        flac::transcode_m4a_to_flac(
            &src,
            &dest,
            &tag_meta,
            cover.as_ref().map(|b| b.as_slice()),
            embedded_lyrics.as_deref(),
            wrapped_progress
                .as_ref()
                .map(|f| f as &(dyn Fn(usize, usize, u64) + Send + Sync)),
            &worker_cancel,
        )
    })
    .await
    .context("FLAC 转码任务异常退出")??;
    Ok(size_bytes)
}

#[allow(clippy::too_many_arguments)]
async fn embed_metadata_and_lyrics_best_effort(
    audio_cache: &AudioCache,
    client: &ProtocolClient,
    credential: &CredentialSession,
    track: &Track,
    dest_path: &Path,
    meta: &DownloadMetadata,
    options: DownloadOptions,
    cancel: &CancellationToken,
    fallback_size: u64,
) -> u64 {
    if cancel.is_cancelled() {
        return fallback_size;
    }
    let (cover, embedded_lyrics) = fetch_cover_and_lyrics(
        audio_cache,
        client,
        credential,
        track,
        dest_path,
        meta,
        options,
        cancel,
    )
    .await;
    if cancel.is_cancelled() {
        return fallback_size;
    }
    let tag_path = dest_path.to_path_buf();
    let tag_meta = meta.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = metadata::write_mp4_metadata(
            &tag_path,
            &tag_meta,
            cover.as_ref().map(|bytes| bytes.as_slice()),
            embedded_lyrics.as_deref(),
        );
    })
    .await;
    std::fs::metadata(dest_path)
        .map(|m| m.len())
        .unwrap_or(fallback_size)
}
