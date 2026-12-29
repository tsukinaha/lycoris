mod cache;
mod player;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use lycoris_api::{CredentialSession, DecryptKind, PlaybackOption, ProtocolClient, Quality, Track};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub use cache::{
    AudioCache, DownloadPathStyle, DownloadProgress, DownloadProgressCallback,
    audio_cache_limit_bytes, cache_key, default_download_dir, sanitize_filename,
    track_download_path,
};
pub use player::{AudioPlayer, PreparedPlayback};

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
        let playback = PreparedPlayback::prepare(stream, resume_at, cancel).await;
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

/// 与 [`download_track`] 相同，但在每个 HLS 分片写入时回调实时下载进度。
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
    anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");

    // 若调用方与曲目元数据均未携带“专辑艺人”，先向 Apple Music 查询专辑元数据，
    // 防止 OST/合辑中不同歌手的曲目被拆分到多个歌手目录。
    let mut resolved_album_artist = album_artist_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            let a = track.album_artist.trim();
            (!a.is_empty()).then(|| a.to_owned())
        });
    let mut resolved_fallback_album = fallback_album
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if resolved_album_artist.is_none()
        && let Ok(Some((album_artist, album_title))) =
            client.resolve_album_metadata(credential, track).await
    {
        if !album_artist.trim().is_empty() {
            resolved_album_artist = Some(album_artist);
        }
        if resolved_fallback_album.is_none() && !album_title.trim().is_empty() {
            resolved_fallback_album = Some(album_title);
        }
    }
    anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");

    let dest_path = track_download_path(
        dest_dir,
        path_style,
        resolved_album_artist.as_deref(),
        resolved_fallback_album.as_deref(),
        track,
    );
    if let Ok(meta) = std::fs::metadata(&dest_path)
        && meta.is_file()
        && meta.len() > 0
    {
        if let Some(cb) = &on_progress {
            cb(DownloadProgress {
                completed_segments: 1,
                total_segments: 1,
                bytes_written: meta.len(),
            });
        }
        return Ok(DownloadedTrack {
            path: dest_path,
            quality: track
                .preferred_quality_from_metadata(desired_quality)
                .unwrap_or(desired_quality),
            size_bytes: meta.len(),
            reused_existing: true,
        });
    }

    // 若音频缓存已有匹配音质的完整解密文件，直接复制到目标路径。
    if let Some(expected_quality) = track.preferred_quality_from_metadata(desired_quality)
        && let Some(size_bytes) = audio_cache
            .copy_cached_to(track, expected_quality, &dest_path, cancel)
            .await?
    {
        if let Some(cb) = &on_progress {
            cb(DownloadProgress {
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
        match audio_cache
            .download_hls_to_file(
                credential,
                track,
                option,
                &dest_path,
                on_progress.clone(),
                cancel,
            )
            .await
        {
            Ok(size_bytes) => {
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
                        &dest_path,
                        on_progress.clone(),
                        cancel,
                    )
                    .await
                {
                    Ok(size_bytes) => {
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
