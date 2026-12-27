mod cache;
mod player;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use lycoris_api::{CredentialSession, DecryptKind, PlaybackOption, ProtocolClient, Quality, Track};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub use cache::{AudioCache, audio_cache_limit_bytes, cache_key};
pub use player::{AudioPlayer, PreparedPlayback};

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
