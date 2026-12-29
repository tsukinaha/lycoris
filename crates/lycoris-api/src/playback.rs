//! Apple Music 播放清单解析与 DRM 密钥获取（纯 Rust FairPlay `cbcs` + Widevine L3 `cenc`）。

use am_media::hls::{self, Grade, MasterPlaylist, Variant};
use anyhow::{Context as _, Result, anyhow, bail};
use serde::Deserialize;

use crate::account::CredentialSession;
use crate::client::ProtocolClient;
use crate::dispatch::device_master_url;
use crate::models::{DecryptKind, PlaybackOption, Quality, Track};

const WEB_PLAYBACK_URL: &str =
    "https://play.music.apple.com/WebObjects/MZPlay.woa/wa/webPlayback";

/// 播放期解密密钥材料（仅驻留内存，不写入磁盘或日志）。
pub enum TrackKeys {
    FairPlay {
        per_track: am_fp::ContentKey,
        prefetch: Option<am_fp::ContentKey>,
    },
    Cenc {
        key: [u8; 16],
    },
}

#[derive(Debug, Deserialize)]
struct SongsResponse {
    data: Vec<SongLeaseData>,
}

#[derive(Debug, Deserialize)]
struct SongLeaseData {
    attributes: SongLeaseAttributes,
}

#[derive(Debug, Deserialize)]
struct SongLeaseAttributes {
    #[serde(rename = "extendedAssetUrls", default)]
    extended_asset_urls: ExtendedAssetUrls,
    #[serde(rename = "audioTraits", default)]
    audio_traits: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ExtendedAssetUrls {
    #[serde(default, rename = "enhancedHls")]
    enhanced_hls: String,
}

/// 为指定曲目解析全部可播放音质档位（AAC / 空间音频 / ALAC 无损 / Hi-Res 无损）。
pub(crate) fn resolve_playback_options_blocking(
    client: &ProtocolClient,
    credential: &CredentialSession,
    track: &Track,
) -> Result<Vec<PlaybackOption>> {
    let adam_id = track.adam_id();
    if adam_id.is_empty() {
        bail!("曲目“{}”缺少 Apple Music 目录 ID，无法播放", track.title);
    }

    let storefront = client.storefront_blocking(credential)?;
    let body = client.catalog_get_blocking(
        credential,
        &format!("/v1/catalog/{storefront}/songs/{adam_id}?extend=extendedAssetUrls"),
    )?;
    let resp: SongsResponse =
        serde_json::from_slice(&body).context("解析 Apple Music 播放租约响应失败")?;
    let attributes = &resp
        .data
        .first()
        .with_context(|| format!("Apple Music 目录中未找到曲目 {adam_id}"))?
        .attributes;

    let hi_res_lossless = attributes
        .audio_traits
        .iter()
        .any(|trait_name| trait_name == "hi-res-lossless");
    let enhanced_hls = attributes.extended_asset_urls.enhanced_hls.trim();

    let mut options = Vec::new();

    // 若账号持有 Store 会话且曲目提供 enhancedHls，解析 FairPlay HLS 全档位。
    let has_store_session = credential
        .snapshot()
        .is_some_and(|summary| summary.has_store_session);

    if !enhanced_hls.is_empty()
        && has_store_session
        && let Ok(mut parsed) = collect_hls_options(adam_id, enhanced_hls)
    {
        let catalog_alac_rate = parsed
            .iter()
            .filter(|opt| opt.codec == "alac")
            .filter_map(|opt| opt.sample_rate)
            .max()
            .unwrap_or(0);
        if hi_res_lossless && catalog_alac_rate <= 48_000 {
            let auth = credential.auth_handle();
            if let Ok(device_url) = device_master_url(&auth, client.agent(), adam_id)
                && device_url != enhanced_hls
                && let Ok(device_options) = collect_hls_options(adam_id, &device_url)
            {
                let device_rate = device_options
                    .iter()
                    .filter(|opt| opt.codec == "alac")
                    .filter_map(|opt| opt.sample_rate)
                    .max()
                    .unwrap_or(0);
                if device_rate > catalog_alac_rate {
                    for dev_opt in device_options {
                        if let Some(existing) =
                            parsed.iter_mut().find(|opt| opt.quality == dev_opt.quality)
                        {
                            if dev_opt.sample_rate.unwrap_or(0)
                                > existing.sample_rate.unwrap_or(0)
                            {
                                *existing = dev_opt;
                            }
                        } else {
                            parsed.push(dev_opt);
                        }
                    }
                }
            }
        }
        options = parsed;
    }

    // 若无 FairPlay 选项（例如纯 Token 登录、地区受限曲目或无 Store 会话），走 Widevine CENC AAC。
    if options.is_empty() {
        let cenc = resolve_cenc_fallback_blocking(credential, adam_id)?;
        options.push(cenc);
    }

    options.sort_by_key(|option| option.quality);
    Ok(options)
}

fn collect_hls_options(adam_id: &str, master_url: &str) -> Result<Vec<PlaybackOption>> {
    let master_bytes =
        am_media::http_get(master_url).map_err(|e| anyhow!("获取 HLS 主清单失败：{e}"))?;
    let master_text = String::from_utf8(master_bytes).context("HLS 主清单不是有效 UTF-8")?;
    let master = hls::parse_master(&master_text);

    let picks = pick_best_variants(&master);
    let mut options = Vec::new();
    for (quality, variant) in picks {
        if let Ok(option) = build_fairplay_option(adam_id, master_url, variant, quality) {
            options.push(option);
        }
    }
    Ok(options)
}

fn pick_best_variants(master: &MasterPlaylist) -> Vec<(Quality, &Variant)> {
    let mut best_aac: Option<&Variant> = None;
    let mut best_binaural: Option<&Variant> = None;
    let mut best_atmos: Option<&Variant> = None;
    let mut best_ac3_fallback: Option<&Variant> = None;
    let mut best_lossless: Option<&Variant> = None;
    let mut best_hires: Option<&Variant> = None;

    for variant in &master.variants {
        match Grade::of_variant(variant) {
            Grade::Aac => {
                if best_aac.is_none_or(|cur| variant_score(variant) > variant_score(cur)) {
                    best_aac = Some(variant);
                }
            }
            Grade::AacBinaural => {
                if best_binaural.is_none_or(|cur| variant_score(variant) > variant_score(cur)) {
                    best_binaural = Some(variant);
                }
            }
            Grade::Ec3 => {
                if best_atmos.is_none_or(|cur| variant_score(variant) > variant_score(cur)) {
                    best_atmos = Some(variant);
                }
            }
            Grade::Ac3 => {
                if best_ac3_fallback.is_none_or(|cur| variant_score(variant) > variant_score(cur)) {
                    best_ac3_fallback = Some(variant);
                }
            }
            Grade::Alac => {
                let sr = variant.sample_rate.trim().parse::<u32>().unwrap_or(44_100);
                if sr > 48_000 {
                    if best_hires.is_none_or(|cur| variant_score(variant) > variant_score(cur)) {
                        best_hires = Some(variant);
                    }
                } else if best_lossless
                    .is_none_or(|cur| variant_score(variant) > variant_score(cur))
                {
                    best_lossless = Some(variant);
                }
            }
            Grade::AacLegacy | Grade::AacDownmix => {
                if best_aac.is_none() {
                    best_aac = Some(variant);
                }
            }
        }
    }

    let mut out = Vec::new();
    if let Some(v) = best_aac {
        out.push((Quality::Aac, v));
    }
    if let Some(v) = best_binaural {
        out.push((Quality::AacBinaural, v));
    }
    if let Some(v) = best_atmos.or(best_ac3_fallback) {
        out.push((Quality::DolbyAtmos, v));
    }
    if let Some(v) = best_lossless {
        out.push((Quality::Lossless, v));
    }
    if let Some(v) = best_hires {
        out.push((Quality::HiResLossless, v));
    }
    out
}

fn variant_score(v: &Variant) -> (u64, u64, u64) {
    let sr = v.sample_rate.trim().parse::<u64>().unwrap_or(0);
    let bd = v.bit_depth.trim().parse::<u64>().unwrap_or(0);
    (sr, bd, v.bandwidth)
}

fn build_fairplay_option(
    adam_id: &str,
    master_url: &str,
    variant: &Variant,
    quality: Quality,
) -> Result<PlaybackOption> {
    let media_list_url = hls::resolve(master_url, &variant.uri);
    let media_bytes =
        am_media::http_get(&media_list_url).map_err(|e| anyhow!("获取媒体分片清单失败：{e}"))?;
    let media_text = String::from_utf8(media_bytes).context("媒体清单不是有效 UTF-8")?;
    let mut media = hls::parse_media(&media_text);
    let key_uri = hls::song_key_uri(&media)
        .ok_or_else(|| anyhow!("媒体清单缺少 FairPlay skd:// 密钥 URI"))?
        .to_string();
    let init_br = media
        .init_byterange
        .ok_or_else(|| anyhow!("媒体清单缺少 EXT-X-MAP init 字节范围"))?;
    if media.segments.is_empty() {
        bail!("媒体清单不含分片");
    }
    hls::resolve_segment_starts(&mut media, init_br.len);
    let prefetch_uri = media
        .segments
        .iter()
        .find_map(|s| s.key_uri.clone())
        .filter(|u| hls::is_prefetch(u))
        .unwrap_or_else(|| hls::PREFETCH_URI.to_string());
    let file_url = hls::resolve(
        &media_list_url,
        media.media_uri.as_deref().unwrap_or_default(),
    );

    Ok(PlaybackOption {
        quality,
        adam_id: adam_id.to_owned(),
        media_list_url,
        file_url,
        media,
        key_uri,
        prefetch_uri,
        decrypt: DecryptKind::FairPlay,
        codec: variant.codecs.clone(),
        sample_rate: variant.sample_rate.trim().parse::<u32>().ok(),
        bit_depth: variant.bit_depth.trim().parse::<u32>().ok(),
        bandwidth: variant.bandwidth,
    })
}

/// 回退至 Apple `webPlayback` Widevine L3 CENC（AAC 256kbps `ctrp256`）。
pub(crate) fn resolve_cenc_fallback_blocking(
    credential: &CredentialSession,
    adam_id: &str,
) -> Result<PlaybackOption> {
    let body = serde_json::to_vec(&serde_json::json!({ "salableAdamId": adam_id }))?;
    let auth = credential.auth_handle();

    let send = || -> std::result::Result<ureq::Response, Box<ureq::Error>> {
        let dev = am_auth::token::scrape_web_dev_token().map_err(|_| {
            Box::new(ureq::Error::Status(
                500,
                ureq::Response::new(500, "dev-token", "failed to fetch web dev token").unwrap(),
            ))
        })?;
        let music = auth.lock().music_token().map_err(|_| {
            Box::new(ureq::Error::Status(
                401,
                ureq::Response::new(401, "unauthorized", "missing music token").unwrap(),
            ))
        })?;
        am_media::http_agent()
            .post(WEB_PLAYBACK_URL)
            .set("Content-Type", "application/json")
            .set("Authorization", &format!("Bearer {dev}"))
            .set("x-apple-music-user-token", &music)
            .set("Origin", "https://music.apple.com")
            .send_bytes(&body)
            .map_err(Box::new)
    };

    let response = match send() {
        Ok(resp) => resp,
        Err(error) if matches!(error.as_ref(), ureq::Error::Status(401, _)) => {
            if auth.lock().refresh_tokens().is_ok() {
                credential.refresh_summary();
                send().map_err(|e| anyhow!("webPlayback 请求失败：{e}"))?
            } else {
                credential.revoke();
                bail!("Apple Music 令牌已失效，请重新登录");
            }
        }
        Err(error) => return Err(anyhow!("webPlayback 请求失败：{error}")),
    };

    let resp: serde_json::Value =
        serde_json::from_reader(response.into_reader()).context("解析 webPlayback JSON 失败")?;
    let raw_assets = resp["songList"][0]["assets"]
        .as_array()
        .ok_or_else(|| {
            anyhow!(
                "webPlayback 未返回可用音源：{}",
                resp.get("customerMessage")
                    .and_then(|m| m.as_str())
                    .unwrap_or("账号无权播放或曲目不可用")
            )
        })?;
    let assets: Vec<hls::CencAsset> = raw_assets
        .iter()
        .filter_map(|a| {
            Some(hls::CencAsset {
                flavor: a["flavor"].as_str()?.to_string(),
                url: a["URL"].as_str()?.to_string(),
            })
        })
        .collect();
    let asset = hls::select_cenc_asset(&assets, Some("aac"))
        .ok_or_else(|| anyhow!("webPlayback 未提供 Widevine CENC (ctrp) 音源"))?;

    let playlist_bytes =
        am_media::http_get(&asset.url).map_err(|e| anyhow!("获取 CENC 清单失败：{e}"))?;
    let playlist_text = String::from_utf8(playlist_bytes).context("CENC 清单不是有效 UTF-8")?;
    let mut media = hls::parse_media(&playlist_text);
    let key_uri = hls::cenc_key_uri(&media)
        .ok_or_else(|| anyhow!("CENC 清单缺少 ISO-23001-7 密钥 URI"))?
        .to_string();
    let init_br = media
        .init_byterange
        .ok_or_else(|| anyhow!("CENC 清单缺少 EXT-X-MAP init 字节范围"))?;
    if media.segments.is_empty() {
        bail!("CENC 清单不含分片");
    }
    hls::resolve_segment_starts(&mut media, init_br.len);
    let file_url = hls::resolve(&asset.url, media.media_uri.as_deref().unwrap_or_default());

    Ok(PlaybackOption {
        quality: Quality::Aac,
        adam_id: adam_id.to_owned(),
        media_list_url: asset.url.clone(),
        file_url,
        media,
        key_uri,
        prefetch_uri: hls::PREFETCH_URI.to_string(),
        decrypt: DecryptKind::Cenc,
        codec: "mp4a.40.2".to_owned(),
        sample_rate: Some(44_100),
        bit_depth: None,
        bandwidth: 256_000,
    })
}

/// 根据解析好的 `PlaybackOption` 获取解密密钥（FairPlay `/music/fps` 或 Widevine L3）。
pub fn fetch_track_keys(
    credential: &CredentialSession,
    option: &PlaybackOption,
) -> Result<TrackKeys> {
    let auth = credential.auth_handle();
    match option.decrypt {
        DecryptKind::FairPlay => {
            let per_track = fetch_fairplay_key(&auth, &option.adam_id, &option.key_uri)?;
            let per_track_is_prefetch = hls::is_prefetch(&option.key_uri);
            let has_prefetch_segment = option
                .media
                .segments
                .iter()
                .any(|seg| seg.key_uri.as_deref().is_some_and(hls::is_prefetch));
            let prefetch = if !per_track_is_prefetch && has_prefetch_segment {
                Some(fetch_fairplay_key(&auth, "0", &option.prefetch_uri)?)
            } else {
                None
            };
            Ok(TrackKeys::FairPlay {
                per_track,
                prefetch,
            })
        }
        DecryptKind::Cenc => {
            let kid = am_wv::kid_from_key_uri(&option.key_uri)
                .ok_or_else(|| anyhow!("CENC 密钥 URI 不含 KID"))?;
            let dev = am_auth::token::scrape_web_dev_token()
                .map_err(|e| anyhow!("获取 webPlayback 开发者令牌失败：{e}"))?;
            let music = auth
                .lock()
                .music_token()
                .map_err(|e| anyhow!("获取 music-user-token 失败：{e}"))?;
            let mut cdm = am_wv::Cdm::new(&kid, &option.adam_id)
                .map_err(|e| anyhow!("初始化 Widevine L3 CDM 失败：{e}"))?;
            let key = cdm
                .content_key(&option.adam_id, &option.key_uri, &dev, &music)
                .map_err(|e| anyhow!("获取 Widevine 许可证失败：{e}"))?;
            Ok(TrackKeys::Cenc { key })
        }
    }
}

fn fetch_fairplay_key(
    auth: &std::sync::Arc<parking_lot::Mutex<am_auth::Session>>,
    adam_id: &str,
    key_uri: &str,
) -> Result<am_fp::ContentKey> {
    let request_adam_id = if hls::is_prefetch(key_uri) {
        "0"
    } else {
        adam_id
    };
    let client = {
        let guard = auth.lock();
        let st = guard.state();
        let mut client = am_fp::FpsClient::new(am_fp::FPS_CERT_B64)
            .map_err(|e| anyhow!("FairPlay 证书初始化失败：{e}"))?;
        let fps_guid = am_fp::kotone::guid::build_guid(&st.guid.to_lowercase())
            .map_err(|e| anyhow!("构造 FairPlay GUID 失败：{e}"))?;
        client = client
            .with_guid(fps_guid)
            .with_signer(am_auth::sap_online::sign);
        if let Some(dsid) = st
            .store_session
            .as_ref()
            .and_then(|s| s.dsid.as_deref())
            .or(st.dsid.as_deref())
        {
            client = client.with_header("X-Dsid".to_string(), dsid.to_string());
        }
        if let Some(store) = &st.store_session {
            if let Some(token) = &store.x_token {
                client = client.with_header("X-Token".to_string(), token.clone());
            }
            if let Some(front) = &store.store_front {
                client = client.with_header("X-Apple-Store-Front".to_string(), front.clone());
            }
            if !store.cookies.is_empty() {
                client = client.with_header("Cookie".to_string(), store.cookies.join("; "));
            }
        }
        let amd_headers = am_auth::amd_action_headers()
            .map_err(|e| anyhow!("生成 Store AMD 请求头失败：{e}"))?;
        for (name, value) in amd_headers {
            client = client.with_header(name.to_string(), value);
        }
        client
    };
    client
        .content_key(request_adam_id, key_uri)
        .map_err(|e| anyhow!("请求 FairPlay 密钥失败：{e}"))
}

#[cfg(test)]
mod tests {
    use am_media::hls::{MasterPlaylist, Variant};

    use super::pick_best_variants;
    use crate::models::Quality;

    #[test]
    fn pick_best_variants_selects_dolby_atmos_ec3_alongside_other_tiers() {
        let variant = |codecs: &str, audio: &str, sr: &str, bd: &str, bw: u64| Variant {
            uri: format!("{audio}.m3u8"),
            codecs: codecs.into(),
            audio: audio.into(),
            bandwidth: bw,
            sample_rate: sr.into(),
            channels: "2".into(),
            bit_depth: bd.into(),
        };
        let master = MasterPlaylist {
            variants: vec![
                variant("mp4a.40.2", "audio-stereo-256", "44100", "", 256_000),
                variant("mp4a.40.2", "audio-stereo-256-binaural", "48000", "", 256_000),
                variant("ec-3", "audio-atmos-2768", "48000", "", 768_000),
                variant("alac", "audio-alac-stereo-48000-24", "48000", "24", 1_500_000),
                variant("alac", "audio-alac-stereo-192000-24", "192000", "24", 5_000_000),
            ],
            ..Default::default()
        };
        let picked = pick_best_variants(&master);
        let qualities: Vec<Quality> = picked.iter().map(|(q, _)| *q).collect();
        assert_eq!(
            qualities,
            vec![
                Quality::Aac,
                Quality::AacBinaural,
                Quality::DolbyAtmos,
                Quality::Lossless,
                Quality::HiResLossless,
            ]
        );
        let atmos = picked
            .iter()
            .find(|(q, _)| *q == Quality::DolbyAtmos)
            .unwrap()
            .1;
        assert_eq!(atmos.codecs, "ec-3");
        assert_eq!(atmos.bandwidth, 768_000);
    }
}
