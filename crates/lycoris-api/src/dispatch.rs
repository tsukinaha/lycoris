//! Apple Store 设备播放分发（`subPlaybackDispatch`），移植自 `amdc`。
//!
//! 对于标注 `hi-res-lossless` 但目录接口 `enhancedHls` 仅返回 48 kHz ALAC 的曲目，
//! 通过纯 Rust FairPlay `sbsync` 与 SAP 签名请求设备播放主清单，以获取最高 192 kHz ALAC。

use std::io::Read as _;
use std::sync::Arc;

use am_auth::Session;
use anyhow::{Context as _, Result, anyhow};
use base64::Engine as _;
use parking_lot::Mutex;

pub const SUB_PLAYBACK_DISPATCH_URL: &str =
    "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/subPlaybackDispatch";

pub fn device_master_url(
    session: &Arc<Mutex<Session>>,
    agent: &ureq::Agent,
    adam_id: &str,
) -> Result<String> {
    let (guid, dsid, profile_data, x_token, cookies, storefront) = {
        let session = session.lock();
        let state = session.state();
        let store = state
            .store_session
            .as_ref()
            .ok_or_else(|| anyhow!("设备播放分发需要完整的 Apple Store 会话"))?;
        let dsid = store
            .dsid
            .as_deref()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow!("Store 会话缺少 DSID"))?
            .parse::<u64>()
            .context("Store DSID 不是有效整数")?;
        let guid = am_fp::kotone::guid::build_guid(&state.guid.to_lowercase())
            .map_err(|error| anyhow!("{error}"))?;
        (
            guid,
            dsid,
            session.device_profile_data()?,
            store.x_token.clone(),
            store.cookies.clone(),
            store.store_front.clone(),
        )
    };

    let sbsync = am_fp::sbsync::generate_sbsync(
        am_fp::sbsync::SYNC_TYPE_TRACK,
        dsid,
        &profile_data,
        &guid,
    )?;
    let mut request = plist::Dictionary::new();
    request.insert("guid".into(), plist::Value::String(guid));
    request.insert(
        "salableAdamId".into(),
        plist::Value::String(adam_id.to_string()),
    );
    request.insert("productType".into(), plist::Value::String("S".into()));
    request.insert(
        "pricingParameters".into(),
        plist::Value::String("SUBS".into()),
    );
    request.insert("price".into(), plist::Value::String("0".into()));
    request.insert(
        "sbsync".into(),
        plist::Value::String(base64::engine::general_purpose::STANDARD.encode(sbsync)),
    );
    let mut body = Vec::with_capacity(2048);
    plist::to_writer_xml(&mut body, &plist::Value::Dictionary(request))?;

    let signature = am_auth::sap_online::sign(&body).map_err(|e| anyhow!("SAP 签名失败：{e}"))?;
    let extra_headers =
        am_auth::amd_action_headers().map_err(|e| anyhow!("Store AMD 请求头失败：{e}"))?;

    let mut http = agent
        .post(SUB_PLAYBACK_DISPATCH_URL)
        .set("Content-Type", "application/x-apple-plist")
        .set("Accept", "*/*")
        .set("X-Dsid", &dsid.to_string())
        .set("X-Apple-ActionSignature", &signature);
    if let Some(token) = x_token.as_deref().filter(|value| !value.is_empty()) {
        http = http.set("X-Token", token);
    }
    if !cookies.is_empty() {
        http = http.set("Cookie", &cookies.join("; "));
    }
    if let Some(front) = storefront.as_deref().filter(|value| !value.is_empty()) {
        http = http.set("X-Apple-Store-Front", front);
    }
    for (name, value) in extra_headers {
        http = http.set(name, &value);
    }
    let response = http
        .send_bytes(&body)
        .map_err(|e| anyhow!("subPlaybackDispatch 请求失败：{e}"))?;
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take(8 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .context("读取 subPlaybackDispatch 响应失败")?;
    parse_master_url(&bytes)
}

fn parse_master_url(bytes: &[u8]) -> Result<String> {
    if let Ok(response) = serde_json::from_slice::<serde_json::Value>(bytes) {
        if let Some(url) = json_master_url(&response) {
            return Ok(url);
        }
        return Err(anyhow!(
            "设备播放响应不含主清单：{}",
            response
                .get("customerMessage")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("未知格式")
        ));
    }

    let response: plist::Value = plist::from_bytes(bytes)?;
    let song = response
        .as_dictionary()
        .and_then(|root| root.get("songList"))
        .and_then(plist::Value::as_array)
        .and_then(|songs| songs.first())
        .and_then(plist::Value::as_dictionary)
        .ok_or_else(|| anyhow!("设备播放 plist 缺少 songList"))?;
    plist_master_url(song).ok_or_else(|| anyhow!("设备播放 plist 缺少主清单 URL"))
}

fn json_master_url(response: &serde_json::Value) -> Option<String> {
    let song = response.get("songList")?.as_array()?.first()?;
    for key in ["mp-hls-playlist-url", "hls-playlist-url"] {
        if let Some(url) = song.get(key).and_then(serde_json::Value::as_str)
            && !url.is_empty()
        {
            return Some(url.to_string());
        }
    }
    song.get("assets")?
        .as_array()?
        .iter()
        .filter_map(|asset| asset.get("URL")?.as_str())
        .find(|url| url.starts_with("https://") && url.contains(".m3u8"))
        .map(str::to_string)
}

fn plist_master_url(song: &plist::Dictionary) -> Option<String> {
    for key in ["mp-hls-playlist-url", "hls-playlist-url"] {
        if let Some(url) = song.get(key).and_then(plist::Value::as_string)
            && !url.is_empty()
        {
            return Some(url.to_string());
        }
    }
    song.get("assets")?
        .as_array()?
        .iter()
        .filter_map(plist::Value::as_dictionary)
        .filter_map(|asset| asset.get("URL"))
        .filter_map(plist::Value::as_string)
        .find(|url| url.starts_with("https://") && url.contains(".m3u8"))
        .map(str::to_string)
}
