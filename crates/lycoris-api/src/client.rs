mod activity;
mod charts;
mod library;
mod lyrics;
mod search;

pub use activity::{PlayActivityEventKind, PlayActivityReport, PlayEndReason};

use std::io::Read as _;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::Value;

use crate::account::CredentialSession;
use crate::models::{PlaybackOption, Track};
use crate::playback::{resolve_cenc_fallback_blocking, resolve_playback_options_blocking};

pub(crate) const API_BASE: &str = "https://amp-api.music.apple.com";

#[derive(Clone)]
pub struct ProtocolClient {
    agent: ureq::Agent,
}

impl ProtocolClient {
    pub fn new() -> Result<Self> {
        let mut builder = ureq::AgentBuilder::new()
            .resolver(am_auth::https::ResilientResolver)
            .timeout_connect(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .user_agent("Music/5.0.2");
        if let Some(proxy) = am_auth::https::env_proxy() {
            builder = builder.proxy(proxy);
        }
        Ok(Self {
            agent: builder.build(),
        })
    }

    pub(crate) fn agent(&self) -> &ureq::Agent {
        &self.agent
    }

    pub(crate) fn storefront_blocking(&self, credential: &CredentialSession) -> Result<String> {
        let auth = credential.auth_handle();
        let sf = auth
            .lock()
            .storefront()
            .map_err(|e| anyhow!("读取 Apple Music 商店区失败：{e}"))?;
        Ok(sf)
    }

    pub(crate) fn catalog_get_blocking(
        &self,
        credential: &CredentialSession,
        path: &str,
    ) -> Result<Vec<u8>> {
        let url = if path.starts_with("https://") {
            path.to_owned()
        } else {
            format!("{API_BASE}{path}")
        };
        self.request_with_refresh(credential, |dev, music| {
            let mut body = Vec::new();
            let resp = self
                .agent
                .get(&url)
                .set("Authorization", &format!("Bearer {dev}"))
                .set("media-user-token", music)
                .set("Origin", "https://music.apple.com")
                .call()
                .map_err(Box::new)?;
            resp.into_reader()
                .take(16 * 1024 * 1024)
                .read_to_end(&mut body)
                .map_err(|e| Box::new(ureq::Error::from(e)))?;
            Ok(body)
        })
    }

    pub(crate) fn catalog_get_json_blocking(
        &self,
        credential: &CredentialSession,
        path: &str,
    ) -> Result<Value> {
        let bytes = self.catalog_get_blocking(credential, path)?;
        serde_json::from_slice(&bytes).context("解析 Apple Music API JSON 失败")
    }

    pub(crate) fn catalog_post_blocking(
        &self,
        credential: &CredentialSession,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Vec<u8>> {
        let url = format!("{API_BASE}{path}");
        let payload = body.map(serde_json::to_vec).transpose()?;
        self.request_with_refresh(credential, |dev, music| {
            let req = self
                .agent
                .post(&url)
                .set("Authorization", &format!("Bearer {dev}"))
                .set("media-user-token", music)
                .set("Origin", "https://music.apple.com");
            let resp = if let Some(bytes) = payload.as_deref() {
                req.set("Content-Type", "application/json")
                    .send_bytes(bytes)
                    .map_err(Box::new)?
            } else {
                req.call().map_err(Box::new)?
            };
            let mut out = Vec::new();
            resp.into_reader()
                .take(4 * 1024 * 1024)
                .read_to_end(&mut out)
                .map_err(|e| Box::new(ureq::Error::from(e)))?;
            Ok(out)
        })
    }

    pub(crate) fn catalog_put_json_blocking(
        &self,
        credential: &CredentialSession,
        path: &str,
        body: &Value,
    ) -> Result<()> {
        let url = format!("{API_BASE}{path}");
        let payload = serde_json::to_vec(body)?;
        self.request_with_refresh(credential, |dev, music| {
            let _ = self
                .agent
                .put(&url)
                .set("Authorization", &format!("Bearer {dev}"))
                .set("media-user-token", music)
                .set("Origin", "https://music.apple.com")
                .set("Content-Type", "application/json")
                .send_bytes(&payload)
                .map_err(Box::new)?;
            Ok(())
        })
    }

    pub(crate) fn catalog_delete_blocking(
        &self,
        credential: &CredentialSession,
        path: &str,
    ) -> Result<()> {
        let url = format!("{API_BASE}{path}");
        self.request_with_refresh(credential, |dev, music| {
            let _ = self
                .agent
                .delete(&url)
                .set("Authorization", &format!("Bearer {dev}"))
                .set("media-user-token", music)
                .set("Origin", "https://music.apple.com")
                .call()
                .map_err(Box::new)?;
            Ok(())
        })
    }

    fn request_with_refresh<T>(
        &self,
        credential: &CredentialSession,
        mut send: impl FnMut(&str, &str) -> std::result::Result<T, Box<ureq::Error>>,
    ) -> Result<T> {
        let auth = credential.auth_handle();
        let (dev, music) = {
            let mut guard = auth.lock();
            let dev = guard
                .dev_token()
                .map_err(|e| anyhow!("获取 Apple 开发者令牌失败：{e}"))?;
            let music = guard
                .music_token()
                .map_err(|e| anyhow!("获取 Apple Music 用户令牌失败：{e}"))?;
            (dev, music)
        };

        match send(&dev, &music) {
            Ok(result) => Ok(result),
            Err(error) if matches!(error.as_ref(), ureq::Error::Status(401, _)) => {
                let refreshed = {
                    let mut guard = auth.lock();
                    guard.refresh_tokens()
                };
                match refreshed {
                    Ok(()) => {
                        credential.refresh_summary();
                        let (dev, music) = {
                            let mut guard = auth.lock();
                            (
                                guard
                                    .dev_token()
                                    .map_err(|e| anyhow!("刷新后获取开发者令牌失败：{e}"))?,
                                guard
                                    .music_token()
                                    .map_err(|e| anyhow!("刷新后获取用户令牌失败：{e}"))?,
                            )
                        };
                        send(&dev, &music)
                            .map_err(|e| anyhow!("Apple Music API 请求失败：{e}"))
                    }
                    Err(error) => {
                        credential.revoke();
                        bail!("Apple Music 登录会话已失效，请重新登录（{error}）");
                    }
                }
            }
            Err(error) => match *error {
                ureq::Error::Status(status, resp) => {
                    let detail = resp.into_string().unwrap_or_default();
                    let preview = detail.chars().take(200).collect::<String>();
                    bail!("Apple Music API 返回 HTTP {status}：{preview}");
                }
                other => Err(anyhow!("Apple Music 网络请求失败：{other}")),
            },
        }
    }

    pub async fn playback_options(
        &self,
        credential: &CredentialSession,
        track: &Track,
    ) -> Result<Vec<PlaybackOption>> {
        let client = self.clone();
        let credential = credential.clone();
        let track = track.clone();
        tokio::task::spawn_blocking(move || {
            resolve_playback_options_blocking(&client, &credential, &track)
        })
        .await
        .context("解析 Apple Music 播放档位任务异常退出")?
    }

    pub async fn resolve_cenc_fallback(
        &self,
        credential: &CredentialSession,
        adam_id: &str,
    ) -> Result<PlaybackOption> {
        let credential = credential.clone();
        let adam_id = adam_id.to_owned();
        tokio::task::spawn_blocking(move || resolve_cenc_fallback_blocking(&credential, &adam_id))
            .await
            .context("解析 Widevine CENC 回退音源任务异常退出")?
    }
}

/// 从 Apple Music JSON:API 歌曲条目解析 `Track`（同时支持 `songs` 与 `library-songs`）。
pub(crate) fn parse_track_item(item: &Value) -> Option<Track> {
    let attrs = item.get("attributes")?;
    let title = attrs.get("name")?.as_str()?.trim().to_owned();
    if title.is_empty() {
        return None;
    }
    let raw_id = item.get("id").and_then(Value::as_str).unwrap_or_default();
    let item_type = item.get("type").and_then(Value::as_str).unwrap_or_default();

    let catalog_id = attrs
        .get("playParams")
        .and_then(|p| p.get("catalogId").or_else(|| p.get("id")))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .or_else(|| (!raw_id.is_empty() && item_type != "library-songs").then_some(raw_id))
        .unwrap_or(raw_id);

    if catalog_id.is_empty() {
        return None;
    }

    let artists = attrs
        .get("artistName")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let album = attrs
        .get("albumName")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let duration_ms = attrs
        .get("durationInMillis")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let disc_number = attrs
        .get("discNumber")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .and_then(|n| u16::try_from(n).ok());
    let track_number = attrs
        .get("trackNumber")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .and_then(|n| u16::try_from(n).ok());
    let cover_url = extract_artwork_url(attrs, 600);
    let audio_traits = attrs
        .get("audioTraits")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let rels = item.get("relationships");
    let album_entry = rels
        .and_then(|r| r.get("albums"))
        .and_then(|a| a.get("data"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first());
    let album_mid = album_entry
        .and_then(|entry| entry.get("id"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let album_artist = album_entry
        .and_then(|entry| entry.get("attributes"))
        .and_then(|a| a.get("artistName"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            attrs
                .get("albumArtistName")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default()
        .to_owned();

    let artist_details = rels
        .and_then(|r| r.get("artists"))
        .and_then(|a| a.get("data"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|entry| {
                    let mid = entry.get("id")?.as_str()?.to_owned();
                    let name = entry
                        .get("attributes")
                        .and_then(|a| a.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or(&artists)
                        .to_owned();
                    let cover_url = entry
                        .get("attributes")
                        .and_then(|a| extract_artwork_url(a, 300));
                    Some(crate::models::SearchArtist {
                        mid,
                        name,
                        cover_url,
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    Some(Track {
        song_id: catalog_id.parse::<u64>().ok(),
        singer_id: artist_details
            .first()
            .and_then(|a| a.mid.parse::<u64>().ok()),
        song_type: 0,
        mid: catalog_id.to_owned(),
        media_mid: (item_type == "library-songs").then(|| raw_id.to_owned()),
        audio_traits,
        title,
        artists,
        artist_details,
        album,
        album_artist,
        album_mid,
        disc_number,
        track_number,
        cover_url,
        duration_seconds: (duration_ms + 500) / 1000,
    })
}

pub(crate) fn extract_artwork_url(attrs: &Value, size: u32) -> Option<String> {
    let template = attrs
        .get("artwork")
        .and_then(|a| a.get("url"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    Some(crate::models::artwork_url(template, size, size))
}

pub(crate) fn url_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            b' ' => out.push('+'),
            other => {
                out.push('%');
                out.push_str(&format!("{other:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{parse_track_item, url_encode_query};

    #[test]
    fn parses_catalog_and_library_songs() {
        let catalog = json!({
            "id": "1440868899",
            "type": "songs",
            "attributes": {
                "name": "夜に駆ける",
                "artistName": "YOASOBI",
                "albumName": "THE BOOK",
                "durationInMillis": 261000,
                "audioTraits": ["lossless", "hi-res-lossless"],
                "artwork": { "url": "https://example.com/{w}x{h}bb.jpg" }
            },
            "relationships": {
                "albums": { "data": [{ "id": "1546033772", "type": "albums" }] },
                "artists": { "data": [{ "id": "1490256993", "type": "artists", "attributes": { "name": "YOASOBI" } }] }
            }
        });
        let track = parse_track_item(&catalog).unwrap();
        assert_eq!(track.mid, "1440868899");
        assert_eq!(track.album_mid, "1546033772");
        assert_eq!(track.artist_details.len(), 1);
        assert_eq!(track.duration_seconds, 261);
        assert_eq!(
            track.cover_url.as_deref(),
            Some("https://example.com/600x600bb.jpg")
        );

        let library = json!({
            "id": "i.abc123",
            "type": "library-songs",
            "attributes": {
                "name": "Library Song",
                "artistName": "Artist",
                "albumName": "Album",
                "durationInMillis": 180400,
                "playParams": { "id": "i.abc123", "catalogId": "999888" }
            }
        });
        let lib_track = parse_track_item(&library).unwrap();
        assert_eq!(lib_track.mid, "999888");
        assert_eq!(lib_track.media_mid.as_deref(), Some("i.abc123"));
        assert_eq!(lib_track.duration_seconds, 180);
    }

    #[test]
    fn percent_encodes_utf8_queries() {
        assert_eq!(url_encode_query("周杰伦 hello"), "%E5%91%A8%E6%9D%B0%E4%BC%A6+hello");
    }
}
