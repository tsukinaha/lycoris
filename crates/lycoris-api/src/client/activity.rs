//! Apple Music 跨设备播放记录上报（对齐 MusicKit JS v3 `PlayActivitySender`）。
//!
//! 向 `https://universal-activity-service.itunes.apple.com/play` 上报 `PLAY_START` 与 `PLAY_END`
//! 事件，使当前设备的听歌记录同步至其他 Apple 设备的「最近播放」与 Apple Music Replay。

use anyhow::{Context as _, Result};
use serde_json::{Map, Value, json};

use crate::account::CredentialSession;
use crate::client::ProtocolClient;
use crate::models::{Track, UserPlaylistId};

const PLAY_ACTIVITY_URL: &str = "https://universal-activity-service.itunes.apple.com/play";

/// 对齐 MusicKit `PlayActivityEndReasonType`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PlayEndReason {
    SkippedForwards = 2,
    Paused = 3,
    SelectedDifferentItem = 5,
    NaturalEnd = 7,
    SkippedBackwards = 14,
    ExitedApplication = 17,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlayActivityEventKind {
    Start,
    End {
        end_position_ms: u64,
        reason: PlayEndReason,
    },
}

#[derive(Clone, Debug)]
pub struct PlayActivityReport {
    pub track: Track,
    pub container: Option<UserPlaylistId>,
    pub persistent_id: String,
    pub start_position_ms: u64,
    pub kind: PlayActivityEventKind,
}

impl PlayActivityReport {
    pub fn new_persistent_id() -> String {
        uuid::Uuid::new_v4().to_string()
    }
}

impl ProtocolClient {
    /// 上报单条 Apple Music 播放活动事件（`PLAY_START` 或 `PLAY_END`）。
    pub async fn report_play_activity(
        &self,
        credential: &CredentialSession,
        report: PlayActivityReport,
    ) -> Result<()> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            if report.track.mid.is_empty() {
                return Ok(());
            }
            let (guid, storefront) = {
                let auth = credential.auth_handle();
                let guard = auth.lock();
                let guid = guard.state().guid.clone();
                let numeric_sf = guard
                    .state()
                    .store_session
                    .as_ref()
                    .and_then(|s| s.store_front.as_deref())
                    .and_then(parse_numeric_storefront);
                let sf = numeric_sf.unwrap_or_else(|| {
                    guard
                        .storefront()
                        .unwrap_or_else(|_| "us".to_owned())
                });
                (guid, sf)
            };

            client.request_with_refresh(&credential, |dev, music| {
                let payload = build_play_activity_payload(
                    &report,
                    dev,
                    music,
                    &guid,
                    &storefront,
                    0,
                );
                let body = serde_json::to_vec(&payload).map_err(|e| {
                    Box::new(ureq::Error::Status(
                        400,
                        ureq::Response::new(400, "serialize", &e.to_string()).unwrap(),
                    ))
                })?;
                let _ = client
                    .agent()
                    .post(PLAY_ACTIVITY_URL)
                    .set("Authorization", &format!("Bearer {dev}"))
                    .set("media-user-token", music)
                    .set("Content-Type", "application/json")
                    .set("Origin", "https://music.apple.com")
                    .set("Referer", "https://music.apple.com/")
                    .send_bytes(&body)
                    .map_err(Box::new)?;
                Ok(())
            })
        })
        .await
        .context("上报 Apple Music 播放记录任务异常退出")?
    }
}

fn parse_numeric_storefront(raw: &str) -> Option<String> {
    let head = raw.trim().split(['-', ',']).next()?.trim();
    (!head.is_empty() && head.chars().all(|c| c.is_ascii_digit())).then(|| head.to_owned())
}

fn build_container_fields(
    container: Option<&UserPlaylistId>,
) -> (&'static str, Option<(u8, Map<String, Value>)>) {
    let Some(container) = container else {
        return ("musickit", None);
    };
    match container {
        UserPlaylistId::Album { mid } if !mid.is_empty() => {
            let mut ids = Map::new();
            if mid.starts_with("l.") {
                ids.insert("cloud-album-id".to_owned(), json!(mid));
            } else {
                ids.insert("album-adam-id".to_owned(), json!(mid));
            }
            ("album", Some((3, ids)))
        }
        UserPlaylistId::Created { id }
        | UserPlaylistId::Favorite { id }
        | UserPlaylistId::Recommended { id }
        | UserPlaylistId::Chart { id, .. }
            if !id.is_empty() =>
        {
            let mut ids = Map::new();
            if id.starts_with("p.") {
                ids.insert("cloud-playlist-id".to_owned(), json!(id));
            } else {
                ids.insert("global-playlist-id".to_owned(), json!(id));
            }
            ("playlist", Some((2, ids)))
        }
        UserPlaylistId::Artist { .. } => ("artist", None),
        UserPlaylistId::Liked => ("library", None),
        UserPlaylistId::Search { .. } => ("search", None),
        UserPlaylistId::Daily | UserPlaylistId::Recommendation { .. } => ("for_you", None),
        _ => ("musickit", None),
    }
}

pub(crate) fn build_play_activity_payload(
    report: &PlayActivityReport,
    dev_token: &str,
    music_token: &str,
    guid: &str,
    storefront: &str,
    utc_offset_secs: i32,
) -> Value {
    let mut ids = Map::new();
    let is_library_only = report.track.mid.starts_with("i.");
    if !is_library_only {
        ids.insert(
            "subscription-adam-id".to_owned(),
            json!(report.track.mid),
        );
    }
    if let Some(cloud_id) = &report.track.media_mid {
        ids.insert("cloud-id".to_owned(), json!(cloud_id));
    } else if is_library_only {
        ids.insert("cloud-id".to_owned(), json!(report.track.mid));
    }

    let (feature_name, container_info) = build_container_fields(report.container.as_ref());
    let duration_ms = report.track.duration_seconds.saturating_mul(1000);

    let mut event = Map::new();
    event.insert("build-version".to_owned(), json!("Lycoris/0.1.0 Linux Desktop"));
    event.insert("developer-token".to_owned(), json!(dev_token));
    event.insert("device-name".to_owned(), json!("Lycoris"));
    event.insert("feature-name".to_owned(), json!(feature_name));
    if !guid.is_empty() {
        event.insert("guid".to_owned(), json!(guid));
    }
    event.insert("ids".to_owned(), Value::Object(ids));
    if let Some((ctype, cids)) = container_info {
        event.insert("container-type".to_owned(), json!(ctype));
        event.insert("container-ids".to_owned(), Value::Object(cids));
    }
    event.insert("internal-build".to_owned(), json!(false));
    if duration_ms > 0 {
        event.insert(
            "media-duration-in-milliseconds".to_owned(),
            json!(duration_ms),
        );
    }
    event.insert("media-type".to_owned(), json!(0)); // AUDIO
    event.insert("milliseconds-since-play".to_owned(), json!(0));
    event.insert("offline".to_owned(), json!(false));
    event.insert("persistent-id".to_owned(), json!(report.persistent_id));
    event.insert("private-enabled".to_owned(), json!(false));
    event.insert("sb-enabled".to_owned(), json!(true));
    event.insert("siri-initiated".to_owned(), json!(false));
    event.insert("source-type".to_owned(), json!(10)); // MUSICKIT
    event.insert(
        "start-position-in-milliseconds".to_owned(),
        json!(report.start_position_ms),
    );
    event.insert("store-front".to_owned(), json!(storefront));
    event.insert("type".to_owned(), json!(1)); // ITUNES_STORE_CONTENT
    event.insert("user-agent".to_owned(), json!("Music/5.0.2"));
    event.insert("user-token".to_owned(), json!(music_token));
    event.insert("utc-offset-in-seconds".to_owned(), json!(utc_offset_secs));

    match report.kind {
        PlayActivityEventKind::Start => {
            event.insert("event-type".to_owned(), json!(1)); // PLAY_START
            event.insert("event-reason-hint-type".to_owned(), json!(1));
        }
        PlayActivityEventKind::End {
            end_position_ms,
            reason,
        } => {
            event.insert("event-type".to_owned(), json!(0)); // PLAY_END
            event.insert(
                "end-position-in-milliseconds".to_owned(),
                json!(end_position_ms),
            );
            event.insert("end-reason-type".to_owned(), json!(reason as u8));
        }
    }

    json!({
        "client_id": "JSCLIENT",
        "event_type": "JSPLAY",
        "data": [Value::Object(event)],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_track() -> Track {
        Track {
            song_id: Some(1440868899),
            singer_id: None,
            song_type: 0,
            mid: "1440868899".into(),
            media_mid: Some("i.lib123".into()),
            audio_traits: vec!["lossless".into()],
            title: "星が瞬くこんな夜に".into(),
            artists: "supercell".into(),
            artist_details: vec![],
            album: "Today Is A Beautiful Day".into(),
            album_artist: "supercell".into(),
            album_mid: "1546033772".into(),
            disc_number: None,
            track_number: None,
            cover_url: None,
            duration_seconds: 269,
        }
    }

    #[test]
    fn builds_musickit_play_start_and_end_payloads() {
        let start = PlayActivityReport {
            track: sample_track(),
            container: Some(UserPlaylistId::Album {
                mid: "1546033772".into(),
            }),
            persistent_id: "uuid-1".into(),
            start_position_ms: 0,
            kind: PlayActivityEventKind::Start,
        };
        let payload = build_play_activity_payload(&start, "dev-jwt", "mut-tok", "GUID1", "143462", 28800);
        assert_eq!(payload["client_id"], "JSCLIENT");
        assert_eq!(payload["event_type"], "JSPLAY");
        let ev = &payload["data"][0];
        assert_eq!(ev["event-type"], 1);
        assert_eq!(ev["ids"]["subscription-adam-id"], "1440868899");
        assert_eq!(ev["ids"]["cloud-id"], "i.lib123");
        assert_eq!(ev["container-type"], 3);
        assert_eq!(ev["container-ids"]["album-adam-id"], "1546033772");
        assert_eq!(ev["store-front"], "143462");

        let end = PlayActivityReport {
            kind: PlayActivityEventKind::End {
                end_position_ms: 269_000,
                reason: PlayEndReason::NaturalEnd,
            },
            ..start
        };
        let end_payload =
            build_play_activity_payload(&end, "dev-jwt", "mut-tok", "GUID1", "143462", 28800);
        let ev_end = &end_payload["data"][0];
        assert_eq!(ev_end["event-type"], 0);
        assert_eq!(ev_end["end-position-in-milliseconds"], 269_000);
        assert_eq!(ev_end["end-reason-type"], 7);
    }

    #[test]
    fn extracts_numeric_storefront_prefix() {
        assert_eq!(parse_numeric_storefront("143462-9,29"), Some("143462".into()));
        assert_eq!(parse_numeric_storefront("143441"), Some("143441".into()));
        assert_eq!(parse_numeric_storefront("jp"), None);
    }
}
