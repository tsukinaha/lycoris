use anyhow::{Context as _, Result};
use serde_json::Value;

use crate::account::CredentialSession;
use crate::client::ProtocolClient;
use crate::models::{LyricResult, Track};

impl ProtocolClient {
    /// 获取 Apple Music 歌词：优先请求逐字定时 TTML（`syllable-lyrics`），
    /// 若不可用或返回为空则回退至逐行定时 TTML（`lyrics`）。
    pub async fn lyrics(
        &self,
        credential: &CredentialSession,
        track: &Track,
    ) -> Result<LyricResult> {
        let client = self.clone();
        let credential = credential.clone();
        let adam_id = track.mid.clone();
        tokio::task::spawn_blocking(move || {
            let sf = client.storefront_blocking(&credential)?;
            let mut ttml = None;

            for endpoint in ["syllable-lyrics", "lyrics"] {
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/songs/{adam_id}/{endpoint}"),
                ) && let Some(found) = extract_ttml(&json)
                {
                    ttml = Some(found);
                    break;
                }
            }

            Ok(LyricResult {
                id: adam_id,
                lyric: ttml.unwrap_or_default(),
                trans_lyric: None,
                roma_lyric: None,
            })
        })
        .await
        .context("获取 Apple Music 歌词任务异常退出")?
    }
}

fn extract_ttml(json: &Value) -> Option<String> {
    json.get("data")?
        .as_array()?
        .first()?
        .get("attributes")?
        .get("ttml")?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
