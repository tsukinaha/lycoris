use anyhow::{Context as _, Result};
use serde_json::Value;

use crate::account::CredentialSession;
use crate::client::{ProtocolClient, extract_artwork_url};
use crate::models::{Chart, ChartGroup, ChartHistory, ChartPreviewTrack};

impl ProtocolClient {
    pub async fn chart_groups(&self, credential: &CredentialSession) -> Result<Vec<ChartGroup>> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            let sf = client.storefront_blocking(&credential)?;
            let json = client.catalog_get_json_blocking(
                &credential,
                &format!("/v1/catalog/{sf}/charts?types=songs,playlists&limit=30"),
            )?;
            let results = json.get("results").unwrap_or(&Value::Null);
            let mut groups = Vec::new();

            // 精选热歌榜
            let mut featured_charts = Vec::new();
            if let Some(song_charts) = results.get("songs").and_then(Value::as_array) {
                for chart in song_charts {
                    let chart_id = chart
                        .get("chart")
                        .and_then(Value::as_str)
                        .unwrap_or("most-played")
                        .to_owned();
                    let title = chart
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("热门单曲榜")
                        .to_owned();
                    let data = chart
                        .get("data")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let front_pic_url = data
                        .first()
                        .and_then(|s| s.get("attributes"))
                        .and_then(|a| extract_artwork_url(a, 400))
                        .unwrap_or_default();
                    let preview = data
                        .iter()
                        .take(3)
                        .filter_map(|s| {
                            let attrs = s.get("attributes")?;
                            Some(ChartPreviewTrack {
                                title: attrs.get("name")?.as_str()?.to_owned(),
                                singer_name: attrs
                                    .get("artistName")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned(),
                            })
                        })
                        .collect::<Vec<_>>();
                    featured_charts.push(Chart {
                        id: chart_id,
                        title,
                        period: String::new(),
                        front_pic_url,
                        update_tips: format!("Apple Music {} 商店区实时排行", sf.to_uppercase()),
                        total_num: data.len() as u64,
                        song: preview,
                        history: ChartHistory::default(),
                    });
                }
            }
            if !featured_charts.is_empty() {
                groups.push(ChartGroup {
                    group_id: 0,
                    group_name: "官方榜单".to_owned(),
                    toplist: featured_charts,
                });
            }

            // 热门歌单榜 / 每日 Top 100
            let mut playlist_charts = Vec::new();
            if let Some(pl_groups) = results.get("playlists").and_then(Value::as_array) {
                for group in pl_groups {
                    if let Some(entries) = group.get("data").and_then(Value::as_array) {
                        for entry in entries {
                            let Some(id) = entry.get("id").and_then(Value::as_str) else {
                                continue;
                            };
                            let Some(attrs) = entry.get("attributes") else {
                                continue;
                            };
                            let Some(title) = attrs.get("name").and_then(Value::as_str) else {
                                continue;
                            };
                            playlist_charts.push(Chart {
                                id: id.to_owned(),
                                title: title.to_owned(),
                                period: String::new(),
                                front_pic_url: extract_artwork_url(attrs, 400).unwrap_or_default(),
                                update_tips: attrs
                                    .get("curatorName")
                                    .and_then(Value::as_str)
                                    .unwrap_or("Apple Music")
                                    .to_owned(),
                                total_num: 100,
                                song: Vec::new(),
                                history: ChartHistory::default(),
                            });
                        }
                    }
                }
            }
            if !playlist_charts.is_empty() {
                groups.push(ChartGroup {
                    group_id: 1,
                    group_name: "每日 Top 100 与热门歌单榜".to_owned(),
                    toplist: playlist_charts,
                });
            }

            Ok(groups)
        })
        .await
        .context("加载 Apple Music 排行榜任务异常退出")?
    }
}
