use anyhow::{Context as _, Result};
use serde_json::{Value, json};

use crate::account::CredentialSession;
use crate::client::{ProtocolClient, extract_artwork_url, parse_track_item, url_encode_query};
use crate::models::{
    ArtworkPalette, DownloadMetadata, HomeFeed, HomeItem, HomeItemKind, HomeShelf, PlaylistPage,
    RadarTrackPage, SearchArtist, SearchPage, Track, UserPlaylist, UserPlaylistId, UserProfile,
};

impl ProtocolClient {
    pub async fn logout(&self, credential: &CredentialSession) -> Result<()> {
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || credential.logout_persisted())
            .await
            .context("退出 Apple Music 登录任务异常退出")?
    }

    pub async fn validate_credential(&self, credential: &CredentialSession) -> Result<()> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            let _ = client.catalog_get_json_blocking(&credential, "/v1/me/storefront")?;
            Ok(())
        })
        .await
        .context("验证 Apple Music 凭据任务异常退出")?
    }

    pub async fn user_profile(&self, credential: &CredentialSession) -> Result<UserProfile> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            let summary = credential
                .snapshot()
                .context("Apple Music 未登录")?;

            // 1. 优先从 Apple Music 社交资料获取真实昵称与头像（与 music.apple.com 一致）。
            let (mut profile_name, mut avatar_url) = client
                .catalog_get_json_blocking(
                    &credential,
                    "/v1/me/social/profile?art[social-profiles:url]=c",
                )
                .or_else(|_| {
                    client.catalog_get_json_blocking(&credential, "/v1/me/social/profile")
                })
                .ok()
                .map(|json| parse_social_profile(&json))
                .unwrap_or((None, None));

            // 2. 若未开启社交资料，尝试 `/v1/me/account?meta=subscription` 获取账号关联资料。
            if (profile_name.is_none() || avatar_url.is_none())
                && let Ok(account_json) = client.catalog_get_json_blocking(
                    &credential,
                    "/v1/me/account?meta=subscription",
                )
            {
                let (acc_name, acc_avatar) = parse_social_profile(&account_json);
                if profile_name.is_none() {
                    profile_name = acc_name;
                }
                if avatar_url.is_none() {
                    avatar_url = acc_avatar;
                }
            }

            // 3. 若仍无昵称，从个人混音歌单（如“inahaさんのApple Music” / “inaha's Apple Music”）提取真实用户名。
            if profile_name.is_none()
                && let Ok(recs) = client
                    .catalog_get_json_blocking(&credential, "/v1/me/recommendations?limit=5")
            {
                profile_name = extract_name_from_personal_mixes(&recs);
            }

            let sf_name = client
                .catalog_get_json_blocking(&credential, "/v1/me/storefront")
                .ok()
                .and_then(|json| {
                    json.get("data")?
                        .as_array()?
                        .first()?
                        .get("attributes")?
                        .get("name")?
                        .as_str()
                        .map(str::to_owned)
                });

            let base_name = profile_name.unwrap_or_else(|| {
                if let Some((local, _)) = summary.display_name.split_once('@')
                    && !local.trim().is_empty()
                {
                    local.trim().to_owned()
                } else {
                    summary.display_name.clone()
                }
            });
            let nickname = match sf_name {
                Some(region) => format!("{base_name} · {region}"),
                None => base_name,
            };
            Ok(UserProfile {
                id: summary.account_id.to_string(),
                nickname,
                avatar_url,
            })
        })
        .await
        .context("读取 Apple Music 账号信息任务异常退出")?
    }

    pub async fn user_playlists(&self, credential: &CredentialSession) -> Result<Vec<UserPlaylist>> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            let mut playlists = vec![UserPlaylist::liked()];
            let mut offset = 0u64;
            let limit = 100u64;
            for _ in 0..10 {
                let json = match client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/me/library/playlists?limit={limit}&offset={offset}"),
                ) {
                    Ok(json) => json,
                    Err(_) if offset > 0 => break,
                    Err(error) => return Err(error),
                };
                let items = json
                    .get("data")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let count = items.len() as u64;
                for item in items {
                    if let Some(pl) = parse_library_playlist(&item) {
                        playlists.push(pl);
                    }
                }
                if json.get("next").and_then(Value::as_str).is_none() || count == 0 {
                    break;
                }
                offset += count;
            }
            Ok(playlists)
        })
        .await
        .context("读取 Apple Music 歌单列表任务异常退出")?
    }

    pub async fn favorite_albums(&self, credential: &CredentialSession) -> Result<Vec<UserPlaylist>> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            let mut albums = Vec::new();
            let mut offset = 0u64;
            let limit = 100u64;
            for _ in 0..5 {
                let json = match client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/me/library/albums?limit={limit}&offset={offset}"),
                ) {
                    Ok(json) => json,
                    Err(_) if offset > 0 => break,
                    Err(error) => return Err(error),
                };
                let items = json
                    .get("data")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let count = items.len() as u64;
                for item in items {
                    if let Some(album) = parse_library_album(&item) {
                        albums.push(album);
                    }
                }
                if json.get("next").and_then(Value::as_str).is_none() || count == 0 {
                    break;
                }
                offset += count;
            }
            Ok(albums)
        })
        .await
        .context("读取 Apple Music 资料库专辑任务异常退出")?
    }

    pub async fn followed_artists(
        &self,
        credential: &CredentialSession,
    ) -> Result<Vec<SearchArtist>> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            let mut artists = Vec::new();
            let mut offset = 0u64;
            let limit = 100u64;
            for _ in 0..5 {
                let json = match client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/me/library/artists?limit={limit}&offset={offset}&include=catalog"),
                ) {
                    Ok(json) => json,
                    Err(_) if offset > 0 => break,
                    Err(error) => return Err(error),
                };
                let items = json
                    .get("data")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let count = items.len() as u64;
                for item in items {
                    if let Some(artist) = parse_library_artist(&item) {
                        artists.push(artist);
                    }
                }
                if json.get("next").and_then(Value::as_str).is_none() || count == 0 {
                    break;
                }
                offset += count;
            }
            Ok(artists)
        })
        .await
        .context("读取 Apple Music 资料库艺人任务异常退出")?
    }

    pub async fn set_artist_followed(
        &self,
        credential: &CredentialSession,
        artist_mid: &str,
        followed: bool,
    ) -> Result<()> {
        let client = self.clone();
        let credential = credential.clone();
        let artist_mid = artist_mid.to_owned();
        tokio::task::spawn_blocking(move || {
            let path = format!("/v1/me/ratings/artists/{artist_mid}");
            if followed {
                client.catalog_put_json_blocking(
                    &credential,
                    &path,
                    &json!({ "type": "ratings", "attributes": { "value": 1 } }),
                )
            } else {
                client.catalog_delete_blocking(&credential, &path)
            }
        })
        .await
        .context("更新 Apple Music 艺人收藏状态任务异常退出")?
    }

    pub async fn set_album_favorite(
        &self,
        credential: &CredentialSession,
        album_mid: &str,
        favorite: bool,
    ) -> Result<()> {
        let client = self.clone();
        let credential = credential.clone();
        let album_mid = album_mid.to_owned();
        tokio::task::spawn_blocking(move || {
            if favorite {
                let _ = client.catalog_post_blocking(
                    &credential,
                    &format!("/v1/me/library?ids[albums]={album_mid}"),
                    None,
                )?;
                Ok(())
            } else {
                client.catalog_delete_blocking(
                    &credential,
                    &format!("/v1/me/ratings/albums/{album_mid}"),
                )
            }
        })
        .await
        .context("更新 Apple Music 专辑收藏状态任务异常退出")?
    }

    pub async fn set_playlist_favorite(
        &self,
        credential: &CredentialSession,
        playlist_id: &str,
        favorite: bool,
    ) -> Result<()> {
        let client = self.clone();
        let credential = credential.clone();
        let playlist_id = playlist_id.to_owned();
        tokio::task::spawn_blocking(move || {
            if favorite {
                let _ = client.catalog_post_blocking(
                    &credential,
                    &format!("/v1/me/library?ids[playlists]={playlist_id}"),
                    None,
                )?;
                Ok(())
            } else {
                client.catalog_delete_blocking(
                    &credential,
                    &format!("/v1/me/ratings/playlists/{playlist_id}"),
                )
            }
        })
        .await
        .context("更新 Apple Music 歌单收藏状态任务异常退出")?
    }

    pub async fn create_playlist(
        &self,
        credential: &CredentialSession,
        name: &str,
        description: Option<&str>,
    ) -> Result<UserPlaylist> {
        let client = self.clone();
        let credential = credential.clone();
        let name = name.trim().to_owned();
        let description = description
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            anyhow::ensure!(!name.is_empty(), "歌单名称不能为空");
            let mut attrs = serde_json::Map::new();
            attrs.insert("name".into(), Value::String(name.clone()));
            if let Some(desc) = &description {
                attrs.insert("description".into(), Value::String(desc.clone()));
            }
            let body = json!({ "attributes": attrs });
            let raw = client.catalog_post_blocking(
                &credential,
                "/v1/me/library/playlists",
                Some(&body),
            )?;
            let parsed: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
            if let Some(item) = parsed
                .get("data")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                && let Some(playlist) = parse_library_playlist(item)
            {
                return Ok(playlist);
            }
            let id = parsed
                .get("data")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|item| item.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("p.local-{}", name.len()));
            Ok(UserPlaylist {
                id: UserPlaylistId::Created { id },
                title: name,
                cover_url: None,
                description: description.unwrap_or_default(),
                owner: "资料库".to_owned(),
                owner_avatar_url: None,
                track_count: 0,
            })
        })
        .await
        .context("新建 Apple Music 歌单任务异常退出")?
    }

    pub async fn add_track_to_library(
        &self,
        credential: &CredentialSession,
        track: &Track,
    ) -> Result<()> {
        let client = self.clone();
        let credential = credential.clone();
        let mid = track.mid.clone();
        tokio::task::spawn_blocking(move || {
            anyhow::ensure!(!mid.trim().is_empty(), "歌曲缺少 Apple Music ID");
            let _ = client.catalog_post_blocking(
                &credential,
                &format!("/v1/me/library?ids[songs]={mid}"),
                None,
            )?;
            Ok(())
        })
        .await
        .context("添加歌曲到 Apple Music 资料库任务异常退出")?
    }

    pub async fn add_track_to_playlist(
        &self,
        credential: &CredentialSession,
        playlist_id: &str,
        track: &Track,
    ) -> Result<()> {
        let client = self.clone();
        let credential = credential.clone();
        let playlist_id = playlist_id.to_owned();
        let track = track.clone();
        tokio::task::spawn_blocking(move || {
            let (id, kind) = if !track.mid.trim().is_empty() && !track.mid.starts_with("i.") {
                (track.mid.as_str(), "songs")
            } else if let Some(lib_id) = track.media_mid.as_deref().filter(|s| !s.is_empty()) {
                (lib_id, "library-songs")
            } else if !track.mid.trim().is_empty() {
                (track.mid.as_str(), "library-songs")
            } else {
                anyhow::bail!("歌曲缺少可用 ID，无法添加到歌单");
            };
            let body = json!({
                "data": [{
                    "id": id,
                    "type": kind
                }]
            });
            let _ = client.catalog_post_blocking(
                &credential,
                &format!("/v1/me/library/playlists/{playlist_id}/tracks"),
                Some(&body),
            )?;
            Ok(())
        })
        .await
        .context("添加歌曲到 Apple Music 歌单任务异常退出")?
    }

    /// 拉取完整 Apple Music 主页结构：
    /// 1. `/v1/me/recommendations`：保留原生分组标题、推荐理由与封面调色板；
    /// 2. `/v1/me/recent/played`（为空时回退 `/v1/me/history/heavy-rotation`）：填充「最近播放」书架；
    /// 3. 推荐为空时回退商店区官方歌单榜与热门专辑榜，确保主页始终完整可用。
    pub async fn home_feed(&self, credential: &CredentialSession) -> Result<HomeFeed> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            let recommendations = client
                .catalog_get_json_blocking(&credential, "/v1/me/recommendations?limit=16")
                .ok();
            let recent_played = client
                .catalog_get_json_blocking(&credential, "/v1/me/recent/played?limit=15")
                .ok()
                .filter(|json| {
                    json.get("data")
                        .and_then(Value::as_array)
                        .is_some_and(|arr| !arr.is_empty())
                })
                .or_else(|| {
                    client
                        .catalog_get_json_blocking(
                            &credential,
                            "/v1/me/history/heavy-rotation?limit=15",
                        )
                        .ok()
                });

            let mut feed = build_home_feed(recommendations.as_ref(), recent_played.as_ref());

            if feed.top_picks.is_empty() && feed.shelves.is_empty() {
                let sf = client.storefront_blocking(&credential)?;
                let charts = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/charts?types=playlists,albums&limit=20"),
                )?;
                populate_home_feed_from_charts(&mut feed, &charts);
            }

            Ok(feed)
        })
        .await
        .context("加载 Apple Music 主页数据任务异常退出")?
    }

    pub async fn recommended_playlists(
        &self,
        credential: &CredentialSession,
        _offset: u64,
        limit: u64,
    ) -> Result<SearchPage<UserPlaylist>> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            let mut items = Vec::new();
            if let Ok(json) = client.catalog_get_json_blocking(
                &credential,
                "/v1/me/recommendations?limit=20",
            ) && let Some(groups) = json.get("data").and_then(Value::as_array)
            {
                for group in groups {
                        if let Some(contents) = group
                            .get("relationships")
                            .and_then(|r| r.get("contents"))
                            .and_then(|c| c.get("data"))
                            .and_then(Value::as_array)
                        {
                            for entry in contents {
                                match entry.get("type").and_then(Value::as_str) {
                                    Some("playlists") => {
                                        if let Some(pl) = parse_catalog_playlist(entry, true) {
                                            items.push(pl);
                                        }
                                    }
                                    Some("albums") => {
                                        if let Some(album) = parse_catalog_album_as_playlist(entry)
                                        {
                                            items.push(album);
                                        }
                                    }
                                    _ => {}
                                }
                                if items.len() >= limit as usize {
                                    break;
                                }
                            }
                        }
                    if items.len() >= limit as usize {
                        break;
                    }
                }
            }

            if items.is_empty() {
                let sf = client.storefront_blocking(&credential)?;
                let json = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/charts?types=playlists&limit={limit}"),
                )?;
                if let Some(charts) = json
                    .get("results")
                    .and_then(|r| r.get("playlists"))
                    .and_then(Value::as_array)
                {
                    for chart in charts {
                        if let Some(data) = chart.get("data").and_then(Value::as_array) {
                            for entry in data {
                                if let Some(pl) = parse_catalog_playlist(entry, true) {
                                    items.push(pl);
                                }
                            }
                        }
                    }
                }
            }

            let count = items.len() as u64;
            Ok(SearchPage {
                items,
                has_more: false,
                next_offset: count,
            })
        })
        .await
        .context("加载 Apple Music 主页推荐任务异常退出")?
    }

    pub async fn radar_tracks(
        &self,
        credential: &CredentialSession,
        page: u64,
    ) -> Result<RadarTrackPage> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            let offset = page.saturating_sub(1) * 20;
            let sf = client.storefront_blocking(&credential)?;
            let mut tracks = Vec::new();

            // 1. 优先对接 Apple Music 真实个人电台（/v1/me/stations?filter[identity]=personal）。
            if let Some(station_tracks) =
                fetch_identity_station_tracks(&client, &credential, &sf, "personal", 25)
            {
                tracks = station_tracks;
            }

            if tracks.is_empty()
                && page == 1
                && let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    "/v1/me/recent/played/tracks?limit=30",
                )
                && let Some(data) = json.get("data").and_then(Value::as_array)
            {
                tracks.extend(data.iter().filter_map(parse_track_item));
            }
            if tracks.is_empty() {
                let json = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/charts?types=songs&limit=25&offset={offset}"),
                )?;
                if let Some(songs) = json
                    .get("results")
                    .and_then(|r| r.get("songs"))
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|chart| chart.get("data"))
                    .and_then(Value::as_array)
                {
                    tracks.extend(songs.iter().filter_map(parse_track_item));
                }
            }
            let has_more = !tracks.is_empty() && page < 10;
            Ok(RadarTrackPage {
                tracks,
                has_more,
                next_page: page + 1,
            })
        })
        .await
        .context("加载 Apple Music 个性推荐曲目任务异常退出")?
    }

    pub async fn guess_tracks(
        &self,
        credential: &CredentialSession,
        count: u64,
    ) -> Result<Vec<Track>> {
        let client = self.clone();
        let credential = credential.clone();
        tokio::task::spawn_blocking(move || {
            let limit = count.clamp(5, 30);
            let sf = client.storefront_blocking(&credential)?;

            // 1. 优先对接 Apple Music 真实探索电台（Discovery Station）。
            if let Some(station_tracks) =
                fetch_identity_station_tracks(&client, &credential, &sf, "discovery", limit)
            {
                return Ok(station_tracks);
            }

            let json = client.catalog_get_json_blocking(
                &credential,
                &format!("/v1/catalog/{sf}/charts?types=songs&limit={limit}"),
            )?;
            let mut tracks = json
                .get("results")
                .and_then(|r| r.get("songs"))
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|chart| chart.get("data"))
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(parse_track_item).collect::<Vec<_>>())
                .unwrap_or_default();
            if tracks.is_empty()
                && let Ok(recent) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/me/recent/played/tracks?limit={limit}"),
                )
                && let Some(data) = recent.get("data").and_then(Value::as_array)
            {
                tracks.extend(data.iter().filter_map(parse_track_item));
            }
            Ok(tracks)
        })
        .await
        .context("加载 Apple Music 猜你喜欢曲目任务异常退出")?
    }

    /// 以单曲为种子拉取 Apple Music 相似推荐电台曲目（用于“创建单曲电台”与 Autoplay 自动续播）。
    pub async fn seed_station_tracks(
        &self,
        credential: &CredentialSession,
        seed_track: &Track,
    ) -> Result<Vec<Track>> {
        let client = self.clone();
        let credential = credential.clone();
        let seed_track = seed_track.clone();
        tokio::task::spawn_blocking(move || {
            let sf = client.storefront_blocking(&credential)?;
            if !seed_track.mid.trim().is_empty() && !seed_track.mid.starts_with("i.")
                && let Ok(station_json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/songs/{}/station", seed_track.mid),
                )
                && let Some(station_id) = station_json
                    .get("data")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|item| item.get("id"))
                    .and_then(Value::as_str)
                && let Some(tracks) =
                    fetch_station_next_tracks(&client, &credential, &sf, station_id, 20)
            {
                let filtered: Vec<Track> = tracks
                    .into_iter()
                    .filter(|t| t.mid != seed_track.mid)
                    .collect();
                if !filtered.is_empty() {
                    return Ok(filtered);
                }
            }

            // 回退：按艺人搜索热门曲目
            let artist_term = seed_track.artists.trim();
            if !artist_term.is_empty()
                && let Ok(page) = client.search_songs_blocking(&credential, artist_term, 0, 15)
            {
                let filtered: Vec<Track> = page
                    .items
                    .into_iter()
                    .filter(|t| t.mid != seed_track.mid)
                    .collect();
                if !filtered.is_empty() {
                    return Ok(filtered);
                }
            }

            Ok(Vec::new())
        })
        .await
        .context("拉取 Apple Music 种子电台曲目任务异常退出")?
    }

    pub async fn playlist_page(
        &self,
        credential: &CredentialSession,
        playlist: &UserPlaylist,
        offset: u64,
        limit: u64,
    ) -> Result<PlaylistPage> {
        let client = self.clone();
        let credential = credential.clone();
        let playlist = playlist.clone();
        tokio::task::spawn_blocking(move || {
            let limit = limit.clamp(1, 100);
            let sf = client.storefront_blocking(&credential)?;
            let mut resolved_playlist = playlist.clone();

            match &playlist.id {
                UserPlaylistId::Liked => {
                    let path = if offset == 0 {
                        format!("/v1/me/library/songs?limit={limit}")
                    } else {
                        format!("/v1/me/library/songs?limit={limit}&offset={offset}")
                    };
                    let json = client.catalog_get_json_blocking(&credential, &path)?;
                    let (tracks, total, has_more, next_offset) = parse_track_page(&json, offset);
                    if total > 0 {
                        resolved_playlist.track_count = total;
                    }
                    Ok(PlaylistPage {
                        playlist: resolved_playlist,
                        tracks,
                        total,
                        has_more,
                        next_offset,
                    })
                }
                UserPlaylistId::Daily => {
                    let path = if offset == 0 {
                        format!("/v1/me/recent/played/tracks?limit={limit}")
                    } else {
                        format!("/v1/me/recent/played/tracks?limit={limit}&offset={offset}")
                    };
                    let json = client.catalog_get_json_blocking(&credential, &path)?;
                    let (tracks, total, has_more, next_offset) = parse_track_page(&json, offset);
                    let resolved_total = total.max(tracks.len() as u64);
                    resolved_playlist.track_count = resolved_total;
                    Ok(PlaylistPage {
                        playlist: resolved_playlist,
                        tracks,
                        total: resolved_total,
                        has_more,
                        next_offset,
                    })
                }
                UserPlaylistId::Created { id } => {
                    let safe_limit = limit.min(50);
                    let path = if offset == 0 {
                        format!("/v1/me/library/playlists/{id}/tracks?limit={safe_limit}")
                    } else {
                        format!(
                            "/v1/me/library/playlists/{id}/tracks?limit={safe_limit}&offset={offset}"
                        )
                    };
                    let (tracks, total, has_more, next_offset) =
                        match client.catalog_get_json_blocking(&credential, &path) {
                            Ok(json) => parse_track_page(&json, offset),
                            Err(primary_err) if offset == 0 => {
                                let meta = client
                                    .catalog_get_json_blocking(
                                        &credential,
                                        &format!("/v1/me/library/playlists/{id}?include=tracks"),
                                    )
                                    .map_err(|_| primary_err)?;
                                parse_embedded_playlist_tracks(&meta, &mut resolved_playlist)
                                    .unwrap_or_else(|| (Vec::new(), 0, false, 0))
                            }
                            Err(err) => return Err(err),
                        };
                    let resolved_total = total.max(tracks.len() as u64);
                    if resolved_total > 0 {
                        resolved_playlist.track_count = resolved_total;
                    }
                    Ok(PlaylistPage {
                        playlist: resolved_playlist,
                        tracks,
                        total: resolved_total,
                        has_more,
                        next_offset,
                    })
                }
                UserPlaylistId::Favorite { id } | UserPlaylistId::Recommended { id } => {
                    let is_library = id.starts_with("p.");
                    let (tracks, total, has_more, next_offset) = if is_library {
                        let safe_limit = limit.min(50);
                        let path = if offset == 0 {
                            format!("/v1/me/library/playlists/{id}/tracks?limit={safe_limit}")
                        } else {
                            format!(
                                "/v1/me/library/playlists/{id}/tracks?limit={safe_limit}&offset={offset}"
                            )
                        };
                        match client.catalog_get_json_blocking(&credential, &path) {
                            Ok(json) => parse_track_page(&json, offset),
                            Err(primary_err) if offset == 0 => {
                                let meta = client
                                    .catalog_get_json_blocking(
                                        &credential,
                                        &format!("/v1/me/library/playlists/{id}?include=tracks"),
                                    )
                                    .map_err(|_| primary_err)?;
                                parse_embedded_playlist_tracks(&meta, &mut resolved_playlist)
                                    .unwrap_or_else(|| (Vec::new(), 0, false, 0))
                            }
                            Err(err) => return Err(err),
                        }
                    } else {
                        fetch_catalog_playlist_page(
                            &client,
                            &credential,
                            &sf,
                            id,
                            offset,
                            limit,
                            &mut resolved_playlist,
                        )?
                    };
                    let resolved_total = total.max(tracks.len() as u64);
                    if resolved_total > 0 {
                        resolved_playlist.track_count = resolved_total;
                    }
                    Ok(PlaylistPage {
                        playlist: resolved_playlist,
                        tracks,
                        total: resolved_total,
                        has_more,
                        next_offset,
                    })
                }
                UserPlaylistId::Album { mid } => {
                    let is_library = mid.starts_with("l.");
                    let mut embedded_tracks: Option<(Vec<Track>, u64, bool, u64)> = None;
                    let mut catalog_album_id: Option<String> = None;

                    if offset == 0 {
                        let meta_result = if is_library {
                            client
                                .catalog_get_json_blocking(
                                    &credential,
                                    &format!("/v1/me/library/albums/{mid}?include=tracks,catalog"),
                                )
                                .or_else(|_| {
                                    client.catalog_get_json_blocking(
                                        &credential,
                                        &format!("/v1/me/library/albums/{mid}?include=tracks"),
                                    )
                                })
                        } else {
                            client.catalog_get_json_blocking(
                                &credential,
                                &format!("/v1/catalog/{sf}/albums/{mid}?include=artists,tracks"),
                            )
                        };
                        if let Ok(meta) = meta_result
                            && let Some(entry) =
                                meta.get("data").and_then(Value::as_array).and_then(|a| a.first())
                        {
                            if let Some(attrs) = entry.get("attributes") {
                                if let Some(name) = attrs.get("name").and_then(Value::as_str) {
                                    resolved_playlist.title = name.to_owned();
                                }
                                if let Some(artist) = attrs.get("artistName").and_then(Value::as_str)
                                {
                                    resolved_playlist.owner = artist.to_owned();
                                }
                                if let Some(cover) = extract_artwork_url(attrs, 600) {
                                    resolved_playlist.cover_url = Some(cover);
                                }
                                if let Some(tc) = attrs.get("trackCount").and_then(Value::as_u64) {
                                    resolved_playlist.track_count = tc;
                                }
                                let mut meta_parts = Vec::new();
                                if let Some(date) = attrs
                                    .get("releaseDate")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    meta_parts.push(date.to_owned());
                                }
                                if let Some(copyright) = attrs
                                    .get("copyright")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    meta_parts.push(copyright.to_owned());
                                }
                                let editorial = attrs
                                    .get("editorialNotes")
                                    .and_then(|e| {
                                        e.get("short").or_else(|| e.get("standard"))
                                    })
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty());
                                if let Some(note) = editorial {
                                    resolved_playlist.description = if meta_parts.is_empty() {
                                        note.to_owned()
                                    } else {
                                        format!("{}\n{}", meta_parts.join(" · "), note)
                                    };
                                } else if !meta_parts.is_empty()
                                    && resolved_playlist.description.is_empty()
                                {
                                    resolved_playlist.description = meta_parts.join(" · ");
                                }
                            }
                            if let Some(rels) = entry.get("relationships") {
                                catalog_album_id = rels
                                    .get("catalog")
                                    .and_then(|c| c.get("data"))
                                    .and_then(Value::as_array)
                                    .and_then(|arr| arr.first())
                                    .and_then(|item| item.get("id"))
                                    .and_then(Value::as_str)
                                    .map(str::to_owned);
                                if let Some(tracks_rel) = rels.get("tracks") {
                                    let parsed = parse_track_page(tracks_rel, 0);
                                    if !parsed.0.is_empty() {
                                        embedded_tracks = Some(parsed);
                                    }
                                }
                            }
                        }
                    }

                    let (mut tracks, total, has_more, next_offset) = if let Some(page) =
                        embedded_tracks
                    {
                        page
                    } else {
                        let path = match (is_library, offset == 0) {
                            (true, true) => {
                                format!("/v1/me/library/albums/{mid}/tracks?limit={limit}")
                            }
                            (true, false) => {
                                format!(
                                    "/v1/me/library/albums/{mid}/tracks?limit={limit}&offset={offset}"
                                )
                            }
                            (false, true) => {
                                format!(
                                    "/v1/catalog/{sf}/albums/{mid}/tracks?limit={limit}&include=artists,albums"
                                )
                            }
                            (false, false) => {
                                format!(
                                    "/v1/catalog/{sf}/albums/{mid}/tracks?limit={limit}&offset={offset}&include=artists,albums"
                                )
                            }
                        };
                        match client.catalog_get_json_blocking(&credential, &path) {
                            Ok(json) => parse_track_page(&json, offset),
                            Err(primary_err) if is_library => {
                                // 部分资料库专辑的 `/v1/me/library/albums/{id}/tracks` 会触发
                                // Apple Music API 50000 内部错误；回退到关联目录专辑拉取曲目。
                                let cat_id = catalog_album_id.or_else(|| {
                                    client
                                        .catalog_get_json_blocking(
                                            &credential,
                                            &format!("/v1/me/library/albums/{mid}/catalog"),
                                        )
                                        .ok()
                                        .and_then(|json| {
                                            json.get("data")?
                                                .as_array()?
                                                .first()?
                                                .get("id")?
                                                .as_str()
                                                .map(str::to_owned)
                                        })
                                });
                                if let Some(cat_id) = cat_id {
                                    let fallback_path = if offset == 0 {
                                        format!(
                                            "/v1/catalog/{sf}/albums/{cat_id}/tracks?limit={limit}&include=artists,albums"
                                        )
                                    } else {
                                        format!(
                                            "/v1/catalog/{sf}/albums/{cat_id}/tracks?limit={limit}&offset={offset}&include=artists,albums"
                                        )
                                    };
                                    let json = client
                                        .catalog_get_json_blocking(&credential, &fallback_path)?;
                                    parse_track_page(&json, offset)
                                } else {
                                    return Err(primary_err);
                                }
                            }
                            Err(err) => return Err(err),
                        }
                    };
                    if total > 0 {
                        resolved_playlist.track_count = total;
                    } else if !tracks.is_empty() && resolved_playlist.track_count == 0 {
                        resolved_playlist.track_count = tracks.len() as u64;
                    }
                    for track in &mut tracks {
                        if track.album_mid.is_empty() {
                            track.album_mid = mid.clone();
                        }
                        if track.album_artist.is_empty()
                            && !resolved_playlist.owner.trim().is_empty()
                        {
                            track.album_artist = resolved_playlist.owner.clone();
                        }
                        if track.cover_url.is_none() {
                            track.cover_url = resolved_playlist.cover_url.clone();
                        }
                    }
                    let resolved_total = total.max(tracks.len() as u64);
                    Ok(PlaylistPage {
                        playlist: resolved_playlist,
                        tracks,
                        total: resolved_total,
                        has_more,
                        next_offset,
                    })
                }
                UserPlaylistId::Artist { mid } => {
                    let catalog_artist_id = if mid.starts_with("r.") {
                        client
                            .catalog_get_json_blocking(
                                &credential,
                                &format!("/v1/me/library/artists/{mid}/catalog"),
                            )
                            .ok()
                            .and_then(|json| {
                                json.get("data")?
                                    .as_array()?
                                    .first()?
                                    .get("id")?
                                    .as_str()
                                    .map(str::to_owned)
                            })
                            .unwrap_or_else(|| mid.clone())
                    } else {
                        mid.clone()
                    };
                    if offset == 0
                        && let Ok(meta) = client.catalog_get_json_blocking(
                            &credential,
                            &format!("/v1/catalog/{sf}/artists/{catalog_artist_id}"),
                        )
                        && let Some(attrs) = meta
                            .get("data")
                            .and_then(Value::as_array)
                            .and_then(|a| a.first())
                            .and_then(|e| e.get("attributes"))
                    {
                        if let Some(name) = attrs.get("name").and_then(Value::as_str) {
                            resolved_playlist.title = name.to_owned();
                        }
                        if let Some(cover) = extract_artwork_url(attrs, 600) {
                            resolved_playlist.cover_url = Some(cover);
                        }
                        if let Some(note) = attrs
                            .get("editorialNotes")
                            .and_then(|n| {
                                n.get("short")
                                    .or_else(|| n.get("standard"))
                                    .and_then(Value::as_str)
                            })
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            resolved_playlist.description = note.to_owned();
                        }
                    }
                    let json = client.catalog_get_json_blocking(
                        &credential,
                        &format!(
                            "/v1/catalog/{sf}/artists/{catalog_artist_id}/view/top-songs?limit={limit}&offset={offset}&include=artists,albums"
                        ),
                    )?;
                    let (tracks, total, has_more, next_offset) = parse_track_page(&json, offset);
                    Ok(PlaylistPage {
                        playlist: resolved_playlist,
                        tracks,
                        total,
                        has_more,
                        next_offset,
                    })
                }
                UserPlaylistId::Chart { id, .. } => {
                    if id.starts_with("pl.") {
                        let (tracks, total, has_more, next_offset) = fetch_catalog_playlist_page(
                            &client,
                            &credential,
                            &sf,
                            id,
                            offset,
                            limit,
                            &mut resolved_playlist,
                        )?;
                        let resolved_total = total.max(tracks.len() as u64);
                        if resolved_total > 0 {
                            resolved_playlist.track_count = resolved_total;
                        }
                        return Ok(PlaylistPage {
                            playlist: resolved_playlist,
                            tracks,
                            total: resolved_total,
                            has_more,
                            next_offset,
                        });
                    }
                    let chart_path = if offset == 0 {
                        format!("/v1/catalog/{sf}/charts?types=songs&chart={id}&limit={limit}")
                    } else {
                        format!(
                            "/v1/catalog/{sf}/charts?types=songs&chart={id}&limit={limit}&offset={offset}"
                        )
                    };
                    let raw = client.catalog_get_json_blocking(&credential, &chart_path)?;
                    let json = raw
                        .get("results")
                        .and_then(|r| r.get("songs"))
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .cloned()
                        .unwrap_or(Value::Null);
                    let (tracks, total, has_more, next_offset) = parse_track_page(&json, offset);
                    Ok(PlaylistPage {
                        playlist: resolved_playlist,
                        tracks,
                        total,
                        has_more,
                        next_offset,
                    })
                }
                UserPlaylistId::Search { query } => {
                    let page = client.search_songs_blocking(&credential, query, offset, limit)?;
                    let total = offset + page.items.len() as u64;
                    Ok(PlaylistPage {
                        playlist: resolved_playlist,
                        tracks: page.items,
                        total,
                        has_more: page.has_more,
                        next_offset: page.next_offset,
                    })
                }
                UserPlaylistId::Recommendation { .. } => Ok(PlaylistPage {
                    playlist: resolved_playlist,
                    tracks: Vec::new(),
                    total: 0,
                    has_more: false,
                    next_offset: offset,
                }),
            }
        })
        .await
        .context("加载 Apple Music 曲目列表任务异常退出")?
    }

    pub async fn track_liked(&self, credential: &CredentialSession, mid: &str) -> Result<bool> {
        let client = self.clone();
        let credential = credential.clone();
        let mid = mid.to_owned();
        tokio::task::spawn_blocking(move || {
            let Ok(json) = client
                .catalog_get_json_blocking(&credential, &format!("/v1/me/ratings/songs/{mid}"))
            else {
                return Ok(false);
            };
            let liked = json
                .get("data")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|e| e.get("attributes"))
                .and_then(|a| a.get("value"))
                .and_then(Value::as_i64)
                == Some(1);
            Ok(liked)
        })
        .await
        .context("查询 Apple Music 歌曲喜欢状态任务异常退出")?
    }

    pub async fn set_track_liked(
        &self,
        credential: &CredentialSession,
        track: &Track,
        liked: bool,
    ) -> Result<()> {
        let client = self.clone();
        let credential = credential.clone();
        let mid = track.mid.clone();
        tokio::task::spawn_blocking(move || {
            let path = format!("/v1/me/ratings/songs/{mid}");
            if liked {
                client.catalog_put_json_blocking(
                    &credential,
                    &path,
                    &json!({ "type": "ratings", "attributes": { "value": 1 } }),
                )
            } else {
                client.catalog_delete_blocking(&credential, &path)
            }
        })
        .await
        .context("更新 Apple Music 歌曲喜欢状态任务异常退出")?
    }

    /// 解析下载曲目所需的完整元数据（标题、歌手、专辑艺人、专辑名、作曲、流派、发行日期、
    /// 曲目号/总曲目数、碟号、版权、分级以及高分辨率封面 URL）。
    pub async fn resolve_download_metadata(
        &self,
        credential: &CredentialSession,
        track: &Track,
    ) -> Result<DownloadMetadata> {
        let client = self.clone();
        let credential = credential.clone();
        let track = track.clone();
        tokio::task::spawn_blocking(move || {
            let mut meta = DownloadMetadata {
                title: track.title.clone(),
                artist: track.artists.clone(),
                album: track.album.clone(),
                album_artist: track.album_artist.clone(),
                cover_url: track.cover_url.as_deref().map(upgrade_cover_url_hires),
                ..DownloadMetadata::default()
            };

            let Ok(sf) = client.storefront_blocking(&credential) else {
                return Ok(meta);
            };

            let mut discovered_album_mid = (!track.album_mid.trim().is_empty())
                .then(|| track.album_mid.clone());

            let mut absorbed_song = false;
            if !track.mid.trim().is_empty() && !track.mid.starts_with("i.")
                && let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/songs/{}?include=albums", track.mid),
                )
            {
                if let Some(album_id) = absorb_song_download_metadata(&json, &mut meta)
                    && discovered_album_mid.is_none()
                {
                    discovered_album_mid = Some(album_id);
                }
                absorbed_song = true;
            }

            let library_id = track
                .media_mid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| track.mid.starts_with("i.").then_some(track.mid.as_str()));
            if !absorbed_song
                && let Some(lib_id) = library_id
                && let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/me/library/songs/{lib_id}?include=albums"),
                )
                && let Some(album_id) = absorb_song_download_metadata(&json, &mut meta)
                && discovered_album_mid.is_none()
            {
                discovered_album_mid = Some(album_id);
            }

            // 若尚未拿到完整专辑信息（例如 album_artist、track_total 或 copyright），补拉专辑详情。
            let needs_album_details = meta.album_artist.trim().is_empty()
                || meta.track_total.is_none()
                || meta.copyright.is_none();
            if needs_album_details
                && let Some(album_mid) = discovered_album_mid.as_deref()
            {
                let path = if album_mid.starts_with("l.") {
                    format!("/v1/me/library/albums/{album_mid}")
                } else {
                    format!("/v1/catalog/{sf}/albums/{album_mid}")
                };
                if let Ok(json) = client.catalog_get_json_blocking(&credential, &path)
                    && let Some(entry) = json
                        .get("data")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                {
                    absorb_album_download_metadata(entry, &mut meta);
                }
            }

            // 最后回退：若仍无 album_artist，通过专辑名搜索目录专辑。
            if meta.album_artist.trim().is_empty() && !meta.album.trim().is_empty() {
                let term = url_encode_query(meta.album.trim());
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/search?term={term}&types=albums&limit=5"),
                ) && let Some(album) = pick_matching_album(&json, &track)
                    && !album.owner.trim().is_empty()
                {
                    meta.album_artist = album.owner;
                    if meta.album.trim().is_empty() {
                        meta.album = album.title;
                    }
                    if meta.track_total.is_none() && album.track_count > 0 {
                        meta.track_total = u16::try_from(album.track_count).ok();
                    }
                    if meta.cover_url.is_none() {
                        meta.cover_url = album.cover_url.as_deref().map(upgrade_cover_url_hires);
                    }
                }
            }

            Ok(meta)
        })
        .await
        .context("解析 Apple Music 下载元数据任务异常退出")?
    }

    /// 解析单曲所属专辑的真实“专辑艺人”（Album Artist）与专辑名，
    /// 确保同一张合辑/OST 专辑的曲目下载时始终归入同一个专辑目录。
    pub async fn resolve_album_metadata(
        &self,
        credential: &CredentialSession,
        track: &Track,
    ) -> Result<Option<(String, String)>> {
        if !track.album_artist.trim().is_empty() {
            return Ok(Some((track.album_artist.clone(), track.album.clone())));
        }

        let client = self.clone();
        let credential = credential.clone();
        let track = track.clone();
        tokio::task::spawn_blocking(move || {
            let sf = client.storefront_blocking(&credential)?;
            let fetch_album_attrs = |album_mid: &str| -> Option<(String, String)> {
                let path = if album_mid.starts_with("l.") {
                    format!("/v1/me/library/albums/{album_mid}")
                } else {
                    format!("/v1/catalog/{sf}/albums/{album_mid}")
                };
                let json = client.catalog_get_json_blocking(&credential, &path).ok()?;
                let attrs = json.get("data")?.as_array()?.first()?.get("attributes")?;
                let artist = attrs
                    .get("artistName")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?
                    .to_owned();
                let name = attrs
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| track.album.clone());
                Some((artist, name))
            };

            if !track.album_mid.trim().is_empty()
                && let Some(meta) = fetch_album_attrs(&track.album_mid)
            {
                return Ok(Some(meta));
            }

            if !track.mid.trim().is_empty() && !track.mid.starts_with("i.") {
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/songs/{}?include=albums", track.mid),
                ) && let Some(album) = extract_song_album(&json, &track)
                    && let Some(meta) = resolve_album_owner_and_title(&album, &fetch_album_attrs)
                {
                    return Ok(Some(meta));
                }
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/songs/{}/albums", track.mid),
                ) && let Some(album) = parse_first_album_entry(&json, &track)
                    && let Some(meta) = resolve_album_owner_and_title(&album, &fetch_album_attrs)
                {
                    return Ok(Some(meta));
                }
            }

            let library_id = track
                .media_mid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| track.mid.starts_with("i.").then_some(track.mid.as_str()));
            if let Some(lib_id) = library_id {
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/me/library/songs/{lib_id}?include=albums"),
                ) && let Some(album) = extract_song_album(&json, &track)
                    && let Some(meta) = resolve_album_owner_and_title(&album, &fetch_album_attrs)
                {
                    return Ok(Some(meta));
                }
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/me/library/songs/{lib_id}/albums"),
                ) && let Some(album) = parse_first_album_entry(&json, &track)
                    && let Some(meta) = resolve_album_owner_and_title(&album, &fetch_album_attrs)
                {
                    return Ok(Some(meta));
                }
            }

            let album_name = track.album.trim();
            if !album_name.is_empty() {
                let term = url_encode_query(album_name);
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/search?term={term}&types=albums&limit=5"),
                ) && let Some(album) = pick_matching_album(&json, &track)
                    && !album.owner.trim().is_empty()
                {
                    return Ok(Some((album.owner, album.title)));
                }
            }

            Ok(None)
        })
        .await
        .context("解析 Apple Music 专辑艺人任务异常退出")?
    }

    /// 根据单曲解析其所属专辑：
    /// 1. 若 `track.album_mid` 已有，直接构造专辑；
    /// 2. 优先通过目录单曲 `/v1/catalog/{sf}/songs/{mid}?include=albums`（及 `/albums`）解析；
    /// 3. 其次通过资料库单曲 `/v1/me/library/songs/{lib_id}?include=albums`（及 `/albums`）解析；
    /// 4. 最后按专辑名与艺人名搜索目录专辑回退。
    pub async fn resolve_song_album(
        &self,
        credential: &CredentialSession,
        track: &Track,
    ) -> Result<Option<UserPlaylist>> {
        if !track.album_mid.trim().is_empty() {
            return Ok(Some(UserPlaylist {
                id: UserPlaylistId::Album {
                    mid: track.album_mid.clone(),
                },
                title: if track.album.trim().is_empty() {
                    track.title.clone()
                } else {
                    track.album.clone()
                },
                cover_url: track.cover_url.clone(),
                description: String::new(),
                owner: track.artists.clone(),
                owner_avatar_url: None,
                track_count: 0,
            }));
        }

        let client = self.clone();
        let credential = credential.clone();
        let track = track.clone();
        tokio::task::spawn_blocking(move || {
            let sf = client.storefront_blocking(&credential)?;

            if !track.mid.trim().is_empty() && !track.mid.starts_with("i.") {
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/songs/{}?include=albums", track.mid),
                ) && let Some(album) = extract_song_album(&json, &track)
                {
                    return Ok(Some(album));
                }
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/catalog/{sf}/songs/{}/albums", track.mid),
                ) && let Some(album) = parse_first_album_entry(&json, &track)
                {
                    return Ok(Some(album));
                }
            }

            let library_id = track
                .media_mid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| track.mid.starts_with("i.").then_some(track.mid.as_str()));
            if let Some(lib_id) = library_id {
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/me/library/songs/{lib_id}?include=albums"),
                ) && let Some(album) = extract_song_album(&json, &track)
                {
                    return Ok(Some(album));
                }
                if let Ok(json) = client.catalog_get_json_blocking(
                    &credential,
                    &format!("/v1/me/library/songs/{lib_id}/albums"),
                ) && let Some(album) = parse_first_album_entry(&json, &track)
                {
                    return Ok(Some(album));
                }
            }

            let album_name = track.album.trim();
            if !album_name.is_empty() {
                let mut queries = Vec::new();
                let artist_name = track.artists.trim();
                if !artist_name.is_empty() {
                    queries.push(format!("{album_name} {artist_name}"));
                }
                queries.push(album_name.to_owned());
                for query in queries {
                    let term = url_encode_query(&query);
                    if let Ok(json) = client.catalog_get_json_blocking(
                        &credential,
                        &format!("/v1/catalog/{sf}/search?term={term}&types=albums&limit=5"),
                    ) && let Some(album) = pick_matching_album(&json, &track)
                    {
                        return Ok(Some(album));
                    }
                }
            }

            Ok(None)
        })
        .await
        .context("解析 Apple Music 单曲所属专辑任务异常退出")?
    }
}

fn fetch_station_next_tracks(
    client: &ProtocolClient,
    credential: &CredentialSession,
    sf: &str,
    station_id: &str,
    limit: u64,
) -> Option<Vec<Track>> {
    let path = format!("/v1/catalog/{sf}/stations/{station_id}/next-tracks?limit={limit}");
    let json = client
        .catalog_post_blocking(credential, &path, None)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .or_else(|| client.catalog_get_json_blocking(credential, &path).ok())?;
    let tracks: Vec<Track> = json
        .get("data")?
        .as_array()?
        .iter()
        .filter_map(parse_track_item)
        .collect();
    (!tracks.is_empty()).then_some(tracks)
}

fn fetch_identity_station_tracks(
    client: &ProtocolClient,
    credential: &CredentialSession,
    sf: &str,
    identity: &str,
    limit: u64,
) -> Option<Vec<Track>> {
    let stations = client
        .catalog_get_json_blocking(
            credential,
            &format!("/v1/me/stations?filter[identity]={identity}"),
        )
        .ok()?;
    let station_id = stations
        .get("data")?
        .as_array()?
        .first()?
        .get("id")?
        .as_str()?;
    fetch_station_next_tracks(client, credential, sf, station_id, limit)
}

fn upgrade_cover_url_hires(url: &str) -> String {
    if url.contains("mzstatic.com") {
        url.replace("600x600", "1200x1200")
            .replace("400x400", "1200x1200")
            .replace("300x300", "1200x1200")
    } else {
        url.to_owned()
    }
}

fn pick_preferred_genre(attrs: &Value) -> Option<String> {
    let arr = attrs.get("genreNames")?.as_array()?;
    let genres: Vec<&str> = arr
        .iter()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if genres.is_empty() {
        return None;
    }
    let specific = genres.iter().copied().find(|g| {
        !matches!(
            g.to_lowercase().as_str(),
            "music" | "ミュージック" | "音楽" | "音乐" | "音樂"
        )
    });
    Some(specific.unwrap_or(genres[0]).to_owned())
}

fn absorb_album_download_metadata(entry: &Value, meta: &mut DownloadMetadata) {
    let Some(attrs) = entry.get("attributes") else {
        return;
    };
    if let Some(artist) = attrs
        .get("artistName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        meta.album_artist = artist.to_owned();
    }
    if meta.album.trim().is_empty()
        && let Some(name) = attrs
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        meta.album = name.to_owned();
    }
    if meta.track_total.is_none()
        && let Some(tc) = attrs.get("trackCount").and_then(Value::as_u64)
        && tc > 0
    {
        meta.track_total = u16::try_from(tc).ok();
    }
    if meta.copyright.is_none() {
        meta.copyright = attrs
            .get("copyright")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
    }
    if meta.release_date.is_none() {
        meta.release_date = attrs
            .get("releaseDate")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
    }
    if meta.genre.is_none() {
        meta.genre = pick_preferred_genre(attrs);
    }
    if let Some(cover) = extract_artwork_url(attrs, 1200) {
        meta.cover_url = Some(cover);
    }
}

fn absorb_song_download_metadata(json: &Value, meta: &mut DownloadMetadata) -> Option<String> {
    let entry = json.get("data")?.as_array()?.first()?;
    if let Some(attrs) = entry.get("attributes") {
        if let Some(name) = attrs
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            meta.title = name.to_owned();
        }
        if let Some(artist) = attrs
            .get("artistName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            meta.artist = artist.to_owned();
        }
        if let Some(album) = attrs
            .get("albumName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            meta.album = album.to_owned();
        }
        if meta.album_artist.trim().is_empty()
            && let Some(aa) = attrs
                .get("albumArtistName")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            meta.album_artist = aa.to_owned();
        }
        if meta.composer.is_none() {
            meta.composer = attrs
                .get("composerName")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if meta.genre.is_none() {
            meta.genre = pick_preferred_genre(attrs);
        }
        if meta.release_date.is_none() {
            meta.release_date = attrs
                .get("releaseDate")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if meta.track_number.is_none()
            && let Some(tn) = attrs.get("trackNumber").and_then(Value::as_u64)
            && tn > 0
        {
            meta.track_number = u16::try_from(tn).ok();
        }
        if meta.disc_number.is_none()
            && let Some(dn) = attrs.get("discNumber").and_then(Value::as_u64)
            && dn > 0
        {
            meta.disc_number = u16::try_from(dn).ok();
        }
        if meta.content_rating.is_none() {
            meta.content_rating = attrs
                .get("contentRating")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if let Some(cover) = extract_artwork_url(attrs, 1200) {
            meta.cover_url = Some(cover);
        }
    }

    let album_entry = entry
        .get("relationships")
        .and_then(|r| r.get("albums"))
        .and_then(|a| a.get("data"))
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())?;
    absorb_album_download_metadata(album_entry, meta);
    album_entry
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn resolve_album_owner_and_title(
    album: &UserPlaylist,
    fetch_album_attrs: &dyn Fn(&str) -> Option<(String, String)>,
) -> Option<(String, String)> {
    if !album.owner.trim().is_empty() && !album.title.trim().is_empty() {
        // 如果响应已含完整专辑属性（非裸 ID 回退），直接返回。
        if album.track_count > 0 || album.cover_url.is_some() {
            return Some((album.owner.clone(), album.title.clone()));
        }
    }
    if let UserPlaylistId::Album { mid } = &album.id
        && let Some(meta) = fetch_album_attrs(mid)
    {
        return Some(meta);
    }
    (!album.owner.trim().is_empty()).then(|| (album.owner.clone(), album.title.clone()))
}

fn album_from_resource_or_id(entry: &Value, fallback: &Track) -> Option<UserPlaylist> {
    if let Some(parsed) = parse_catalog_album_as_playlist(entry) {
        return Some(parsed);
    }
    let mid = entry
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let title = if fallback.album.trim().is_empty() {
        fallback.title.clone()
    } else {
        fallback.album.clone()
    };
    Some(UserPlaylist {
        id: UserPlaylistId::Album { mid },
        title,
        cover_url: fallback.cover_url.clone(),
        description: String::new(),
        owner: fallback.artists.clone(),
        owner_avatar_url: None,
        track_count: 0,
    })
}

fn extract_song_album(json: &Value, fallback: &Track) -> Option<UserPlaylist> {
    let album_entry = json
        .get("data")?
        .as_array()?
        .first()?
        .get("relationships")?
        .get("albums")?
        .get("data")?
        .as_array()?
        .first()?;
    album_from_resource_or_id(album_entry, fallback)
}

fn parse_first_album_entry(json: &Value, fallback: &Track) -> Option<UserPlaylist> {
    let entry = json.get("data")?.as_array()?.first()?;
    album_from_resource_or_id(entry, fallback)
}

fn pick_matching_album(search_json: &Value, track: &Track) -> Option<UserPlaylist> {
    let items = search_json
        .get("results")?
        .get("albums")?
        .get("data")?
        .as_array()?;
    let candidates: Vec<UserPlaylist> = items
        .iter()
        .filter_map(parse_catalog_album_as_playlist)
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let target_album = track.album.trim().to_lowercase();
    let target_artist = track.artists.trim().to_lowercase();
    if let Some(exact) = candidates.iter().find(|cand| {
        cand.title.trim().to_lowercase() == target_album
            && (target_artist.is_empty()
                || cand.owner.trim().to_lowercase().contains(&target_artist)
                || target_artist.contains(&cand.owner.trim().to_lowercase()))
    }) {
        return Some(exact.clone());
    }
    if let Some(title_match) = candidates
        .iter()
        .find(|cand| cand.title.trim().to_lowercase() == target_album)
    {
        return Some(title_match.clone());
    }
    if let Some(partial) = candidates.iter().find(|cand| {
        let title = cand.title.trim().to_lowercase();
        title.contains(&target_album) || target_album.contains(&title)
    }) {
        return Some(partial.clone());
    }
    candidates.into_iter().next()
}

fn parse_social_profile_attrs(attrs: &Value) -> (Option<String>, Option<String>) {
    let name = attrs
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            let first = attrs
                .get("firstName")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            let last = attrs
                .get("lastName")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            let combined = format!("{first} {last}").trim().to_owned();
            (!combined.is_empty()).then_some(combined)
        })
        .or_else(|| {
            attrs
                .get("handle")
                .and_then(Value::as_str)
                .map(|s| s.trim().trim_start_matches('@'))
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });

    let avatar = extract_artwork_url(attrs, 256).map(|url| {
        url.replace("{f}", "jpg")
            .replace("{c}", "")
    });
    (name, avatar)
}

fn parse_social_profile(json: &Value) -> (Option<String>, Option<String>) {
    let mut best_name: Option<String> = None;
    let mut best_avatar: Option<String> = None;

    let mut absorb = |attrs: &Value| {
        let (name, avatar) = parse_social_profile_attrs(attrs);
        if best_name.is_none() {
            best_name = name;
        }
        if best_avatar.is_none() {
            best_avatar = avatar;
        }
    };

    if let Some(entries) = json.get("data").and_then(Value::as_array) {
        for entry in entries {
            if let Some(attrs) = entry.get("attributes") {
                absorb(attrs);
            }
        }
    }
    if let Some(resources) = json.get("resources").and_then(Value::as_object) {
        for key in ["personal-social-profiles", "social-profiles", "accounts"] {
            if let Some(map) = resources.get(key).and_then(Value::as_object) {
                for item in map.values() {
                    if let Some(attrs) = item.get("attributes") {
                        absorb(attrs);
                    }
                }
            }
        }
    }
    (best_name, best_avatar)
}

fn extract_name_from_curator(curator: &str) -> Option<String> {
    let trimmed = curator.trim();
    for suffix in [
        "さんのApple Music",
        "さんの Apple Music",
        "的Apple Music",
        "的 Apple Music",
        "'s Apple Music",
        "’s Apple Music",
        "的资料库",
    ] {
        if let Some(prefix) = trimmed.strip_suffix(suffix) {
            let cleaned = prefix.trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_owned());
            }
        }
    }
    None
}

fn extract_name_from_personal_mixes(recs: &Value) -> Option<String> {
    let groups = recs.get("data")?.as_array()?;
    for group in groups {
        let Some(contents) = group
            .get("relationships")
            .and_then(|r| r.get("contents"))
            .and_then(|c| c.get("data"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for item in contents {
            if let Some(curator) = item
                .get("attributes")
                .and_then(|a| a.get("curatorName"))
                .and_then(Value::as_str)
                && let Some(name) = extract_name_from_curator(curator)
            {
                return Some(name);
            }
        }
    }
    None
}

fn parse_embedded_playlist_tracks(
    meta: &Value,
    resolved_playlist: &mut UserPlaylist,
) -> Option<(Vec<Track>, u64, bool, u64)> {
    let entry = meta.get("data")?.as_array()?.first()?;
    if let Some(attrs) = entry.get("attributes") {
        if let Some(name) = attrs
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            resolved_playlist.title = name.to_owned();
        }
        if let Some(curator) = attrs
            .get("curatorName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            resolved_playlist.owner = curator.to_owned();
        }
        if let Some(desc) = attrs
            .get("description")
            .and_then(|d| d.get("standard").or_else(|| d.get("short")))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            resolved_playlist.description = desc.to_owned();
        }
        if let Some(cover) = extract_artwork_url(attrs, 600) {
            resolved_playlist.cover_url = Some(cover);
        }
    }
    let tracks_rel = entry.get("relationships")?.get("tracks")?;
    let parsed = parse_track_page(tracks_rel, 0);
    (!parsed.0.is_empty()).then_some(parsed)
}

/// 加载目录歌单与个性化混音歌单（`pl.pm-*` / `pl.rp-*` / `pl.*`）：
/// - 首页优先请求 `/v1/catalog/{sf}/playlists/{id}`（不附加易触发 Apple 500 的 `include=artists,albums`），
///   直接读取内嵌 `relationships.tracks`（1 次请求即拿到个人混音全部曲目）；
/// - 翻页或未内嵌曲目时请求 `/tracks?limit={<=50}`（不带 `include=artists,albums`，失败时降级到 `limit=25`）。
fn fetch_catalog_playlist_page(
    client: &ProtocolClient,
    credential: &CredentialSession,
    sf: &str,
    id: &str,
    offset: u64,
    limit: u64,
    resolved_playlist: &mut UserPlaylist,
) -> Result<(Vec<Track>, u64, bool, u64)> {
    if offset == 0
        && let Ok(meta) = client
            .catalog_get_json_blocking(credential, &format!("/v1/catalog/{sf}/playlists/{id}"))
        && let Some(embedded) = parse_embedded_playlist_tracks(&meta, resolved_playlist)
    {
        return Ok(embedded);
    }

    let safe_limit = limit.min(50);
    let primary_path = if offset == 0 {
        format!("/v1/catalog/{sf}/playlists/{id}/tracks?limit={safe_limit}")
    } else {
        format!("/v1/catalog/{sf}/playlists/{id}/tracks?limit={safe_limit}&offset={offset}")
    };
    match client.catalog_get_json_blocking(credential, &primary_path) {
        Ok(json) => Ok(parse_track_page(&json, offset)),
        Err(primary_err) if safe_limit > 25 => {
            let fallback_path = if offset == 0 {
                format!("/v1/catalog/{sf}/playlists/{id}/tracks?limit=25")
            } else {
                format!("/v1/catalog/{sf}/playlists/{id}/tracks?limit=25&offset={offset}")
            };
            match client.catalog_get_json_blocking(credential, &fallback_path) {
                Ok(json) => Ok(parse_track_page(&json, offset)),
                Err(_) => Err(primary_err),
            }
        }
        Err(err) => Err(err),
    }
}

fn parse_track_page(json: &Value, offset: u64) -> (Vec<Track>, u64, bool, u64) {
    let raw_items = json
        .get("data")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let raw_len = raw_items.len() as u64;
    let tracks = raw_items
        .iter()
        .filter_map(parse_track_item)
        .collect::<Vec<_>>();
    let total = json
        .get("meta")
        .and_then(|m| m.get("total"))
        .and_then(Value::as_u64)
        .unwrap_or(offset + raw_len);
    let has_more = json.get("next").and_then(Value::as_str).is_some() && raw_len > 0;
    let next_offset = offset + raw_len;
    (tracks, total, has_more, next_offset)
}

fn parse_library_playlist(item: &Value) -> Option<UserPlaylist> {
    let id = item.get("id")?.as_str()?.to_owned();
    let attrs = item.get("attributes")?;
    let title = attrs.get("name")?.as_str()?.trim().to_owned();
    if title.is_empty() {
        return None;
    }
    let can_edit = attrs
        .get("canEdit")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let description = attrs
        .get("description")
        .and_then(|d| d.get("standard"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let cover_url = extract_artwork_url(attrs, 400);
    let playlist_id = if can_edit {
        UserPlaylistId::Created { id }
    } else {
        UserPlaylistId::Favorite { id }
    };
    Some(UserPlaylist {
        id: playlist_id,
        title,
        cover_url,
        description,
        owner: "资料库".to_owned(),
        owner_avatar_url: None,
        track_count: 0,
    })
}

pub(crate) fn parse_catalog_playlist(item: &Value, recommended: bool) -> Option<UserPlaylist> {
    let id = item.get("id")?.as_str()?.to_owned();
    let attrs = item.get("attributes")?;
    let title = attrs.get("name")?.as_str()?.trim().to_owned();
    if title.is_empty() {
        return None;
    }
    let owner = attrs
        .get("curatorName")
        .and_then(Value::as_str)
        .unwrap_or("Apple Music")
        .to_owned();
    let description = attrs
        .get("description")
        .and_then(|d| d.get("short").or_else(|| d.get("standard")))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let cover_url = extract_artwork_url(attrs, 400);
    let playlist_id = if recommended {
        UserPlaylistId::Recommended { id }
    } else {
        UserPlaylistId::Favorite { id }
    };
    Some(UserPlaylist {
        id: playlist_id,
        title,
        cover_url,
        description,
        owner,
        owner_avatar_url: None,
        track_count: 0,
    })
}

fn parse_library_album(item: &Value) -> Option<UserPlaylist> {
    let id = item.get("id")?.as_str()?.to_owned();
    let attrs = item.get("attributes")?;
    let title = attrs.get("name")?.as_str()?.trim().to_owned();
    if title.is_empty() {
        return None;
    }
    let artist = attrs
        .get("artistName")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let track_count = attrs.get("trackCount").and_then(Value::as_u64).unwrap_or(0);
    let cover_url = extract_artwork_url(attrs, 400);
    Some(UserPlaylist {
        id: UserPlaylistId::Album { mid: id },
        title,
        cover_url,
        description: String::new(),
        owner: artist,
        owner_avatar_url: None,
        track_count,
    })
}

fn parse_catalog_album_as_playlist(item: &Value) -> Option<UserPlaylist> {
    parse_library_album(item)
}

fn parse_library_artist(item: &Value) -> Option<SearchArtist> {
    let raw_id = item.get("id")?.as_str()?.to_owned();
    let attrs = item.get("attributes")?;
    let name = attrs.get("name")?.as_str()?.trim().to_owned();
    if name.is_empty() {
        return None;
    }
    let catalog_entry = item
        .get("relationships")
        .and_then(|r| r.get("catalog"))
        .and_then(|c| c.get("data"))
        .and_then(Value::as_array)
        .and_then(|a| a.first());
    let mid = catalog_entry
        .and_then(|e| e.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or(raw_id);
    let cover_url = catalog_entry
        .and_then(|e| e.get("attributes"))
        .and_then(|a| extract_artwork_url(a, 400))
        .or_else(|| extract_artwork_url(attrs, 400));
    Some(SearchArtist {
        mid,
        name,
        cover_url,
    })
}

fn extract_artwork_palette(attrs: &Value) -> ArtworkPalette {
    let Some(artwork) = attrs.get("artwork") else {
        return ArtworkPalette::default();
    };
    let clean_hex = |key: &str| {
        artwork
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .map(|s| s.trim_start_matches('#'))
            .filter(|s| s.len() == 6 && s.chars().all(|c| c.is_ascii_hexdigit()))
            .map(str::to_owned)
    };
    ArtworkPalette {
        bg_color: clean_hex("bgColor"),
        text_color1: clean_hex("textColor1"),
        text_color2: clean_hex("textColor2"),
    }
}

fn parse_home_item(entry: &Value, default_eyebrow: Option<&str>) -> Option<HomeItem> {
    let item_type = entry.get("type").and_then(Value::as_str)?;
    let attrs = entry.get("attributes")?;
    let palette = extract_artwork_palette(attrs);
    match item_type {
        "playlists" => {
            let mut playlist = parse_catalog_playlist(entry, true)?;
            if let Some(hd) = extract_artwork_url(attrs, 600) {
                playlist.cover_url = Some(hd);
            }
            let tagline = attrs
                .get("description")
                .and_then(|d| d.get("short").or_else(|| d.get("standard")))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            Some(HomeItem {
                playlist,
                kind: HomeItemKind::Playlist,
                eyebrow: default_eyebrow.map(str::to_owned),
                tagline,
                palette,
            })
        }
        "library-playlists" => {
            let mut playlist = parse_library_playlist(entry)?;
            if let Some(hd) = extract_artwork_url(attrs, 600) {
                playlist.cover_url = Some(hd);
            }
            let tagline = (!playlist.description.is_empty()).then(|| playlist.description.clone());
            Some(HomeItem {
                playlist,
                kind: HomeItemKind::Playlist,
                eyebrow: default_eyebrow.map(str::to_owned),
                tagline,
                palette,
            })
        }
        "albums" => {
            let mut playlist = parse_catalog_album_as_playlist(entry)?;
            if let Some(hd) = extract_artwork_url(attrs, 600) {
                playlist.cover_url = Some(hd);
            }
            let release_year = attrs
                .get("releaseDate")
                .and_then(Value::as_str)
                .and_then(|d| d.get(..4))
                .map(str::to_owned);
            let tagline = attrs
                .get("editorialNotes")
                .and_then(|n| n.get("short").or_else(|| n.get("standard")))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or(release_year);
            Some(HomeItem {
                playlist,
                kind: HomeItemKind::Album,
                eyebrow: default_eyebrow.map(str::to_owned),
                tagline,
                palette,
            })
        }
        "library-albums" => {
            let mut playlist = parse_library_album(entry)?;
            if let Some(hd) = extract_artwork_url(attrs, 600) {
                playlist.cover_url = Some(hd);
            }
            let tagline = (playlist.track_count > 0)
                .then(|| format!("{} 首歌曲", playlist.track_count));
            Some(HomeItem {
                playlist,
                kind: HomeItemKind::Album,
                eyebrow: default_eyebrow.map(str::to_owned),
                tagline,
                palette,
            })
        }
        _ => None,
    }
}

fn is_top_picks_title(title: &str) -> bool {
    let lower = title.to_ascii_lowercase();
    lower.contains("top picks")
        || lower.contains("for you")
        || title.contains("为您精选")
        || title.contains("为你精选")
        || title.contains("精选推荐")
        || title.contains("おすすめ")
}

fn build_home_feed(recommendations: Option<&Value>, recent_played: Option<&Value>) -> HomeFeed {
    let mut shelves = Vec::new();
    if let Some(groups) = recommendations
        .and_then(|json| json.get("data"))
        .and_then(Value::as_array)
    {
        for (idx, group) in groups.iter().enumerate() {
            let attrs = group.get("attributes").unwrap_or(&Value::Null);
            let title = attrs
                .get("title")
                .and_then(|t| t.get("stringForDisplay"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("为您推荐")
                .to_owned();
            let reason = attrs
                .get("reason")
                .and_then(|r| r.get("stringForDisplay"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let group_id = group
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("rec-{idx}"));

            let Some(contents) = group
                .get("relationships")
                .and_then(|r| r.get("contents"))
                .and_then(|c| c.get("data"))
                .and_then(Value::as_array)
            else {
                continue;
            };

            let mut items = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for entry in contents {
                if let Some(item) = parse_home_item(entry, reason.as_deref())
                    && seen.insert(item.playlist.id.clone())
                {
                    items.push(item);
                }
            }
            if !items.is_empty() {
                shelves.push(HomeShelf {
                    id: group_id,
                    title,
                    reason,
                    items,
                });
            }
        }
    }

    // 提炼顶部「为您精选」(Top Picks for You)：
    // 若第一组本身就是 Apple 的 Top Picks / 为您精选且后面还有其它书架，直接提升为 Top Picks；
    // 否则从各推荐书架头部汇总精选条目，保留原推荐书架标题作为眉标。
    let mut top_picks = Vec::new();
    if shelves.len() >= 2 && is_top_picks_title(&shelves[0].title) {
        let first = shelves.remove(0);
        for item in first.items.into_iter().take(10) {
            top_picks.push(item);
        }
    } else if !shelves.is_empty() {
        let mut seen = std::collections::HashSet::new();
        for shelf in &shelves {
            for item in shelf.items.iter().take(2) {
                if seen.insert(item.playlist.id.clone()) {
                    let mut picked = item.clone();
                    picked.eyebrow = Some(shelf.title.clone());
                    top_picks.push(picked);
                    if top_picks.len() >= 8 {
                        break;
                    }
                }
            }
            if top_picks.len() >= 8 {
                break;
            }
        }
    }

    let mut recently_played = Vec::new();
    if let Some(entries) = recent_played
        .and_then(|json| json.get("data"))
        .and_then(Value::as_array)
    {
        let mut seen = std::collections::HashSet::new();
        for entry in entries {
            if let Some(item) = parse_home_item(entry, None)
                && seen.insert(item.playlist.id.clone())
            {
                recently_played.push(item);
            }
        }
    }

    HomeFeed {
        top_picks,
        recently_played,
        shelves,
    }
}

fn populate_home_feed_from_charts(feed: &mut HomeFeed, charts: &Value) {
    let results = charts.get("results").unwrap_or(&Value::Null);
    let mut playlist_items = Vec::new();
    if let Some(pl_charts) = results.get("playlists").and_then(Value::as_array) {
        let mut seen = std::collections::HashSet::new();
        for chart in pl_charts {
            if let Some(data) = chart.get("data").and_then(Value::as_array) {
                for entry in data {
                    if let Some(item) = parse_home_item(entry, Some("热门歌单"))
                        && seen.insert(item.playlist.id.clone())
                    {
                        playlist_items.push(item);
                    }
                }
            }
        }
    }
    let mut album_items = Vec::new();
    if let Some(al_charts) = results.get("albums").and_then(Value::as_array) {
        let mut seen = std::collections::HashSet::new();
        for chart in al_charts {
            if let Some(data) = chart.get("data").and_then(Value::as_array) {
                for entry in data {
                    if let Some(item) = parse_home_item(entry, Some("热门专辑"))
                        && seen.insert(item.playlist.id.clone())
                    {
                        album_items.push(item);
                    }
                }
            }
        }
    }

    if feed.top_picks.is_empty() {
        for item in playlist_items.iter().take(4).chain(album_items.iter().take(4)) {
            feed.top_picks.push(item.clone());
        }
    }
    if !playlist_items.is_empty() {
        feed.shelves.push(HomeShelf {
            id: "charts-playlists".to_owned(),
            title: "精选歌单".to_owned(),
            reason: None,
            items: playlist_items,
        });
    }
    if !album_items.is_empty() {
        feed.shelves.push(HomeShelf {
            id: "charts-albums".to_owned(),
            title: "热门专辑".to_owned(),
            reason: None,
            items: album_items,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_home_feed_preserves_shelves_palettes_and_recently_played() {
        let recs = json!({
            "data": [
                {
                    "id": "rec-top",
                    "type": "personal-recommendation",
                    "attributes": {
                        "title": { "stringForDisplay": "为您精选" },
                        "reason": { "stringForDisplay": "专属推荐" }
                    },
                    "relationships": {
                        "contents": {
                            "data": [
                                {
                                    "id": "pl.u-1",
                                    "type": "playlists",
                                    "attributes": {
                                        "name": "最爱精选",
                                        "curatorName": "Apple Music",
                                        "description": { "short": "每周二更新" },
                                        "artwork": {
                                            "url": "https://example.com/{w}x{h}.jpg",
                                            "bgColor": "fa243c",
                                            "textColor1": "ffffff",
                                            "textColor2": "f0d0d4"
                                        }
                                    }
                                }
                            ]
                        }
                    }
                },
                {
                    "id": "rec-artist",
                    "type": "personal-recommendation",
                    "attributes": {
                        "title": { "stringForDisplay": "因为你听过 霜月はるか" }
                    },
                    "relationships": {
                        "contents": {
                            "data": [
                                {
                                    "id": "123456",
                                    "type": "albums",
                                    "attributes": {
                                        "name": "Cross bouquet",
                                        "artistName": "霜月はるか",
                                        "releaseDate": "2024-06-01",
                                        "artwork": {
                                            "url": "https://example.com/al/{w}x{h}.jpg",
                                            "bgColor": "1c2541"
                                        }
                                    }
                                }
                            ]
                        }
                    }
                }
            ]
        });
        let recent = json!({
            "data": [
                {
                    "id": "l.album1",
                    "type": "library-albums",
                    "attributes": {
                        "name": "ローズクイーン",
                        "artistName": "霜月はるか",
                        "trackCount": 12
                    }
                }
            ]
        });

        let feed = build_home_feed(Some(&recs), Some(&recent));
        assert_eq!(feed.top_picks.len(), 1);
        assert_eq!(feed.top_picks[0].playlist.title, "最爱精选");
        assert_eq!(feed.top_picks[0].eyebrow.as_deref(), Some("专属推荐"));
        assert_eq!(feed.top_picks[0].palette.bg_color.as_deref(), Some("fa243c"));
        assert_eq!(feed.top_picks[0].palette.text_color1.as_deref(), Some("ffffff"));
        assert_eq!(feed.recently_played.len(), 1);
        assert_eq!(feed.recently_played[0].playlist.title, "ローズクイーン");
        assert_eq!(feed.shelves.len(), 1);
        assert_eq!(feed.shelves[0].title, "因为你听过 霜月はるか");
        assert_eq!(feed.shelves[0].items[0].tagline.as_deref(), Some("2024"));
    }

    #[test]
    fn parse_embedded_personal_mix_playlist_extracts_tracks_and_metadata() {
        let meta = json!({
            "data": [{
                "id": "pl.pm-abc123",
                "type": "playlists",
                "attributes": {
                    "name": "ゲットアップ！",
                    "curatorName": "inahaさんのApple Music",
                    "description": { "standard": "平日の朝も土曜の夜も。" },
                    "artwork": { "url": "https://example.com/mix/{w}x{h}.jpg" }
                },
                "relationships": {
                    "tracks": {
                        "data": [{
                            "id": "1440868899",
                            "type": "songs",
                            "attributes": {
                                "name": "星が瞬くこんな夜に",
                                "artistName": "supercell",
                                "albumName": "Today Is A Beautiful Day",
                                "durationInMillis": 269000
                            }
                        }]
                    }
                }
            }]
        });
        let mut pl = UserPlaylist {
            id: UserPlaylistId::Recommended {
                id: "pl.pm-abc123".into(),
            },
            title: "old".into(),
            cover_url: None,
            description: String::new(),
            owner: String::new(),
            owner_avatar_url: None,
            track_count: 0,
        };
        let (tracks, total, has_more, next_offset) =
            parse_embedded_playlist_tracks(&meta, &mut pl).expect("embedded tracks");
        assert_eq!(tracks.len(), 1);
        assert_eq!(tracks[0].title, "星が瞬くこんな夜に");
        assert_eq!(total, 1);
        assert!(!has_more);
        assert_eq!(next_offset, 1);
        assert_eq!(pl.title, "ゲットアップ！");
        assert_eq!(pl.owner, "inahaさんのApple Music");
        assert_eq!(
            pl.cover_url.as_deref(),
            Some("https://example.com/mix/600x600.jpg")
        );
    }

    #[test]
    fn parses_social_profile_and_personal_mix_curator_name() {
        let social = json!({
            "data": [{
                "id": "u.abc",
                "type": "social-profiles",
                "attributes": {
                    "name": "inaha",
                    "handle": "@inaha",
                    "artwork": {
                        "url": "https://is1-ssl.mzstatic.com/image/thumb/avatar/{w}x{h}cc.{f}"
                    }
                }
            }]
        });
        let (name, avatar) = parse_social_profile(&social);
        assert_eq!(name.as_deref(), Some("inaha"));
        assert_eq!(
            avatar.as_deref(),
            Some("https://is1-ssl.mzstatic.com/image/thumb/avatar/256x256cc.jpg")
        );

        assert_eq!(
            extract_name_from_curator("inahaさんのApple Music").as_deref(),
            Some("inaha")
        );
        assert_eq!(
            extract_name_from_curator("Alice's Apple Music").as_deref(),
            Some("Alice")
        );
        assert_eq!(extract_name_from_curator("Apple Music"), None);
    }

    #[test]
    fn resolves_song_album_from_relationship_and_search_fallback() {
        let track = Track {
            song_id: Some(1440868899),
            singer_id: None,
            song_type: 0,
            mid: "1440868899".into(),
            media_mid: None,
            audio_traits: vec![],
            title: "星が瞬くこんな夜に".into(),
            artists: "supercell".into(),
            artist_details: vec![],
            album: "Today Is A Beautiful Day".into(),
            album_artist: String::new(),
            album_mid: String::new(),
            disc_number: None,
            track_number: None,
            cover_url: Some("https://example.com/cover.jpg".into()),
            duration_seconds: 269,
        };

        let expanded = json!({
            "data": [{
                "id": "1440868899",
                "type": "songs",
                "relationships": {
                    "albums": {
                        "data": [{
                            "id": "1536412345",
                            "type": "albums",
                            "attributes": {
                                "name": "Today Is A Beautiful Day",
                                "artistName": "supercell",
                                "trackCount": 13,
                                "artwork": { "url": "https://example.com/al/{w}x{h}.jpg" }
                            }
                        }]
                    }
                }
            }]
        });
        let resolved = extract_song_album(&expanded, &track).expect("expanded album");
        assert_eq!(
            resolved.id,
            UserPlaylistId::Album {
                mid: "1536412345".into()
            }
        );
        assert_eq!(resolved.title, "Today Is A Beautiful Day");
        assert_eq!(resolved.track_count, 13);

        let bare_id = json!({
            "data": [{
                "id": "1440868899",
                "type": "songs",
                "relationships": {
                    "albums": {
                        "data": [{ "id": "l.12345", "type": "library-albums" }]
                    }
                }
            }]
        });
        let resolved_bare = extract_song_album(&bare_id, &track).expect("bare id album");
        assert_eq!(
            resolved_bare.id,
            UserPlaylistId::Album {
                mid: "l.12345".into()
            }
        );
        assert_eq!(resolved_bare.title, "Today Is A Beautiful Day");

        let search = json!({
            "results": {
                "albums": {
                    "data": [
                        {
                            "id": "111",
                            "type": "albums",
                            "attributes": { "name": "Other Album", "artistName": "Someone" }
                        },
                        {
                            "id": "222",
                            "type": "albums",
                            "attributes": { "name": "Today Is A Beautiful Day", "artistName": "supercell" }
                        }
                    ]
                }
            }
        });
        let matched = pick_matching_album(&search, &track).expect("matched album");
        assert_eq!(matched.id, UserPlaylistId::Album { mid: "222".into() });
    }

    #[test]
    fn absorbs_rich_download_metadata_from_song_and_album_relationship() {
        let payload = json!({
            "data": [{
                "id": "1440868899",
                "type": "songs",
                "attributes": {
                    "name": "星が瞬くこんな夜に",
                    "artistName": "supercell",
                    "albumName": "魔法使いの夜 オリジナルサウンドトラック",
                    "composerName": "ryo",
                    "genreNames": ["ミュージック", "サウンドトラック"],
                    "releaseDate": "2012-05-09",
                    "trackNumber": 28,
                    "discNumber": 3,
                    "contentRating": "clean",
                    "artwork": { "url": "https://is1-ssl.mzstatic.com/image/{w}x{h}bb.jpg" }
                },
                "relationships": {
                    "albums": {
                        "data": [{
                            "id": "1536412345",
                            "type": "albums",
                            "attributes": {
                                "name": "魔法使いの夜 オリジナルサウンドトラック",
                                "artistName": "深澤秀行",
                                "trackCount": 58,
                                "copyright": "℗ 2012 TYPE-MOON",
                                "artwork": { "url": "https://is1-ssl.mzstatic.com/image/al/{w}x{h}bb.jpg" }
                            }
                        }]
                    }
                }
            }]
        });
        let mut meta = DownloadMetadata::default();
        let album_id = absorb_song_download_metadata(&payload, &mut meta);
        assert_eq!(album_id.as_deref(), Some("1536412345"));
        assert_eq!(meta.title, "星が瞬くこんな夜に");
        assert_eq!(meta.artist, "supercell");
        assert_eq!(meta.album, "魔法使いの夜 オリジナルサウンドトラック");
        assert_eq!(meta.album_artist, "深澤秀行");
        assert_eq!(meta.composer.as_deref(), Some("ryo"));
        assert_eq!(meta.genre.as_deref(), Some("サウンドトラック"));
        assert_eq!(meta.release_date.as_deref(), Some("2012-05-09"));
        assert_eq!(meta.track_number, Some(28));
        assert_eq!(meta.track_total, Some(58));
        assert_eq!(meta.disc_number, Some(3));
        assert_eq!(meta.copyright.as_deref(), Some("℗ 2012 TYPE-MOON"));
        assert_eq!(meta.content_rating.as_deref(), Some("clean"));
        assert_eq!(
            meta.cover_url.as_deref(),
            Some("https://is1-ssl.mzstatic.com/image/al/1200x1200bb.jpg")
        );
    }
}
