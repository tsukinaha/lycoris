use anyhow::{Context as _, Result};
use serde_json::Value;

use crate::account::CredentialSession;
use crate::client::library::parse_catalog_playlist;
use crate::client::{ProtocolClient, extract_artwork_url, parse_track_item, url_encode_query};
use crate::models::{
    SearchAlbum, SearchArtist, SearchPage, SearchResults, Track, UrlKind, UserPlaylist,
    parse_apple_url,
};

impl ProtocolClient {
    pub async fn search(
        &self,
        credential: &CredentialSession,
        query: &str,
        limit: u64,
    ) -> Result<SearchResults> {
        let client = self.clone();
        let credential = credential.clone();
        let query = query.to_owned();
        tokio::task::spawn_blocking(move || {
            let limit = limit.clamp(1, 25);
            let sf = client.storefront_blocking(&credential)?;

            // 支持直接粘贴 Apple Music 网页链接快速定位单曲/专辑/艺人/歌单。
            if let Some((kind, id)) = parse_apple_url(&query) {
                return client.resolve_url_search_blocking(&credential, &sf, kind, &id);
            }

            let term = url_encode_query(query.trim());
            let json = client.catalog_get_json_blocking(
                &credential,
                &format!(
                    "/v1/catalog/{sf}/search?term={term}&types=songs,artists,albums,playlists&limit={limit}"
                ),
            )?;
            let results = json.get("results").unwrap_or(&Value::Null);
            Ok(SearchResults {
                songs: parse_search_page(results.get("songs"), 0, parse_track_item),
                artists: parse_search_page(results.get("artists"), 0, parse_search_artist),
                albums: parse_search_page(results.get("albums"), 0, parse_search_album),
                playlists: parse_search_page(results.get("playlists"), 0, |item| {
                    parse_catalog_playlist(item, false)
                }),
            })
        })
        .await
        .context("Apple Music 搜索任务异常退出")?
    }

    /// 实时搜索联想词（`/v1/catalog/{sf}/search/hints`）。
    pub async fn search_hints(
        &self,
        credential: &CredentialSession,
        term: &str,
    ) -> Result<Vec<String>> {
        let client = self.clone();
        let credential = credential.clone();
        let term = term.trim().to_owned();
        tokio::task::spawn_blocking(move || {
            if term.is_empty() {
                return Ok(Vec::new());
            }
            let sf = client.storefront_blocking(&credential)?;
            let encoded = url_encode_query(&term);
            let json = client.catalog_get_json_blocking(
                &credential,
                &format!("/v1/catalog/{sf}/search/hints?term={encoded}&limit=8"),
            )?;
            let terms = json
                .get("results")
                .and_then(|r| r.get("terms"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            Ok(terms)
        })
        .await
        .context("获取 Apple Music 搜索联想任务异常退出")?
    }

    /// 在用户的个人音乐资料库中搜索（`/v1/me/library/search`）。
    pub async fn search_library(
        &self,
        credential: &CredentialSession,
        query: &str,
        limit: u64,
    ) -> Result<SearchResults> {
        let client = self.clone();
        let credential = credential.clone();
        let query = query.to_owned();
        tokio::task::spawn_blocking(move || {
            let limit = limit.clamp(1, 25);
            let term = url_encode_query(query.trim());
            let json = client.catalog_get_json_blocking(
                &credential,
                &format!(
                    "/v1/me/library/search?term={term}&types=library-songs,library-artists,library-albums,library-playlists&limit={limit}"
                ),
            )?;
            let results = json.get("results").unwrap_or(&Value::Null);
            Ok(SearchResults {
                songs: parse_search_page(results.get("library-songs"), 0, parse_track_item),
                artists: parse_search_page(results.get("library-artists"), 0, parse_search_artist),
                albums: parse_search_page(results.get("library-albums"), 0, parse_search_album),
                playlists: parse_search_page(results.get("library-playlists"), 0, |item| {
                    parse_catalog_playlist(item, false)
                }),
            })
        })
        .await
        .context("Apple Music 资料库搜索任务异常退出")?
    }

    pub async fn search_songs(
        &self,
        credential: &CredentialSession,
        query: &str,
        offset: u64,
        limit: u64,
    ) -> Result<SearchPage<Track>> {
        let client = self.clone();
        let credential = credential.clone();
        let query = query.to_owned();
        tokio::task::spawn_blocking(move || {
            client.search_songs_blocking(&credential, &query, offset, limit)
        })
        .await
        .context("Apple Music 歌曲搜索任务异常退出")?
    }

    pub(crate) fn search_songs_blocking(
        &self,
        credential: &CredentialSession,
        query: &str,
        offset: u64,
        limit: u64,
    ) -> Result<SearchPage<Track>> {
        let limit = limit.clamp(1, 25);
        let sf = self.storefront_blocking(credential)?;
        let term = url_encode_query(query.trim());
        let json = self.catalog_get_json_blocking(
            credential,
            &format!(
                "/v1/catalog/{sf}/search?term={term}&types=songs&limit={limit}&offset={offset}"
            ),
        )?;
        Ok(parse_search_page(
            json.get("results").and_then(|r| r.get("songs")),
            offset,
            parse_track_item,
        ))
    }

    pub async fn search_artists(
        &self,
        credential: &CredentialSession,
        query: &str,
        offset: u64,
        limit: u64,
    ) -> Result<SearchPage<SearchArtist>> {
        let client = self.clone();
        let credential = credential.clone();
        let query = query.to_owned();
        tokio::task::spawn_blocking(move || {
            let limit = limit.clamp(1, 25);
            let sf = client.storefront_blocking(&credential)?;
            let term = url_encode_query(query.trim());
            let json = client.catalog_get_json_blocking(
                &credential,
                &format!(
                    "/v1/catalog/{sf}/search?term={term}&types=artists&limit={limit}&offset={offset}"
                ),
            )?;
            Ok(parse_search_page(
                json.get("results").and_then(|r| r.get("artists")),
                offset,
                parse_search_artist,
            ))
        })
        .await
        .context("Apple Music 艺人搜索任务异常退出")?
    }

    pub async fn search_albums(
        &self,
        credential: &CredentialSession,
        query: &str,
        offset: u64,
        limit: u64,
    ) -> Result<SearchPage<SearchAlbum>> {
        let client = self.clone();
        let credential = credential.clone();
        let query = query.to_owned();
        tokio::task::spawn_blocking(move || {
            let limit = limit.clamp(1, 25);
            let sf = client.storefront_blocking(&credential)?;
            let term = url_encode_query(query.trim());
            let json = client.catalog_get_json_blocking(
                &credential,
                &format!(
                    "/v1/catalog/{sf}/search?term={term}&types=albums&limit={limit}&offset={offset}"
                ),
            )?;
            Ok(parse_search_page(
                json.get("results").and_then(|r| r.get("albums")),
                offset,
                parse_search_album,
            ))
        })
        .await
        .context("Apple Music 专辑搜索任务异常退出")?
    }

    pub async fn search_playlists(
        &self,
        credential: &CredentialSession,
        query: &str,
        offset: u64,
        limit: u64,
    ) -> Result<SearchPage<UserPlaylist>> {
        let client = self.clone();
        let credential = credential.clone();
        let query = query.to_owned();
        tokio::task::spawn_blocking(move || {
            let limit = limit.clamp(1, 25);
            let sf = client.storefront_blocking(&credential)?;
            let term = url_encode_query(query.trim());
            let json = client.catalog_get_json_blocking(
                &credential,
                &format!(
                    "/v1/catalog/{sf}/search?term={term}&types=playlists&limit={limit}&offset={offset}"
                ),
            )?;
            Ok(parse_search_page(
                json.get("results").and_then(|r| r.get("playlists")),
                offset,
                |item| parse_catalog_playlist(item, false),
            ))
        })
        .await
        .context("Apple Music 歌单搜索任务异常退出")?
    }

    pub async fn artist_albums(
        &self,
        credential: &CredentialSession,
        artist: &SearchArtist,
        offset: u64,
        limit: u64,
    ) -> Result<SearchPage<SearchAlbum>> {
        let client = self.clone();
        let credential = credential.clone();
        let artist_mid = artist.mid.clone();
        tokio::task::spawn_blocking(move || {
            let limit = limit.clamp(1, 100);
            let sf = client.storefront_blocking(&credential)?;
            let catalog_id = if artist_mid.starts_with("r.") {
                client
                    .catalog_get_json_blocking(
                        &credential,
                        &format!("/v1/me/library/artists/{artist_mid}/catalog"),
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
                    .unwrap_or(artist_mid)
            } else {
                artist_mid
            };
            let json = client.catalog_get_json_blocking(
                &credential,
                &format!(
                    "/v1/catalog/{sf}/artists/{catalog_id}/albums?limit={limit}&offset={offset}"
                ),
            )?;
            Ok(parse_search_page(Some(&json), offset, parse_search_album))
        })
        .await
        .context("加载 Apple Music 艺人专辑任务异常退出")?
    }

    fn resolve_url_search_blocking(
        &self,
        credential: &CredentialSession,
        sf: &str,
        kind: UrlKind,
        id: &str,
    ) -> Result<SearchResults> {
        let mut results = SearchResults {
            songs: empty_page(),
            artists: empty_page(),
            albums: empty_page(),
            playlists: empty_page(),
        };
        match kind {
            UrlKind::Song => {
                let json = self.catalog_get_json_blocking(
                    credential,
                    &format!("/v1/catalog/{sf}/songs/{id}?include=artists,albums"),
                )?;
                results.songs = parse_search_page(Some(&json), 0, parse_track_item);
            }
            UrlKind::Album => {
                let json = self.catalog_get_json_blocking(
                    credential,
                    &format!("/v1/catalog/{sf}/albums/{id}"),
                )?;
                results.albums = parse_search_page(Some(&json), 0, parse_search_album);
            }
            UrlKind::Artist => {
                let json = self.catalog_get_json_blocking(
                    credential,
                    &format!("/v1/catalog/{sf}/artists/{id}"),
                )?;
                results.artists = parse_search_page(Some(&json), 0, parse_search_artist);
            }
            UrlKind::Playlist => {
                let json = self.catalog_get_json_blocking(
                    credential,
                    &format!("/v1/catalog/{sf}/playlists/{id}"),
                )?;
                results.playlists = parse_search_page(Some(&json), 0, |item| {
                    parse_catalog_playlist(item, false)
                });
            }
        }
        Ok(results)
    }
}

fn empty_page<T>() -> SearchPage<T> {
    SearchPage {
        items: Vec::new(),
        has_more: false,
        next_offset: 0,
    }
}

fn parse_search_page<T>(
    section: Option<&Value>,
    offset: u64,
    parse: impl Fn(&Value) -> Option<T>,
) -> SearchPage<T> {
    let Some(section) = section else {
        return empty_page();
    };
    let raw = section
        .get("data")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let raw_len = raw.len() as u64;
    let items = raw.iter().filter_map(parse).collect();
    let has_more = section.get("next").and_then(Value::as_str).is_some() && raw_len > 0;
    SearchPage {
        items,
        has_more,
        next_offset: offset + raw_len,
    }
}

fn parse_search_artist(item: &Value) -> Option<SearchArtist> {
    let mid = item.get("id")?.as_str()?.to_owned();
    let attrs = item.get("attributes")?;
    let name = attrs.get("name")?.as_str()?.trim().to_owned();
    if name.is_empty() {
        return None;
    }
    let cover_url = extract_artwork_url(attrs, 400);
    Some(SearchArtist {
        mid,
        name,
        cover_url,
    })
}

fn parse_search_album(item: &Value) -> Option<SearchAlbum> {
    let mid = item.get("id")?.as_str()?.to_owned();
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
    let cover_url = extract_artwork_url(attrs, 400);
    Some(SearchAlbum {
        mid,
        title,
        cover_url,
        artist,
    })
}
