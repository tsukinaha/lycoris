use am_media::hls::MediaPlaylist;
use serde::{Deserialize, Serialize};

/// 歌词结果（支持 Apple Music TTML、QRC 与 LRC）。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LyricResult {
    /// 歌曲 ID（Apple Music catalog adamId）。
    pub id: String,
    /// 原文歌词（通常为 Apple Music 逐字或逐行 TTML）。
    pub lyric: String,
    /// 翻译歌词（可选；TTML 内嵌翻译时可为空）。
    pub trans_lyric: Option<String>,
    /// 罗马音歌词（可选；TTML 内嵌注音时可为空）。
    #[serde(default)]
    pub roma_lyric: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UserProfile {
    pub id: String,
    pub nickname: String,
    pub avatar_url: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Hash, Serialize)]
pub enum UserPlaylistId {
    Liked,
    Daily,
    Created { id: String },
    Favorite { id: String },
    Recommended { id: String },
    Artist { mid: String },
    Album { mid: String },
    Chart { id: String, period: String },
    Search { query: String },
    Recommendation { kind: RecommendationKind },
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash, Serialize)]
pub enum RecommendationKind {
    Radar,
    Guess,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UserPlaylist {
    pub id: UserPlaylistId,
    pub title: String,
    pub cover_url: Option<String>,
    pub description: String,
    pub owner: String,
    #[serde(default)]
    pub owner_avatar_url: Option<String>,
    pub track_count: u64,
}

/// Apple Music 封面预计算调色板（来自 API `attributes.artwork`）。
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct ArtworkPalette {
    /// 主背景色（6 位十六进制，不含 `#`）。
    pub bg_color: Option<String>,
    /// 主文字色（6 位十六进制，不含 `#`）。
    pub text_color1: Option<String>,
    /// 次文字色（6 位十六进制，不含 `#`）。
    pub text_color2: Option<String>,
}

/// Apple Music 主页卡片内容类型。
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub enum HomeItemKind {
    #[default]
    Playlist,
    Album,
    Station,
}

/// Apple Music 主页条目（专辑、歌单或电台），保留眉标、说明与封面调色板。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HomeItem {
    pub playlist: UserPlaylist,
    pub kind: HomeItemKind,
    /// 顶部眉标文案（如“专属推荐”、“新发行”、“精选歌单”）。
    pub eyebrow: Option<String>,
    /// 简短编者说明或发行信息。
    pub tagline: Option<String>,
    pub palette: ArtworkPalette,
}

/// Apple Music 主页横向书架分组。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HomeShelf {
    pub id: String,
    pub title: String,
    pub reason: Option<String>,
    pub items: Vec<HomeItem>,
}

/// Apple Music 主页完整结构（对齐 macOS / Web Apple Music「主页」排版）。
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct HomeFeed {
    pub top_picks: Vec<HomeItem>,
    pub recently_played: Vec<HomeItem>,
    pub shelves: Vec<HomeShelf>,
}

#[derive(Clone, Debug)]
pub struct RadarTrackPage {
    pub tracks: Vec<Track>,
    pub has_more: bool,
    pub next_page: u64,
}

impl UserPlaylist {
    pub fn liked() -> Self {
        Self {
            id: UserPlaylistId::Liked,
            title: "资料库歌曲".to_owned(),
            cover_url: None,
            description: "Apple Music 资料库中收藏的歌曲".to_owned(),
            owner: String::new(),
            owner_avatar_url: None,
            track_count: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PlaylistPage {
    pub playlist: UserPlaylist,
    pub tracks: Vec<Track>,
    pub total: u64,
    pub has_more: bool,
    pub next_offset: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChartGroup {
    pub group_id: u64,
    pub group_name: String,
    pub toplist: Vec<Chart>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Chart {
    pub id: String,
    pub title: String,
    pub period: String,
    pub front_pic_url: String,
    pub update_tips: String,
    pub total_num: u64,
    pub song: Vec<ChartPreviewTrack>,
    pub history: ChartHistory,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChartPreviewTrack {
    pub title: String,
    pub singer_name: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChartHistory {
    pub year: Vec<u32>,
    pub sub_period: Vec<Vec<u32>>,
}

impl Chart {
    pub fn playlist(&self, period: String) -> UserPlaylist {
        UserPlaylist {
            id: UserPlaylistId::Chart {
                id: self.id.clone(),
                period,
            },
            title: self.title.clone(),
            cover_url: (!self.front_pic_url.is_empty()).then(|| self.front_pic_url.clone()),
            description: self.update_tips.clone(),
            owner: "Apple Music".to_owned(),
            owner_avatar_url: None,
            track_count: self.total_num,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SearchPage<T> {
    pub items: Vec<T>,
    pub has_more: bool,
    pub next_offset: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SearchArtist {
    pub mid: String,
    pub name: String,
    pub cover_url: Option<String>,
}

impl SearchArtist {
    pub fn into_playlist(self) -> UserPlaylist {
        UserPlaylist {
            id: UserPlaylistId::Artist { mid: self.mid },
            title: self.name,
            cover_url: self.cover_url,
            description: String::new(),
            owner: "艺人".to_owned(),
            owner_avatar_url: None,
            track_count: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SearchAlbum {
    pub mid: String,
    pub title: String,
    pub cover_url: Option<String>,
    pub artist: String,
}

impl SearchAlbum {
    pub fn into_playlist(self) -> UserPlaylist {
        UserPlaylist {
            id: UserPlaylistId::Album { mid: self.mid },
            title: self.title,
            cover_url: self.cover_url,
            description: String::new(),
            owner: self.artist,
            owner_avatar_url: None,
            track_count: 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SearchResults {
    pub songs: SearchPage<Track>,
    pub artists: SearchPage<SearchArtist>,
    pub albums: SearchPage<SearchAlbum>,
    pub playlists: SearchPage<UserPlaylist>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Track {
    /// Apple Music catalog adamId 数值形式（当可解析为 u64 时）。
    pub song_id: Option<u64>,
    pub singer_id: Option<u64>,
    #[serde(default)]
    pub song_type: u64,
    /// Apple Music 歌曲 ID（优先为 catalog adamId，用于播放、歌词与喜欢操作）。
    pub mid: String,
    /// 若来自个人资料库，保存其 library-song ID（如 `i.xxxx`）。
    pub media_mid: Option<String>,
    /// Apple Music 声明的音频特性（如 `lossless`、`hi-res-lossless`、`atmos`）。
    #[serde(default)]
    pub audio_traits: Vec<String>,
    pub title: String,
    pub artists: String,
    #[serde(default)]
    pub artist_details: Vec<SearchArtist>,
    pub album: String,
    #[serde(default)]
    pub album_artist: String,
    pub album_mid: String,
    #[serde(default)]
    pub disc_number: Option<u16>,
    #[serde(default)]
    pub track_number: Option<u16>,
    pub cover_url: Option<String>,
    pub duration_seconds: u64,
}

/// 下载 `.m4a` 时写入容器的完整曲目与专辑元数据。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DownloadMetadata {
    pub title: String,
    pub artist: String,
    pub album: String,
    pub album_artist: String,
    pub composer: Option<String>,
    pub genre: Option<String>,
    pub release_date: Option<String>,
    pub track_number: Option<u16>,
    pub track_total: Option<u16>,
    pub disc_number: Option<u16>,
    pub disc_total: Option<u16>,
    pub copyright: Option<String>,
    pub content_rating: Option<String>,
    pub cover_url: Option<String>,
}

/// Apple Music 可用音质档位（AAC / ALAC 由纯 Rust `symphonia` 解码，
/// Dolby Atmos `ec-3` / JOC 由纯 Rust `oxideav-ac3` 解码，全程零外部 C 依赖）。
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Quality {
    /// AAC 256kbps 立体声（FairPlay HLS 或 Widevine L3 CENC 自动回退）。
    #[default]
    #[serde(alias = "standard", alias = "high")]
    Aac,
    /// AAC 空间音频双耳渲染（FairPlay HLS `aac-binaural`）。
    #[serde(alias = "atmos-stereo")]
    AacBinaural,
    /// Dolby Atmos 杜比全景声（FairPlay HLS `ec-3` JOC，纯 Rust `oxideav-ac3` 解码渲染）。
    #[serde(alias = "atmos", alias = "ec3", alias = "atmos-surround")]
    DolbyAtmos,
    /// Apple Lossless 无损（ALAC，最高 24-bit / 48 kHz）。
    Lossless,
    /// Hi-Res Lossless 高解析度无损（ALAC，最高 24-bit / 192 kHz，通过设备播放分发获取）。
    #[serde(alias = "hi-res", alias = "master")]
    HiResLossless,
}

impl Quality {
    pub const ALL: [Self; 5] = [
        Self::Aac,
        Self::AacBinaural,
        Self::DolbyAtmos,
        Self::Lossless,
        Self::HiResLossless,
    ];

    pub fn cache_id(self) -> &'static str {
        match self {
            Self::Aac => "am-aac-m4a",
            Self::AacBinaural => "am-aac-binaural-m4a",
            Self::DolbyAtmos => "am-ec3-atmos-m4a",
            Self::Lossless => "am-alac-lossless-m4a",
            Self::HiResLossless => "am-alac-hires-m4a",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Aac => "AAC 256kbps",
            Self::AacBinaural => "空间音频 (AAC)",
            Self::DolbyAtmos => "杜比全景声 (Atmos)",
            Self::Lossless => "ALAC 无损",
            Self::HiResLossless => "Hi-Res 无损",
        }
    }

    pub fn badge_label(self) -> &'static str {
        match self {
            Self::Aac => "AAC",
            Self::AacBinaural => "空间音频",
            Self::DolbyAtmos => "Atmos",
            Self::Lossless => "无损",
            Self::HiResLossless => "Hi-Res",
        }
    }

    pub fn fallback_order(available: &[Self], preferred: Self) -> Vec<Self> {
        let mut sorted = available.to_vec();
        sorted.sort();
        sorted.dedup();
        let lower_end = sorted.partition_point(|quality| *quality <= preferred);
        if lower_end > 0 {
            return sorted[..lower_end].iter().rev().copied().collect();
        }
        sorted.into_iter().next().into_iter().collect()
    }
}

impl Track {
    pub fn preferred_quality_from_metadata(&self, preferred: Quality) -> Option<Quality> {
        if self.audio_traits.is_empty() {
            return Some(preferred);
        }
        let mut candidates = vec![Quality::Aac];
        if self
            .audio_traits
            .iter()
            .any(|t| t == "atmos" || t == "spatial")
        {
            candidates.push(Quality::AacBinaural);
            candidates.push(Quality::DolbyAtmos);
        }
        if self
            .audio_traits
            .iter()
            .any(|t| t == "lossless" || t == "hi-res-lossless")
        {
            candidates.push(Quality::Lossless);
        }
        if self.audio_traits.iter().any(|t| t == "hi-res-lossless") {
            candidates.push(Quality::HiResLossless);
        }
        Quality::fallback_order(&candidates, preferred)
            .first()
            .copied()
    }

    pub fn adam_id(&self) -> &str {
        &self.mid
    }
}

/// 片段解密方案。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptKind {
    /// FairPlay `cbcs`（AES-128-CBC 逐样本解密，用于 `enhancedHls` 与设备分发流）。
    FairPlay,
    /// Widevine L3 CENC AES-CTR（用于 `webPlayback` `ctrp*` AAC 回退流）。
    Cenc,
}

/// 一个解析好的 Apple Music 播放档位，携带 HLS 变体与 DRM 元数据。
#[derive(Clone, Debug)]
pub struct PlaybackOption {
    pub quality: Quality,
    pub adam_id: String,
    pub media_list_url: String,
    pub file_url: String,
    pub media: MediaPlaylist,
    pub key_uri: String,
    pub prefetch_uri: String,
    pub decrypt: DecryptKind,
    pub codec: String,
    pub sample_rate: Option<u32>,
    pub bit_depth: Option<u32>,
    pub bandwidth: u64,
}

/// 填充 Apple Music 封面 URL 模板（`{w}x{h}`）。
pub fn artwork_url(template: &str, w: u32, h: u32) -> String {
    template
        .replace("{w}", &w.to_string())
        .replace("{h}", &h.to_string())
}

/// 解析 Apple Music 网页链接的目标类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlKind {
    Song,
    Album,
    Artist,
    Playlist,
}

/// 解析 Apple Music 网页链接为 `(UrlKind, id)`。
pub fn parse_apple_url(input: &str) -> Option<(UrlKind, String)> {
    let (path, query) = {
        let no_scheme = input
            .trim()
            .strip_prefix("https://")
            .or_else(|| input.trim().strip_prefix("http://"))?;
        match no_scheme.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (no_scheme, None),
        }
    };
    let mut segs = path.trim_matches('/').split('/');
    let host = segs.next()?;
    if !host.ends_with("music.apple.com") {
        return None;
    }
    let mut segs = segs.peekable();
    if let Some(seg) = segs.peek().copied()
        && !matches!(seg, "album" | "artist" | "playlist" | "song")
    {
        segs.next();
    }
    let kind_seg = segs.next()?;
    let id_from_tail = |segs: &mut std::iter::Peekable<std::str::Split<'_, char>>| {
        let mut last_num = None;
        for s in segs.by_ref() {
            let last = s.rsplit(['-', '/']).next().unwrap_or(s);
            if !last.is_empty() && last.chars().all(|c| c.is_ascii_digit()) {
                last_num = Some(last.to_string());
            }
        }
        last_num
    };
    match kind_seg {
        "album" => {
            if let Some(q) = query {
                for pair in q.split('&') {
                    if let Some(v) = pair.strip_prefix("i=")
                        && !v.is_empty()
                        && v.chars().all(|c| c.is_ascii_digit())
                    {
                        return Some((UrlKind::Song, v.to_string()));
                    }
                }
            }
            id_from_tail(&mut segs).map(|id| (UrlKind::Album, id))
        }
        "song" => id_from_tail(&mut segs).map(|id| (UrlKind::Song, id)),
        "artist" => id_from_tail(&mut segs).map(|id| (UrlKind::Artist, id)),
        "playlist" => segs
            .last()
            .filter(|id| !id.is_empty())
            .map(|id| (UrlKind::Playlist, id.to_string())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quality_fallback_prefers_closest_lower_tier() {
        assert!(Quality::ALL.is_sorted());
        let available = [Quality::Aac, Quality::Lossless];
        assert_eq!(
            Quality::fallback_order(&available, Quality::HiResLossless),
            vec![Quality::Lossless, Quality::Aac]
        );
        assert_eq!(
            Quality::fallback_order(&[Quality::Lossless], Quality::Aac),
            vec![Quality::Lossless]
        );
    }

    #[test]
    fn parses_apple_music_urls() {
        assert_eq!(
            parse_apple_url("https://music.apple.com/us/album/foo/12345?i=67890"),
            Some((UrlKind::Song, "67890".into()))
        );
        assert_eq!(
            parse_apple_url("https://music.apple.com/cn/album/bar/12345"),
            Some((UrlKind::Album, "12345".into()))
        );
        assert_eq!(
            parse_apple_url("https://music.apple.com/jp/artist/baz/999"),
            Some((UrlKind::Artist, "999".into()))
        );
        assert_eq!(
            parse_apple_url("https://music.apple.com/us/playlist/top-100/pl.d25f5d1181894928af76c85c967f8f31"),
            Some((
                UrlKind::Playlist,
                "pl.d25f5d1181894928af76c85c967f8f31".into()
            ))
        );
        assert_eq!(parse_apple_url("https://example.com/album/123"), None);
    }
}
