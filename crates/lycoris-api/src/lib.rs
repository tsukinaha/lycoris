//! Lycoris 内部使用的纯 Rust Apple Music 协议、认证与播放解析库。
//!
//! 融合自 `amdc`（GrandSlam SRP + 2FA、原生 ADI/Anisette、Store 会话、SAP 签名、
//! FairPlay/Widevine 播放解析）与 `lyrune` 的领域接口契约。

mod account;
mod client;
mod dispatch;
mod models;
mod playback;

pub use account::{
    AnisetteServer, AppleAccountSummary, CredentialSession, DEFAULT_ANISETTE_SERVER_URL,
    LoginEvent, LoginPromptChannel, SIDESTORE_SERVERS_URL, default_anisette_servers,
    fetch_anisette_servers, new_client_guid, parse_sidestore_servers, run_apple_id_login,
    run_token_login,
};
pub use client::{PlayActivityEventKind, PlayActivityReport, PlayEndReason, ProtocolClient};
pub use models::{
    ArtworkPalette, Chart, ChartGroup, ChartHistory, ChartPreviewTrack, DecryptKind,
    DownloadMetadata, HomeFeed, HomeItem, HomeItemKind, HomeShelf, LyricResult, PlaybackOption,
    PlaylistPage, Quality, RadarTrackPage, RecommendationKind, SearchAlbum, SearchArtist,
    SearchPage, SearchResults, Track, UrlKind, UserPlaylist, UserPlaylistId, UserProfile,
    artwork_url, parse_apple_url,
};
pub use playback::{TrackKeys, fetch_track_keys};
