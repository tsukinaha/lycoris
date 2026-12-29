//! Apple Music 纯 Rust HLS + FairPlay/Widevine 边下边解音频缓存。
//!
//! - 缓存命中：直接打开已解密的 `.m4a` 文件，零网络延迟、即时 seek；
//! - 缓存未命中：获取 FairPlay `/music/fps` 或 Widevine L3 密钥，将 init 与各 HLS 分片
//!   按序解密为标准 clear fMP4，通过 `StreamDownload` 边流式供 `rodio`/`symphonia` 解码
//!   边落盘缓存，播放完毕或全部拉取完成后原子晋升为持久缓存。

use std::collections::HashSet;
use std::convert::Infallible;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use am_media::hls;
use anyhow::{Context as _, Result, anyhow, bail};
use bytes::Bytes;
use directories::{ProjectDirs, UserDirs};
use futures_util::Stream;
use hashbrown::HashMap;
use lycoris_api::{
    CredentialSession, DecryptKind, PlaybackOption, Quality, Track, TrackKeys, fetch_track_keys,
};
use serde::{Deserialize, Serialize};
use stream_download::source::{SourceStream, StreamOutcome};
use stream_download::storage::StorageProvider;
use stream_download::{Settings, StreamDownload};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_util::sync::CancellationToken;
use xxhash_rust::xxh3::xxh3_128;

const BYTES_PER_GB: u64 = 1_000_000_000;
const PREFETCH_BYTES: u64 = 256 * 1024;
const CACHE_INDEX_FILE: &str = "index.json";

type CacheKeyLock = Arc<AsyncMutex<()>>;
type StreamingSource = StreamDownload<FileCacheStorage>;

pub fn cache_key(bytes: &[u8]) -> String {
    format!("{:032x}", xxh3_128(bytes))
}

pub const fn audio_cache_limit_bytes(limit_gb: u64) -> u64 {
    limit_gb.saturating_mul(BYTES_PER_GB)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct CacheIndexEntry {
    size_bytes: u64,
    last_accessed_secs: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct PersistedIndex {
    entries: HashMap<String, CacheIndexEntry>,
}

pub(crate) struct CacheLease {
    key: String,
    active_entries: Arc<Mutex<HashMap<String, usize>>>,
}

impl CacheLease {
    fn new(key: String, active_entries: Arc<Mutex<HashMap<String, usize>>>) -> Self {
        {
            let mut guard = active_entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard.entry(key.clone()).or_default() += 1;
        }
        Self {
            key,
            active_entries,
        }
    }
}

impl Drop for CacheLease {
    fn drop(&mut self) {
        let mut guard = self
            .active_entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = guard.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                guard.remove(&self.key);
            }
        }
    }
}

pub(crate) struct PreparedStream {
    pub(crate) source: CachedAudioSource,
    pub(crate) format_hint: &'static str,
    pub(crate) content_length: Option<u64>,
    pub(crate) cancellation: Option<CancellationToken>,
    pub(crate) pump_error: Option<Arc<Mutex<Option<String>>>>,
    pub(crate) init_probe_bytes: Option<Vec<u8>>,
}

pub(crate) struct CachedAudioSource {
    inner: AudioSourceKind,
    complete_key: Option<String>,
    _lease: Option<CacheLease>,
}

enum AudioSourceKind {
    File(BufReader<File>),
    Streaming(StreamingSource),
}

impl CachedAudioSource {
    pub(crate) fn complete_key(&self) -> Option<&str> {
        self.complete_key.as_deref()
    }
}

impl Read for CachedAudioSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.inner {
            AudioSourceKind::File(file) => file.read(buf),
            AudioSourceKind::Streaming(stream) => stream.read(buf),
        }
    }
}

impl Seek for CachedAudioSource {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match &mut self.inner {
            AudioSourceKind::File(file) => file.seek(pos),
            AudioSourceKind::Streaming(stream) => stream.seek(pos),
        }
    }
}

#[derive(Clone)]
pub struct AudioCache {
    root: Arc<PathBuf>,
    key_locks: Arc<Mutex<HashMap<String, Weak<AsyncMutex<()>>>>>,
    active_entries: Arc<Mutex<HashMap<String, usize>>>,
    index: Arc<AsyncMutex<PersistedIndex>>,
    max_size_bytes: Arc<AtomicU64>,
    maintenance_lock: Arc<AsyncMutex<()>>,
    cover_cache: Arc<Mutex<HashMap<String, Arc<Vec<u8>>>>>,
}

impl AudioCache {
    pub fn new(max_size_bytes: u64) -> Result<Self> {
        let project_dirs =
            ProjectDirs::from("dev", "lycoris", "Lycoris").context("无法确定 Lycoris 音频缓存目录")?;
        Self::with_root_and_limit(project_dirs.cache_dir().join("audio-v1"), max_size_bytes)
    }

    #[cfg(test)]
    pub(crate) fn with_root(root: PathBuf) -> Result<Self> {
        Self::with_root_and_limit(root, u64::MAX)
    }

    fn with_root_and_limit(root: PathBuf, max_size_bytes: u64) -> Result<Self> {
        fs::create_dir_all(&root).with_context(|| format!("无法创建音频缓存目录 {}", root.display()))?;
        let index = load_index(&root);
        Ok(Self {
            root: Arc::new(root),
            key_locks: Arc::default(),
            active_entries: Arc::default(),
            index: Arc::new(AsyncMutex::new(index)),
            max_size_bytes: Arc::new(AtomicU64::new(max_size_bytes)),
            maintenance_lock: Arc::default(),
            cover_cache: Arc::default(),
        })
    }

    pub fn set_max_size_bytes(&self, limit: u64) {
        self.max_size_bytes.store(limit, Ordering::Relaxed);
    }

    /// 拉取专辑封面原图并做轻量内存缓存，批量下载整张专辑时仅请求一次 CDN。
    pub(crate) async fn fetch_cover_cached(
        &self,
        url: &str,
        cancel: &CancellationToken,
    ) -> Option<Arc<Vec<u8>>> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(hit) = self
            .cover_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(trimmed)
            .cloned()
        {
            return Some(hit);
        }
        let target = trimmed.to_owned();
        let fetched = cancel
            .run_until_cancelled(tokio::task::spawn_blocking(move || {
                am_media::http_get(&target).ok()
            }))
            .await?
            .ok()??;
        if fetched.is_empty() {
            return None;
        }
        let arc = Arc::new(fetched);
        let mut guard = self
            .cover_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= 16 {
            guard.clear();
        }
        guard.insert(trimmed.to_owned(), arc.clone());
        Some(arc)
    }

    pub async fn maintain(&self) -> Result<()> {
        let _guard = self.maintenance_lock.lock().await;
        let root = self.root.clone();
        let entries = tokio::task::spawn_blocking(move || scan_disk_entries(&root)).await??;
        let mut index = self.index.lock().await;
        index.entries = entries;
        self.evict_locked(&mut index);
        let snapshot = index.clone();
        drop(index);
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || save_index(&root, &snapshot)).await??;
        Ok(())
    }

    pub(crate) async fn prepare_cached(
        &self,
        track: &Track,
        quality: Quality,
        cancel: &CancellationToken,
    ) -> Result<Option<PreparedStream>> {
        let key = track_cache_key(track, quality);
        let lock = self.key_lock(&key);
        let _guard = cancel
            .run_until_cancelled(lock.lock())
            .await
            .ok_or_else(|| anyhow!("音源准备已取消"))?;
        let path = self.entry_path(&key);
        let Ok(meta) = fs::metadata(&path) else {
            return Ok(None);
        };
        if !meta.is_file() || meta.len() == 0 {
            return Ok(None);
        }
        let file = File::open(&path).with_context(|| format!("无法打开缓存音频 {}", path.display()))?;
        let size = meta.len();
        self.touch_entry(&key, size).await;
        let lease = CacheLease::new(key.clone(), self.active_entries.clone());
        Ok(Some(PreparedStream {
            source: CachedAudioSource {
                inner: AudioSourceKind::File(BufReader::new(file)),
                complete_key: Some(key),
                _lease: Some(lease),
            },
            format_hint: "m4a",
            content_length: Some(size),
            cancellation: None,
            pump_error: None,
            init_probe_bytes: None,
        }))
    }

    pub(crate) async fn invalidate(&self, key: &str, cancel: &CancellationToken) -> Result<()> {
        let lock = self.key_lock(key);
        let _guard = cancel
            .run_until_cancelled(lock.lock())
            .await
            .ok_or_else(|| anyhow!("缓存失效操作已取消"))?;
        let path = self.entry_path(key);
        let _ = fs::remove_file(&path);
        let mut index = self.index.lock().await;
        index.entries.remove(key);
        Ok(())
    }

    /// 若本地缓存已存在该音质的完整 `.m4a` 文件，返回其路径与防淘汰租约（零拷贝读取）。
    pub(crate) async fn lease_cached_path(
        &self,
        track: &Track,
        quality: Quality,
        cancel: &CancellationToken,
    ) -> Result<Option<(PathBuf, CacheLease)>> {
        let key = track_cache_key(track, quality);
        let lock = self.key_lock(&key);
        let _guard = cancel
            .run_until_cancelled(lock.lock())
            .await
            .ok_or_else(|| anyhow!("下载已取消"))?;
        let src_path = self.entry_path(&key);
        let Ok(meta) = fs::metadata(&src_path) else {
            return Ok(None);
        };
        if !meta.is_file() || meta.len() == 0 {
            return Ok(None);
        }
        self.touch_entry(&key, meta.len()).await;
        let lease = CacheLease::new(key, self.active_entries.clone());
        Ok(Some((src_path, lease)))
    }

    /// 若本地缓存已存在该音质的完整 `.m4a` 文件，直接复制到目标路径。
    pub(crate) async fn copy_cached_to(
        &self,
        track: &Track,
        quality: Quality,
        dest_path: &Path,
        cancel: &CancellationToken,
    ) -> Result<Option<u64>> {
        let key = track_cache_key(track, quality);
        let lock = self.key_lock(&key);
        let _guard = cancel
            .run_until_cancelled(lock.lock())
            .await
            .ok_or_else(|| anyhow!("下载已取消"))?;
        let src_path = self.entry_path(&key);
        let Ok(meta) = fs::metadata(&src_path) else {
            return Ok(None);
        };
        if !meta.is_file() || meta.len() == 0 {
            return Ok(None);
        }
        let dest = dest_path.to_path_buf();
        let src = src_path.clone();
        let size = cancel
            .run_until_cancelled(tokio::task::spawn_blocking(move || {
                copy_file_atomic(&src, &dest)
            }))
            .await
            .ok_or_else(|| anyhow!("下载已取消"))?
            .context("复制缓存音频任务异常退出")??;
        self.touch_entry(&key, size).await;
        Ok(Some(size))
    }

    /// 完整下载并纯 Rust 解密一首 Apple Music HLS 曲目至目标 `.m4a` 文件，
    /// 同时顺带写入本地音频缓存以便后续秒播。
    pub(crate) async fn download_hls_to_file(
        &self,
        credential: &CredentialSession,
        track: &Track,
        option: &PlaybackOption,
        dest_path: &Path,
        on_progress: Option<DownloadProgressCallback>,
        cancel: &CancellationToken,
    ) -> Result<u64> {
        if let Some(size) = self
            .copy_cached_to(track, option.quality, dest_path, cancel)
            .await?
        {
            if let Some(cb) = &on_progress {
                cb(DownloadProgress {
                    phase: DownloadPhase::Downloading,
                    completed_segments: 1,
                    total_segments: 1,
                    bytes_written: size,
                });
            }
            return Ok(size);
        }

        let key = track_cache_key(track, option.quality);
        let key_opt = option.clone();
        let key_cred = credential.clone();
        let keys = cancel
            .run_until_cancelled(tokio::task::spawn_blocking(move || {
                fetch_track_keys(&key_cred, &key_opt)
            }))
            .await
            .ok_or_else(|| anyhow!("下载已取消"))?
            .context("DRM 密钥获取任务异常退出")??;

        let dl_option = option.clone();
        let dl_cancel = cancel.clone();
        let dl_dest = dest_path.to_path_buf();
        let cache_final = self.entry_path(&key);
        let cache_clone = self.clone();
        let key_clone = key.clone();

        let size = cancel
            .run_until_cancelled(tokio::task::spawn_blocking(move || {
                let bytes = write_decrypted_hls_file(
                    &dl_option,
                    keys,
                    &dl_dest,
                    on_progress.as_deref(),
                    &dl_cancel,
                )?;
                if !cache_final.exists()
                    && copy_file_atomic(&dl_dest, &cache_final).is_ok()
                {
                    cache_clone.record_completed_sync(key_clone, bytes);
                }
                Ok::<u64, anyhow::Error>(bytes)
            }))
            .await
            .ok_or_else(|| anyhow!("下载已取消"))?
            .context("音频下载解密任务异常退出")??;
        Ok(size)
    }

    /// 流式拉取并纯 Rust 解密 Apple Music HLS（FairPlay `cbcs` 或 Widevine `cenc`），
    /// 解密后的标准 clear fMP4（`.m4a`）边播放边落盘缓存。
    pub(crate) async fn prepare_hls_decrypted(
        &self,
        credential: &CredentialSession,
        track: &Track,
        option: &PlaybackOption,
        cancel: &CancellationToken,
    ) -> Result<PreparedStream> {
        // 先检查该实际音质档是否已存在完整缓存。
        if let Some(hit) = self.prepare_cached(track, option.quality, cancel).await? {
            return Ok(hit);
        }

        let key = track_cache_key(track, option.quality);
        let credential = credential.clone();
        let option = option.clone();

        // 获取 DRM 内容密钥（阻塞网络 + 密码学运算放至 blocking 线程）。
        let key_opt = option.clone();
        let key_cred = credential.clone();
        let keys = cancel
            .run_until_cancelled(tokio::task::spawn_blocking(move || {
                fetch_track_keys(&key_cred, &key_opt)
            }))
            .await
            .ok_or_else(|| anyhow!("音源准备已取消"))?
            .context("DRM 密钥获取任务异常退出")??;

        let stream_cancel = cancel.child_token();

        // 同步完成 init 段与第 0 个媒体分片的拉取、重写与解密，再交给 StreamDownload。
        // 这样既确保 Symphonia 启动探针时 ftyp+moov+首个 clear moof/mdat 已就绪，
        // 也能把真实的下载/解密错误直接暴露给上层（及 FairPlay→CENC 自动回退），
        // 不会因 0 字节流被 rodio 吞掉并误报“The format of the data has not been recognized”。
        let bootstrap_option = option.clone();
        let bootstrap_cancel = stream_cancel.clone();
        let bootstrap = cancel
            .run_until_cancelled(tokio::task::spawn_blocking(move || {
                bootstrap_hls_stream(&bootstrap_option, keys, &bootstrap_cancel)
            }))
            .await
            .ok_or_else(|| anyhow!("音源准备已取消"))?
            .context("初始化 HLS 解密流任务异常退出")??;

        let initial_bytes = (bootstrap.init_clear.len() + bootstrap.first_segment.len()) as u64;
        let has_remaining = bootstrap.remaining_start < option.media.segments.len();
        let init_probe_bytes = bootstrap.init_clear.clone();

        let (chunk_tx, chunk_rx) = mpsc::channel::<io::Result<Bytes>>(12);
        let pump_finished = Arc::new(AtomicBool::new(!has_remaining));
        let pump_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let _ = chunk_tx.try_send(Ok(Bytes::from(bootstrap.init_clear)));
        if !bootstrap.first_segment.is_empty() {
            let _ = chunk_tx.try_send(Ok(Bytes::from(bootstrap.first_segment)));
        }

        if has_remaining {
            let pump_cancel = stream_cancel.clone();
            let pump_option = option.clone();
            let pump_finished_flag = pump_finished.clone();
            let pump_error_slot = pump_error.clone();
            let state = bootstrap.state;
            let remaining_start = bootstrap.remaining_start;

            tokio::task::spawn_blocking(move || {
                let result = pump_remaining_segments(
                    &pump_option,
                    &state,
                    remaining_start,
                    &chunk_tx,
                    &pump_cancel,
                );
                match result {
                    Ok(()) => {
                        pump_finished_flag.store(true, Ordering::Release);
                    }
                    Err(error) => {
                        if !pump_cancel.is_cancelled() {
                            let message = format!("{error:#}");
                            if let Ok(mut guard) = pump_error_slot.lock() {
                                *guard = Some(message.clone());
                            }
                            let _ = chunk_tx.blocking_send(Err(io::Error::other(message)));
                        }
                    }
                }
            });
        } else {
            drop(chunk_tx);
        }

        let final_path = self.entry_path(&key);
        let temp_path = self.temp_path(&key);
        let cache_clone = self.clone();
        let key_clone = key.clone();

        let storage = FileCacheStorage {
            temp_path,
            final_path,
            key: key_clone,
            cache: cache_clone,
            pump_finished,
        };
        let source = ChannelByteSource {
            rx: chunk_rx,
            cancel: stream_cancel.clone(),
        };

        let prefetch = initial_bytes.clamp(4 * 1024, PREFETCH_BYTES);
        let settings = Settings::default().prefetch_bytes(prefetch);
        let stream_download = StreamDownload::from_stream(source, storage, settings)
            .await
            .map_err(|e| anyhow!("无法启动 Apple Music 流式解码管道：{e}"))?;

        let lease = CacheLease::new(key, self.active_entries.clone());
        Ok(PreparedStream {
            source: CachedAudioSource {
                inner: AudioSourceKind::Streaming(stream_download),
                complete_key: None,
                _lease: Some(lease),
            },
            format_hint: "m4a",
            content_length: None,
            cancellation: Some(stream_cancel),
            pump_error: Some(pump_error),
            init_probe_bytes: Some(init_probe_bytes),
        })
    }

    fn entry_path(&self, key: &str) -> PathBuf {
        self.root.join(format!("{key}.m4a"))
    }

    fn temp_path(&self, key: &str) -> PathBuf {
        static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        self.root
            .join(format!("{key}.{}.{seq}.part", std::process::id()))
    }

    fn key_lock(&self, key: &str) -> CacheKeyLock {
        let mut locks = self
            .key_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = locks.get(key).and_then(Weak::upgrade) {
            return existing;
        }
        let created = Arc::new(AsyncMutex::new(()));
        locks.insert(key.to_owned(), Arc::downgrade(&created));
        created
    }

    async fn touch_entry(&self, key: &str, size_bytes: u64) {
        let mut index = self.index.lock().await;
        index.entries.insert(
            key.to_owned(),
            CacheIndexEntry {
                size_bytes,
                last_accessed_secs: now_secs(),
            },
        );
    }

    fn record_completed_sync(&self, key: String, size_bytes: u64) {
        if let Ok(mut index) = self.index.try_lock() {
            index.entries.insert(
                key,
                CacheIndexEntry {
                    size_bytes,
                    last_accessed_secs: now_secs(),
                },
            );
            self.evict_locked(&mut index);
            let _ = save_index(&self.root, &index);
        }
    }

    fn evict_locked(&self, index: &mut PersistedIndex) {
        let limit = self.max_size_bytes.load(Ordering::Relaxed);
        let mut total: u64 = index.entries.values().map(|e| e.size_bytes).sum();
        if total <= limit {
            return;
        }
        let active: HashSet<String> = self
            .active_entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .keys()
            .cloned()
            .collect();
        let mut candidates: Vec<(String, u64, u64)> = index
            .entries
            .iter()
            .filter(|(k, _)| !active.contains(*k))
            .map(|(k, v)| (k.clone(), v.last_accessed_secs, v.size_bytes))
            .collect();
        candidates.sort_by_key(|(_, ts, _)| *ts);
        for (key, _, size) in candidates {
            if total <= limit {
                break;
            }
            let _ = fs::remove_file(self.entry_path(&key));
            index.entries.remove(&key);
            total = total.saturating_sub(size);
        }
    }
}

pub fn default_download_dir() -> PathBuf {
    if let Some(user_dirs) = UserDirs::new() {
        if let Some(audio_dir) = user_dirs.audio_dir() {
            return audio_dir.join("Lycoris");
        }
        return user_dirs.home_dir().join("Music").join("Lycoris");
    }
    ProjectDirs::from("dev", "lycoris", "Lycoris")
        .map(|dirs| dirs.data_local_dir().join("downloads"))
        .unwrap_or_else(|| PathBuf::from("Lycoris-Downloads"))
}

pub fn sanitize_filename(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_space = false;
    for ch in raw.chars() {
        let mapped = if ch == '\0' || ch.is_control() {
            ' '
        } else {
            #[cfg(windows)]
            {
                match ch {
                    '/' | '\\' => '／',
                    ':' => '：',
                    '*' => '＊',
                    '?' => '？',
                    '"' => '＂',
                    '<' => '＜',
                    '>' => '＞',
                    '|' => '｜',
                    c => c,
                }
            }
            #[cfg(not(windows))]
            {
                match ch {
                    '/' => '／',
                    c => c,
                }
            }
        };
        if mapped.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(mapped);
            last_space = false;
        }
    }
    let trimmed = out.trim().trim_start_matches('.');
    let mut clipped: String = trimmed.chars().take(120).collect();
    clipped = clipped.trim_end().to_owned();
    if clipped.is_empty() || clipped.chars().all(|c| c == '.') {
        "untitled".to_owned()
    } else {
        clipped
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DownloadPhase {
    #[default]
    Downloading,
    TranscodingFlac,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DownloadProgress {
    pub phase: DownloadPhase,
    pub completed_segments: usize,
    pub total_segments: usize,
    pub bytes_written: u64,
}

impl DownloadProgress {
    pub fn fraction(self) -> f32 {
        if self.total_segments == 0 {
            0.0
        } else {
            (self.completed_segments as f32 / self.total_segments as f32).clamp(0.0, 1.0)
        }
    }
}

pub type DownloadProgressCallback = Arc<dyn Fn(DownloadProgress) + Send + Sync>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DownloadPathStyle {
    /// `歌手/专辑名/音乐.m4a`
    #[default]
    ArtistAlbumNested,
    /// `歌手 - 专辑名/音乐.m4a`
    ArtistAlbumFlat,
}

impl DownloadPathStyle {
    pub const ALL: [Self; 2] = [Self::ArtistAlbumNested, Self::ArtistAlbumFlat];

    pub const fn id(self) -> &'static str {
        match self {
            Self::ArtistAlbumNested => "artist-album-nested",
            Self::ArtistAlbumFlat => "artist-album-flat",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::ArtistAlbumNested => "歌手 / 专辑名 / 音乐",
            Self::ArtistAlbumFlat => "歌手 - 专辑名 / 音乐",
        }
    }

    pub const fn example_path(self) -> &'static str {
        match self {
            Self::ArtistAlbumNested => "歌手/专辑名/音乐.m4a",
            Self::ArtistAlbumFlat => "歌手 - 专辑名/音乐.m4a",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DownloadFormat {
    /// 保留 Apple Music 解密后的原始容器（`.m4a`：ALAC / AAC / Atmos）
    #[default]
    M4a,
    /// 下载完成后纯 Rust 无损转换为标准 `.flac`（写入 Vorbis 注释与封面）
    Flac,
}

impl DownloadFormat {
    pub const ALL: [Self; 2] = [Self::M4a, Self::Flac];

    pub const fn id(self) -> &'static str {
        match self {
            Self::M4a => "download-format-m4a",
            Self::Flac => "download-format-flac",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::M4a => "原始 M4A",
            Self::Flac => "转为 FLAC",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::M4a => "M4A",
            Self::Flac => "FLAC",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            Self::M4a => "m4a",
            Self::Flac => "flac",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DownloadPathOptions {
    pub style: DownloadPathStyle,
    pub format: DownloadFormat,
    pub include_track_number: bool,
    pub disc_subfolder: bool,
}

pub fn prepare_local_file_stream(path: &Path) -> Result<PreparedStream> {
    let meta = fs::metadata(path)
        .with_context(|| format!("本地音频文件不存在：{}", path.display()))?;
    if !meta.is_file() || meta.len() == 0 {
        bail!("本地音频文件无效或为空：{}", path.display());
    }
    let file =
        File::open(path).with_context(|| format!("无法打开本地音频文件 {}", path.display()))?;
    let format_hint = match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("mp3") => "mp3",
        Some("flac") => "flac",
        Some("wav") => "wav",
        Some("ogg") => "ogg",
        _ => "m4a",
    };
    Ok(PreparedStream {
        source: CachedAudioSource {
            inner: AudioSourceKind::File(BufReader::new(file)),
            complete_key: None,
            _lease: None,
        },
        format_hint,
        content_length: Some(meta.len()),
        cancellation: None,
        pump_error: None,
        init_probe_bytes: None,
    })
}

pub fn track_download_path(
    base_dir: &Path,
    style: DownloadPathStyle,
    album_artist_override: Option<&str>,
    fallback_album: Option<&str>,
    track: &Track,
) -> PathBuf {
    track_download_path_with_options(
        base_dir,
        DownloadPathOptions {
            style,
            format: DownloadFormat::M4a,
            include_track_number: false,
            disc_subfolder: false,
        },
        album_artist_override,
        fallback_album,
        track,
        None,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn track_download_path_with_options(
    base_dir: &Path,
    options: DownloadPathOptions,
    album_artist_override: Option<&str>,
    fallback_album: Option<&str>,
    track: &Track,
    track_number_override: Option<u16>,
    disc_number_override: Option<u16>,
    disc_total: Option<u16>,
) -> PathBuf {
    let artist_raw = album_artist_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let a = track.album_artist.trim();
            (!a.is_empty()).then_some(a)
        })
        .unwrap_or_else(|| track.artists.trim());
    let artist = if artist_raw.is_empty() {
        "未知艺人".to_owned()
    } else {
        let sanitized = sanitize_filename(artist_raw);
        if sanitized == "untitled" {
            "未知艺人".to_owned()
        } else {
            sanitized
        }
    };
    let album_raw = if !track.album.trim().is_empty() {
        track.album.trim()
    } else {
        fallback_album.map(str::trim).unwrap_or_default()
    };
    let album = if album_raw.is_empty() {
        "未知专辑".to_owned()
    } else {
        let sanitized = sanitize_filename(album_raw);
        if sanitized == "untitled" {
            "未知专辑".to_owned()
        } else {
            sanitized
        }
    };
    let title = sanitize_filename(&track.title);
    let mut dir = match options.style {
        DownloadPathStyle::ArtistAlbumNested => base_dir.join(&artist).join(&album),
        DownloadPathStyle::ArtistAlbumFlat => base_dir.join(format!("{artist} - {album}")),
    };
    let disc_num = disc_number_override.or(track.disc_number);
    if options.disc_subfolder && (disc_total.unwrap_or(1) > 1 || disc_num.unwrap_or(1) > 1) {
        dir = dir.join(format!("Disc {}", disc_num.unwrap_or(1)));
    }
    let track_num = track_number_override
        .or(track.track_number)
        .filter(|&n| n > 0);
    let ext = options.format.extension();
    let filename = if options.include_track_number
        && let Some(num) = track_num
    {
        format!("{num:02} - {title}.{ext}")
    } else {
        format!("{title}.{ext}")
    };
    dir.join(filename)
}

fn copy_file_atomic(src: &Path, dest: &Path) -> Result<u64> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("无法创建下载目录 {}", parent.display()))?;
    }
    let tmp = dest.with_extension(format!("m4a.{}.part", std::process::id()));
    let copied = fs::copy(src, &tmp)
        .with_context(|| format!("无法写入目标文件 {}", tmp.display()))?;
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("无法保存文件 {}", dest.display()));
    }
    Ok(copied)
}

fn write_decrypted_hls_file(
    option: &PlaybackOption,
    keys: TrackKeys,
    dest_path: &Path,
    on_progress: Option<&(dyn Fn(DownloadProgress) + Send + Sync)>,
    cancel: &CancellationToken,
) -> Result<u64> {
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("无法创建下载目录 {}", parent.display()))?;
    }
    let total_segments = option.media.segments.len().max(1);
    let bootstrap = bootstrap_hls_stream(option, keys, cancel)?;
    let part_path = dest_path.with_extension(format!("m4a.{}.part", std::process::id()));
    let result = (|| -> Result<u64> {
        let file = File::create(&part_path)
            .with_context(|| format!("无法创建临时文件 {}", part_path.display()))?;
        let mut writer = io::BufWriter::with_capacity(64 * 1024, file);
        let mut total = 0u64;
        writer.write_all(&bootstrap.init_clear)?;
        total += bootstrap.init_clear.len() as u64;
        if !bootstrap.first_segment.is_empty() {
            writer.write_all(&bootstrap.first_segment)?;
            total += bootstrap.first_segment.len() as u64;
        }
        if let Some(cb) = on_progress {
            cb(DownloadProgress {
                phase: DownloadPhase::Downloading,
                completed_segments: bootstrap.remaining_start.min(total_segments),
                total_segments,
                bytes_written: total,
            });
        }
        for (idx, seg) in option
            .media
            .segments
            .iter()
            .enumerate()
            .skip(bootstrap.remaining_start)
        {
            anyhow::ensure!(!cancel.is_cancelled(), "下载已取消");
            let clear = decrypt_one_segment(option, &bootstrap.state, idx, seg)?;
            if !clear.is_empty() {
                writer.write_all(&clear)?;
                total += clear.len() as u64;
            }
            if let Some(cb) = on_progress {
                cb(DownloadProgress {
                    phase: DownloadPhase::Downloading,
                    completed_segments: (idx + 1).min(total_segments),
                    total_segments,
                    bytes_written: total,
                });
            }
        }
        writer.flush()?;
        Ok(total)
    })();

    match result {
        Ok(total) if total > 0 => {
            fs::rename(&part_path, dest_path)
                .with_context(|| format!("无法保存下载文件 {}", dest_path.display()))?;
            Ok(total)
        }
        Ok(_) => {
            let _ = fs::remove_file(&part_path);
            bail!("下载结果为空");
        }
        Err(err) => {
            let _ = fs::remove_file(&part_path);
            Err(err)
        }
    }
}

fn track_cache_key(track: &Track, quality: Quality) -> String {
    cache_key(format!("{}:{}:m4a", track.mid, quality.cache_id()).as_bytes())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// MP4 盒子边界修剪（与 `amdc` 保持一致，避免分片末尾半截盒子干扰解码器）。
fn trimmed_mp4_len(buf: &[u8]) -> usize {
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        let size =
            u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        if size < 8 || off + size > buf.len() {
            break;
        }
        off += size;
    }
    off
}

enum StreamDecryptState {
    Clear,
    FairPlay {
        trex: am_media::mp4::TrexDefaults,
        track_id: u32,
        per_track: am_fp::ContentKey,
        prefetch: Option<am_fp::ContentKey>,
    },
    Cenc {
        trex: am_media::mp4::TrexDefaults,
        track_id: u32,
        key: [u8; 16],
    },
}

struct BootstrappedHls {
    init_clear: Vec<u8>,
    first_segment: Vec<u8>,
    remaining_start: usize,
    state: StreamDecryptState,
}

fn fetch_range_with_retry(url: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
    match am_media::http_get_range(url, start, end_inclusive) {
        Ok(bytes) => Ok(bytes),
        Err(first_err) => {
            std::thread::sleep(std::time::Duration::from_millis(250));
            am_media::http_get_range(url, start, end_inclusive)
                .map_err(|e| anyhow!("{e}（首次失败：{first_err}）"))
        }
    }
}

fn decrypt_one_segment(
    option: &PlaybackOption,
    state: &StreamDecryptState,
    idx: usize,
    seg: &hls::Segment,
) -> Result<Vec<u8>> {
    let start = seg.byterange.start.unwrap_or(0);
    let end = start + seg.byterange.len.saturating_sub(1);
    let mut raw = fetch_range_with_retry(&option.file_url, start, end)
        .with_context(|| format!("下载第 {idx} 个分片失败"))?;

    match state {
        StreamDecryptState::Clear => {
            let valid = trimmed_mp4_len(&raw);
            raw.truncate(valid);
            Ok(raw)
        }
        StreamDecryptState::FairPlay {
            trex,
            track_id,
            per_track,
            prefetch,
        } => {
            let source = hls::fairplay_key_source(seg);
            if source != hls::FairPlayKeySource::Clear {
                let key = match source {
                    hls::FairPlayKeySource::Prefetch => prefetch.as_ref().unwrap_or(per_track),
                    hls::FairPlayKeySource::PerTrack => per_track,
                    hls::FairPlayKeySource::Clear => unreachable!(),
                };
                am_media::decrypt_fragment_fairplay(&mut raw, &key.bytes, &key.iv, trex, *track_id)
                    .map_err(|e| anyhow!("FairPlay 解密第 {idx} 个分片失败：{e}"))?;
            }
            let valid = trimmed_mp4_len(&raw);
            raw.truncate(valid);
            Ok(raw)
        }
        StreamDecryptState::Cenc {
            trex,
            track_id,
            key,
        } => {
            if seg.encryption == hls::SegmentEncryption::Clear {
                let valid = trimmed_mp4_len(&raw);
                raw.truncate(valid);
                return Ok(raw);
            }
            let aligned = am_media::aligned_fragment_run(&raw)
                .ok_or_else(|| anyhow!("第 {idx} 个 CENC 分片不含完整 moof 盒子"))?;
            let offset = aligned.as_ptr() as usize - raw.as_ptr() as usize;
            let aligned_len = aligned.len();
            let fragment = &mut raw[offset..offset + aligned_len];
            am_media::decrypt_fragment_cenc(fragment, key, trex, *track_id)
                .map_err(|e| anyhow!("CENC 解密第 {idx} 个分片失败：{e}"))?;
            let valid = trimmed_mp4_len(fragment);
            Ok(fragment[..valid].to_vec())
        }
    }
}

fn bootstrap_hls_stream(
    option: &PlaybackOption,
    keys: TrackKeys,
    cancel: &CancellationToken,
) -> Result<BootstrappedHls> {
    let media = &option.media;
    let init_br = media
        .init_byterange
        .ok_or_else(|| anyhow!("HLS 媒体清单缺少 init 字节范围"))?;
    let init_start = init_br.start.unwrap_or(0);
    let init_end = init_start + init_br.len.saturating_sub(1);

    anyhow::ensure!(!cancel.is_cancelled(), "音源准备已取消");

    let init_raw = fetch_range_with_retry(&option.file_url, init_start, init_end)
        .context("下载 init 段失败")?;

    let (init_clear, state) = match am_media::rewrite_init_segment(&init_raw) {
        Ok(clear) => {
            let state = match (option.decrypt, keys) {
                (
                    DecryptKind::FairPlay,
                    TrackKeys::FairPlay {
                        per_track,
                        prefetch,
                    },
                ) => {
                    let (trex, track_id, _) = am_media::init_stream_context(&init_raw)
                        .map_err(|e| anyhow!("解析 FairPlay init 上下文失败：{e}"))?;
                    StreamDecryptState::FairPlay {
                        trex,
                        track_id,
                        per_track,
                        prefetch,
                    }
                }
                (DecryptKind::Cenc, TrackKeys::Cenc { key }) => {
                    let (trex, track_id) = am_media::init_stream_context_cenc(&init_raw)
                        .map_err(|e| anyhow!("解析 CENC init 上下文失败：{e}"))?;
                    StreamDecryptState::Cenc {
                        trex,
                        track_id,
                        key,
                    }
                }
                _ => bail!("解密方案与密钥类型不匹配"),
            };
            (clear, state)
        }
        Err(am_media::MediaError::NotEncrypted) => (init_raw, StreamDecryptState::Clear),
        Err(e) => bail!("重写 init 段失败：{e}"),
    };

    anyhow::ensure!(!cancel.is_cancelled(), "音源准备已取消");

    let (first_segment, remaining_start) = if let Some(first) = media.segments.first() {
        let seg0 = decrypt_one_segment(option, &state, 0, first)?;
        (seg0, 1)
    } else {
        (Vec::new(), 0)
    };

    Ok(BootstrappedHls {
        init_clear,
        first_segment,
        remaining_start,
        state,
    })
}

/// 顺序拉取并解密剩余 HLS 字节范围分片，实时推送至流通道。
fn pump_remaining_segments(
    option: &PlaybackOption,
    state: &StreamDecryptState,
    start_idx: usize,
    tx: &mpsc::Sender<io::Result<Bytes>>,
    cancel: &CancellationToken,
) -> Result<()> {
    for (idx, seg) in option.media.segments.iter().enumerate().skip(start_idx) {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let clear = decrypt_one_segment(option, state, idx, seg)?;
        if !clear.is_empty() && tx.blocking_send(Ok(Bytes::from(clear))).is_err() {
            return Ok(());
        }
    }
    Ok(())
}

struct ChannelByteSource {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    cancel: CancellationToken,
}

impl Stream for ChannelByteSource {
    type Item = io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.cancel.is_cancelled() {
            return Poll::Ready(None);
        }
        self.rx.poll_recv(cx)
    }
}

impl SourceStream for ChannelByteSource {
    type Params = ();
    type StreamCreationError = Infallible;

    async fn create(_params: Self::Params) -> std::result::Result<Self, Self::StreamCreationError> {
        unreachable!("ChannelByteSource is passed via StreamDownload::from_stream")
    }

    fn content_length(&self) -> Option<u64> {
        None
    }

    async fn seek_range(
        &mut self,
        _start: u64,
        _end: Option<u64>,
    ) -> std::result::Result<(), io::Error> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "HLS 解密流按顺序写入缓存，seek 由本地缓存文件承载",
        ))
    }

    async fn reconnect(&mut self, _current_position: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "HLS 解密流不支持断开重连",
        ))
    }

    fn supports_seek(&self) -> bool {
        false
    }

    async fn on_finish(&mut self, result: io::Result<()>, _outcome: StreamOutcome) -> io::Result<()> {
        result
    }
}

struct FileCacheStorage {
    temp_path: PathBuf,
    final_path: PathBuf,
    key: String,
    cache: AudioCache,
    pump_finished: Arc<AtomicBool>,
}

struct FileCacheReader {
    file: File,
}

impl Read for FileCacheReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl Seek for FileCacheReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

struct FileCacheWriter {
    file: File,
    temp_path: PathBuf,
    final_path: PathBuf,
    key: String,
    cache: AudioCache,
    pump_finished: Arc<AtomicBool>,
    written_bytes: u64,
}

impl Write for FileCacheWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.written_bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for FileCacheWriter {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

impl Drop for FileCacheWriter {
    fn drop(&mut self) {
        let _ = self.file.flush();
        if self.pump_finished.load(Ordering::Acquire)
            && self.written_bytes > 0
            && fs::rename(&self.temp_path, &self.final_path).is_ok()
        {
            self.cache
                .record_completed_sync(self.key.clone(), self.written_bytes);
            return;
        }
        let _ = fs::remove_file(&self.temp_path);
    }
}

impl StorageProvider for FileCacheStorage {
    type Reader = FileCacheReader;
    type Writer = FileCacheWriter;

    fn into_reader_writer(
        self,
        _content_length: Option<u64>,
    ) -> io::Result<(Self::Reader, Self::Writer)> {
        let writer_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&self.temp_path)?;
        let reader_file = File::open(&self.temp_path)?;
        Ok((
            FileCacheReader { file: reader_file },
            FileCacheWriter {
                file: writer_file,
                temp_path: self.temp_path,
                final_path: self.final_path,
                key: self.key,
                cache: self.cache,
                pump_finished: self.pump_finished,
                written_bytes: 0,
            },
        ))
    }
}

fn load_index(root: &Path) -> PersistedIndex {
    let path = root.join(CACHE_INDEX_FILE);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_index(root: &Path, index: &PersistedIndex) -> Result<()> {
    let tmp = root.join("index.json.tmp");
    let final_path = root.join(CACHE_INDEX_FILE);
    let data = serde_json::to_vec(index)?;
    fs::write(&tmp, data)?;
    fs::rename(tmp, final_path)?;
    Ok(())
}

fn scan_disk_entries(root: &Path) -> Result<HashMap<String, CacheIndexEntry>> {
    let mut entries = HashMap::new();
    for entry in fs::read_dir(root)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".part") {
            let _ = fs::remove_file(&path);
            continue;
        }
        let Some(key) = name.strip_suffix(".m4a") else {
            continue;
        };
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_file() || meta.len() == 0 {
            let _ = fs::remove_file(&path);
            continue;
        }
        let accessed = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or_else(now_secs);
        entries.insert(
            key.to_owned(),
            CacheIndexEntry {
                size_bytes: meta.len(),
                last_accessed_secs: accessed,
            },
        );
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trimmed_mp4_len_drops_partial_trailing_box() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&12u32.to_be_bytes());
        buf.extend_from_slice(b"ftyp1234");
        buf.extend_from_slice(&20u32.to_be_bytes());
        buf.extend_from_slice(b"moof"); // truncated box (claims 20 bytes, only 8 present)
        assert_eq!(trimmed_mp4_len(&buf), 12);
    }

    #[test]
    fn sanitize_filename_and_download_paths_handle_special_chars() {
        assert_eq!(sanitize_filename("メインテーマ/眠る"), "メインテーマ／眠る");
        assert_eq!(
            sanitize_filename("魔法使いの夜 オリジナルサウンドトラック"),
            "魔法使いの夜 オリジナルサウンドトラック"
        );
        assert_eq!(sanitize_filename("  ...  "), "untitled");

        let ost_track = Track {
            song_id: Some(1),
            singer_id: None,
            song_type: 0,
            mid: "1".into(),
            media_mid: None,
            audio_traits: vec![],
            title: "星が瞬くこんな夜に".into(),
            artists: "supercell".into(),
            artist_details: vec![],
            album: "魔法使いの夜 オリジナルサウンドトラック".into(),
            album_artist: "深澤秀行".into(),
            album_mid: String::new(),
            disc_number: None,
            track_number: None,
            cover_url: None,
            duration_seconds: 240,
        };
        let base = Path::new("/tmp/Lycoris");
        // 即使单曲艺人是 supercell，目录仍归入整张专辑的专辑艺人“深澤秀行”下，且空格不转下划线。
        let nested = track_download_path(
            base,
            DownloadPathStyle::ArtistAlbumNested,
            None,
            None,
            &ost_track,
        );
        assert_eq!(
            nested,
            PathBuf::from(
                "/tmp/Lycoris/深澤秀行/魔法使いの夜 オリジナルサウンドトラック/星が瞬くこんな夜に.m4a"
            )
        );
        let flat = track_download_path(
            base,
            DownloadPathStyle::ArtistAlbumFlat,
            None,
            None,
            &ost_track,
        );
        assert_eq!(
            flat,
            PathBuf::from(
                "/tmp/Lycoris/深澤秀行 - 魔法使いの夜 オリジナルサウンドトラック/星が瞬くこんな夜に.m4a"
            )
        );

        let mut no_album_meta = ost_track.clone();
        no_album_meta.album.clear();
        no_album_meta.album_artist.clear();
        let overridden = track_download_path(
            base,
            DownloadPathStyle::ArtistAlbumNested,
            Some("深澤秀行"),
            Some("魔法使いの夜 オリジナルサウンドトラック"),
            &no_album_meta,
        );
        assert_eq!(
            overridden,
            PathBuf::from(
                "/tmp/Lycoris/深澤秀行/魔法使いの夜 オリジナルサウンドトラック/星が瞬くこんな夜に.m4a"
            )
        );

        let flac_with_opts = track_download_path_with_options(
            base,
            DownloadPathOptions {
                style: DownloadPathStyle::ArtistAlbumNested,
                format: DownloadFormat::Flac,
                include_track_number: true,
                disc_subfolder: true,
            },
            None,
            None,
            &ost_track,
            Some(7),
            Some(2),
            Some(3),
        );
        assert_eq!(
            flac_with_opts,
            PathBuf::from(
                "/tmp/Lycoris/深澤秀行/魔法使いの夜 オリジナルサウンドトラック/Disc 2/07 - 星が瞬くこんな夜に.flac"
            )
        );
    }

    #[tokio::test]
    async fn cache_hit_and_invalidate_round_trip() -> Result<()> {
        let root = std::env::temp_dir().join(format!("lycoris-cache-{}", rand::random::<u64>()));
        let cache = AudioCache::with_root(root.clone())?;
        let track = Track {
            song_id: Some(123),
            singer_id: None,
            song_type: 0,
            mid: "123".into(),
            media_mid: None,
            audio_traits: vec!["lossless".into()],
            title: "Test".into(),
            artists: "Artist".into(),
            artist_details: vec![],
            album: "Album".into(),
            album_artist: "Artist".into(),
            album_mid: String::new(),
            disc_number: None,
            track_number: None,
            cover_url: None,
            duration_seconds: 10,
        };
        let cancel = CancellationToken::new();
        assert!(
            cache
                .prepare_cached(&track, Quality::Lossless, &cancel)
                .await?
                .is_none()
        );
        let key = track_cache_key(&track, Quality::Lossless);
        fs::write(cache.entry_path(&key), b"fake-m4a-data")?;
        let hit = cache
            .prepare_cached(&track, Quality::Lossless, &cancel)
            .await?;
        assert!(hit.is_some());
        cache.invalidate(&key, &cancel).await?;
        assert!(
            cache
                .prepare_cached(&track, Quality::Lossless, &cancel)
                .await?
                .is_none()
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }
}
