//! 音乐下载任务队列、进度跟踪与“下载任务”管理界面。

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

#[cfg(not(test))]
use directories::ProjectDirs;
use gpui::{prelude::*, *};
use gpui_component::{
    ActiveTheme as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    scroll::ScrollableElement as _,
    spinner::Spinner,
    tab::{Tab, TabBar},
    v_flex,
};
use lycoris_api::{Quality, Track, UserPlaylistId};
use lycoris_audio::{
    DownloadFormat, DownloadPathStyle, DownloadPhase, DownloadProgress, DownloadProgressCallback,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::browser::BrowserView;
use super::settings::SettingsTab;
use super::{home_content_width, page_horizontal_padding, page_top_padding, section_header};
use crate::design::{ButtonLabel as _, TEXT_BASE, TEXT_SM, TEXT_XS, text_scale};
use crate::http::cached_image_source;
use crate::icons::{MediaIcon, media_icon_hsla};
use crate::runtime::RUNTIME;

const MAX_PERSISTED_DOWNLOADS: usize = 500;

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PersistedDownloadRecord {
    track: Track,
    desired_quality: Quality,
    path_style: DownloadPathStyle,
    #[serde(default)]
    format: DownloadFormat,
    path: PathBuf,
    quality: Quality,
    size_bytes: u64,
    #[serde(default)]
    reused_existing: bool,
}

#[cfg(not(test))]
fn persisted_downloads_path() -> Option<PathBuf> {
    ProjectDirs::from("dev", "lycoris", "Lycoris")
        .map(|dirs| dirs.data_local_dir().join("downloads.json"))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum DownloadFilterTab {
    #[default]
    All,
    Active,
    Completed,
    Failed,
}

impl DownloadFilterTab {
    const ALL: [Self; 4] = [Self::All, Self::Active, Self::Completed, Self::Failed];

    fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Active => "进行中",
            Self::Completed => "已完成",
            Self::Failed => "失败 / 已取消",
        }
    }

    fn matches(self, status: &DownloadTaskStatus) -> bool {
        match self {
            Self::All => true,
            Self::Active => status.is_active(),
            Self::Completed => matches!(status, DownloadTaskStatus::Completed { .. }),
            Self::Failed => matches!(
                status,
                DownloadTaskStatus::Failed(_) | DownloadTaskStatus::Cancelled
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum DownloadTaskStatus {
    Queued,
    Downloading,
    Completed {
        path: PathBuf,
        quality: Quality,
        size_bytes: u64,
        reused_existing: bool,
    },
    Failed(String),
    Cancelled,
}

impl DownloadTaskStatus {
    pub(super) fn is_active(&self) -> bool {
        matches!(self, Self::Queued | Self::Downloading)
    }

    pub(super) fn is_finished(&self) -> bool {
        !self.is_active()
    }
}

pub(super) struct DownloadTask {
    pub(super) id: u64,
    pub(super) track: Track,
    pub(super) desired_quality: Quality,
    pub(super) path_style: DownloadPathStyle,
    pub(super) format: DownloadFormat,
    pub(super) album_artist_override: Option<String>,
    pub(super) fallback_album: Option<String>,
    pub(super) batch_label: Option<String>,
    pub(super) batch_playlist_id: Option<UserPlaylistId>,
    pub(super) status: DownloadTaskStatus,
    pub(super) progress: DownloadProgress,
    pub(super) cancel: CancellationToken,
}

#[derive(Default)]
pub(super) struct DownloadsState {
    pub(super) tasks: Vec<DownloadTask>,
    next_id: u64,
    pub(super) active_tab: DownloadFilterTab,
    pub(super) scroll_handle: ScrollHandle,
}

impl DownloadsState {
    pub(super) fn active_count(&self) -> usize {
        self.tasks.iter().filter(|t| t.status.is_active()).count()
    }

    pub(super) fn running_count(&self) -> usize {
        self.tasks
            .iter()
            .filter(|t| matches!(t.status, DownloadTaskStatus::Downloading))
            .count()
    }

    pub(super) fn completed_count(&self) -> usize {
        self.tasks
            .iter()
            .filter(|t| matches!(t.status, DownloadTaskStatus::Completed { .. }))
            .count()
    }

    pub(super) fn failed_count(&self) -> usize {
        self.tasks
            .iter()
            .filter(|t| {
                matches!(
                    t.status,
                    DownloadTaskStatus::Failed(_) | DownloadTaskStatus::Cancelled
                )
            })
            .count()
    }

    pub(super) fn is_track_active(&self, mid: &str) -> bool {
        self.tasks
            .iter()
            .any(|t| t.track.mid == mid && t.status.is_active())
    }

    /// 返回指定歌单/专辑当前仍在进行中的批量下载进度 `(已结束数, 总数)`。
    pub(super) fn active_batch_progress(
        &self,
        playlist_id: &UserPlaylistId,
    ) -> Option<(usize, usize)> {
        let mut total = 0usize;
        let mut active = 0usize;
        for task in &self.tasks {
            if task.batch_playlist_id.as_ref() == Some(playlist_id) {
                total += 1;
                if task.status.is_active() {
                    active += 1;
                }
            }
        }
        (active > 0).then(|| (total.saturating_sub(active), total))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_task(
        &mut self,
        track: Track,
        desired_quality: Quality,
        path_style: DownloadPathStyle,
        format: DownloadFormat,
        album_artist_override: Option<String>,
        fallback_album: Option<String>,
        batch_label: Option<String>,
        batch_playlist_id: Option<UserPlaylistId>,
    ) -> u64 {
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        self.tasks.push(DownloadTask {
            id,
            track,
            desired_quality,
            path_style,
            format,
            album_artist_override,
            fallback_album,
            batch_label,
            batch_playlist_id,
            status: DownloadTaskStatus::Queued,
            progress: DownloadProgress::default(),
            cancel: CancellationToken::new(),
        });
        id
    }

    pub(super) fn cancel_all(&mut self) {
        for task in &mut self.tasks {
            if task.status.is_active() {
                task.cancel.cancel();
                task.status = DownloadTaskStatus::Cancelled;
            }
        }
    }

    pub(super) fn clear_finished(&mut self) {
        self.tasks.retain(|task| task.status.is_active());
    }

    #[cfg(not(test))]
    pub(super) fn load_persisted() -> Self {
        let mut state = Self::default();
        if let Some(path) = persisted_downloads_path() {
            state.load_persisted_from(&path);
        }
        state
    }

    fn load_persisted_from(&mut self, path: &Path) {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(records) = serde_json::from_str::<Vec<PersistedDownloadRecord>>(&raw) else {
            return;
        };
        for record in records.into_iter().take(MAX_PERSISTED_DOWNLOADS) {
            if !record.path.is_file() {
                continue;
            }
            self.next_id = self.next_id.wrapping_add(1);
            let id = self.next_id;
            let inferred_format = if record
                .path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("flac"))
            {
                DownloadFormat::Flac
            } else {
                record.format
            };
            self.tasks.push(DownloadTask {
                id,
                track: record.track,
                desired_quality: record.desired_quality,
                path_style: record.path_style,
                format: inferred_format,
                album_artist_override: None,
                fallback_album: None,
                batch_label: None,
                batch_playlist_id: None,
                status: DownloadTaskStatus::Completed {
                    path: record.path,
                    quality: record.quality,
                    size_bytes: record.size_bytes,
                    reused_existing: record.reused_existing,
                },
                progress: DownloadProgress {
                    phase: DownloadPhase::Downloading,
                    completed_segments: 1,
                    total_segments: 1,
                    bytes_written: record.size_bytes,
                },
                cancel: CancellationToken::new(),
            });
        }
    }

    pub(super) fn save_persisted(&self) {
        #[cfg(not(test))]
        if let Some(path) = persisted_downloads_path() {
            self.save_persisted_to(&path);
        }
    }

    fn save_persisted_to(&self, path: &Path) {
        let mut records = Vec::new();
        for task in &self.tasks {
            if let DownloadTaskStatus::Completed {
                path: file_path,
                quality,
                size_bytes,
                reused_existing,
            } = &task.status
            {
                records.push(PersistedDownloadRecord {
                    track: task.track.clone(),
                    desired_quality: task.desired_quality,
                    path_style: task.path_style,
                    format: task.format,
                    path: file_path.clone(),
                    quality: *quality,
                    size_bytes: *size_bytes,
                    reused_existing: *reused_existing,
                });
            }
        }
        if records.len() > MAX_PERSISTED_DOWNLOADS {
            let drain = records.len() - MAX_PERSISTED_DOWNLOADS;
            records.drain(0..drain);
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_vec_pretty(&records) {
            let tmp = path.with_extension("json.tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }
}

pub(super) fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn display_relative_path(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

fn open_path_in_file_manager(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let mut cmd = Command::new("open");
    #[cfg(target_os = "windows")]
    let mut cmd = Command::new("explorer");
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    let mut cmd = Command::new("xdg-open");

    cmd.arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
}

impl BrowserView {
    pub(super) fn download_single_track(&mut self, track: Track, cx: &mut Context<Self>) {
        if track.mid.is_empty() {
            self.notify_error(format!("曲目“{}”缺少 Apple Music ID，无法下载", track.title), cx);
            return;
        }
        if self.downloads.is_track_active(&track.mid) {
            self.notify_info(format!("“{}”已在下载队列中", track.title), cx);
            return;
        }
        if self.account.read(cx).credential.is_none() {
            self.notify_error("请先登录 Apple Music", cx);
            return;
        }
        if self.protocol_client.is_none() {
            self.notify_error("Apple Music 客户端不可用", cx);
            return;
        }
        if self.playback.read(cx).audio_cache.is_none() {
            self.notify_error("音频缓存不可用，无法下载", cx);
            return;
        }
        let (desired_quality, path_style, format) = {
            let settings = &self.preferences.read(cx).settings;
            (
                settings.playback_quality,
                settings.download_path_style,
                settings.download_format,
            )
        };
        let title = track.title.clone();
        let album_artist_override = (!track.album_artist.trim().is_empty())
            .then(|| track.album_artist.clone());
        self.downloads.push_task(
            track,
            desired_quality,
            path_style,
            format,
            album_artist_override,
            None,
            None,
            None,
        );
        self.notify_info(
            format!(
                "已加入下载任务：“{title}”（{} · {}）",
                desired_quality.label(),
                format.short_label()
            ),
            cx,
        );
        self.pump_download_queue(cx);
        cx.notify();
    }

    pub(super) fn toggle_playlist_download(&mut self, cx: &mut Context<Self>) {
        let Some(playlist) = self.playlist.selected.clone() else {
            return;
        };
        if self.downloads.active_batch_progress(&playlist.id).is_some() {
            let mut cancelled = 0usize;
            for task in &mut self.downloads.tasks {
                if task.batch_playlist_id.as_ref() == Some(&playlist.id) && task.status.is_active()
                {
                    task.cancel.cancel();
                    task.status = DownloadTaskStatus::Cancelled;
                    cancelled += 1;
                }
            }
            if cancelled > 0 {
                self.notify_info(
                    format!("已取消“{}”的 {cancelled} 个下载任务", playlist.title),
                    cx,
                );
            }
            self.pump_download_queue(cx);
            cx.notify();
            return;
        }

        let tracks: Vec<Track> = self
            .track_table
            .read(cx)
            .delegate()
            .tracks()
            .iter()
            .map(|t| t.as_ref().clone())
            .collect();
        if tracks.is_empty() {
            self.notify_error("当前列表暂无可下载曲目", cx);
            return;
        }
        if self.account.read(cx).credential.is_none() {
            self.notify_error("请先登录 Apple Music", cx);
            return;
        }
        if self.protocol_client.is_none() {
            self.notify_error("Apple Music 客户端不可用", cx);
            return;
        }
        if self.playback.read(cx).audio_cache.is_none() {
            self.notify_error("音频缓存不可用，无法下载", cx);
            return;
        }

        let (desired_quality, path_style, format) = {
            let settings = &self.preferences.read(cx).settings;
            (
                settings.playback_quality,
                settings.download_path_style,
                settings.download_format,
            )
        };
        let collection_name = playlist.title.clone();
        let playlist_id = playlist.id.clone();

        // 清理该歌单之前已结束的批量标记，让按钮计数准确反映本轮下载。
        for task in &mut self.downloads.tasks {
            if task.batch_playlist_id.as_ref() == Some(&playlist_id) && task.status.is_finished() {
                task.batch_playlist_id = None;
            }
        }

        let is_album = matches!(playlist_id, UserPlaylistId::Album { .. });
        let album_artist_override = (is_album && !playlist.owner.trim().is_empty())
            .then(|| playlist.owner.clone());
        let fallback_album = is_album.then(|| collection_name.clone());

        let mut added = 0usize;
        for track in tracks {
            if track.mid.is_empty() || self.downloads.is_track_active(&track.mid) {
                continue;
            }
            let effective_album_artist = album_artist_override.clone().or_else(|| {
                (!track.album_artist.trim().is_empty()).then(|| track.album_artist.clone())
            });
            self.downloads.push_task(
                track,
                desired_quality,
                path_style,
                format,
                effective_album_artist,
                fallback_album.clone(),
                Some(collection_name.clone()),
                Some(playlist_id.clone()),
            );
            added += 1;
        }

        if added == 0 {
            self.notify_info(format!("“{collection_name}”中的曲目均已在下载队列中"), cx);
            return;
        }
        self.notify_info(
            format!(
                "已将“{collection_name}”的 {added} 首曲目加入下载任务（{} · {}）",
                desired_quality.label(),
                format.short_label()
            ),
            cx,
        );
        self.pump_download_queue(cx);
        cx.notify();
    }

    pub(super) fn pump_download_queue(&mut self, cx: &mut Context<Self>) {
        let Some(credential) = self.account.read(cx).credential.clone() else {
            return;
        };
        let Some(client) = self.protocol_client.clone() else {
            return;
        };
        let Some(audio_cache) = self.playback.read(cx).audio_cache.clone() else {
            return;
        };

        let (max_concurrency, dest_dir, download_options) = {
            let settings = &self.preferences.read(cx).settings;
            (
                settings.download_concurrency.clamp(1, 4),
                settings.effective_download_dir(),
                settings.download_options(),
            )
        };

        while self.downloads.running_count() < max_concurrency {
            let Some(task) = self
                .downloads
                .tasks
                .iter_mut()
                .find(|t| matches!(t.status, DownloadTaskStatus::Queued))
            else {
                break;
            };
            task.status = DownloadTaskStatus::Downloading;
            task.progress = DownloadProgress::default();
            let task_id = task.id;
            let track = task.track.clone();
            let desired_quality = task.desired_quality;
            let mut task_options = download_options;
            task_options.path.style = task.path_style;
            task_options.path.format = task.format;
            let album_artist_override = task.album_artist_override.clone();
            let fallback_album = task.fallback_album.clone();
            let cancel = task.cancel.clone();
            let worker_dest_dir = dest_dir.clone();

            let (progress_tx, mut progress_rx) = mpsc::channel::<DownloadProgress>(4);
            let on_progress: DownloadProgressCallback = Arc::new(move |progress| {
                let _ = progress_tx.try_send(progress);
            });

            let worker_cache = audio_cache.clone();
            let worker_client = client.clone();
            let worker_credential = credential.clone();
            let worker_cancel = cancel.clone();
            let worker = RUNTIME.spawn(async move {
                lycoris_audio::download_track_with_options(
                    &worker_cache,
                    &worker_client,
                    &worker_credential,
                    &track,
                    desired_quality,
                    &worker_dest_dir,
                    task_options,
                    album_artist_override.as_deref(),
                    fallback_album.as_deref(),
                    Some(on_progress),
                    &worker_cancel,
                )
                .await
            });

            cx.spawn(async move |this, cx| {
                while let Some(progress) = progress_rx.recv().await {
                    let _ = this.update(cx, |this, cx| {
                        if let Some(item) = this.downloads.tasks.iter_mut().find(|t| t.id == task_id)
                            && matches!(item.status, DownloadTaskStatus::Downloading)
                        {
                            item.progress = progress;
                            cx.notify();
                        }
                    });
                }

                let Ok(result) = worker.await else {
                    return;
                };
                let _ = this.update(cx, |this, cx| {
                    let mut single_toast: Option<(bool, String)> = None;
                    let mut finished_batch: Option<UserPlaylistId> = None;

                    if let Some(item) = this.downloads.tasks.iter_mut().find(|t| t.id == task_id) {
                        let is_batch = item.batch_playlist_id.is_some();
                        if !matches!(item.status, DownloadTaskStatus::Cancelled) {
                            match result {
                                Ok(done) => {
                                    item.progress = DownloadProgress {
                                        phase: item.progress.phase,
                                        completed_segments: item.progress.total_segments.max(1),
                                        total_segments: item.progress.total_segments.max(1),
                                        bytes_written: done.size_bytes,
                                    };
                                    if !is_batch {
                                        let prefix = if done.reused_existing {
                                            "本地已存在"
                                        } else {
                                            "下载完成"
                                        };
                                        single_toast = Some((
                                            true,
                                            format!(
                                                "{prefix}（{}）：{}",
                                                done.quality.badge_label(),
                                                done.path.display()
                                            ),
                                        ));
                                    }
                                    item.status = DownloadTaskStatus::Completed {
                                        path: done.path,
                                        quality: done.quality,
                                        size_bytes: done.size_bytes,
                                        reused_existing: done.reused_existing,
                                    };
                                }
                                Err(_) if cancel.is_cancelled() => {
                                    item.status = DownloadTaskStatus::Cancelled;
                                }
                                Err(error) => {
                                    let message = format!("{error:#}");
                                    if !is_batch {
                                        single_toast = Some((
                                            false,
                                            format!("下载“{}”失败：{message}", item.track.title),
                                        ));
                                    }
                                    item.status = DownloadTaskStatus::Failed(message);
                                }
                            }
                        }
                        if let Some(batch_id) = item.batch_playlist_id.clone() {
                            finished_batch = Some(batch_id);
                        }
                    }

                    if let Some((ok, message)) = single_toast {
                        if ok {
                            this.notify_success(message, cx);
                        } else {
                            this.notify_error(message, cx);
                        }
                    }

                    if let Some(batch_id) = finished_batch
                        && this.downloads.active_batch_progress(&batch_id).is_none()
                    {
                        let mut succeeded = 0usize;
                        let mut failed = 0usize;
                        let mut label = String::new();
                        for task in &this.downloads.tasks {
                            if task.batch_playlist_id.as_ref() == Some(&batch_id) {
                                if label.is_empty()
                                    && let Some(name) = task
                                        .batch_label
                                        .as_ref()
                                        .or(task.fallback_album.as_ref())
                                {
                                    label = name.clone();
                                }
                                match task.status {
                                    DownloadTaskStatus::Completed { .. } => succeeded += 1,
                                    DownloadTaskStatus::Failed(_) => failed += 1,
                                    _ => {}
                                }
                            }
                        }
                        if succeeded > 0 || failed > 0 {
                            let name = if label.is_empty() {
                                "歌单".to_owned()
                            } else {
                                label
                            };
                            if failed == 0 {
                                this.notify_success(
                                    format!("“{name}”全部 {succeeded} 首下载完成"),
                                    cx,
                                );
                            } else {
                                this.notify_info(
                                    format!("“{name}”下载完成：成功 {succeeded} 首，失败 {failed} 首"),
                                    cx,
                                );
                            }
                        }
                    }

                    this.downloads.save_persisted();
                    this.pump_download_queue(cx);
                    cx.notify();
                });
            })
            .detach();
        }
    }

    pub(super) fn cancel_download_task(&mut self, task_id: u64, cx: &mut Context<Self>) {
        if let Some(task) = self.downloads.tasks.iter_mut().find(|t| t.id == task_id)
            && task.status.is_active()
        {
            task.cancel.cancel();
            task.status = DownloadTaskStatus::Cancelled;
            self.pump_download_queue(cx);
            cx.notify();
        }
    }

    pub(super) fn retry_download_task(&mut self, task_id: u64, cx: &mut Context<Self>) {
        let (desired_quality, path_style, format) = {
            let settings = &self.preferences.read(cx).settings;
            (
                settings.playback_quality,
                settings.download_path_style,
                settings.download_format,
            )
        };
        if let Some(task) = self.downloads.tasks.iter_mut().find(|t| t.id == task_id)
            && matches!(
                task.status,
                DownloadTaskStatus::Failed(_) | DownloadTaskStatus::Cancelled
            )
        {
            task.desired_quality = desired_quality;
            task.path_style = path_style;
            task.format = format;
            task.progress = DownloadProgress::default();
            task.cancel = CancellationToken::new();
            task.status = DownloadTaskStatus::Queued;
            self.pump_download_queue(cx);
            cx.notify();
        }
    }

    pub(super) fn retry_all_failed_downloads(&mut self, cx: &mut Context<Self>) {
        let (desired_quality, path_style, format) = {
            let settings = &self.preferences.read(cx).settings;
            (
                settings.playback_quality,
                settings.download_path_style,
                settings.download_format,
            )
        };
        let mut retried = 0usize;
        for task in &mut self.downloads.tasks {
            if matches!(
                task.status,
                DownloadTaskStatus::Failed(_) | DownloadTaskStatus::Cancelled
            ) {
                task.desired_quality = desired_quality;
                task.path_style = path_style;
                task.format = format;
                task.progress = DownloadProgress::default();
                task.cancel = CancellationToken::new();
                task.status = DownloadTaskStatus::Queued;
                retried += 1;
            }
        }
        if retried > 0 {
            self.notify_info(format!("已重新加入 {retried} 个下载任务"), cx);
            self.pump_download_queue(cx);
            cx.notify();
        }
    }

    pub(super) fn remove_download_task(&mut self, task_id: u64, cx: &mut Context<Self>) {
        if let Some(pos) = self.downloads.tasks.iter().position(|t| t.id == task_id) {
            if self.downloads.tasks[pos].status.is_active() {
                self.downloads.tasks[pos].cancel.cancel();
            }
            self.downloads.tasks.remove(pos);
            self.downloads.save_persisted();
            self.pump_download_queue(cx);
            cx.notify();
        }
    }

    pub(super) fn clear_finished_downloads(&mut self, cx: &mut Context<Self>) {
        self.downloads.clear_finished();
        self.downloads.save_persisted();
        cx.notify();
    }

    pub(super) fn cancel_all_active_downloads(&mut self, cx: &mut Context<Self>) {
        let active = self.downloads.active_count();
        if active == 0 {
            return;
        }
        self.downloads.cancel_all();
        self.notify_info(format!("已取消 {active} 个进行中的下载任务"), cx);
        cx.notify();
    }

    fn open_download_folder(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        let dir = if path.is_file() {
            path.parent().map(Path::to_path_buf).unwrap_or(path)
        } else {
            path
        };
        if !dir.exists()
            && let Err(error) = std::fs::create_dir_all(&dir)
        {
            self.notify_error(format!("无法创建目录 {}：{error}", dir.display()), cx);
            return;
        }
        if let Err(error) = open_path_in_file_manager(&dir) {
            self.notify_error(format!("无法打开目录 {}：{error}", dir.display()), cx);
        }
    }

    pub(super) fn render_downloads(
        &mut self,
        compact: bool,
        narrow: bool,
        scale_factor: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = cx.theme().clone();
        let scale = text_scale(cx);
        let (root_dir, path_style, download_format) = {
            let settings = &self.preferences.read(cx).settings;
            (
                settings.effective_download_dir(),
                settings.download_path_style,
                settings.download_format,
            )
        };

        let total_count = self.downloads.tasks.len();
        let active_count = self.downloads.active_count();
        let completed_count = self.downloads.completed_count();
        let failed_count = self.downloads.failed_count();
        let finished_count = completed_count + failed_count;
        let current_tab = self.downloads.active_tab;

        let tab_counts = [total_count, active_count, completed_count, failed_count];

        let mut header_actions = h_flex().gap_2().items_center().flex_wrap();
        if failed_count > 0 {
            header_actions = header_actions.child(
                Button::new("downloads-retry-all")
                    .outline()
                    .h(px(34.))
                    .px_3()
                    .sized_label("全部重试", TEXT_SM * scale.body)
                    .on_click(cx.listener(|this, _, _, cx| this.retry_all_failed_downloads(cx))),
            );
        }
        if active_count > 0 {
            header_actions = header_actions.child(
                Button::new("downloads-cancel-all")
                    .outline()
                    .h(px(34.))
                    .px_3()
                    .sized_label("全部取消", TEXT_SM * scale.body)
                    .on_click(cx.listener(|this, _, _, cx| this.cancel_all_active_downloads(cx))),
            );
        }
        if finished_count > 0 {
            header_actions = header_actions.child(
                Button::new("downloads-clear-finished")
                    .ghost()
                    .h(px(34.))
                    .px_3()
                    .sized_label("清除已结束", TEXT_SM * scale.body)
                    .on_click(cx.listener(|this, _, _, cx| this.clear_finished_downloads(cx))),
            );
        }
        let open_root_dir = root_dir.clone();
        header_actions = header_actions.child(
            Button::new("downloads-open-root")
                .outline()
                .h(px(34.))
                .px_3()
                .child(
                    h_flex()
                        .gap_1p5()
                        .items_center()
                        .text_size(TEXT_SM * scale.body)
                        .child(media_icon_hsla(
                            MediaIcon::Folder,
                            theme.secondary_foreground,
                            px(15.),
                        ))
                        .child("打开下载目录"),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.open_download_folder(open_root_dir.clone(), cx)
                })),
        );

        let info_bar = h_flex()
            .w_full()
            .justify_between()
            .items_center()
            .gap_3()
            .px_4()
            .py_2p5()
            .rounded(px(12.))
            .bg(theme.sidebar.opacity(0.65))
            .border_1()
            .border_color(theme.border.opacity(0.6))
            .child(
                h_flex()
                    .min_w_0()
                    .flex_1()
                    .gap_2()
                    .items_center()
                    .text_size(TEXT_XS * scale.small)
                    .text_color(theme.muted_foreground)
                    .child(media_icon_hsla(
                        MediaIcon::Download,
                        theme.primary,
                        px(15.),
                    ))
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .child(format!(
                                "保存位置：{} · 格式：{} · 目录规则：{}",
                                root_dir.display(),
                                download_format.short_label(),
                                path_style.label()
                            )),
                    ),
            )
            .child(
                Button::new("downloads-open-settings")
                    .ghost()
                    .h(px(28.))
                    .px_2()
                    .flex_shrink_0()
                    .sized_label("更改目录规则", TEXT_XS * scale.small)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.show_settings_tab(SettingsTab::Playback, window, cx)
                    })),
            );

        // 最新任务排在最前面，方便用户一眼看到刚刚触发的下载。
        let visible_rows: Vec<AnyElement> = self
            .downloads
            .tasks
            .iter()
            .rev()
            .filter(|task| current_tab.matches(&task.status))
            .map(|task| self.render_download_row(task, &root_dir, scale_factor, cx))
            .collect();

        let body: AnyElement = if visible_rows.is_empty() {
            let empty_title = match current_tab {
                DownloadFilterTab::All => "暂无下载任务",
                DownloadFilterTab::Active => "当前没有进行中的下载任务",
                DownloadFilterTab::Completed => "暂无已完成的下载",
                DownloadFilterTab::Failed => "暂无失败或已取消的任务",
            };
            let empty_desc = match current_tab {
                DownloadFilterTab::All => {
                    "在歌曲列表、歌单/专辑详情页或底部播放栏点击下载按钮，即可在此查看实时进度。"
                }
                _ => "切换其他标签页可查看全部下载记录。",
            };
            v_flex()
                .w_full()
                .py(px(72.))
                .items_center()
                .justify_center()
                .gap_3()
                .child(
                    div()
                        .size(px(52.))
                        .rounded(px(16.))
                        .bg(theme.muted)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(media_icon_hsla(
                            MediaIcon::Download,
                            theme.muted_foreground,
                            px(24.),
                        )),
                )
                .child(
                    div()
                        .text_size(TEXT_BASE * scale.body)
                        .font_medium()
                        .text_color(theme.foreground)
                        .child(empty_title),
                )
                .child(
                    div()
                        .max_w(px(420.))
                        .text_center()
                        .text_size(TEXT_SM * scale.small)
                        .text_color(theme.muted_foreground)
                        .child(empty_desc),
                )
                .into_any_element()
        } else {
            v_flex()
                .w_full()
                .gap_2p5()
                .pb_8()
                .children(visible_rows)
                .into_any_element()
        };

        v_flex()
            .size_full()
            .min_h_0()
            .debug_selector(|| "downloads-page".into())
            .child(
                h_flex()
                    .w_full()
                    .justify_center()
                    .px(page_horizontal_padding(narrow))
                    .pt(page_top_padding(narrow))
                    .child(
                        v_flex()
                            .w_full()
                            .max_w(home_content_width(compact, narrow))
                            .gap_4()
                            .px_2()
                            .child(section_header("下载任务", narrow, cx).child(header_actions))
                            .child(info_bar)
                            .child(
                                TabBar::new("download-tabs")
                                    .underline()
                                    .selected_index(current_tab as usize)
                                    .children(DownloadFilterTab::ALL.into_iter().enumerate().map(
                                        |(idx, tab)| {
                                            let count = tab_counts[idx];
                                            let label = if count > 0 {
                                                format!("{} ({count})", tab.label())
                                            } else {
                                                tab.label().to_owned()
                                            };
                                            Tab::new()
                                                .aria_label(tab.label())
                                                .child(
                                                    div()
                                                        .text_size(TEXT_SM * scale.body)
                                                        .child(label),
                                                )
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.downloads.active_tab = tab;
                                                    this.downloads
                                                        .scroll_handle
                                                        .set_offset(point(px(0.), px(0.)));
                                                    cx.notify();
                                                }))
                                        },
                                    )),
                            ),
                    ),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("downloads-scroll")
                            .size_full()
                            .track_scroll(&self.downloads.scroll_handle)
                            .overflow_y_scroll()
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_start()
                                    .justify_center()
                                    .px(page_horizontal_padding(narrow))
                                    .pt_4()
                                    .child(
                                        v_flex()
                                            .w_full()
                                            .max_w(home_content_width(compact, narrow))
                                            .px_2()
                                            .child(body),
                                    ),
                            )
                            .map(|area| {
                                gpui_base::ScrollBounce::new(
                                    ("downloads-wheel", current_tab as usize),
                                    &self.downloads.scroll_handle,
                                    area,
                                )
                                .enabled(false)
                            }),
                    )
                    .vertical_scrollbar(&self.downloads.scroll_handle),
            )
            .into_any_element()
    }

    fn render_download_row(
        &self,
        task: &DownloadTask,
        root_dir: &Path,
        scale_factor: f32,
        cx: &Context<Self>,
    ) -> AnyElement {
        let theme = cx.theme().clone();
        let scale = text_scale(cx);
        let task_id = task.id;
        let cover_size = px(48.);

        let cover: AnyElement = match task.track.cover_url.clone() {
            Some(url) => img(cached_image_source(url, cover_size, scale_factor))
                .size(cover_size)
                .flex_shrink_0()
                .rounded(px(9.))
                .object_fit(ObjectFit::Cover)
                .into_any_element(),
            None => div()
                .size(cover_size)
                .flex_shrink_0()
                .rounded(px(9.))
                .bg(theme.muted)
                .flex()
                .items_center()
                .justify_center()
                .child(media_icon_hsla(
                    MediaIcon::Music,
                    theme.muted_foreground,
                    px(18.),
                ))
                .into_any_element(),
        };

        let quality_label = match &task.status {
            DownloadTaskStatus::Completed { quality, .. } => quality.badge_label(),
            _ => task.desired_quality.badge_label(),
        };

        let (status_text, status_color, progress_fraction) = match &task.status {
            DownloadTaskStatus::Queued => (
                "排队等待中…".to_owned(),
                theme.muted_foreground,
                Some(0.0f32),
            ),
            DownloadTaskStatus::Downloading => {
                let frac = task.progress.fraction();
                let detail = match task.progress.phase {
                    DownloadPhase::Downloading => {
                        if task.progress.total_segments > 0 {
                            let pct = (frac * 100.0).round() as u32;
                            format!(
                                "下载解密中 {pct}% · {}",
                                format_bytes(task.progress.bytes_written)
                            )
                        } else {
                            "正在解析音源与密钥…".to_owned()
                        }
                    }
                    DownloadPhase::TranscodingFlac => {
                        if task.progress.bytes_written > 0 {
                            let pct = (frac * 100.0).round() as u32;
                            format!(
                                "正在转换为 FLAC {pct}% · {}",
                                format_bytes(task.progress.bytes_written)
                            )
                        } else {
                            "正在准备 FLAC 编码与元数据…".to_owned()
                        }
                    }
                };
                (detail, theme.primary, Some(frac))
            }
            DownloadTaskStatus::Completed {
                path,
                size_bytes,
                reused_existing,
                ..
            } => {
                let rel = display_relative_path(path, root_dir);
                let tag = if *reused_existing {
                    "本地已存在"
                } else {
                    "已完成"
                };
                (
                    format!("{tag} · {} · {rel}", format_bytes(*size_bytes)),
                    theme.muted_foreground,
                    None,
                )
            }
            DownloadTaskStatus::Failed(err) => (format!("失败：{err}"), theme.danger, None),
            DownloadTaskStatus::Cancelled => ("已取消".to_owned(), theme.muted_foreground, None),
        };

        let album_track = (!task.track.album.trim().is_empty()
            || !task.track.album_mid.trim().is_empty())
        .then(|| task.track.clone());
        let artist_text = if task.track.artists.trim().is_empty() {
            "未知艺人".to_owned()
        } else {
            task.track.artists.clone()
        };

        let mut actions = h_flex().gap_1p5().items_center().flex_shrink_0();
        match &task.status {
            DownloadTaskStatus::Queued | DownloadTaskStatus::Downloading => {
                if matches!(task.status, DownloadTaskStatus::Downloading) {
                    actions = actions.child(
                        div().pr_1().child(
                            Spinner::new()
                                .with_size(px(15.))
                                .color(theme.primary),
                        ),
                    );
                }
                actions = actions.child(
                    Button::new(("download-cancel", task_id))
                        .ghost()
                        .h(px(32.))
                        .px_2p5()
                        .sized_label("取消", TEXT_XS * scale.small)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.cancel_download_task(task_id, cx)
                        })),
                );
            }
            DownloadTaskStatus::Completed { path, quality, .. } => {
                let open_path = path.clone();
                let play_path = path.clone();
                let play_track = task.track.clone();
                let play_quality = *quality;
                actions = actions
                    .child(
                        Button::new(("download-play-offline", task_id))
                            .primary()
                            .h(px(32.))
                            .px_2p5()
                            .tooltip("离线播放本地已下载文件")
                            .child(
                                h_flex()
                                    .gap_1()
                                    .items_center()
                                    .text_size(TEXT_XS * scale.small)
                                    .text_color(theme.primary_foreground)
                                    .child(media_icon_hsla(
                                        MediaIcon::Play,
                                        theme.primary_foreground,
                                        px(13.),
                                    ))
                                    .child("播放"),
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.playback.update(cx, |playback, cx| {
                                    playback.play_local_file(
                                        play_track.clone(),
                                        play_path.clone(),
                                        play_quality,
                                        cx,
                                    );
                                });
                            })),
                    )
                    .child(
                        Button::new(("download-open-dir", task_id))
                            .outline()
                            .h(px(32.))
                            .px_2p5()
                            .sized_label("打开目录", TEXT_XS * scale.small)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_download_folder(open_path.clone(), cx)
                            })),
                    )
                    .child(
                        Button::new(("download-remove", task_id))
                            .ghost()
                            .h(px(32.))
                            .px_2()
                            .sized_label("移除", TEXT_XS * scale.small)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.remove_download_task(task_id, cx)
                            })),
                    );
            }
            DownloadTaskStatus::Failed(_) | DownloadTaskStatus::Cancelled => {
                actions = actions
                    .child(
                        Button::new(("download-retry", task_id))
                            .outline()
                            .h(px(32.))
                            .px_2p5()
                            .sized_label("重试", TEXT_XS * scale.small)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.retry_download_task(task_id, cx)
                            })),
                    )
                    .child(
                        Button::new(("download-remove", task_id))
                            .ghost()
                            .h(px(32.))
                            .px_2()
                            .sized_label("移除", TEXT_XS * scale.small)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.remove_download_task(task_id, cx)
                            })),
                    );
            }
        }

        let subtitle = h_flex()
            .min_w_0()
            .gap_1()
            .text_size(TEXT_XS * scale.small)
            .text_color(theme.secondary_foreground)
            .child(div().truncate().child(artist_text))
            .when_some(album_track, |this, track| {
                let album_label = if track.album.trim().is_empty() {
                    "查看专辑".to_owned()
                } else {
                    track.album.clone()
                };
                let hover_color = theme.primary;
                this.child(div().text_color(theme.muted_foreground).child("·"))
                    .child(
                        div()
                            .id(("download-task-album", task_id))
                            .min_w_0()
                            .truncate()
                            .cursor_pointer()
                            .hover(move |style| style.text_color(hover_color))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.open_track_album(track.clone(), window, cx)
                            }))
                            .child(album_label),
                    )
            });

        h_flex()
            .id(("download-task-row", task_id))
            .debug_selector(move || format!("download-task-row-{task_id}"))
            .w_full()
            .gap_3()
            .px_3p5()
            .py_3()
            .rounded(px(12.))
            .bg(theme.sidebar.opacity(0.55))
            .border_1()
            .border_color(theme.border.opacity(0.55))
            .items_center()
            .child(cover)
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_1()
                    .child(
                        h_flex()
                            .min_w_0()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(TEXT_BASE * scale.body)
                                    .font_medium()
                                    .text_color(theme.foreground)
                                    .child(task.track.title.clone()),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .px_1p5()
                                    .py(px(1.))
                                    .rounded(px(6.))
                                    .bg(theme.muted)
                                    .text_size(TEXT_XS * scale.small)
                                    .text_color(theme.secondary_foreground)
                                    .child(quality_label),
                            )
                            .when(task.format == DownloadFormat::Flac, |this| {
                                this.child(
                                    div()
                                        .flex_shrink_0()
                                        .px_1p5()
                                        .py(px(1.))
                                        .rounded(px(6.))
                                        .bg(theme.primary.opacity(0.16))
                                        .text_size(TEXT_XS * scale.small)
                                        .text_color(theme.primary)
                                        .child("FLAC"),
                                )
                            }),
                    )
                    .child(subtitle)
                    .when_some(progress_fraction, |this, fraction| {
                        this.child(
                            div()
                                .w_full()
                                .h(px(4.))
                                .mt(px(2.))
                                .rounded(px(999.))
                                .bg(theme.muted)
                                .overflow_hidden()
                                .child(
                                    div()
                                        .h_full()
                                        .w(relative(fraction.clamp(0.0, 1.0)))
                                        .rounded(px(999.))
                                        .bg(theme.primary),
                                ),
                        )
                    })
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(TEXT_XS * scale.small)
                            .text_color(status_color)
                            .child(status_text),
                    ),
            )
            .child(actions)
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use lycoris_api::{Quality, Track};
    use lycoris_audio::{DownloadFormat, DownloadPathStyle};

    use super::{DownloadTaskStatus, DownloadsState};

    #[test]
    fn persisted_download_history_restores_existing_files_and_skips_missing() {
        let dir = std::env::temp_dir().join(format!(
            "lycoris-downloads-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let existing_file = dir.join("song.m4a");
        std::fs::write(&existing_file, b"audio").unwrap();
        let missing_file = dir.join("deleted.m4a");
        let _ = std::fs::remove_file(&missing_file);
        let json_path = dir.join("downloads.json");

        let make_track = |mid: &str, title: &str| Track {
            song_id: Some(1),
            singer_id: None,
            song_type: 0,
            mid: mid.to_owned(),
            media_mid: None,
            audio_traits: vec![],
            title: title.to_owned(),
            artists: "Artist".to_owned(),
            artist_details: vec![],
            album: "Album".to_owned(),
            album_artist: "Artist".to_owned(),
            album_mid: String::new(),
            disc_number: None,
            track_number: None,
            cover_url: None,
            duration_seconds: 180,
        };

        let mut state = DownloadsState::default();
        let id1 = state.push_task(
            make_track("m1", "Keep Me"),
            Quality::Lossless,
            DownloadPathStyle::ArtistAlbumNested,
            DownloadFormat::Flac,
            None,
            None,
            None,
            None,
        );
        state.tasks.iter_mut().find(|t| t.id == id1).unwrap().status =
            DownloadTaskStatus::Completed {
                path: existing_file.clone(),
                quality: Quality::Lossless,
                size_bytes: 5,
                reused_existing: false,
            };
        let id2 = state.push_task(
            make_track("m2", "Missing"),
            Quality::Aac,
            DownloadPathStyle::ArtistAlbumFlat,
            DownloadFormat::M4a,
            None,
            None,
            None,
            None,
        );
        state.tasks.iter_mut().find(|t| t.id == id2).unwrap().status =
            DownloadTaskStatus::Completed {
                path: missing_file,
                quality: Quality::Aac,
                size_bytes: 10,
                reused_existing: false,
            };

        state.save_persisted_to(&json_path);

        let mut restored = DownloadsState::default();
        restored.load_persisted_from(&json_path);
        assert_eq!(restored.tasks.len(), 1);
        assert_eq!(restored.tasks[0].track.mid, "m1");
        assert!(matches!(
            &restored.tasks[0].status,
            DownloadTaskStatus::Completed { path, quality: Quality::Lossless, .. }
                if path == &existing_file
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
