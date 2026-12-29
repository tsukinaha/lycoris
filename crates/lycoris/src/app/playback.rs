//! 音源任务调度和播放控制；队列组成在 queue，外部状态同步在 playback_sync。

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use gpui::{Context, Entity, EventEmitter};
use lycoris_api::{
    CredentialSession, PlayActivityEventKind, PlayActivityReport, PlayEndReason, PlaylistPage,
    ProtocolClient, Quality, Track, UserPlaylistId,
};
use lycoris_audio::{
    AudioCache, AudioPlayer, PlaybackLoadEvent, PlaybackLocation, PreparedPlayback,
    prepare_playback,
};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::runtime::RUNTIME;
use crate::settings::{
    AppSettings, PersistedPlayback, PersistedQueueContinuation, RepeatMode,
};

use super::account::Account;
use super::lyrics_loading::LyricsCache;
use super::navigation::SharedPlaylistResource;
#[cfg(target_os = "linux")]
use super::playback_sync::{duration_micros, mpris_track_id};
use super::playlists::PlaylistPageKey;
use super::preferences::Preferences;
use super::queue::PlaybackQueue;
use crate::singleflight::SingleFlight;
#[cfg(target_os = "linux")]
use crate::{inhibit::InhibitHandle, mpris::MprisHandle};

const TRACK_PRESENTATION_TIMEOUT: Duration = Duration::from_millis(450);
const PRELOAD_MIN_ELAPSED: Duration = Duration::from_secs(5);
const PRELOAD_REMAINING_THRESHOLD: Duration = Duration::from_secs(25);
const PRELOAD_READY_TTL: Duration = Duration::from_secs(10 * 60);
const GAPLESS_ARM_REMAINING: Duration = Duration::from_secs(6);
const GAPLESS_MIN_DURATION: Duration = Duration::from_secs(10);
const PLAY_HISTORY_START_THRESHOLD: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum SleepTimer {
    #[default]
    Off,
    EndOfTrack,
    Until(Instant),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SleepTimerChoice {
    Off,
    EndOfTrack,
    Minutes(u64),
}

pub(super) struct QueuedGapless {
    pub(super) track_index: usize,
    pub(super) location: PlaybackLocation,
    pub(super) available_qualities: Vec<Quality>,
}

struct PlayHistorySession {
    client: ProtocolClient,
    credential: CredentialSession,
    track: Track,
    container: Option<UserPlaylistId>,
    persistent_id: String,
    start_position: Duration,
    last_position: Duration,
    started_reported: bool,
    ended_reported: bool,
}

type PreparedPlaybackResult = anyhow::Result<(PreparedPlayback, PlaybackLocation, Vec<Quality>)>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PreloadKey {
    pub(super) track_mid: String,
    pub(super) quality: Quality,
}

pub(super) struct PreloadedPlayback {
    pub(super) playback: PreparedPlayback,
    pub(super) location: PlaybackLocation,
    pub(super) available_qualities: Vec<Quality>,
    pub(super) prepared_at: Instant,
}

enum PreloadEntry {
    InFlight {
        key: PreloadKey,
        generation: u64,
        cancel: CancellationToken,
        adopter: Option<oneshot::Sender<PreparedPlaybackResult>>,
    },
    Ready {
        key: PreloadKey,
        prepared: PreloadedPlayback,
    },
    Failed {
        key: PreloadKey,
    },
}

enum PreloadClaim {
    Ready(PreloadedPlayback),
    Adopted {
        rx: oneshot::Receiver<PreparedPlaybackResult>,
        cancel: CancellationToken,
    },
    Miss,
}

#[derive(Default)]
pub(super) struct TrackPreload {
    generation: u64,
    entry: Option<PreloadEntry>,
}

impl TrackPreload {
    pub(super) fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if let Some(PreloadEntry::InFlight { cancel, .. }) = self.entry.take() {
            cancel.cancel();
        }
    }

    pub(super) fn reconcile(&mut self, target: Option<&PreloadKey>, now: Instant) {
        let keep = match (&self.entry, target) {
            (Some(PreloadEntry::InFlight { key, .. }), Some(target)) => key == target,
            (Some(PreloadEntry::Ready { key, prepared }), Some(target)) => {
                key == target && now.saturating_duration_since(prepared.prepared_at) < PRELOAD_READY_TTL
            }
            (Some(PreloadEntry::Failed { key }), Some(target)) => key == target,
            _ => false,
        };
        if !keep && self.entry.is_some() {
            self.invalidate();
        }
    }

    pub(super) fn needs_start(&self, target: &PreloadKey, now: Instant) -> bool {
        match &self.entry {
            None => true,
            Some(PreloadEntry::InFlight { key, .. }) | Some(PreloadEntry::Failed { key }) => {
                key != target
            }
            Some(PreloadEntry::Ready { key, prepared }) => {
                key != target
                    || now.saturating_duration_since(prepared.prepared_at) >= PRELOAD_READY_TTL
            }
        }
    }

    pub(super) fn begin(&mut self, key: PreloadKey) -> (u64, CancellationToken) {
        self.invalidate();
        let generation = self.generation;
        let cancel = CancellationToken::new();
        self.entry = Some(PreloadEntry::InFlight {
            key,
            generation,
            cancel: cancel.clone(),
            adopter: None,
        });
        (generation, cancel)
    }

    pub(super) fn finish(
        &mut self,
        generation: u64,
        result: PreparedPlaybackResult,
        now: Instant,
    ) {
        let matches = matches!(
            &self.entry,
            Some(PreloadEntry::InFlight { generation: current, .. }) if *current == generation
        );
        if !matches {
            return;
        }
        let Some(PreloadEntry::InFlight { key, adopter, .. }) = self.entry.take() else {
            return;
        };
        if let Some(tx) = adopter {
            let _ = tx.send(result);
            return;
        }
        match result {
            Ok((playback, location, available_qualities)) => {
                self.entry = Some(PreloadEntry::Ready {
                    key,
                    prepared: PreloadedPlayback {
                        playback,
                        location,
                        available_qualities,
                        prepared_at: now,
                    },
                });
            }
            Err(_) => {
                // 预加载失败保持静默，记录 key 避免同一首歌在 tick 中反复重刷接口。
                self.entry = Some(PreloadEntry::Failed { key });
            }
        }
    }

    fn take_ready(&mut self, target: &PreloadKey, now: Instant) -> Option<PreloadedPlayback> {
        match &self.entry {
            Some(PreloadEntry::Ready { key, prepared })
                if key == target
                    && now.saturating_duration_since(prepared.prepared_at) < PRELOAD_READY_TTL =>
            {
                let Some(PreloadEntry::Ready { prepared, .. }) = self.entry.take() else {
                    unreachable!()
                };
                Some(prepared)
            }
            _ => None,
        }
    }

    fn take_or_adopt(&mut self, target: &PreloadKey, now: Instant) -> PreloadClaim {
        match &mut self.entry {
            Some(PreloadEntry::Ready { key, prepared })
                if key == target
                    && now.saturating_duration_since(prepared.prepared_at) < PRELOAD_READY_TTL =>
            {
                let Some(PreloadEntry::Ready { prepared, .. }) = self.entry.take() else {
                    unreachable!()
                };
                PreloadClaim::Ready(prepared)
            }
            Some(PreloadEntry::InFlight {
                key,
                cancel,
                adopter,
                ..
            }) if key == target && adopter.is_none() => {
                let (tx, rx) = oneshot::channel();
                *adopter = Some(tx);
                PreloadClaim::Adopted {
                    rx,
                    cancel: cancel.clone(),
                }
            }
            _ => {
                self.invalidate();
                PreloadClaim::Miss
            }
        }
    }
}

pub(super) fn should_trigger_preload(position: Duration, duration: Option<Duration>) -> bool {
    if position >= PRELOAD_MIN_ELAPSED {
        return true;
    }
    duration.is_some_and(|total| {
        !total.is_zero() && total.saturating_sub(position) <= PRELOAD_REMAINING_THRESHOLD
    })
}

enum SourceEnd {
    Reload,
    Finish(PlayEndReason),
}

pub(crate) struct Playback {
    pub(super) state: PlaybackState,
    pub(super) account: Entity<Account>,
    pub(super) preferences: Entity<Preferences>,
    pub(super) lyrics: Entity<LyricsCache>,
    pub(super) audio_cache: Option<AudioCache>,
    audio_cache_maintenance: Option<JoinHandle<()>>,
    pub(super) protocol_client: Option<ProtocolClient>,
    pub(super) playlist_page_requests: SingleFlight<PlaylistPageKey, PlaylistPage>,
    pub(super) background_tick_wake: Option<mpsc::Sender<()>>,
    history_session: Option<PlayHistorySession>,
    #[cfg(target_os = "linux")]
    pub(super) mpris: Option<MprisHandle>,
    #[cfg(target_os = "linux")]
    pub(super) inhibit: Option<InhibitHandle>,
    #[cfg(target_os = "linux")]
    pub(super) last_mpris_position_sync: Instant,
}

pub(super) enum PlaybackEvent {
    TrackStarted {
        mid: String,
        duration: Duration,
        position: Duration,
        generation: u64,
    },
    #[cfg(target_os = "linux")]
    Stopped,
    PlayBrowsedTrack,
    CloseQualityMenu,
    QualityOptionsLoaded(Result<(), String>),
    #[cfg(target_os = "linux")]
    VolumeChanged(f32),
    PlaylistLoaded(SharedPlaylistResource),
    PlaylistPlayed(UserPlaylistId),
    Info(String),
    Error(String),
}

impl EventEmitter<PlaybackEvent> for Playback {}

impl Playback {
    pub(super) fn new(
        state: PlaybackState,
        account: Entity<Account>,
        preferences: Entity<Preferences>,
        lyrics: Entity<LyricsCache>,
        audio_cache: Option<AudioCache>,
        protocol_client: Option<ProtocolClient>,
        playlist_page_requests: SingleFlight<PlaylistPageKey, PlaylistPage>,
    ) -> Self {
        Self {
            state,
            account,
            preferences,
            lyrics,
            audio_cache,
            audio_cache_maintenance: None,
            protocol_client,
            playlist_page_requests,
            background_tick_wake: None,
            history_session: None,
            #[cfg(target_os = "linux")]
            mpris: None,
            #[cfg(target_os = "linux")]
            inhibit: None,
            #[cfg(target_os = "linux")]
            last_mpris_position_sync: Instant::now(),
        }
    }

    pub(super) fn start_audio_cache_maintenance(&mut self) {
        if let Some(task) = self.audio_cache_maintenance.take() {
            task.abort();
        }
        let Some(cache) = self.audio_cache.clone() else {
            return;
        };
        self.audio_cache_maintenance = Some(RUNTIME.spawn(async move {
            let _ = cache.maintain().await;
        }));
    }

    pub(super) fn finish_background_tasks(&mut self) {
        if let Some(task) = self.audio_cache_maintenance.take() {
            task.abort();
        }
    }

    // 退出账号先失效并停止设备，撤销凭据后才清空可见状态。
    pub(super) fn invalidate_session(&mut self) {
        self.state.queue_generation = self.state.queue_generation.wrapping_add(1);
        self.state.load.invalidate();
        self.state.preload.invalidate();
        self.state.gapless_queued = None;
        self.state.sleep_timer = SleepTimer::Off;
        self.cancel_history_sync();
        self.stop_source(SourceEnd::Finish(PlayEndReason::SelectedDifferentItem));
    }

    pub(super) fn clear_session(&mut self, cx: &mut Context<Self>) {
        self.state.queue = None;
        self.state.queue_play_pending = false;
        self.state.queue_version = self.state.queue_version.wrapping_add(1);
        self.state.recommendation_loading = false;
        self.state.waiting_for_recommendation = false;
        self.state.current_track = None;
        self.state.load.clear();
        self.state.preload.invalidate();
        self.state.started = false;
        self.wake_playback_tick();
        self.state.location = None;
        self.state.active_quality = self.preferences.read(cx).settings.playback_quality;
        self.state.available_qualities.clear();
        self.state.position = Duration::ZERO;
        self.clear_persisted_playback(cx);
        #[cfg(target_os = "linux")]
        {
            self.sync_mpris(false, cx);
            self.sync_inhibit();
        }
        cx.notify();
    }

    pub(super) fn notify_error(&self, message: impl Into<String>, cx: &mut Context<Self>) {
        cx.emit(PlaybackEvent::Error(message.into()));
    }

    pub(super) fn notify_info(&self, message: impl Into<String>, cx: &mut Context<Self>) {
        cx.emit(PlaybackEvent::Info(message.into()));
    }

    pub(super) fn set_sleep_timer(&mut self, choice: SleepTimerChoice, cx: &mut Context<Self>) {
        self.state.sleep_timer = match choice {
            SleepTimerChoice::Off => SleepTimer::Off,
            SleepTimerChoice::EndOfTrack => SleepTimer::EndOfTrack,
            SleepTimerChoice::Minutes(mins) => {
                SleepTimer::Until(Instant::now() + Duration::from_secs(mins * 60))
            }
        };
        if matches!(self.state.sleep_timer, SleepTimer::EndOfTrack) {
            self.state.gapless_queued = None;
        }
        let message = match choice {
            SleepTimerChoice::Off => "已关闭睡眠定时".to_owned(),
            SleepTimerChoice::EndOfTrack => "睡眠定时：当前歌曲播完后暂停".to_owned(),
            SleepTimerChoice::Minutes(mins) => format!("睡眠定时：{mins} 分钟后自动暂停"),
        };
        self.notify_info(message, cx);
        cx.notify();
    }

    pub(super) fn sleep_timer_label(&self) -> Option<String> {
        match self.state.sleep_timer {
            SleepTimer::Off => None,
            SleepTimer::EndOfTrack => Some("本曲".to_owned()),
            SleepTimer::Until(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let total_secs = remaining.as_secs();
                let mins = total_secs / 60;
                let secs = total_secs % 60;
                Some(format!("{mins:02}:{secs:02}"))
            }
        }
    }

    pub(super) fn switch_audio_device(
        &mut self,
        device_name: Option<&str>,
        cx: &mut Context<Self>,
    ) -> anyhow::Result<()> {
        let current_track = self.state.current_track;
        let current_pos = self.state.position;
        let was_playing = self
            .state
            .audio
            .as_deref()
            .is_some_and(AudioPlayer::is_playing);
        let active_quality = self.state.active_quality;
        let volume = self.preferences.read(cx).settings.volume;

        let new_player = AudioPlayer::with_device(device_name)?;
        new_player.set_volume(volume);

        self.stop_source(SourceEnd::Reload);
        self.state.gapless_queued = None;
        self.state.audio = Some(Arc::new(new_player));
        if let Some(index) = current_track {
            self.start_playback(index, current_pos, Some(active_quality), was_playing, cx);
        }
        cx.notify();
        Ok(())
    }

    pub(super) fn check_sleep_timer(&mut self, cx: &mut Context<Self>) -> bool {
        if let SleepTimer::Until(deadline) = self.state.sleep_timer
            && Instant::now() >= deadline
        {
            self.state.sleep_timer = SleepTimer::Off;
            if let Some(audio) = &self.state.audio
                && audio.is_playing()
            {
                audio.toggle();
            }
            self.wake_playback_tick();
            self.persist_current_playback(cx);
            #[cfg(target_os = "linux")]
            {
                self.sync_mpris(false, cx);
                self.sync_inhibit();
            }
            self.notify_info("睡眠定时已到，已自动暂停播放", cx);
            cx.notify();
            return true;
        }
        false
    }

    /// 曲目尾声自动把预加载完成的下一首无缝追加到 `rodio::Player`。
    pub(super) fn maybe_arm_gapless(&mut self, cx: &mut Context<Self>) {
        if self.state.gapless_queued.is_some()
            || self.state.load.track.is_some()
            || !self.state.started
            || matches!(self.state.sleep_timer, SleepTimer::EndOfTrack)
        {
            return;
        }
        let Some(audio) = &self.state.audio else {
            return;
        };
        if !audio.is_playing() || audio.queued_len() != 1 {
            return;
        }
        let Some(duration) = self.state.duration() else {
            return;
        };
        if duration < GAPLESS_MIN_DURATION
            || duration.saturating_sub(self.state.position) > GAPLESS_ARM_REMAINING
        {
            return;
        }
        let Some(next_idx) = self.state.next_track(true) else {
            return;
        };
        if Some(next_idx) == self.state.current_track {
            return;
        }
        let desired_quality = self.preferences.read(cx).settings.playback_quality;
        let Some(next_track) = self
            .state
            .queue
            .as_ref()
            .and_then(|q| q.tracks.get(next_idx))
            .cloned()
        else {
            return;
        };
        let key = PreloadKey {
            track_mid: next_track.mid.clone(),
            quality: desired_quality,
        };
        let Some(prepared) = self.state.preload.take_ready(&key, Instant::now()) else {
            return;
        };
        audio.append_gapless(prepared.playback);
        self.state.gapless_queued = Some(QueuedGapless {
            track_index: next_idx,
            location: prepared.location,
            available_qualities: prepared.available_qualities,
        });
    }

    /// 当 `rodio::Player` 已平滑切入预追加的下一首时，同步应用状态与歌词。
    pub(super) fn poll_gapless_transition(&mut self, cx: &mut Context<Self>) -> bool {
        if self.state.gapless_queued.is_none() || self.state.load.track.is_some() {
            return false;
        }
        let Some(audio) = self.state.audio.clone() else {
            return false;
        };
        if audio.queued_len() > 1 {
            return false;
        }
        let Some(queued) = self.state.gapless_queued.take() else {
            return false;
        };
        if audio.is_empty() {
            return false;
        }
        let Some(track) = self
            .state
            .queue
            .as_ref()
            .and_then(|q| q.tracks.get(queued.track_index))
            .cloned()
        else {
            return false;
        };

        self.flush_history_end(PlayEndReason::NaturalEnd);
        audio.complete_gapless_transition();
        self.state.current_track = Some(queued.track_index);
        self.state.active_quality = queued.location.quality;
        self.state.location = Some(queued.location);
        self.state.available_qualities = queued.available_qualities;
        self.state.position = Duration::ZERO;
        self.state.started = true;
        self.state.waiting_for_recommendation = false;

        if let (Some(client), Some(credential)) = (
            self.protocol_client.clone(),
            self.account.read(cx).credential.clone(),
        ) {
            let playback = cx.weak_entity();
            self.lyrics.update(cx, |lyrics, cx| {
                lyrics.ensure_track_lyrics(
                    client.clone(),
                    credential.clone(),
                    track.clone(),
                    false,
                    playback,
                    cx,
                );
            });
            self.history_session = Some(PlayHistorySession {
                client,
                credential,
                track: track.as_ref().clone(),
                container: self.state.queue.as_ref().map(|q| q.playlist_id.clone()),
                persistent_id: PlayActivityReport::new_persistent_id(),
                start_position: Duration::ZERO,
                last_position: Duration::ZERO,
                started_reported: false,
                ended_reported: false,
            });
        }

        let generation = self.state.load.invalidate();
        cx.emit(PlaybackEvent::TrackStarted {
            mid: track.mid.clone(),
            duration: Duration::from_secs(track.duration_seconds),
            position: Duration::ZERO,
            generation,
        });
        self.persist_current_playback(cx);
        #[cfg(target_os = "linux")]
        {
            self.sync_mpris(true, cx);
            self.sync_inhibit();
        }
        self.maybe_load_queue_recommendations(false, cx);
        cx.notify();
        true
    }
}

// 播放会话独立于当前浏览页和窗口控件；关闭窗口后仍由应用实体持有。
pub(super) struct PlaybackState {
    pub(super) audio: Option<Arc<AudioPlayer>>,
    pub(super) queue: Option<PlaybackQueue>,
    pub(super) queue_generation: u64,
    queue_play_pending: bool,
    // 队列歌曲或播放顺序变化时递增；播放队列面板据此按需同步，不在每次渲染时复制队列。
    pub(super) queue_version: u64,
    pub(super) snapshot_queue_version: Option<u64>,
    // loading 可在当前歌曲播放时预取；waiting 表示已到队尾，结果到达后需要续播。
    pub(super) recommendation_loading: bool,
    pub(super) waiting_for_recommendation: bool,
    // 属于播放队列，不是当前页面表格中的行号。
    pub(super) current_track: Option<usize>,
    pub(super) load: PlaybackLoad,
    pub(super) preload: TrackPreload,
    pub(super) gapless_queued: Option<QueuedGapless>,
    pub(super) sleep_timer: SleepTimer,
    // 表示音源已装入播放器；暂停时仍为 true，用于区分暂停与尚未开始/已经停止。
    pub(super) started: bool,
    pub(super) location: Option<PlaybackLocation>,
    // 记录回退后实际采用的音质；用户偏好保存在 settings.playback_quality。
    pub(super) active_quality: Quality,
    pub(super) available_qualities: Vec<Quality>,
    pub(super) position: Duration,
    pub(super) shuffle: bool,
    pub(super) repeat_mode: RepeatMode,
    pub(super) pending_restore: Option<PersistedPlayback>,
    pub(super) last_persisted_at: Instant,
}

impl PlaybackState {
    pub(super) fn new(audio: Option<Arc<AudioPlayer>>, settings: &AppSettings) -> Self {
        Self {
            audio,
            queue: None,
            queue_generation: 0,
            queue_play_pending: false,
            queue_version: 0,
            snapshot_queue_version: None,
            recommendation_loading: false,
            waiting_for_recommendation: false,
            current_track: None,
            load: PlaybackLoad::default(),
            preload: TrackPreload::default(),
            gapless_queued: None,
            sleep_timer: SleepTimer::Off,
            started: false,
            location: None,
            active_quality: settings.playback_quality,
            available_qualities: Vec::new(),
            position: Duration::ZERO,
            shuffle: settings.shuffle,
            repeat_mode: settings.repeat_mode,
            pending_restore: settings.current_playback.clone(),
            last_persisted_at: Instant::now(),
        }
    }

    pub(super) fn take_played_playlist(&mut self, elapsed: Duration) -> Option<UserPlaylistId> {
        if elapsed.is_zero() || !std::mem::take(&mut self.queue_play_pending) {
            return None;
        }
        let queue = self.queue.as_ref()?;
        (!queue.modified).then(|| queue.playlist_id.clone())
    }

    fn end_source(&mut self, _played: Duration, _end: SourceEnd) {
        self.started = false;
        self.gapless_queued = None;
    }

    pub(super) fn replace_queue(&mut self, queue: PlaybackQueue) -> u64 {
        // 队列补全与音源加载有不同的寿命；换队列不代替随后 start_playback 的音源失效。
        self.queue_generation = self.queue_generation.wrapping_add(1);
        self.recommendation_loading = false;
        self.waiting_for_recommendation = false;
        self.queue = Some(queue);
        self.queue_play_pending = true;
        self.queue_version = self.queue_version.wrapping_add(1);
        self.preload.invalidate();
        self.gapless_queued = None;
        self.queue_generation
    }

    pub(super) fn restore_queue(
        &mut self,
        restore: PersistedPlayback,
    ) -> Option<(usize, Duration)> {
        let index = restore
            .queue_tracks
            .iter()
            .position(|track| track.mid == restore.track_mid)?;
        let resume_at = restore.resume_position(restore.queue_tracks[index].duration_seconds);
        let shuffle_order = restore.queue_shuffle_order.filter(|order| {
            if order.len() != restore.queue_tracks.len() {
                return false;
            }
            let mut seen = vec![false; order.len()];
            for &index in order {
                if index >= seen.len() || seen[index] {
                    return false;
                }
                seen[index] = true;
            }
            true
        });
        let mut queue = PlaybackQueue {
            playlist_id: restore.playlist_id,
            tracks: restore.queue_tracks,
            modified: restore.queue_modified,
            continuation: restore.queue_continuation,
            shuffle_order,
        };
        queue.set_shuffle(self.shuffle, Some(index));
        self.pending_restore = None;
        self.replace_queue(queue);
        Some((index, resume_at))
    }

    pub(super) fn track(&self) -> Option<&Track> {
        self.track_arc().map(Arc::as_ref)
    }

    pub(super) fn track_arc(&self) -> Option<&Arc<Track>> {
        self.queue.as_ref()?.tracks.get(self.current_track?)
    }

    pub(super) fn playback_indices_in(
        &self,
        tracks: &[Arc<Track>],
    ) -> (Option<usize>, Option<usize>) {
        let Some(queue) = &self.queue else {
            return (None, None);
        };
        queue.playback_indices_in(
            tracks,
            self.current_track,
            self.load.track.map(|track| track.index),
        )
    }

    pub(super) fn set_shuffle(&mut self, enabled: bool) {
        self.shuffle = enabled;
        if let Some(queue) = &mut self.queue {
            let shuffled = queue.shuffle_order.is_some();
            queue.set_shuffle(enabled, self.current_track);
            if queue.shuffle_order.is_some() != shuffled {
                self.queue_version = self.queue_version.wrapping_add(1);
                self.preload.invalidate();
            }
        }
    }

    pub(super) fn preload_target(
        &self,
        desired_quality: Quality,
        automatic: bool,
    ) -> Option<(Arc<Track>, PreloadKey)> {
        let current_idx = self.current_track?;
        let next_idx = self.next_track(automatic)?;
        if next_idx == current_idx {
            return None;
        }
        let queue = self.queue.as_ref()?;
        let current = queue.tracks.get(current_idx)?;
        let next = queue.tracks.get(next_idx)?;
        if next.mid.is_empty() || next.mid == current.mid {
            return None;
        }
        let key = PreloadKey {
            track_mid: next.mid.clone(),
            quality: desired_quality,
        };
        Some((Arc::clone(next), key))
    }

    pub(super) fn reconcile_preload(&mut self, desired_quality: Quality, now: Instant) {
        let target = self
            .preload_target(desired_quality, true)
            .map(|(_, key)| key);
        self.preload.reconcile(target.as_ref(), now);
    }

    pub(super) fn next_track(&self, automatic: bool) -> Option<usize> {
        let index = self.current_track?;
        let queue = self.queue.as_ref()?;
        queue.tracks.get(index)?;
        if automatic && self.repeat_mode == RepeatMode::One {
            return Some(index);
        }
        let can_extend = queue
            .continuation
            .is_some_and(PersistedQueueContinuation::can_load_more);
        queue.adjacent_index(index, 1, self.repeat_mode == RepeatMode::All && !can_extend)
    }

    pub(super) fn previous_track(&self) -> Option<usize> {
        let index = self.current_track?;
        let queue = self.queue.as_ref()?;
        queue.tracks.get(index)?;
        if self.position >= Duration::from_secs(3) {
            return Some(index);
        }
        queue.adjacent_index(index, -1, self.repeat_mode == RepeatMode::All)
    }

    pub(super) fn duration(&self) -> Option<Duration> {
        self.track()
            .map(|track| Duration::from_secs(track.duration_seconds))
    }

    pub(super) fn is_advancing(&self) -> bool {
        self.started
            && self.load.track.is_none()
            && self.audio.as_deref().is_some_and(AudioPlayer::is_playing)
    }

    pub(super) fn snapshot_position_ms(&mut self) -> u64 {
        // 加载/停止时设备时钟可能仍属于上一音源；保存显式位置，不能用设备位置覆盖。
        if self.load.track.is_none()
            && self.started
            && let Some(audio) = &self.audio
        {
            self.position = audio.position();
        }
        self.position.as_millis().min(u64::MAX as u128) as u64
    }

    pub(super) fn snapshot(&mut self, account_id: u64) -> Option<PersistedPlayback> {
        let position_ms = self.snapshot_position_ms();
        let queue = self.queue.as_ref()?;
        let track = queue.tracks.get(self.current_track?)?;
        self.snapshot_queue_version = Some(self.queue_version);
        Some(PersistedPlayback {
            account_id,
            playlist_id: queue.playlist_id.clone(),
            track_mid: track.mid.clone(),
            position_ms,
            queue_tracks: queue.tracks.clone(),
            queue_modified: queue.modified,
            queue_continuation: queue.continuation,
            queue_shuffle_order: queue.shuffle_order.clone(),
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct LoadingTrack {
    // 属于播放队列，不是当前页面表格中的行号。
    pub(super) index: usize,
    // 加载中再次切换音质时沿用原来的播放意图，此时不能从已停止的音频设备推断。
    pub(super) autoplay: bool,
}

#[derive(Default)]
pub(super) struct PlaybackLoad {
    generation: u64,
    pub(super) cancel: CancellationToken,
    presentation: Option<(Instant, oneshot::Sender<()>)>,
    pub(super) track: Option<LoadingTrack>,
    pub(super) loading_qualities: bool,
}

impl PlaybackLoad {
    // 停止和退出需要先失效，再停止设备，最后清除加载标记。
    pub(super) fn invalidate(&mut self) -> u64 {
        std::mem::take(&mut self.cancel).cancel();
        self.loading_qualities = false;
        self.presentation = None;
        self.generation = self.generation.wrapping_add(1);
        self.generation
    }

    pub(super) fn is_current(&self, generation: u64) -> bool {
        self.generation == generation
    }

    pub(super) fn start(
        &mut self,
        index: usize,
        autoplay: bool,
        now: Instant,
    ) -> (u64, oneshot::Receiver<()>) {
        let generation = self.invalidate();
        self.track = Some(LoadingTrack { index, autoplay });
        let (ready, presented) = oneshot::channel();
        self.presentation = Some((now + TRACK_PRESENTATION_TIMEOUT, ready));
        (generation, presented)
    }

    pub(super) fn pending_presentation(&self) -> Option<(u64, Instant)> {
        self.presentation
            .as_ref()
            .map(|(deadline, _)| (self.generation, *deadline))
    }

    pub(super) fn present(&mut self, generation: u64) {
        if self.is_current(generation)
            && let Some((_, ready)) = self.presentation.take()
        {
            let _ = ready.send(());
        }
    }

    pub(super) fn clear(&mut self) {
        // 保留版本，不能用 Default 重置；重新登录后的新请求仍须排除退出前的结果。
        self.track = None;
    }
}

impl Playback {
    pub(super) fn cancel_history_sync(&mut self) {
        self.history_session = None;
    }

    pub(super) fn report_recent_play(&mut self, elapsed: Duration) {
        let Some(session) = self.history_session.as_mut() else {
            return;
        };
        session.last_position = self.state.position;
        if session.started_reported || elapsed < PLAY_HISTORY_START_THRESHOLD {
            return;
        }
        session.started_reported = true;
        let client = session.client.clone();
        let credential = session.credential.clone();
        let report = PlayActivityReport {
            track: session.track.clone(),
            container: session.container.clone(),
            persistent_id: session.persistent_id.clone(),
            start_position_ms: session.start_position.as_millis() as u64,
            kind: PlayActivityEventKind::Start,
        };
        drop(RUNTIME.spawn(async move {
            let _ = client.report_play_activity(&credential, report).await;
        }));
    }

    fn flush_history_end(&mut self, reason: PlayEndReason) {
        let Some(mut session) = self.history_session.take() else {
            return;
        };
        if !session.started_reported || session.ended_reported {
            return;
        }
        session.ended_reported = true;
        let end_position = if reason == PlayEndReason::NaturalEnd && session.track.duration_seconds > 0
        {
            Duration::from_secs(session.track.duration_seconds)
        } else {
            session.last_position.max(self.state.position)
        };
        let report = PlayActivityReport {
            track: session.track,
            container: session.container,
            persistent_id: session.persistent_id,
            start_position_ms: session.start_position.as_millis() as u64,
            kind: PlayActivityEventKind::End {
                end_position_ms: end_position.as_millis() as u64,
                reason,
            },
        };
        let client = session.client;
        let credential = session.credential;
        drop(RUNTIME.spawn(async move {
            let _ = client.report_play_activity(&credential, report).await;
        }));
    }

    fn stop_source(&mut self, end: SourceEnd) {
        let played = self
            .state
            .audio
            .as_deref()
            .map(AudioPlayer::stop)
            .unwrap_or_default();
        if let SourceEnd::Finish(reason) = end {
            self.flush_history_end(reason);
        }
        self.state.end_source(played, end);
    }

    pub(super) fn shutdown(&mut self) {
        self.state.load.invalidate();
        self.state.preload.invalidate();
        self.stop_source(SourceEnd::Finish(PlayEndReason::ExitedApplication));
        self.state.audio.take();
    }

    /// 在当前歌曲稳定播放时，静默预加载下一首歌的解密流、解码器与歌词。
    pub(super) fn maybe_preload_next(&mut self, cx: &mut Context<Self>) {
        if !self.state.is_advancing() {
            return;
        }
        self.preload_next(true, false, cx);
    }

    /// 悬停「下一首」按钮等显式意图时，立即启动下一首歌的后台音频预加载。
    pub(super) fn preload_next_now(&mut self, cx: &mut Context<Self>) {
        if self.state.load.track.is_some() || self.state.current_track.is_none() {
            return;
        }
        self.preload_next(false, true, cx);
    }

    fn preload_next(&mut self, automatic: bool, ignore_timing: bool, cx: &mut Context<Self>) {
        let desired_quality = self.preferences.read(cx).settings.playback_quality;
        let now = Instant::now();
        let target = self.state.preload_target(desired_quality, automatic);
        self.state
            .preload
            .reconcile(target.as_ref().map(|(_, key)| key), now);
        let Some((next_track, key)) = target else {
            return;
        };
        if (!ignore_timing && !should_trigger_preload(self.state.position, self.state.duration()))
            || !self.state.preload.needs_start(&key, now)
        {
            return;
        }
        let (Some(credential), Some(audio_cache), Some(client)) = (
            self.account.read(cx).credential.clone(),
            self.audio_cache.clone(),
            self.protocol_client.clone(),
        ) else {
            return;
        };

        // 同步静默预取下一首封面与歌词，切歌后即可秒出封面与逐字歌词。
        if let Some(url) = &next_track.cover_url {
            cx.fetch_asset::<crate::http::CachedImageFile>(url);
        }
        self.lyrics.update(cx, |lyrics, cx| {
            lyrics.prefetch_track_lyrics(client.clone(), credential.clone(), next_track.clone(), cx);
        });

        let device_channels = self
            .state
            .audio
            .as_deref()
            .map_or(2, AudioPlayer::output_channels);
        let (generation, cancel) = self.state.preload.begin(key);
        let task = RUNTIME.spawn(async move {
            let (tx, mut rx) = mpsc::channel(4);
            // 后台消费掉中间事件，避免 prepare_playback 在 send 时阻塞。
            let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
            let result = prepare_playback(
                &audio_cache,
                &client,
                &credential,
                &next_track,
                desired_quality,
                Duration::ZERO,
                device_channels,
                Arc::default(),
                &tx,
                &cancel,
            )
            .await;
            drop(tx);
            let _ = drain.await;
            result
        });

        cx.spawn(async move |this, cx| {
            let Ok(result) = task.await else {
                return;
            };
            let _ = this.update(cx, |this, _| {
                this.state.preload.finish(generation, result, Instant::now());
            });
        })
        .detach();
    }

    pub(super) fn start_playback(
        &mut self,
        index: usize,
        resume_at: Duration,
        reload_quality: Option<Quality>,
        autoplay: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(credential) = self.account.read(cx).credential.clone() else {
            self.notify_error("请先登录 Apple Music", cx);
            cx.notify();
            return;
        };
        let Some(track) = self
            .state
            .queue
            .as_ref()
            .and_then(|queue| queue.tracks.get(index))
            .cloned()
        else {
            return;
        };
        let Some(audio_cache) = self.audio_cache.clone() else {
            self.notify_error("音频缓存不可用，无法创建播放流", cx);
            cx.notify();
            return;
        };
        if self.state.audio.is_none() {
            self.notify_error("没有可用的音频输出设备", cx);
            cx.notify();
            return;
        }
        let Some(client) = self.protocol_client.clone() else {
            self.notify_error("Apple Music客户端不可用", cx);
            cx.notify();
            return;
        };

        let desired_quality = if let Some(quality) = reload_quality {
            self.stop_source(SourceEnd::Reload);
            quality
        } else {
            self.stop_source(SourceEnd::Finish(PlayEndReason::SelectedDifferentItem));
            self.preferences.read(cx).settings.playback_quality
        };
        let same_track = (self.state.current_track == Some(index)
            && self.state.load.track.is_some())
            || self
                .state
                .location
                .as_ref()
                .is_some_and(|location| location.track_mid == track.mid);
        if !same_track {
            self.state.available_qualities.clear();
            cx.emit(PlaybackEvent::CloseQualityMenu);
        }
        let reused_options = self
            .state
            .location
            .as_ref()
            .filter(|location| location.track_mid == track.mid)
            .map(|location| location.options.clone())
            .unwrap_or_default();

        let current_is_same_track = self
            .state
            .track()
            .is_some_and(|current| current.mid == track.mid);
        let playback = cx.weak_entity();
        self.lyrics.update(cx, |lyrics, cx| {
            lyrics.ensure_track_lyrics(
                client.clone(),
                credential.clone(),
                track.clone(),
                current_is_same_track,
                playback,
                cx,
            );
        });
        let (generation, presentation) =
            self.state
                .load
                .start(index, autoplay, cx.background_executor().now());
        self.state.current_track = Some(index);
        self.state.set_shuffle(self.state.shuffle);
        self.wake_playback_tick();
        self.state.position = resume_at;
        cx.emit(PlaybackEvent::TrackStarted {
            mid: track.mid.clone(),
            duration: Duration::from_secs(track.duration_seconds),
            position: resume_at,
            generation,
        });
        self.state.waiting_for_recommendation = false;
        self.persist_current_playback(cx);

        #[cfg(target_os = "linux")]
        self.sync_mpris(!same_track && !resume_at.is_zero(), cx);
        #[cfg(target_os = "linux")]
        self.sync_inhibit();
        cx.notify();
        self.maybe_load_queue_recommendations(false, cx);

        let track_title = track.title.clone();
        let history_track = track.as_ref().clone();
        let history_container = self.state.queue.as_ref().map(|q| q.playlist_id.clone());
        let history_client = client.clone();
        let history_credential = credential.clone();
        let (sender, mut receiver) = mpsc::channel(1);
        let cancel = self.state.load.cancel.clone();
        let preload_key = PreloadKey {
            track_mid: track.mid.clone(),
            quality: desired_quality,
        };
        let preload_claim = if resume_at.is_zero() {
            self.state.preload.take_or_adopt(&preload_key, Instant::now())
        } else {
            if !same_track {
                self.state.preload.invalidate();
            }
            PreloadClaim::Miss
        };

        match preload_claim {
            PreloadClaim::Ready(prepared) => {
                let _ = sender.try_send(PlaybackLoadEvent::Finished(Ok((
                    prepared.playback,
                    prepared.location,
                    prepared.available_qualities,
                ))));
            }
            PreloadClaim::Adopted {
                rx,
                cancel: preload_cancel,
            } => {
                drop(RUNTIME.spawn(async move {
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            preload_cancel.cancel();
                        }
                        received = rx => {
                            if !cancel.is_cancelled() {
                                let result = received.unwrap_or_else(|_| {
                                    Err(anyhow::anyhow!("下一首预加载任务意外中断"))
                                });
                                let _ = sender.send(PlaybackLoadEvent::Finished(result)).await;
                            }
                        }
                    }
                }));
            }
            PreloadClaim::Miss => {
                let device_channels = self
                    .state
                    .audio
                    .as_deref()
                    .map_or(2, AudioPlayer::output_channels);
                drop(RUNTIME.spawn(async move {
                    let result = prepare_playback(
                        &audio_cache,
                        &client,
                        &credential,
                        &track,
                        desired_quality,
                        resume_at,
                        device_channels,
                        reused_options,
                        &sender,
                        &cancel,
                    )
                    .await;
                    if !cancel.is_cancelled() {
                        let _ = sender.send(PlaybackLoadEvent::Finished(result)).await;
                    }
                }));
            }
        }

        cx.spawn(async move |this, cx| {
            let mut presentation = Some(presentation);
            while let Some(event) = receiver.recv().await {
                let finished = matches!(&event, PlaybackLoadEvent::Finished(_));
                if finished
                    && let Some(presented) = presentation.take()
                    && presented.await.is_err()
                {
                    break;
                }
                #[cfg(target_os = "linux")]
                let seeked = matches!(&event, PlaybackLoadEvent::Finished(Ok(_)));
                let _ = this.update(cx, |this, cx| {
                    // 切歌、切音质或停止后，旧任务仍可能发来结果；不能据此替换当前音源。
                    if !this.state.load.is_current(generation) {
                        return;
                    }
                    match event {
                        // 保留有界通道中的事件，以及下方的列表同步和界面通知。
                        PlaybackLoadEvent::ResolvingOptions => {}
                        PlaybackLoadEvent::Options(available_qualities) => {
                            this.state.available_qualities = available_qualities;
                        }
                        PlaybackLoadEvent::Finished(result) => {
                            this.state.load.clear();
                            let playback_result = match result {
                                Ok((playback, location, available_qualities)) => {
                                    let quality = location.quality;
                                    this.state.location = Some(location);
                                    this.state.active_quality = quality;
                                    this.state.available_qualities = available_qualities;
                                    this.state
                                        .audio
                                        .as_ref()
                                        .context("音频输出设备不可用")
                                        .and_then(|audio| audio.replace(playback, autoplay))
                                        .map_err(|error| {
                                            format!("播放歌曲“{}”失败：{error:#}", track_title)
                                        })
                                }
                                Err(error) => {
                                    Err(format!("获取歌曲“{}”失败：{error:#}", track_title))
                                }
                            };
                            match playback_result {
                                Ok(()) => {
                                    if let Some(audio) = &this.state.audio {
                                        audio.set_volume(this.preferences.read(cx).settings.volume);
                                    }
                                    this.state.started = true;
                                    if reload_quality.is_none() || this.history_session.is_none() {
                                        this.history_session = Some(PlayHistorySession {
                                            client: history_client.clone(),
                                            credential: history_credential.clone(),
                                            track: history_track.clone(),
                                            container: history_container.clone(),
                                            persistent_id: PlayActivityReport::new_persistent_id(),
                                            start_position: resume_at,
                                            last_position: resume_at,
                                            started_reported: false,
                                            ended_reported: false,
                                        });
                                    }
                                    this.wake_playback_tick();
                                }
                                Err(error) => {
                                    this.notify_error(error, cx);
                                    this.play_next(false, cx);
                                }
                            }
                        }
                    }

                    #[cfg(target_os = "linux")]
                    if finished {
                        this.sync_mpris(seeked, cx);
                        this.sync_inhibit();
                    }
                    cx.notify();
                });
                if finished {
                    break;
                }
            }
        })
        .detach();
    }

    pub(super) fn toggle_playback(&mut self, cx: &mut Context<Self>) {
        if self.state.load.track.is_some() {
            return;
        }
        let Some(index) = self.state.current_track else {
            cx.emit(PlaybackEvent::PlayBrowsedTrack);
            return;
        };
        let Some(audio) = &self.state.audio else {
            return;
        };
        if !self.state.started || audio.is_empty() {
            self.start_playback(index, Duration::ZERO, None, true, cx);
            return;
        }
        audio.toggle();
        self.wake_playback_tick();
        self.persist_current_playback(cx);

        #[cfg(target_os = "linux")]
        self.sync_mpris(false, cx);
        #[cfg(target_os = "linux")]
        self.sync_inhibit();
        cx.notify();
    }

    #[cfg(target_os = "linux")]
    pub(super) fn play(&mut self, cx: &mut Context<Self>) {
        if self.state.load.track.is_some() {
            return;
        }
        let Some(index) = self.state.current_track else {
            cx.emit(PlaybackEvent::PlayBrowsedTrack);
            return;
        };
        let Some(audio) = &self.state.audio else {
            return;
        };
        if !self.state.started || audio.is_empty() {
            self.start_playback(index, Duration::ZERO, None, true, cx);
        } else if !audio.is_playing() {
            self.toggle_playback(cx);
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn pause_playback(&mut self, cx: &mut Context<Self>) {
        if self.state.load.track.is_none()
            && self
                .state
                .audio
                .as_deref()
                .is_some_and(AudioPlayer::is_playing)
        {
            self.toggle_playback(cx);
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn stop_playback(&mut self, cx: &mut Context<Self>) {
        if self.state.current_track.is_none() {
            return;
        }
        self.state.load.invalidate();
        self.stop_source(SourceEnd::Finish(PlayEndReason::Paused));
        self.state.load.clear();
        self.wake_playback_tick();
        self.state.position = Duration::ZERO;
        cx.emit(PlaybackEvent::Stopped);
        self.persist_current_playback(cx);

        self.sync_mpris(false, cx);
        self.sync_inhibit();
        cx.notify();
    }

    pub(super) fn seek_to(&mut self, target: Duration, cx: &mut Context<Self>) {
        let Some(index) = self.state.current_track else {
            return;
        };
        let target = self
            .state
            .duration()
            .map_or(target, |duration| target.min(duration));
        let autoplay = self
            .state
            .audio
            .as_deref()
            .is_some_and(AudioPlayer::is_playing);
        self.start_playback(index, target, Some(self.state.active_quality), autoplay, cx);
        #[cfg(target_os = "linux")]
        self.sync_mpris(true, cx);
        #[cfg(target_os = "linux")]
        self.sync_inhibit();
    }

    pub(super) fn seek_by_shortcut(&mut self, forward: bool, cx: &mut Context<Self>) {
        if self.state.load.track.is_some() || !self.state.started {
            return;
        }
        let Some(duration) = self.state.duration() else {
            return;
        };
        let position = self
            .state
            .audio
            .as_deref()
            .map_or(self.state.position, AudioPlayer::position);
        let step = Duration::from_secs(5);
        let target = if forward {
            position
                .saturating_add(step)
                .min(duration.saturating_sub(Duration::from_millis(1)))
        } else {
            position.saturating_sub(step)
        };
        if target != position {
            self.seek_to(target, cx);
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn seek_by(&mut self, offset_micros: i64, cx: &mut Context<Self>) {
        if self.state.load.track.is_some() || !self.state.started {
            return;
        }
        let Some(duration) = self.state.duration() else {
            return;
        };
        let position = self
            .state
            .audio
            .as_deref()
            .map(AudioPlayer::position)
            .unwrap_or(self.state.position);
        let target_micros = duration_micros(position) as i128 + offset_micros as i128;
        let target_micros = target_micros.clamp(0, i64::MAX as i128) as i64;
        if target_micros >= duration_micros(duration) {
            self.play_next(false, cx);
        } else {
            self.seek_to(Duration::from_micros(target_micros as u64), cx);
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn set_mpris_position(
        &mut self,
        track_id: &str,
        position_micros: i64,
        cx: &mut Context<Self>,
    ) {
        if self.state.load.track.is_some() || !self.state.started {
            return;
        }
        let Some(track) = self.state.track() else {
            return;
        };
        if track_id != mpris_track_id(&track.mid) || position_micros < 0 {
            return;
        }
        let duration_micros = track
            .duration_seconds
            .saturating_mul(1_000_000)
            .min(i64::MAX as u64) as i64;
        if position_micros >= duration_micros {
            return;
        }
        self.seek_to(Duration::from_micros(position_micros as u64), cx);
    }

    pub(super) fn play_previous(&mut self, cx: &mut Context<Self>) {
        let Some(previous) = self.state.previous_track() else {
            return;
        };
        if self.state.position >= Duration::from_secs(3) {
            self.seek_to(Duration::ZERO, cx);
            return;
        }
        self.flush_history_end(PlayEndReason::SkippedBackwards);
        self.start_playback(previous, Duration::ZERO, None, true, cx);
    }

    pub(super) fn play_next(&mut self, automatic: bool, cx: &mut Context<Self>) {
        if self.state.current_track.is_none() {
            return;
        }
        let end_reason = if automatic {
            PlayEndReason::NaturalEnd
        } else {
            PlayEndReason::SkippedForwards
        };
        self.flush_history_end(end_reason);
        if automatic && matches!(self.state.sleep_timer, SleepTimer::EndOfTrack) {
            self.state.sleep_timer = SleepTimer::Off;
            self.state.load.invalidate();
            self.stop_source(SourceEnd::Finish(end_reason));
            self.state.load.clear();
            self.wake_playback_tick();
            self.state.position = self.state.duration().unwrap_or_default();
            self.persist_current_playback(cx);
            #[cfg(target_os = "linux")]
            {
                self.sync_mpris(false, cx);
                self.sync_inhibit();
            }
            self.notify_info("当前曲目播放完毕，睡眠定时已暂停播放", cx);
            cx.notify();
            return;
        }
        let continuation = self
            .state
            .queue
            .as_ref()
            .and_then(|queue| queue.continuation);
        let can_extend = continuation.is_some_and(PersistedQueueContinuation::can_load_more);
        if let Some(next) = self.state.next_track(automatic) {
            self.start_playback(next, Duration::ZERO, None, true, cx);
            return;
        }

        self.state.load.invalidate();
        self.stop_source(SourceEnd::Finish(end_reason));
        self.state.load.clear();
        self.wake_playback_tick();
        if can_extend {
            self.state.waiting_for_recommendation = true;
            self.maybe_load_queue_recommendations(true, cx);
        } else if automatic
            && self.state.repeat_mode == RepeatMode::Off
            && self.preferences.read(cx).settings.autoplay
            && let Some(seed_track) = self.state.track().cloned()
        {
            self.trigger_autoplay(seed_track, cx);
        } else {
            self.state.position = self.state.duration().unwrap_or_default();
        }
        self.persist_current_playback(cx);
        #[cfg(target_os = "linux")]
        self.sync_mpris(false, cx);
        #[cfg(target_os = "linux")]
        self.sync_inhibit();
        cx.notify();
    }

    pub(super) fn play_local_file(
        &mut self,
        track: Track,
        path: std::path::PathBuf,
        quality: Quality,
        cx: &mut Context<Self>,
    ) {
        if self.state.audio.is_none() {
            self.notify_error("没有可用的音频输出设备", cx);
            cx.notify();
            return;
        }
        if !path.is_file() {
            self.notify_error(format!("本地音频文件不存在：{}", path.display()), cx);
            return;
        }
        self.stop_source(SourceEnd::Finish(PlayEndReason::SelectedDifferentItem));
        let mut queue = PlaybackQueue {
            playlist_id: UserPlaylistId::Liked,
            tracks: vec![Arc::new(track.clone())],
            modified: true,
            continuation: None,
            shuffle_order: None,
        };
        queue.set_shuffle(self.state.shuffle, Some(0));
        self.state.pending_restore = None;
        self.state.replace_queue(queue);
        self.state.available_qualities = vec![quality];
        self.state.active_quality = quality;
        self.state.location = None;
        cx.emit(PlaybackEvent::CloseQualityMenu);

        let (generation, presentation) =
            self.state
                .load
                .start(0, true, cx.background_executor().now());
        self.state.current_track = Some(0);
        self.state.position = Duration::ZERO;
        self.wake_playback_tick();
        cx.emit(PlaybackEvent::TrackStarted {
            mid: track.mid.clone(),
            duration: Duration::from_secs(track.duration_seconds),
            position: Duration::ZERO,
            generation,
        });
        cx.notify();

        let track_title = track.title.clone();
        let device_channels = self
            .state
            .audio
            .as_deref()
            .map_or(2, AudioPlayer::output_channels);
        let cancel = self.state.load.cancel.clone();
        let task = RUNTIME.spawn(async move {
            lycoris_audio::PreparedPlayback::prepare_local_file(
                path,
                Duration::ZERO,
                device_channels,
                &cancel,
            )
            .await
        });
        cx.spawn(async move |this, cx| {
            let _ = presentation.await;
            let Ok(result) = task.await else {
                return;
            };
            let _ = this.update(cx, |this, cx| {
                if !this.state.load.is_current(generation) {
                    return;
                }
                this.state.load.clear();
                match result.and_then(|playback| {
                    this.state
                        .audio
                        .as_ref()
                        .context("音频输出设备不可用")
                        .and_then(|audio| audio.replace(playback, true))
                }) {
                    Ok(()) => {
                        if let Some(audio) = &this.state.audio {
                            audio.set_volume(this.preferences.read(cx).settings.volume);
                        }
                        this.state.started = true;
                        this.wake_playback_tick();
                    }
                    Err(error) => {
                        this.notify_error(format!("离线播放“{track_title}”失败：{error:#}"), cx);
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    this.sync_mpris(true, cx);
                    this.sync_inhibit();
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn start_station_from_track(&mut self, seed: Track, cx: &mut Context<Self>) {
        let Some(credential) = self.account.read(cx).credential.clone() else {
            self.notify_error("请先登录 Apple Music", cx);
            return;
        };
        let Some(client) = self.protocol_client.clone() else {
            self.notify_error("Apple Music 客户端不可用", cx);
            return;
        };
        let mut queue = PlaybackQueue {
            playlist_id: UserPlaylistId::Recommendation {
                kind: lycoris_api::RecommendationKind::Guess,
            },
            tracks: vec![Arc::new(seed.clone())],
            modified: false,
            continuation: Some(PersistedQueueContinuation::Guess),
            shuffle_order: None,
        };
        queue.set_shuffle(self.state.shuffle, Some(0));
        self.state.pending_restore = None;
        let generation = self.state.replace_queue(queue);
        self.state.recommendation_loading = true;
        self.start_playback(0, Duration::ZERO, None, true, cx);

        let task = RUNTIME.spawn(async move {
            tokio::time::timeout(
                Duration::from_secs(20),
                client.seed_station_tracks(&credential, &seed),
            )
            .await
            .context("创建电台超时")
            .and_then(|res| res)
        });
        cx.spawn(async move |this, cx| {
            let Ok(result) = task.await else {
                return;
            };
            let _ = this.update(cx, |this, cx| {
                if this.state.queue_generation != generation {
                    return;
                }
                this.state.recommendation_loading = false;
                match result {
                    Ok(tracks) if !tracks.is_empty() => {
                        let current = this.state.current_track;
                        if let Some(queue) = &mut this.state.queue
                            && queue
                                .append_tracks(tracks.into_iter().map(Arc::new), current)
                                .is_some()
                        {
                            this.state.queue_version = this.state.queue_version.wrapping_add(1);
                            let quality = this.preferences.read(cx).settings.playback_quality;
                            this.state.reconcile_preload(quality, Instant::now());
                            this.persist_current_playback(cx);
                        }
                    }
                    Ok(_) => {}
                    Err(error) => {
                        this.notify_error(format!("加载电台曲目失败：{error:#}"), cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn trigger_autoplay(&mut self, seed: Track, cx: &mut Context<Self>) {
        if self.state.recommendation_loading {
            return;
        }
        let (Some(credential), Some(client)) = (
            self.account.read(cx).credential.clone(),
            self.protocol_client.clone(),
        ) else {
            self.state.position = self.state.duration().unwrap_or_default();
            return;
        };
        let generation = self.state.queue_generation;
        self.state.recommendation_loading = true;
        self.state.waiting_for_recommendation = true;

        let task = RUNTIME.spawn(async move {
            tokio::time::timeout(
                Duration::from_secs(20),
                client.seed_station_tracks(&credential, &seed),
            )
            .await
            .context("自动续播请求超时")
            .and_then(|res| res)
        });
        cx.spawn(async move |this, cx| {
            let Ok(result) = task.await else {
                return;
            };
            let _ = this.update(cx, |this, cx| {
                if this.state.queue_generation != generation {
                    return;
                }
                this.state.recommendation_loading = false;
                let waiting = std::mem::take(&mut this.state.waiting_for_recommendation);
                if let Ok(tracks) = result
                    && !tracks.is_empty()
                {
                    let current = this.state.current_track;
                    let first_added = this.state.queue.as_mut().and_then(|queue| {
                        queue.append_tracks(tracks.into_iter().map(Arc::new), current)
                    });
                    if let Some(next_index) = first_added {
                        this.state.queue_version = this.state.queue_version.wrapping_add(1);
                        if waiting {
                            this.start_playback(next_index, Duration::ZERO, None, true, cx);
                        } else {
                            this.persist_current_playback(cx);
                        }
                        cx.notify();
                        return;
                    }
                }
                if waiting {
                    this.state.position = this.state.duration().unwrap_or_default();
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(super) fn set_volume(&mut self, volume: f32, cx: &mut Context<Self>) {
        let volume = volume.clamp(0., 1.);
        if self.preferences.read(cx).settings.volume == volume {
            return;
        }
        self.preferences.update(cx, |preferences, _| {
            preferences.settings.volume = volume;
            if volume > 0. {
                preferences.settings.last_nonzero_volume = volume;
            }
        });
        if let Some(audio) = &self.state.audio {
            audio.set_volume(volume);
        }
        #[cfg(target_os = "linux")]
        if let Some(mpris) = &self.mpris {
            mpris.update_volume(volume);
        }
    }

    pub(super) fn load_quality_options(&mut self, cx: &mut Context<Self>) {
        if self.state.load.loading_qualities || self.state.load.track.is_some() {
            return;
        }
        let Some(track) = self.state.track_arc().cloned() else {
            return;
        };
        if !self
            .state
            .location
            .as_ref()
            .is_some_and(|location| location.track_mid == track.mid && location.options.is_empty())
        {
            return;
        }
        let (Some(client), Some(credential)) = (
            self.protocol_client.clone(),
            self.account.read(cx).credential.clone(),
        ) else {
            return;
        };
        let generation = self.state.load.generation;
        self.state.load.loading_qualities = true;
        let task = RUNTIME.spawn(async move { client.playback_options(&credential, &track).await });
        cx.spawn(async move |this, cx| {
            let result = task
                .await
                .context("音质查询任务异常退出")
                .and_then(|result| result);
            let _ = this.update(cx, |this, cx| {
                if !this.state.load.is_current(generation) {
                    return;
                }
                this.state.load.loading_qualities = false;
                let Some(location) = &mut this.state.location else {
                    return;
                };
                let result = match result {
                    Ok(options) if !options.is_empty() => {
                        this.state.available_qualities =
                            options.iter().map(|option| option.quality).collect();
                        location.options = options.into();
                        Ok(())
                    }
                    Ok(_) => Err("Apple Music没有返回当前账号可播放的音质".to_owned()),
                    Err(error) => Err(format!("获取可用音质失败：{error:#}")),
                };
                cx.emit(PlaybackEvent::QualityOptionsLoaded(result));
            });
        })
        .detach();
    }

    pub(super) fn set_playback_quality(&mut self, quality: Quality, cx: &mut Context<Self>) {
        if !self.state.available_qualities.contains(&quality) {
            return;
        }
        cx.emit(PlaybackEvent::CloseQualityMenu);
        if self.preferences.read(cx).settings.playback_quality != quality {
            self.preferences.update(cx, |preferences, cx| {
                preferences.settings.playback_quality = quality;
                cx.notify();
            });
            self.preferences.read(cx).save();
            self.state.reconcile_preload(quality, Instant::now());
        }
        if self.state.active_quality == quality {
            cx.notify();
            return;
        }
        let Some(index) = self.state.current_track else {
            cx.notify();
            return;
        };
        let (autoplay, resume_at) = if let Some(loading) = self.state.load.track {
            (loading.autoplay, self.state.position)
        } else if let Some(audio) = &self.state.audio {
            (audio.is_playing(), audio.position())
        } else {
            (false, self.state.position)
        };
        self.start_playback(index, resume_at, Some(quality), autoplay, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_playback_state_end_source_clears_started() {
        let mut state = PlaybackState::new(None, &AppSettings::default());
        state.started = true;
        state.end_source(Duration::from_secs(5), SourceEnd::Reload);
        assert!(!state.started);
        state.started = true;
        state.end_source(Duration::from_secs(10), SourceEnd::Finish(PlayEndReason::NaturalEnd));
        assert!(!state.started);
    }

    fn sample_track(mid: &str, duration_seconds: u64) -> Arc<Track> {
        Arc::new(Track {
            song_id: None,
            singer_id: None,
            song_type: 0,
            mid: mid.to_owned(),
            media_mid: None,
            audio_traits: Vec::new(),
            title: mid.to_owned(),
            artists: String::new(),
            artist_details: Vec::new(),
            album: String::new(),
            album_artist: String::new(),
            album_mid: String::new(),
            disc_number: None,
            track_number: None,
            cover_url: None,
            duration_seconds,
        })
    }

    #[test]
    fn test_should_trigger_preload_thresholds() {
        // 常规歌曲（3 分钟）：前 5 秒不触发，避免快速切歌刷接口；满 5 秒后触发。
        let normal = Some(Duration::from_secs(180));
        assert!(!should_trigger_preload(Duration::from_secs(0), normal));
        assert!(!should_trigger_preload(Duration::from_secs(4), normal));
        assert!(should_trigger_preload(Duration::from_secs(5), normal));

        // 短曲（20 秒）：剩余 <= 25 秒，立即允许预加载。
        let short = Some(Duration::from_secs(20));
        assert!(should_trigger_preload(Duration::from_secs(0), short));

        // 未知时长：满 5 秒后触发。
        assert!(!should_trigger_preload(Duration::from_secs(3), None));
        assert!(should_trigger_preload(Duration::from_secs(5), None));
    }

    #[test]
    fn test_preload_target_respects_repeat_mode_and_dedups_same_track() {
        let mut state = PlaybackState::new(None, &AppSettings::default());
        state.replace_queue(PlaybackQueue {
            playlist_id: UserPlaylistId::Liked,
            tracks: vec![sample_track("a", 180), sample_track("b", 180)],
            modified: false,
            continuation: None,
            shuffle_order: None,
        });
        state.current_track = Some(0);

        let (next, key) = state
            .preload_target(Quality::Lossless, true)
            .expect("second track should be preloaded");
        assert_eq!(next.mid, "b");
        assert_eq!(key.quality, Quality::Lossless);

        // 单曲循环下自动预加载跳过，但悬停下一首（automatic=false）仍会预加载下一首。
        state.repeat_mode = RepeatMode::One;
        assert!(state.preload_target(Quality::Lossless, true).is_none());
        assert_eq!(
            state
                .preload_target(Quality::Lossless, false)
                .expect("manual hover next")
                .0
                .mid,
            "b"
        );

        // 队尾 + 列表循环回到第 0 首。
        state.current_track = Some(1);
        state.repeat_mode = RepeatMode::Off;
        assert!(state.preload_target(Quality::Lossless, true).is_none());
        state.repeat_mode = RepeatMode::All;
        assert_eq!(
            state
                .preload_target(Quality::Lossless, true)
                .expect("wraps to first")
                .0
                .mid,
            "a"
        );
    }

    #[test]
    fn test_track_preload_in_flight_adopt_cancel_and_silent_failure() {
        let now = Instant::now();
        let key_b = PreloadKey {
            track_mid: "b".into(),
            quality: Quality::Lossless,
        };
        let key_c = PreloadKey {
            track_mid: "c".into(),
            quality: Quality::Lossless,
        };

        // 1. 进行中任务被 invalidate 或 reconcile 切目标时会立即取消 token。
        let mut preload = TrackPreload::default();
        assert!(preload.needs_start(&key_b, now));
        let (gen1, cancel1) = preload.begin(key_b.clone());
        assert!(!preload.needs_start(&key_b, now));
        assert!(preload.needs_start(&key_c, now));
        preload.reconcile(Some(&key_b), now);
        assert!(!cancel1.is_cancelled());
        preload.reconcile(Some(&key_c), now);
        assert!(cancel1.is_cancelled());
        // 过期 generation 的 finish 被忽略。
        preload.finish(gen1, Err(anyhow::anyhow!("stale")), now);
        assert!(preload.needs_start(&key_b, now));

        // 2. 进行中任务被切歌接管（Adopted）后，finish 会直接通过 oneshot 交付结果。
        let (gen2, cancel2) = preload.begin(key_b.clone());
        let claim = preload.take_or_adopt(&key_b, now);
        let (mut rx, adopted_cancel) = match claim {
            PreloadClaim::Adopted { rx, cancel } => (rx, cancel),
            _ => panic!("expected Adopted"),
        };
        assert!(!adopted_cancel.is_cancelled());
        preload.finish(gen2, Err(anyhow::anyhow!("boom")), now);
        let delivered = rx.try_recv().expect("adopter must receive finish result");
        assert!(delivered.is_err());
        assert!(!cancel2.is_cancelled());

        // 3. 未被接管的失败静默记录为 Failed，避免 tick 重复重试；真正切歌时返回 Miss 走正常重试。
        let (gen3, _) = preload.begin(key_b.clone());
        preload.finish(gen3, Err(anyhow::anyhow!("network")), now);
        assert!(!preload.needs_start(&key_b, now));
        assert!(matches!(preload.take_or_adopt(&key_b, now), PreloadClaim::Miss));
        assert!(preload.needs_start(&key_b, now));
    }
}
