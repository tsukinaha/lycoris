//! 播放队列的身份、恢复、分页补全与推荐续播。浏览其他页面不会切换当前队列。

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use gpui::Context;
use hashbrown::HashSet;
use lycoris_api::{RecommendationKind, Track, UserPlaylist, UserPlaylistId};
use rand::seq::SliceRandom as _;

use super::browser::BrowserView;
use super::navigation::SharedPlaylistResource;
use super::navigation::{lock_resource, share_items};
use super::playback::{Playback, PlaybackEvent};
use super::playlists::request_playlist_page;
use crate::runtime::RUNTIME;
use crate::settings::{PersistedPlayback, PersistedQueueContinuation};

pub(super) fn canonical_queue_track_index(
    queue: &PlaybackQueue,
    playlist_id: &UserPlaylistId,
    playlist_tracks: &[Arc<Track>],
    track_mid: &str,
) -> Option<usize> {
    if queue.modified || queue.playlist_id != *playlist_id {
        return None;
    }
    // 每日推荐的身份不随日期改变，但歌曲集合会变化，不能仅凭同名歌曲复用旧队列。
    if *playlist_id == UserPlaylistId::Daily
        && !queue
            .tracks
            .iter()
            .map(|track| &track.mid)
            .eq(playlist_tracks.iter().map(|track| &track.mid))
    {
        return None;
    }
    queue.tracks.iter().position(|track| track.mid == track_mid)
}

pub(super) struct PlaybackQueue {
    pub(super) playlist_id: UserPlaylistId,
    pub(super) tracks: Vec<Arc<Track>>,
    // 插入外部歌曲后不再代表原歌单的顺序，不能仅凭 playlist_id 复用。
    pub(super) modified: bool,
    pub(super) continuation: Option<PersistedQueueContinuation>,
    pub(super) shuffle_order: Option<Vec<usize>>,
}

impl PlaybackQueue {
    /// 将曲目插入到当前播放曲目之后（下一首播放），并同步更新 `current`、`loading` 与 `shuffle_order`。
    pub(super) fn insert_next(
        &mut self,
        current: &mut Option<usize>,
        loading: &mut Option<usize>,
        track: Arc<Track>,
    ) -> usize {
        self.modified = true;
        let cur = (*current).filter(|&i| i < self.tracks.len());
        if let Some(existing) = self.tracks.iter().position(|item| item.mid == track.mid) {
            if Some(existing) == cur {
                return existing;
            }
            self.remove_at(current, loading, existing);
        }
        let cur = (*current).filter(|&i| i < self.tracks.len());
        let insert_idx = cur.map_or(self.tracks.len(), |i| i + 1);
        self.tracks.insert(insert_idx, track);
        if let Some(idx) = current.as_mut()
            && *idx >= insert_idx
        {
            *idx += 1;
        }
        if let Some(idx) = loading.as_mut()
            && *idx >= insert_idx
        {
            *idx += 1;
        }
        if let Some(order) = &mut self.shuffle_order {
            for item in order.iter_mut() {
                if *item >= insert_idx {
                    *item += 1;
                }
            }
            let pos = (*current)
                .and_then(|c| order.iter().position(|&item| item == c))
                .map_or(order.len(), |p| p + 1);
            order.insert(pos, insert_idx);
        }
        insert_idx
    }

    /// 将曲目追加到队列末尾（若已存在且非当前播放，则移至队尾）。
    pub(super) fn enqueue_last(
        &mut self,
        current: &mut Option<usize>,
        loading: &mut Option<usize>,
        track: Arc<Track>,
    ) -> usize {
        self.modified = true;
        let cur = (*current).filter(|&i| i < self.tracks.len());
        if let Some(existing) = self.tracks.iter().position(|item| item.mid == track.mid) {
            if Some(existing) == cur {
                return existing;
            }
            self.remove_at(current, loading, existing);
        }
        let insert_idx = self.tracks.len();
        self.tracks.push(track);
        if let Some(order) = &mut self.shuffle_order {
            order.push(insert_idx);
        }
        insert_idx
    }

    /// 从队列移除指定曲目（不移除正在播放的当前曲目）。
    pub(super) fn remove_track(
        &mut self,
        current: &mut Option<usize>,
        loading: &mut Option<usize>,
        mid: &str,
    ) -> bool {
        let Some(index) = self.tracks.iter().position(|t| t.mid == mid) else {
            return false;
        };
        if *current == Some(index) {
            return false;
        }
        self.modified = true;
        self.remove_at(current, loading, index);
        true
    }

    /// 清空除当前播放曲目外的所有待播曲目，返回移除数量。
    pub(super) fn clear_upcoming(
        &mut self,
        current: &mut Option<usize>,
        loading: &mut Option<usize>,
    ) -> usize {
        let Some(cur) = (*current).filter(|&i| i < self.tracks.len()) else {
            let count = self.tracks.len();
            self.tracks.clear();
            self.shuffle_order = None;
            *current = None;
            *loading = None;
            self.modified = true;
            return count;
        };
        let removed = self.tracks.len().saturating_sub(1);
        if removed == 0 {
            return 0;
        }
        let keep = self.tracks[cur].clone();
        self.tracks.clear();
        self.tracks.push(keep);
        *current = Some(0);
        *loading = (*loading == Some(cur)).then_some(0);
        if self.shuffle_order.is_some() {
            self.shuffle_order = Some(vec![0]);
        }
        self.continuation = None;
        self.modified = true;
        removed
    }

    fn remove_at(
        &mut self,
        current: &mut Option<usize>,
        loading: &mut Option<usize>,
        removed: usize,
    ) {
        self.tracks.remove(removed);
        if let Some(idx) = current.as_mut() {
            if *idx == removed {
                *current = None;
            } else if *idx > removed {
                *idx -= 1;
            }
        }
        if let Some(idx) = loading.as_mut() {
            if *idx == removed {
                *loading = None;
            } else if *idx > removed {
                *idx -= 1;
            }
        }
        if let Some(order) = &mut self.shuffle_order {
            order.retain(|&item| item != removed);
            for item in order.iter_mut() {
                if *item > removed {
                    *item -= 1;
                }
            }
        }
    }

    pub(super) fn insert_external_track_after_current(
        &mut self,
        current: Option<usize>,
        track: Arc<Track>,
    ) -> usize {
        self.modified = true;
        let current = current.filter(|&index| index < self.tracks.len());
        let existing = self.tracks.iter().position(|item| item.mid == track.mid);
        let mut index = current.map_or(self.tracks.len(), |index| index + 1);
        if let Some(removed) = existing {
            if Some(removed) == current {
                return removed;
            }
            self.tracks.remove(removed);
            if removed < index {
                index -= 1;
            }
        }
        self.tracks.insert(index, track);
        if let Some(order) = &mut self.shuffle_order {
            if let Some(removed) = existing {
                order.retain(|&item| item != removed);
            }
            let mut position = 0;
            for (i, item) in order.iter_mut().enumerate() {
                if Some(*item) == current {
                    position = i + 1;
                }
                if existing.is_some_and(|removed| *item > removed) {
                    *item -= 1;
                }
                if *item >= index {
                    *item += 1;
                }
            }
            order.insert(position, index);
        }
        index
    }

    pub(super) fn set_shuffle(&mut self, enabled: bool, current: Option<usize>) {
        if !enabled || self.continuation.is_some() {
            self.shuffle_order = None;
        } else if self.shuffle_order.is_none() {
            let mut order = (0..self.tracks.len()).collect::<Vec<_>>();
            if let Some(current) = current.filter(|&index| index < order.len()) {
                order.swap(0, current);
                order[1..].shuffle(&mut rand::rng());
            } else {
                order.shuffle(&mut rand::rng());
            }
            self.shuffle_order = Some(order);
        }
    }

    pub(super) fn adjacent_index(
        &self,
        current: usize,
        offset: isize,
        wrap: bool,
    ) -> Option<usize> {
        self.tracks.get(current)?;
        let position = match &self.shuffle_order {
            Some(order) => order.iter().position(|&index| index == current)?,
            None => current,
        };
        let next = position
            .checked_add_signed(offset)
            .filter(|&position| position < self.tracks.len())
            .or_else(|| wrap.then(|| if offset > 0 { 0 } else { self.tracks.len() - 1 }))?;
        Some(
            self.shuffle_order
                .as_ref()
                .map_or(next, |order| order[next]),
        )
    }

    // 页面顺序与队列顺序独立；播放和加载标记都按歌曲身份映射到页面行号。
    pub(super) fn playback_indices_in(
        &self,
        tracks: &[Arc<Track>],
        current: Option<usize>,
        loading: Option<usize>,
    ) -> (Option<usize>, Option<usize>) {
        let index_in_page = |index: usize| {
            let track = self.tracks.get(index)?;
            tracks.iter().position(|item| item.mid == track.mid)
        };
        let playing = current.and_then(index_in_page);
        let loading = if loading == current {
            playing
        } else {
            loading.and_then(index_in_page)
        };
        (playing, loading)
    }

    // 返回第一首新加入的歌曲，供队尾等待中的推荐续播使用；已有歌曲保留原位置和数据。
    pub(super) fn append_tracks(
        &mut self,
        tracks: impl IntoIterator<Item = Arc<Track>>,
        current: Option<usize>,
    ) -> Option<usize> {
        let tracks = tracks.into_iter().collect::<Vec<_>>();
        if tracks.is_empty() {
            return None;
        }
        let first_added = self.tracks.len();
        // 集合借用两批歌曲的 mid；先完成筛选、结束借用，再扩展队列。
        let pending = {
            let mut seen = HashSet::with_capacity(first_added + tracks.len());
            seen.extend(self.tracks.iter().map(|track| track.mid.as_str()));
            let mut pending = Vec::with_capacity(tracks.len());
            for track in &tracks {
                if seen.insert(track.mid.as_str()) {
                    pending.push(Arc::clone(track));
                }
            }
            pending
        };
        self.tracks.extend(pending);
        if let Some(order) = &mut self.shuffle_order
            && self.tracks.len() > first_added
        {
            order.extend(first_added..self.tracks.len());
            // 新增歌曲与当前歌曲之后尚未播放的部分一起重洗，已播部分保持不变。
            let unplayed = current
                .and_then(|current| order.iter().position(|&index| index == current))
                .map_or(0, |position| position + 1);
            order[unplayed..].shuffle(&mut rand::rng());
        }
        (self.tracks.len() > first_added).then_some(first_added)
    }
}

impl PersistedQueueContinuation {
    pub(super) fn can_load_more(self) -> bool {
        match self {
            Self::Radar { has_more, .. } => has_more,
            Self::Guess => true,
        }
    }
}

impl BrowserView {
    pub(super) fn select_playlist_track(
        &mut self,
        playlist: UserPlaylist,
        tracks: Vec<Arc<Track>>,
        has_more: bool,
        index: Option<usize>,
        cx: &mut Context<Self>,
    ) {
        // 未指定歌曲即播放全部：随机播放时从随机歌曲开始，并重建队列以生成新的洗牌顺序。
        let shuffle_all = index.is_none() && self.playback.read(cx).state.shuffle;
        let index = match index {
            Some(index) => index,
            None if shuffle_all && !tracks.is_empty() => rand::random_range(0..tracks.len()),
            None => 0,
        };
        let Some(selected_track) = tracks.get(index) else {
            return;
        };
        if !shuffle_all
            && let Some(queue_index) =
                self.playback
                    .read(cx)
                    .state
                    .queue
                    .as_ref()
                    .and_then(|queue| {
                        canonical_queue_track_index(
                            queue,
                            &playlist.id,
                            &tracks,
                            &selected_track.mid,
                        )
                    })
        {
            if self.playback.read(cx).state.current_track == Some(queue_index) {
                if self.playback.read(cx).state.load.track.is_none() {
                    self.playback
                        .update(cx, |playback, cx| playback.toggle_playback(cx));
                }
            } else {
                self.playback.update(cx, |playback, cx| {
                    playback.start_playback(queue_index, Duration::ZERO, None, true, cx)
                });
            }
            return;
        }

        self.home.recommendation_loading = None;
        let resource = self
            .playlist
            .resource
            .as_ref()
            .filter(|resource| lock_resource(resource).playlist.id == playlist.id)
            .cloned();
        self.playback.update(cx, |playback, cx| {
            playback.state.pending_restore = None;
            playback.replace_playback_queue(playlist, tracks, has_more, resource, cx);
            playback.start_playback(index, Duration::ZERO, None, true, cx);
        });
    }

    pub(super) fn start_home_recommendation(
        &mut self,
        kind: RecommendationKind,
        cx: &mut Context<Self>,
    ) {
        let Some(credential) = self.account.read(cx).credential.clone() else {
            self.notify_error("请先登录 Apple Music", cx);
            cx.notify();
            return;
        };
        let Some(client) = self.protocol_client.clone() else {
            self.notify_error("Apple Music客户端不可用", cx);
            cx.notify();
            return;
        };
        let generation = self.home.begin_recommendation(kind);
        cx.notify();

        let task = RUNTIME.spawn(async move {
            tokio::time::timeout(Duration::from_secs(30), async {
                match kind {
                    RecommendationKind::Radar => {
                        let page = client.radar_tracks(&credential, 1).await?;
                        Ok::<_, anyhow::Error>((
                            page.tracks,
                            PersistedQueueContinuation::Radar {
                                next_page: page.next_page,
                                has_more: page.has_more,
                            },
                        ))
                    }
                    RecommendationKind::Guess => Ok((
                        client.guess_tracks(&credential, 5).await?,
                        PersistedQueueContinuation::Guess,
                    )),
                }
            })
            .await
            .context("Apple Music个性化推荐请求等待超过 30 秒")
            .and_then(|result| result)
        });

        cx.spawn(async move |this, cx| {
            let result = task
                .await
                .context("个性化推荐任务异常退出")
                .and_then(|result| result);
            let _ = this.update(cx, |this, cx| {
                if !this.home.finish_recommendation(generation, kind) {
                    return;
                }
                match result {
                    Ok((tracks, continuation)) if !tracks.is_empty() => {
                        this.playback.update(cx, |playback, cx| {
                            playback.state.pending_restore = None;
                            playback.state.replace_queue(PlaybackQueue {
                                playlist_id: UserPlaylistId::Recommendation { kind },
                                tracks: share_items(tracks),
                                modified: false,
                                continuation: Some(continuation),
                                shuffle_order: None,
                            });
                            playback.start_playback(0, Duration::ZERO, None, true, cx)
                        });
                    }
                    Ok(_) => {
                        this.notify_error("Apple Music没有返回可播放的推荐歌曲", cx);
                    }
                    Err(error) => {
                        this.notify_error(format!("加载个性化推荐失败：{error:#}"), cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

impl Playback {
    pub(super) fn maybe_load_queue_recommendations(&mut self, force: bool, cx: &mut Context<Self>) {
        if self.state.recommendation_loading {
            return;
        }
        let Some((continuation, remaining)) = self.state.queue.as_ref().and_then(|queue| {
            let continuation = queue.continuation?;
            let current = self.state.current_track.unwrap_or_default();
            Some((
                continuation,
                queue.tracks.len().saturating_sub(current.saturating_add(1)),
            ))
        }) else {
            return;
        };
        if !continuation.can_load_more() || (!force && remaining > 2) {
            return;
        }
        let Some(credential) = self.account.read(cx).credential.clone() else {
            return;
        };
        let Some(client) = self.protocol_client.clone() else {
            return;
        };
        let generation = self.state.queue_generation;
        self.state.recommendation_loading = true;

        let task = RUNTIME.spawn(async move {
            tokio::time::timeout(Duration::from_secs(30), async {
                match continuation {
                    PersistedQueueContinuation::Radar { next_page, .. } => {
                        let page = client.radar_tracks(&credential, next_page).await?;
                        Ok::<_, anyhow::Error>((
                            page.tracks,
                            Some(PersistedQueueContinuation::Radar {
                                next_page: page.next_page,
                                has_more: page.has_more,
                            }),
                        ))
                    }
                    PersistedQueueContinuation::Guess => {
                        let tracks = client.guess_tracks(&credential, 5).await?;
                        let next =
                            (!tracks.is_empty()).then_some(PersistedQueueContinuation::Guess);
                        Ok((tracks, next))
                    }
                }
            })
            .await
            .context("Apple Music推荐队列请求等待超过 30 秒")
            .and_then(|result| result)
        });

        cx.spawn(async move |this, cx| {
            let result = task
                .await
                .context("推荐队列任务异常退出")
                .and_then(|result| result);
            let _ = this.update(cx, |this, cx| {
                if this.state.queue_generation != generation {
                    return;
                }
                this.state.recommendation_loading = false;
                match result {
                    Ok((tracks, continuation)) => {
                        let mut first_added = None;
                        if let Some(queue) = &mut this.state.queue {
                            queue.continuation = continuation;
                            first_added = queue.append_tracks(
                                tracks.into_iter().map(Arc::new),
                                this.state.current_track,
                            );
                            queue.set_shuffle(this.state.shuffle, this.state.current_track);
                            this.state.queue_version = this.state.queue_version.wrapping_add(1);
                        }
                        this.persist_current_playback(cx);
                        let quality = this.preferences.read(cx).settings.playback_quality;
                        this.state.reconcile_preload(quality, Instant::now());
                        // 已播到队尾时，续播从第一首新加入的歌开始；去重后的空批次不能越界跳歌。
                        if this.state.waiting_for_recommendation {
                            this.state.waiting_for_recommendation = false;
                            if let Some(index) = first_added {
                                this.start_playback(index, Duration::ZERO, None, true, cx);
                            }
                        } else {
                            this.maybe_preload_next(cx);
                        }
                    }
                    Err(error) => {
                        this.state.waiting_for_recommendation = false;
                        this.notify_error(format!("继续加载推荐歌曲失败：{error:#}"), cx);
                    }
                }
                #[cfg(target_os = "linux")]
                this.sync_mpris(false, cx);
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn restore_playback_queue(
        &mut self,
        restore: PersistedPlayback,
        cx: &mut Context<Self>,
    ) {
        if let Some((index, resume_at)) = self.state.restore_queue(restore) {
            self.start_playback(index, resume_at, None, false, cx);
        } else {
            self.clear_persisted_playback(cx);
        }
    }

    pub(super) fn replace_playback_queue(
        &mut self,
        playlist: UserPlaylist,
        tracks: Vec<Arc<Track>>,
        has_more: bool,
        playlist_resource: Option<SharedPlaylistResource>,
        cx: &mut Context<Self>,
    ) {
        let mut offset = playlist_resource
            .as_ref()
            .map_or(tracks.len() as u64, |resource| {
                lock_resource(resource).next_offset
            });
        let generation = self.state.replace_queue(PlaybackQueue {
            playlist_id: playlist.id.clone(),
            tracks,
            modified: false,
            continuation: None,
            shuffle_order: None,
        });

        if !has_more {
            return;
        }
        let Some(credential) = self.account.read(cx).credential.clone() else {
            return;
        };
        let Some(client) = self.protocol_client.clone() else {
            return;
        };
        let requests = self.playlist_page_requests.clone();
        // 切换队列只阻止回填当前队列；后台仍可补全它持有的页面资源，供历史页面复用。
        let queue_resource = playlist_resource.clone();

        let task = RUNTIME.spawn(async move {
            let mut remaining = Vec::new();
            let mut has_more = true;
            while has_more {
                let page_offset = offset;
                let page = request_playlist_page(
                    requests.clone(),
                    client.clone(),
                    credential.clone(),
                    playlist.clone(),
                    offset,
                    false,
                )
                .await
                .context("无法补全 Apple Music播放队列")?;
                offset = page.next_offset;
                has_more = page.has_more;
                let tracks = share_items(page.tracks);
                if let Some(resource) = &queue_resource {
                    lock_resource(resource).apply_page(
                        page.playlist,
                        tracks.clone(),
                        page.has_more,
                        page.next_offset,
                        page_offset,
                    );
                }
                remaining.extend(tracks);
            }
            Ok::<_, anyhow::Error>(remaining)
        });

        cx.spawn(async move |this, cx| {
            let Ok(result) = task.await else {
                return;
            };
            let _ = this.update(cx, |this, cx| {
                if this.state.queue_generation != generation {
                    return;
                }
                if let (Some(queue), Ok(tracks)) = (&mut this.state.queue, result) {
                    queue.append_tracks(tracks, this.state.current_track);
                    this.state.queue_version = this.state.queue_version.wrapping_add(1);
                    if let Some(resource) = playlist_resource {
                        cx.emit(PlaybackEvent::PlaylistLoaded(resource));
                    }
                    this.persist_current_playback(cx);
                    let quality = this.preferences.read(cx).settings.playback_quality;
                    this.state.reconcile_preload(quality, Instant::now());
                    this.maybe_preload_next(cx);
                    #[cfg(target_os = "linux")]
                    this.sync_mpris(false, cx);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(super) fn enqueue_next(&mut self, track: Track, cx: &mut Context<Self>) {
        if self.state.queue.is_none() {
            let playlist = UserPlaylist {
                id: UserPlaylistId::Daily,
                title: track.title.clone(),
                cover_url: track.cover_url.clone(),
                description: String::new(),
                owner: track.artists.clone(),
                owner_avatar_url: None,
                track_count: 1,
            };
            self.state.pending_restore = None;
            self.replace_playback_queue(playlist, vec![Arc::new(track)], false, None, cx);
            self.start_playback(0, Duration::ZERO, None, true, cx);
            return;
        }
        let mut current = self.state.current_track;
        let mut loading = self.state.load.track.as_ref().map(|t| t.index);
        if let Some(queue) = &mut self.state.queue {
            queue.insert_next(&mut current, &mut loading, Arc::new(track));
        }
        self.state.current_track = current;
        if let Some(load) = self.state.load.track.as_mut()
            && let Some(idx) = loading
        {
            load.index = idx;
        }
        self.state.queue_version = self.state.queue_version.wrapping_add(1);
        let quality = self.preferences.read(cx).settings.playback_quality;
        self.state.reconcile_preload(quality, Instant::now());
        self.maybe_preload_next(cx);
        self.persist_current_playback(cx);
        #[cfg(target_os = "linux")]
        self.sync_mpris(false, cx);
        cx.notify();
    }

    pub(super) fn enqueue_last(&mut self, track: Track, cx: &mut Context<Self>) {
        if self.state.queue.is_none() {
            self.enqueue_next(track, cx);
            return;
        }
        let mut current = self.state.current_track;
        let mut loading = self.state.load.track.as_ref().map(|t| t.index);
        if let Some(queue) = &mut self.state.queue {
            queue.enqueue_last(&mut current, &mut loading, Arc::new(track));
        }
        self.state.current_track = current;
        if let Some(load) = self.state.load.track.as_mut()
            && let Some(idx) = loading
        {
            load.index = idx;
        }
        self.state.queue_version = self.state.queue_version.wrapping_add(1);
        let quality = self.preferences.read(cx).settings.playback_quality;
        self.state.reconcile_preload(quality, Instant::now());
        self.maybe_preload_next(cx);
        self.persist_current_playback(cx);
        #[cfg(target_os = "linux")]
        self.sync_mpris(false, cx);
        cx.notify();
    }

    pub(super) fn remove_queue_track(&mut self, mid: &str, cx: &mut Context<Self>) -> bool {
        let mut current = self.state.current_track;
        let mut loading = self.state.load.track.as_ref().map(|t| t.index);
        let removed = self
            .state
            .queue
            .as_mut()
            .is_some_and(|queue| queue.remove_track(&mut current, &mut loading, mid));
        if !removed {
            return false;
        }
        self.state.current_track = current;
        if let Some(load) = self.state.load.track.as_mut()
            && let Some(idx) = loading
        {
            load.index = idx;
        }
        self.state.queue_version = self.state.queue_version.wrapping_add(1);
        let quality = self.preferences.read(cx).settings.playback_quality;
        self.state.reconcile_preload(quality, Instant::now());
        self.maybe_preload_next(cx);
        self.persist_current_playback(cx);
        #[cfg(target_os = "linux")]
        self.sync_mpris(false, cx);
        cx.notify();
        true
    }

    pub(super) fn clear_upcoming_queue(&mut self, cx: &mut Context<Self>) -> usize {
        let mut current = self.state.current_track;
        let mut loading = self.state.load.track.as_ref().map(|t| t.index);
        let removed = self
            .state
            .queue
            .as_mut()
            .map_or(0, |queue| queue.clear_upcoming(&mut current, &mut loading));
        if removed == 0 {
            return 0;
        }
        self.state.current_track = current;
        if let Some(load) = self.state.load.track.as_mut()
            && let Some(idx) = loading
        {
            load.index = idx;
        }
        self.state.queue_version = self.state.queue_version.wrapping_add(1);
        let quality = self.preferences.read(cx).settings.playback_quality;
        self.state.reconcile_preload(quality, Instant::now());
        self.persist_current_playback(cx);
        #[cfg(target_os = "linux")]
        self.sync_mpris(false, cx);
        cx.notify();
        removed
    }

    pub(super) fn persist_current_playback(&mut self, cx: &mut gpui::App) {
        let Some(account_id) = self.account.read(cx).id() else {
            return;
        };
        self.preferences.update(cx, |preferences, _| {
            if self.state.snapshot_queue_version == Some(self.state.queue_version)
                && let Some(snapshot) = &mut preferences.settings.current_playback
                && snapshot.account_id == account_id
                && self
                    .state
                    .track()
                    .is_some_and(|track| snapshot.track_mid == track.mid)
            {
                let position_ms = self.state.snapshot_position_ms();
                if snapshot.position_ms != position_ms {
                    snapshot.position_ms = position_ms;
                    if let Some(writer) = &preferences.writer {
                        writer.save_position(&preferences.settings);
                    }
                }
            } else if let Some(snapshot) = self.state.snapshot(account_id)
                && preferences.settings.current_playback.as_ref() != Some(&snapshot)
            {
                preferences.settings.current_playback = Some(snapshot);
                preferences.save();
            }
        });
        self.state.last_persisted_at = Instant::now();
    }

    pub(super) fn clear_persisted_playback(&mut self, cx: &mut gpui::App) {
        self.state.pending_restore = None;
        if self.preferences.update(cx, |preferences, _| {
            preferences.settings.current_playback.take().is_some()
        }) {
            self.preferences.read(cx).save();
        }
        self.state.last_persisted_at = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_track(mid: &str) -> Arc<Track> {
        Arc::new(
            serde_json::from_value(serde_json::json!({
                "mid": mid,
                "title": format!("Song {mid}"),
                "artists": "Artist",
                "album": "Album",
                "album_mid": "",
                "duration_seconds": 180,
            }))
            .unwrap(),
        )
    }

    #[test]
    fn queue_insert_next_enqueue_last_remove_and_clear() {
        let mut queue = PlaybackQueue {
            playlist_id: UserPlaylistId::Liked,
            tracks: vec![mk_track("a"), mk_track("b"), mk_track("c")],
            modified: false,
            continuation: None,
            shuffle_order: Some(vec![1, 2, 0]),
        };
        let mut current = Some(1); // playing "b"
        let mut loading = None;

        // insert_next inserts "d" right after "b" (index 2) and updates shuffle_order after 1
        let idx = queue.insert_next(&mut current, &mut loading, mk_track("d"));
        assert_eq!(idx, 2);
        assert_eq!(current, Some(1));
        assert_eq!(
            queue.tracks.iter().map(|t| t.mid.as_str()).collect::<Vec<_>>(),
            vec!["a", "b", "d", "c"]
        );
        assert_eq!(queue.shuffle_order.as_deref(), Some(&[1, 2, 3, 0][..]));

        // enqueue_last appends "e" to the tail
        queue.enqueue_last(&mut current, &mut loading, mk_track("e"));
        assert_eq!(queue.tracks.last().unwrap().mid, "e");

        // cannot remove currently playing "b"
        assert!(!queue.remove_track(&mut current, &mut loading, "b"));
        // can remove "a" before current, shifting current from 1 -> 0
        assert!(queue.remove_track(&mut current, &mut loading, "a"));
        assert_eq!(current, Some(0));
        assert_eq!(queue.tracks[0].mid, "b");

        // clear_upcoming leaves only currently playing "b"
        let removed = queue.clear_upcoming(&mut current, &mut loading);
        assert_eq!(removed, 3);
        assert_eq!(queue.tracks.len(), 1);
        assert_eq!(queue.tracks[0].mid, "b");
        assert_eq!(current, Some(0));
        assert_eq!(queue.shuffle_order.as_deref(), Some(&[0][..]));
    }
}
