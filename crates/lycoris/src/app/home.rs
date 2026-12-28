//! Apple Music 原生风格主页（对齐 macOS / Web Apple Music「主页」排版）：
//! - 顶部大标题「主页」与底部分割线
//! - 「为您精选」(Top Picks for You)：眉标 + 全出血封面 + 封面主色渐变压脚的大卡片横向书架
//! - 「最近播放」(Recently Played)：1:1 方形封面横向书架
//! - 「专属电台」(Stations for You)：Apple Music 风格渐变电台与每日精选磁贴
//! - 动态个性化书架：完整保留 `/v1/me/recommendations` 每一组原生标题与横向书架

use std::time::Duration;

use anyhow::Context as _;
use gpui::{prelude::*, *};
use gpui_component::{
    ActiveTheme as _, Disableable as _, InteractiveElementExt as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    scroll::ScrollableElement as _,
    spinner::Spinner,
    v_flex,
};
use hashbrown::HashMap;
use lycoris_api::{
    ArtworkPalette, HomeFeed, HomeItem, HomeItemKind, RecommendationKind, UserPlaylist,
    UserPlaylistId,
};

use super::browser::BrowserView;
use super::{page_horizontal_padding, page_top_padding};
use crate::design::{ButtonLabel as _, TEXT_SM, TEXT_XS, text_scale};
use crate::icons::{MediaIcon, media_icon_hsla};
use crate::library::{playlist_cover, playlist_cover_top_rounded};
use crate::runtime::RUNTIME;

const HOME_MAX_WIDTH: Pixels = px(1400.);
const SHELF_SECTION_GAP: Pixels = px(32.);
const SHELF_HEADER_GAP: Pixels = px(14.);
const SHELF_CARD_GAP: Pixels = px(18.);
const SQUARE_CARD_RADIUS: Pixels = px(8.);
const TOP_PICK_RADIUS: Pixels = px(12.);

#[derive(Default)]
pub(super) struct HomePageState {
    pub(super) feed: HomeFeed,
    pub(super) scroll_handle: ScrollHandle,
    pub(super) shelf_scroll_handles: HashMap<String, ScrollHandle>,
    pub(super) loading: bool,
    pub(super) loaded: bool,
    pub(super) error: Option<String>,
    pub(super) generation: u64,
    pub(super) recommendation_loading: Option<RecommendationKind>,
    // 与主页请求独立；清空加载状态时保留版本，避免旧结果匹配下一次同类别请求。
    recommendation_generation: u64,
}

impl HomePageState {
    pub(super) fn clear(&mut self) {
        self.feed = HomeFeed::default();
        self.scroll_handle.set_offset(Default::default());
        self.shelf_scroll_handles.clear();
        self.loading = false;
        self.loaded = false;
        self.error = None;
        self.recommendation_loading = None;
    }

    pub(super) fn begin_recommendation(&mut self, kind: RecommendationKind) -> u64 {
        self.recommendation_generation = self.recommendation_generation.wrapping_add(1);
        self.recommendation_loading = Some(kind);
        self.recommendation_generation
    }

    pub(super) fn finish_recommendation(
        &mut self,
        generation: u64,
        kind: RecommendationKind,
    ) -> bool {
        if self.recommendation_generation != generation || self.recommendation_loading != Some(kind)
        {
            return false;
        }
        self.recommendation_loading = None;
        true
    }

    fn shelf_handle(&mut self, key: &str) -> ScrollHandle {
        if let Some(handle) = self.shelf_scroll_handles.get(key) {
            return handle.clone();
        }
        let handle = ScrollHandle::new();
        self.shelf_scroll_handles
            .insert(key.to_owned(), handle.clone());
        handle
    }
}

fn parse_hex_rgb(hex: &str) -> Option<(u8, u8, u8)> {
    let hex = hex.trim().trim_start_matches('#');
    if hex.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some((r, g, b))
}

fn rgb_to_hsla(r: u8, g: u8, b: u8) -> Hsla {
    let packed = ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
    rgb(packed).into()
}

fn relative_luminance(r: u8, g: u8, b: u8) -> f32 {
    let to_linear = |channel: u8| {
        let s = f32::from(channel) / 255.;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * to_linear(r) + 0.7152 * to_linear(g) + 0.0722 * to_linear(b)
}

fn contrast_ratio(l1: f32, l2: f32) -> f32 {
    let (hi, lo) = if l1 > l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

/// 根据 Apple Music `artwork.bgColor` / `textColor1` / `textColor2` 生成高对比度底部色卡配色。
fn top_pick_colors(palette: &ArtworkPalette, fallback_bg: Hsla, fallback_fg: Hsla) -> (Hsla, Hsla, Hsla, Hsla) {
    let Some((br, bg, bb)) = palette.bg_color.as_deref().and_then(parse_hex_rgb) else {
        let bottom = fallback_bg;
        let top = fallback_bg.opacity(0.92);
        return (top, bottom, fallback_fg, fallback_fg.opacity(0.76));
    };

    let bg_lum = relative_luminance(br, bg, bb);
    let base_bg = rgb_to_hsla(br, bg, bb);
    let dark_r = (f32::from(br) * 0.78) as u8;
    let dark_g = (f32::from(bg) * 0.78) as u8;
    let dark_b = (f32::from(bb) * 0.78) as u8;
    let deeper_bg = rgb_to_hsla(dark_r, dark_g, dark_b);

    let default_primary = if bg_lum > 0.42 {
        rgb(0x161618).into()
    } else {
        rgb(0xffffff).into()
    };

    let primary_fg = palette
        .text_color1
        .as_deref()
        .and_then(parse_hex_rgb)
        .filter(|&(r, g, b)| contrast_ratio(bg_lum, relative_luminance(r, g, b)) >= 4.2)
        .map(|(r, g, b)| rgb_to_hsla(r, g, b))
        .unwrap_or(default_primary);

    let secondary_fg = palette
        .text_color2
        .as_deref()
        .and_then(parse_hex_rgb)
        .filter(|&(r, g, b)| contrast_ratio(bg_lum, relative_luminance(r, g, b)) >= 3.2)
        .map(|(r, g, b)| rgb_to_hsla(r, g, b))
        .unwrap_or_else(|| primary_fg.opacity(0.78));

    (base_bg, deeper_bg, primary_fg, secondary_fg)
}

fn scroll_shelf_by(handle: &ScrollHandle, direction: f32) {
    let bounds_w = handle.bounds().size.width;
    let step = if bounds_w > px(120.) {
        bounds_w * 0.78
    } else {
        px(480.)
    };
    let current = handle.offset().x;
    let max_x = handle.max_offset().x;
    let next = (current - step * direction).clamp(-max_x, px(0.));
    handle.set_offset(point(next, px(0.)));
}

fn item_subtitle(item: &HomeItem) -> String {
    if !item.playlist.owner.is_empty() {
        return item.playlist.owner.clone();
    }
    match item.kind {
        HomeItemKind::Album => "专辑".to_owned(),
        HomeItemKind::Playlist => "Apple Music".to_owned(),
        HomeItemKind::Station => "电台".to_owned(),
    }
}

impl BrowserView {
    pub(super) fn load_home(&mut self, cx: &mut Context<Self>) {
        if self.home.loading {
            return;
        }
        let Some(credential) = self.account.read(cx).credential.clone() else {
            self.home.error = Some("请先登录 Apple Music".to_owned());
            cx.notify();
            return;
        };
        let Some(client) = self.protocol_client.clone() else {
            self.home.error = Some("Apple Music 客户端不可用".to_owned());
            cx.notify();
            return;
        };
        self.home.generation = self.home.generation.wrapping_add(1);
        let generation = self.home.generation;
        self.home.loading = true;
        self.home.error = None;
        cx.notify();

        let task = RUNTIME.spawn(async move {
            tokio::time::timeout(Duration::from_secs(30), client.home_feed(&credential))
                .await
                .context("Apple Music 主页请求等待超过 30 秒")
                .and_then(|result| result)
        });

        cx.spawn(async move |this, cx| {
            let Ok(result) = task.await else {
                return;
            };
            let _ = this.update(cx, |this, cx| {
                if this.home.generation != generation {
                    return;
                }
                this.home.loading = false;
                match result {
                    Ok(feed) => {
                        this.home.loaded = true;
                        this.home.feed = feed;
                        this.home.error = None;
                    }
                    Err(error) => {
                        this.home.error = Some(format!("加载主页推荐失败：{error:#}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn render_home(
        &mut self,
        compact: bool,
        narrow: bool,
        _content_width: Pixels,
        scale_factor: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let scale = text_scale(cx);
        let theme = cx.theme().clone();
        let horizontal_padding = if narrow {
            page_horizontal_padding(true)
        } else {
            px(32.)
        };

        let top_pick_width = if narrow {
            px(204.)
        } else if compact {
            px(222.)
        } else {
            px(244.)
        };
        let square_cover_size = if narrow {
            px(144.)
        } else if compact {
            px(158.)
        } else {
            px(174.)
        };

        // 1. Apple Music 顶部大标题栏：「主页」+ 细分割线
        let page_header = h_flex()
            .debug_selector(|| "home-header".into())
            .w_full()
            .items_end()
            .justify_between()
            .pb_3()
            .mb(px(24.))
            .border_b_1()
            .border_color(theme.border.opacity(0.65))
            .child(
                div()
                    .text_size(if narrow { px(26.) } else { px(32.) } * scale.title)
                    .font_bold()
                    .line_height(relative(1.15))
                    .text_color(theme.foreground)
                    .child("主页"),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("home-charts")
                            .debug_selector(|| "home-charts".into())
                            .ghost()
                            .sized_label("排行榜 ›", TEXT_SM * scale.body)
                            .on_click(
                                cx.listener(|this, _, window, cx| this.show_charts(window, cx)),
                            ),
                    )
                    .child(
                        Button::new("home-refresh")
                            .ghost()
                            .rounded(px(999.))
                            .size(px(32.))
                            .p_0()
                            .tooltip("刷新主页")
                            .disabled(self.home.loading)
                            .child(media_icon_hsla(
                                MediaIcon::Loading,
                                theme.muted_foreground,
                                px(15.),
                            ))
                            .on_click(cx.listener(|this, _, _, cx| this.load_home(cx))),
                    ),
            );

        // 2. 构建各个 Apple Music 横向书架
        let mut sections: Vec<AnyElement> = Vec::new();

        // 2a. 「为您精选」(Top Picks for You) — 眉标（仅在存在差异化眉标时显示）+ 圆角封面 + 封面主色渐变压脚
        let top_picks = self.home.feed.top_picks.clone();
        if !top_picks.is_empty() {
            let shelf_handle = self.home.shelf_handle("top-picks");
            let distinct_eyebrows: std::collections::HashSet<&str> = top_picks
                .iter()
                .filter_map(|item| item.eyebrow.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            // 仅当眉标能提供差异化信息（至少 2 种不同标签，避免整行重复刷屏“精选歌单”）时才展示眉标行。
            let show_eyebrows = distinct_eyebrows.len() > 1;
            let cards = top_picks
                .into_iter()
                .enumerate()
                .map(|(index, item)| {
                    self.render_top_pick_card(
                        index,
                        item,
                        top_pick_width,
                        show_eyebrows,
                        scale_factor,
                        cx,
                    )
                })
                .collect::<Vec<_>>();
            sections.push(self.render_horizontal_shelf(
                "top-picks",
                "为您精选",
                None,
                shelf_handle,
                cards,
                narrow,
                cx,
            ));
        } else if self.home.loading {
            sections.push(self.render_top_picks_skeleton(top_pick_width, narrow, cx));
        }

        // 2b. 「最近播放」(Recently Played) — 1:1 方形封面横向书架
        let recently_played = self.home.feed.recently_played.clone();
        if !recently_played.is_empty() {
            let shelf_handle = self.home.shelf_handle("recently-played");
            let cards = recently_played
                .into_iter()
                .enumerate()
                .map(|(index, item)| {
                    self.render_square_media_card(
                        "recent",
                        index,
                        item,
                        square_cover_size,
                        scale_factor,
                        cx,
                    )
                })
                .collect::<Vec<_>>();
            sections.push(self.render_horizontal_shelf(
                "recently-played",
                "最近播放",
                None,
                shelf_handle,
                cards,
                narrow,
                cx,
            ));
        }

        // 2c. 「专属电台」(Stations for You) — Apple Music 风格渐变电台磁贴
        let stations_handle = self.home.shelf_handle("stations");
        let station_cards = self.render_station_cards(square_cover_size, cx);
        sections.push(self.render_horizontal_shelf(
            "stations",
            "专属电台",
            None,
            stations_handle,
            station_cards,
            narrow,
            cx,
        ));

        // 2d. 动态个性化书架（来自 `/v1/me/recommendations`，保留每组原生标题）
        let shelves = self.home.feed.shelves.clone();
        for (shelf_idx, shelf) in shelves.into_iter().enumerate() {
            let key = format!("shelf-{shelf_idx}-{}", shelf.id);
            let shelf_handle = self.home.shelf_handle(&key);
            let prefix = format!("shelf-{shelf_idx}");
            let cards = shelf
                .items
                .into_iter()
                .enumerate()
                .map(|(index, item)| {
                    self.render_square_media_card(
                        &prefix,
                        index,
                        item,
                        square_cover_size,
                        scale_factor,
                        cx,
                    )
                })
                .collect::<Vec<_>>();
            sections.push(self.render_horizontal_shelf(
                &key,
                &shelf.title,
                shelf.reason.as_deref(),
                shelf_handle,
                cards,
                narrow,
                cx,
            ));
        }

        if self.home.loading && self.home.feed.shelves.is_empty() {
            sections.push(self.render_square_shelf_skeleton(
                "专属推荐",
                square_cover_size,
                narrow,
                cx,
            ));
        }

        let area = div()
            .id("home-page")
            .size_full()
            .overflow_y_scroll()
            .lock_scroll_axis()
            .track_scroll(&self.home.scroll_handle)
            .child(
                v_flex()
                    .w_full()
                    .px(horizontal_padding)
                    .pt(page_top_padding(narrow))
                    .pb(px(40.))
                    .child(
                        h_flex().w_full().justify_center().child(
                            v_flex()
                                .w_full()
                                .max_w(HOME_MAX_WIDTH)
                                .child(page_header)
                                .when_some(self.home.error.clone(), |view, error| {
                                    view.child(
                                        h_flex()
                                            .w_full()
                                            .mb_6()
                                            .px_4()
                                            .py_3()
                                            .rounded(px(10.))
                                            .bg(theme.muted.opacity(0.65))
                                            .border_1()
                                            .border_color(theme.border)
                                            .items_center()
                                            .justify_between()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .flex_1()
                                                    .text_size(TEXT_SM * scale.small)
                                                    .text_color(theme.muted_foreground)
                                                    .child(error),
                                            )
                                            .child(
                                                Button::new("retry-home")
                                                    .outline()
                                                    .sized_label("重新加载", TEXT_XS * scale.body)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.load_home(cx)
                                                    })),
                                            ),
                                    )
                                })
                                .when(
                                    self.home.loaded
                                        && self.home.feed.top_picks.is_empty()
                                        && self.home.feed.recently_played.is_empty()
                                        && self.home.feed.shelves.is_empty()
                                        && self.home.error.is_none(),
                                    |view| {
                                        view.child(
                                            div()
                                                .mb_6()
                                                .text_size(TEXT_SM * scale.body)
                                                .text_color(theme.muted_foreground)
                                                .child(
                                                    "Apple Music 暂时没有返回主页推荐，可先收听下方的专属电台。",
                                                ),
                                        )
                                    },
                                )
                                .child(
                                    v_flex()
                                        .w_full()
                                        .gap(SHELF_SECTION_GAP)
                                        .children(sections),
                                ),
                        ),
                    ),
            );

        div()
            .relative()
            .flex_1()
            .min_h_0()
            .child(gpui_base::ScrollBounce::new(
                "home-wheel",
                &self.home.scroll_handle,
                area,
            ))
            .vertical_scrollbar(&self.home.scroll_handle)
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn render_horizontal_shelf(
        &self,
        key: &str,
        title: &str,
        reason: Option<&str>,
        scroll_handle: ScrollHandle,
        cards: Vec<AnyElement>,
        narrow: bool,
        cx: &Context<Self>,
    ) -> AnyElement {
        let scale = text_scale(cx);
        let theme = cx.theme().clone();
        let prev_handle = scroll_handle.clone();
        let next_handle = scroll_handle.clone();
        let title_owned = title.to_owned();
        let header_selector = title.to_owned();
        let scroll_id = SharedString::from(format!("home-shelf-scroll-{key}"));
        let prev_id = SharedString::from(format!("home-shelf-prev-{key}"));
        let next_id = SharedString::from(format!("home-shelf-next-{key}"));

        let header = h_flex()
            .debug_selector(move || header_selector.clone())
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .child(
                v_flex()
                    .min_w_0()
                    .gap(px(2.))
                    .child(
                        div()
                            .truncate()
                            .text_size(
                                if narrow { px(18.) } else { px(20.) } * scale.title,
                            )
                            .font_bold()
                            .text_color(theme.foreground)
                            .child(title_owned),
                    )
                    .when_some(reason.map(str::to_owned), |col, reason| {
                        col.child(
                            div()
                                .truncate()
                                .text_size(TEXT_XS * scale.small)
                                .text_color(theme.muted_foreground)
                                .child(reason),
                        )
                    }),
            )
            .child(
                h_flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap_1()
                    .child(
                        Button::new(prev_id)
                            .ghost()
                            .rounded(px(999.))
                            .size(px(28.))
                            .p_0()
                            .tooltip("向左滚动")
                            .child(media_icon_hsla(
                                MediaIcon::Back,
                                theme.muted_foreground,
                                px(15.),
                            ))
                            .on_click(move |_, _, cx| {
                                scroll_shelf_by(&prev_handle, -1.);
                                cx.stop_propagation();
                            }),
                    )
                    .child(
                        Button::new(next_id)
                            .ghost()
                            .rounded(px(999.))
                            .size(px(28.))
                            .p_0()
                            .tooltip("向右滚动")
                            .child(media_icon_hsla(
                                MediaIcon::Forward,
                                theme.muted_foreground,
                                px(15.),
                            ))
                            .on_click(move |_, _, cx| {
                                scroll_shelf_by(&next_handle, 1.);
                                cx.stop_propagation();
                            }),
                    ),
            );

        v_flex()
            .w_full()
            .gap(SHELF_HEADER_GAP)
            .child(header)
            .child(
                div()
                    .id(scroll_id)
                    .w_full()
                    .overflow_x_scroll()
                    .track_scroll(&scroll_handle)
                    .pb_2()
                    .child(
                        h_flex()
                            .items_start()
                            .gap(SHELF_CARD_GAP)
                            .children(cards),
                    ),
            )
            .into_any_element()
    }

    /// Apple Music「为您精选」(Top Picks for You) 标志性大卡片：
    /// 可选眉标 + 顶部圆角全出血封面 + 封面主色渐变压脚（显式底角圆角）+ 悬停左下播放圆钮。
    fn render_top_pick_card(
        &self,
        index: usize,
        item: HomeItem,
        card_width: Pixels,
        show_eyebrow: bool,
        scale_factor: f32,
        cx: &Context<Self>,
    ) -> AnyElement {
        let scale = text_scale(cx);
        let theme = cx.theme().clone();
        let eyebrow = item.eyebrow.clone().unwrap_or_default();
        let title = item.playlist.title.clone();
        let subtitle = item_subtitle(&item);
        let tagline = item.tagline.clone();
        let (bg_top, bg_bottom, fg_primary, fg_secondary) = top_pick_colors(
            &item.palette,
            theme.secondary,
            theme.foreground,
        );
        let cover = playlist_cover_top_rounded(
            &item.playlist,
            card_width,
            TOP_PICK_RADIUS,
            scale_factor,
            cx,
        );
        let playlist = item.playlist;
        let group_name = SharedString::from(format!("home-top-pick-group-{index}"));
        let card_id = SharedString::from(format!("home-top-pick-{index}"));

        v_flex()
            .w(card_width)
            .flex_shrink_0()
            .gap(px(6.))
            .when(show_eyebrow, |col| {
                col.child(
                    div()
                        .w_full()
                        .h(px(16.))
                        .truncate()
                        .text_size(TEXT_XS * scale.small)
                        .font_medium()
                        .text_color(theme.muted_foreground)
                        .child(eyebrow),
                )
            })
            .child(
                div()
                    .id(card_id)
                    .debug_selector(move || format!("home-top-pick-{index}"))
                    .group(group_name.clone())
                    .w(card_width)
                    .rounded(TOP_PICK_RADIUS)
                    .shadow_md()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.open_home_playlist(playlist.clone(), window, cx);
                    }))
                    .child(
                        v_flex()
                            .w_full()
                            .rounded(TOP_PICK_RADIUS)
                            .child(
                                div()
                                    .debug_selector(move || format!("home-top-pick-cover-{index}"))
                                    .relative()
                                    .w(card_width)
                                    .h(card_width)
                                    .rounded_tl(TOP_PICK_RADIUS)
                                    .rounded_tr(TOP_PICK_RADIUS)
                                    .bg(bg_top)
                                    .child(cover)
                                    .child(
                                        // 封面底部柔和过渡到色卡压脚，避免生硬横线
                                        div()
                                            .absolute()
                                            .left_0()
                                            .right_0()
                                            .bottom_0()
                                            .h(px(56.))
                                            .bg(linear_gradient(
                                                180.,
                                                linear_color_stop(bg_top.opacity(0.), 0.),
                                                linear_color_stop(bg_top.opacity(0.62), 1.),
                                            )),
                                    )
                                    .child(
                                        div()
                                            .absolute()
                                            .inset_0()
                                            .rounded_tl(TOP_PICK_RADIUS)
                                            .rounded_tr(TOP_PICK_RADIUS)
                                            .bg(rgba(0x00000028))
                                            .opacity(0.)
                                            .group_hover(group_name.clone(), |s| s.opacity(1.)),
                                    )
                                    .child(
                                        div()
                                            .absolute()
                                            .left(px(12.))
                                            .bottom(px(12.))
                                            .size(px(36.))
                                            .rounded(px(999.))
                                            .bg(rgba(0x161618cc))
                                            .border_1()
                                            .border_color(rgba(0xffffff38))
                                            .shadow_sm()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .opacity(0.)
                                            .group_hover(group_name, |s| s.opacity(1.))
                                            .child(media_icon_hsla(
                                                MediaIcon::Play,
                                                rgb(0xffffff).into(),
                                                px(15.),
                                            )),
                                    ),
                            )
                            .child(
                                v_flex()
                                    .w_full()
                                    .h(px(90.))
                                    .px(px(14.))
                                    .py(px(11.))
                                    .justify_between()
                                    .rounded_bl(TOP_PICK_RADIUS)
                                    .rounded_br(TOP_PICK_RADIUS)
                                    .bg(linear_gradient(
                                        180.,
                                        linear_color_stop(bg_top, 0.),
                                        linear_color_stop(bg_bottom, 1.),
                                    ))
                                    .child(
                                        v_flex()
                                            .w_full()
                                            .gap(px(2.))
                                            .child(
                                                div()
                                                    .w_full()
                                                    .truncate()
                                                    .text_size(px(14.5) * scale.body)
                                                    .font_semibold()
                                                    .text_color(fg_primary)
                                                    .child(title),
                                            )
                                            .child(
                                                div()
                                                    .w_full()
                                                    .truncate()
                                                    .text_size(TEXT_XS * scale.small)
                                                    .text_color(fg_secondary)
                                                    .child(subtitle),
                                            ),
                                    )
                                    .when_some(tagline, |col, note| {
                                        col.child(
                                            div()
                                                .w_full()
                                                .truncate()
                                                .text_size(px(11.5) * scale.small)
                                                .text_color(fg_secondary.opacity(0.82))
                                                .child(note),
                                        )
                                    }),
                            ),
                    ),
            )
            .into_any_element()
    }

    /// Apple Music 标准 1:1 方形媒体磁贴（用于「最近播放」与各推荐书架）：
    /// 无外层灰底卡片框，封面 8px 圆角 + 极细边框 + 悬停左下圆形播放徽章 + 紧凑双行文字。
    fn render_square_media_card(
        &self,
        prefix: &str,
        index: usize,
        item: HomeItem,
        cover_size: Pixels,
        scale_factor: f32,
        cx: &Context<Self>,
    ) -> AnyElement {
        let scale = text_scale(cx);
        let theme = cx.theme().clone();
        let cover = playlist_cover(
            &item.playlist,
            cover_size,
            SQUARE_CARD_RADIUS,
            scale_factor,
            cx,
        );
        let title = item.playlist.title.clone();
        let subtitle = item_subtitle(&item);
        let playlist = item.playlist;
        let group_name = SharedString::from(format!("home-sq-group-{prefix}-{index}"));
        let card_id = SharedString::from(format!("home-sq-{prefix}-{index}"));
        let cover_selector = format!("home-{prefix}-cover-{index}");

        div()
            .id(card_id)
            .group(group_name.clone())
            .w(cover_size)
            .flex_shrink_0()
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, window, cx| {
                this.open_home_playlist(playlist.clone(), window, cx);
            }))
            .child(
                v_flex()
                    .w_full()
                    .gap(px(8.))
                    .child(
                        div()
                            .debug_selector(move || cover_selector.clone())
                            .relative()
                            .size(cover_size)
                            .rounded(SQUARE_CARD_RADIUS)
                            .shadow_sm()
                            .child(cover)
                            .child(
                                div()
                                    .absolute()
                                    .inset_0()
                                    .rounded(SQUARE_CARD_RADIUS)
                                    .bg(rgba(0x0000002e))
                                    .opacity(0.)
                                    .group_hover(group_name.clone(), |s| s.opacity(1.)),
                            )
                            .child(
                                div()
                                    .absolute()
                                    .left(px(10.))
                                    .bottom(px(10.))
                                    .size(px(32.))
                                    .rounded(px(999.))
                                    .bg(rgba(0x161618cc))
                                    .border_1()
                                    .border_color(rgba(0xffffff38))
                                    .shadow_sm()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .opacity(0.)
                                    .group_hover(group_name, |s| s.opacity(1.))
                                    .child(media_icon_hsla(
                                        MediaIcon::Play,
                                        rgb(0xffffff).into(),
                                        px(13.),
                                    )),
                            ),
                    )
                    .child(
                        v_flex()
                            .w_full()
                            .gap(px(2.))
                            .child(
                                div()
                                    .w_full()
                                    .truncate()
                                    .text_size(TEXT_SM * scale.body)
                                    .font_medium()
                                    .text_color(theme.foreground)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .truncate()
                                    .text_size(TEXT_XS * scale.small)
                                    .text_color(theme.muted_foreground)
                                    .child(subtitle),
                            ),
                    ),
            )
            .into_any_element()
    }

    /// 「专属电台」(Stations for You) 渐变方形磁贴，对齐 Apple Music 个人电台 / 探索电台 / 每日精选外观。
    fn render_station_cards(&self, cover_size: Pixels, cx: &Context<Self>) -> Vec<AnyElement> {
        type StationClick = Box<dyn Fn(&mut BrowserView, &mut Window, &mut Context<BrowserView>)>;

        let scale = text_scale(cx);
        let theme = cx.theme().clone();
        let loading_kind = self.home.recommendation_loading;
        let disabled = loading_kind.is_some();

        let make_station_tile = |id: &'static str,
                                 selector: &'static str,
                                 badge: &'static str,
                                 art_title: &'static str,
                                 title: &'static str,
                                 subtitle: &'static str,
                                 icon: MediaIcon,
                                 grad_from: Hsla,
                                 grad_to: Hsla,
                                 is_loading: bool,
                                 on_click: StationClick|
         -> AnyElement {
            let group_name = SharedString::from(format!("station-group-{id}"));
            let white: Hsla = rgb(0xffffff).into();
            div()
                .id(id)
                .debug_selector(move || selector.into())
                .group(group_name.clone())
                .w(cover_size)
                .flex_shrink_0()
                .when(!disabled, |el| el.cursor_pointer())
                .when(disabled, |el| el.opacity(0.75))
                .on_click(cx.listener(move |this, _, window, cx| {
                    if this.home.recommendation_loading.is_some() {
                        return;
                    }
                    on_click(this, window, cx);
                }))
                .child(
                    v_flex()
                        .w_full()
                        .gap(px(8.))
                        .child(
                            div()
                                .relative()
                                .size(cover_size)
                                .rounded(SQUARE_CARD_RADIUS)
                                .overflow_hidden()
                                .border_1()
                                .border_color(rgba(0xffffff22))
                                .shadow_sm()
                                .bg(linear_gradient(
                                    135.,
                                    linear_color_stop(grad_from, 0.),
                                    linear_color_stop(grad_to, 1.),
                                ))
                                .child(
                                    v_flex()
                                        .size_full()
                                        .p(px(14.))
                                        .justify_between()
                                        .child(
                                            h_flex()
                                                .w_full()
                                                .items_center()
                                                .justify_between()
                                                .child(
                                                    div()
                                                        .text_size(px(10.5) * scale.small)
                                                        .font_semibold()
                                                        .text_color(white.opacity(0.86))
                                                        .child(badge),
                                                )
                                                .child(if is_loading {
                                                    Spinner::new()
                                                        .with_size(px(16.))
                                                        .color(white)
                                                        .into_any_element()
                                                } else {
                                                    media_icon_hsla(
                                                        icon,
                                                        white.opacity(0.9),
                                                        px(18.),
                                                    )
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(21.) * scale.title)
                                                .font_bold()
                                                .line_height(relative(1.1))
                                                .text_color(white)
                                                .child(art_title),
                                        ),
                                )
                                .child(
                                    div()
                                        .absolute()
                                        .inset_0()
                                        .rounded(SQUARE_CARD_RADIUS)
                                        .bg(rgba(0x0000001f))
                                        .opacity(0.)
                                        .group_hover(group_name, |s| s.opacity(1.)),
                                ),
                        )
                        .child(
                            v_flex()
                                .w_full()
                                .gap(px(2.))
                                .child(
                                    div()
                                        .w_full()
                                        .truncate()
                                        .text_size(TEXT_SM * scale.body)
                                        .font_medium()
                                        .text_color(theme.foreground)
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .truncate()
                                        .text_size(TEXT_XS * scale.small)
                                        .text_color(theme.muted_foreground)
                                        .child(subtitle),
                                ),
                        ),
                )
                .into_any_element()
        };

        vec![
            make_station_tile(
                "home-radar",
                "home-radar",
                "MUSIC 电台",
                "个人\n电台",
                "我的专属电台",
                "根据你的品味持续播放",
                MediaIcon::Radar,
                rgb(0xfa243c).into(),
                rgb(0x9b145a).into(),
                loading_kind == Some(RecommendationKind::Radar),
                Box::new(|this, _, cx| {
                    this.start_home_recommendation(RecommendationKind::Radar, cx);
                }),
            ),
            make_station_tile(
                "home-guess",
                "home-guess",
                "DISCOVERY",
                "探索\n电台",
                "探索电台",
                "发掘尚未听过的合拍好歌",
                MediaIcon::Headphones,
                rgb(0x5e5ce6).into(),
                rgb(0x0a84ff).into(),
                loading_kind == Some(RecommendationKind::Guess),
                Box::new(|this, _, cx| {
                    this.start_home_recommendation(RecommendationKind::Guess, cx);
                }),
            ),
            make_station_tile(
                "home-daily",
                "home-daily",
                "MADE FOR YOU",
                "今日\n精选 30",
                "今日精选 Mix",
                "为你每日更新的专属歌单",
                MediaIcon::Music,
                rgb(0xff375f).into(),
                rgb(0xff9f0a).into(),
                false,
                Box::new(|this, window, cx| {
                    let profile = this.account.read(cx).profile.as_ref();
                    let playlist = UserPlaylist {
                        id: UserPlaylistId::Daily,
                        title: "今日精选 Mix".to_owned(),
                        cover_url: None,
                        description: "为你每日更新".to_owned(),
                        owner: profile
                            .map(|profile| profile.nickname.clone())
                            .unwrap_or_else(|| "Apple Music".to_owned()),
                        owner_avatar_url: profile.and_then(|profile| profile.avatar_url.clone()),
                        track_count: 0,
                    };
                    this.open_home_playlist(playlist, window, cx);
                }),
            ),
        ]
    }

    fn render_top_picks_skeleton(
        &self,
        card_width: Pixels,
        narrow: bool,
        cx: &Context<Self>,
    ) -> AnyElement {
        let scale = text_scale(cx);
        let theme = cx.theme().clone();
        let placeholders = (0..4).map(|_| {
            v_flex()
                .w(card_width)
                .flex_shrink_0()
                .gap(px(6.))
                .child(div().w(px(72.)).h(px(14.)).rounded(px(4.)).bg(theme.muted))
                .child(
                    div()
                        .w(card_width)
                        .h(card_width + px(90.))
                        .rounded(TOP_PICK_RADIUS)
                        .bg(theme.muted.opacity(0.7)),
                )
        });
        v_flex()
            .w_full()
            .gap(SHELF_HEADER_GAP)
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_size(if narrow { px(18.) } else { px(20.) } * scale.title)
                            .font_bold()
                            .text_color(theme.foreground)
                            .child("为您精选"),
                    )
                    .child(Spinner::new().with_size(px(16.)).color(theme.primary)),
            )
            .child(
                h_flex()
                    .w_full()
                    .overflow_hidden()
                    .gap(SHELF_CARD_GAP)
                    .children(placeholders),
            )
            .into_any_element()
    }

    fn render_square_shelf_skeleton(
        &self,
        title: &'static str,
        cover_size: Pixels,
        narrow: bool,
        cx: &Context<Self>,
    ) -> AnyElement {
        let scale = text_scale(cx);
        let theme = cx.theme().clone();
        let placeholders = (0..6).map(|_| {
            v_flex()
                .w(cover_size)
                .flex_shrink_0()
                .gap(px(8.))
                .child(
                    div()
                        .size(cover_size)
                        .rounded(SQUARE_CARD_RADIUS)
                        .bg(theme.muted.opacity(0.7)),
                )
                .child(
                    div()
                        .w(cover_size * 0.78)
                        .h(px(14.))
                        .rounded(px(4.))
                        .bg(theme.muted),
                )
                .child(
                    div()
                        .w(cover_size * 0.52)
                        .h(px(12.))
                        .rounded(px(4.))
                        .bg(theme.muted.opacity(0.65)),
                )
        });
        v_flex()
            .w_full()
            .gap(SHELF_HEADER_GAP)
            .child(
                div()
                    .text_size(if narrow { px(18.) } else { px(20.) } * scale.title)
                    .font_bold()
                    .text_color(theme.foreground)
                    .child(title),
            )
            .child(
                h_flex()
                    .w_full()
                    .overflow_hidden()
                    .gap(SHELF_CARD_GAP)
                    .children(placeholders),
            )
            .into_any_element()
    }
}
